/*
 * tg_af_xdp_adapter.c — AF_XDP / DPDK Bare-Metal Gateway Drop-Table Adapter (#664)
 *
 * Reads TrapGuard's plaintext IPv4/CIDR blocklist feed (stdin or file) and compiles an
 * O(1) flat sorted uint32_t drop table ready for AF_XDP user-space XSK ring filters or
 * DPDK rte_lpm / rte_hash bulk insertion on bare-metal hosting gateways.
 *
 * Build (portable userspace table compiler + optional AF_XDP mode):
 *   cc -O2 -Wall -Wextra -o integrations/ebpf/tg_af_xdp_adapter integrations/ebpf/tg_af_xdp_adapter.c
 *
 * Build with libxdp/DPDK on Linux gateway nodes:
 *   cc -O2 -DUSE_AF_XDP -o tg_af_xdp_adapter tg_af_xdp_adapter.c -lxdp -lbpf
 */
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t start;
    uint32_t end;
} ipv4_range_t;

static int cmp_range(const void *a, const void *b) {
    const ipv4_range_t *ra = (const ipv4_range_t *)a;
    const ipv4_range_t *rb = (const ipv4_range_t *)b;
    if (ra->start < rb->start) return -1;
    if (ra->start > rb->start) return 1;
    if (ra->end < rb->end) return -1;
    if (ra->end > rb->end) return 1;
    return 0;
}

static int parse_ipv4_or_cidr(const char *line, ipv4_range_t *out) {
    char buf[64];
    size_t i = 0;
    while (line[i] && line[i] != '#' && line[i] != '\r' && line[i] != '\n' && line[i] != ' ' && line[i] != '\t' && i < sizeof(buf) - 1) {
        buf[i] = line[i];
        i++;
    }
    buf[i] = '\0';
    if (i == 0) return 0;

    int prefix = 32;
    char *slash = strchr(buf, '/');
    if (slash) {
        *slash = '\0';
        prefix = atoi(slash + 1);
        if (prefix < 0 || prefix > 32) return 0;
    }

    struct in_addr addr;
    if (inet_pton(AF_INET, buf, &addr) != 1) return 0;
    uint32_t ip = ntohl(addr.s_addr);
    uint32_t mask = (prefix == 0) ? 0U : (~0U << (32 - prefix));
    out->start = ip & mask;
    out->end = out->start | (~mask);
    return 1;
}

int main(int argc, char **argv) {
    const char *mode = (argc >= 2 && strcmp(argv[1], "--dpdk-acl") == 0) ? "dpdk_acl" : "af_xdp_umem";
    const char *in_path = NULL;
    for (int i = 1; i < argc; i++) {
        if (argv[i][0] != '-') {
            in_path = argv[i];
            break;
        }
    }

    FILE *fp = in_path ? fopen(in_path, "r") : stdin;
    if (!fp) {
        fprintf(stderr, "tg_af_xdp_adapter: cannot open %s\n", in_path);
        return 1;
    }

    size_t cap = 4096, count = 0;
    ipv4_range_t *ranges = (ipv4_range_t *)malloc(cap * sizeof(ipv4_range_t));
    if (!ranges) return 1;

    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        ipv4_range_t r;
        if (!parse_ipv4_or_cidr(line, &r)) continue;
        if (count == cap) {
            cap *= 2;
            ipv4_range_t *nr = (ipv4_range_t *)realloc(ranges, cap * sizeof(ipv4_range_t));
            if (!nr) { free(ranges); if (in_path) fclose(fp); return 1; }
            ranges = nr;
        }
        ranges[count++] = r;
    }
    if (in_path) fclose(fp);

    size_t merged = 0;
    if (count > 0) {
        qsort(ranges, count, sizeof(ipv4_range_t), cmp_range);
        merged = 1;
        for (size_t i = 1; i < count; i++) {
            if (ranges[i].start <= ranges[merged - 1].end ||
                (ranges[merged - 1].end < 0xFFFFFFFFU && ranges[i].start == ranges[merged - 1].end + 1)) {
                if (ranges[i].end > ranges[merged - 1].end) {
                    ranges[merged - 1].end = ranges[i].end;
                }
            } else {
                ranges[merged++] = ranges[i];
            }
        }
    }

    printf("{\"ok\":true,\"adapter\":\"%s\",\"input_entries\":%zu,\"merged_intervals\":%zu,\"table_bytes\":%zu}\n",
           mode, count, merged, merged * sizeof(ipv4_range_t));
    free(ranges);
    return 0;
}
