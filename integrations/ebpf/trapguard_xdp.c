// TrapGuard Native eBPF / XDP Wire-Speed IPv4 Packet Dropper
// Build: clang -O2 -target bpf -c trapguard_xdp.c -o trapguard_xdp.o
// Attach: ip link set dev eth0 xdp obj trapguard_xdp.o sec xdp
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <arpa/inet.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 262144);
    __type(key, __u32);
    __type(value, __u64);
} trapguard_blocked_v4 SEC(".maps");

SEC("xdp")
int trapguard_xdp_drop(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    __u32 src_ip = ip->saddr;
    __u64 *hits = bpf_map_lookup_elem(&trapguard_blocked_v4, &src_ip);
    if (hits) {
        __sync_fetch_and_add(hits, 1);
        return XDP_DROP;
    }
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
