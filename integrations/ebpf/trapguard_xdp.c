// TrapGuard v8.0.0 Native eBPF / XDP Wire-Speed Dual-Stack L3/L4 Defense
// Capabilities:
//   1. IPv4 & IPv6 Exact-Host + LPM Trie CIDR drop (pre-sk_buff line-rate)
//   2. Per-CPU TCP SYN flood rate limiter (configurable packets/sec window)
//   3. Zero-copy TCP SYN JA4T metadata extraction (window, MSS, WScale, SACK/TS)
//
// Build:  clang -O2 -g -target bpf -c trapguard_xdp.c -o trapguard_xdp.o
// Attach: ip link set dev eth0 xdp obj trapguard_xdp.o sec xdp
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <arpa/inet.h>
#include <bpf/bpf_helpers.h>

struct lpm_v4_key {
    __u32 prefixlen;
    __u32 addr;
};

struct lpm_v6_key {
    __u32 prefixlen;
    __u8  addr[16];
};

struct syn_bucket {
    __u64 window_ns;
    __u32 count;
    __u32 dropped;
};

struct ja4t_meta {
    __u32 src_v4;
    __u16 window;
    __u16 mss;
    __u8  wscale;
    __u8  ttl;
    __u8  opts_mask; // bit0=MSS, bit1=SACK, bit2=TS, bit3=WScale
    __u8  pad;
};

// Exact IPv4 blocklist map (backwards-compatible with v7.x sync_xdp_map.sh)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 262144);
    __type(key, __u32);
    __type(value, __u64);
} trapguard_blocked_v4 SEC(".maps");

// IPv4 CIDR LPM Trie blocklist (/8../32)
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_v4_key);
    __type(value, __u64);
} trapguard_cidr_v4 SEC(".maps");

// IPv6 CIDR LPM Trie blocklist (/32../128)
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_v6_key);
    __type(value, __u64);
} trapguard_cidr_v6 SEC(".maps");

// Runtime configuration: key 0 = syn_limit_per_sec (0 = disabled), key 1 = ja4t_sample_enable
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u32);
} trapguard_xdp_cfg SEC(".maps");

// Per-CPU IPv4 SYN rate limiter
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct syn_bucket);
} trapguard_syn_v4 SEC(".maps");

// Latest JA4T SYN metadata per source IPv4 for user-space correlation
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, struct ja4t_meta);
} trapguard_ja4t_v4 SEC(".maps");

static __always_inline int check_syn_rate_v4(__u32 src_ip) {
    __u32 cfg_key = 0;
    __u32 *limit = bpf_map_lookup_elem(&trapguard_xdp_cfg, &cfg_key);
    if (!limit || *limit == 0)
        return 0;

    __u64 now = bpf_ktime_get_ns();
    struct syn_bucket *b = bpf_map_lookup_elem(&trapguard_syn_v4, &src_ip);
    if (!b) {
        struct syn_bucket init = { .window_ns = now, .count = 1, .dropped = 0 };
        bpf_map_update_elem(&trapguard_syn_v4, &src_ip, &init, BPF_ANY);
        return 0;
    }
    if (now - b->window_ns > 1000000000ULL) {
        b->window_ns = now;
        b->count = 1;
        return 0;
    }
    b->count++;
    if (b->count > *limit) {
        b->dropped++;
        return 1;
    }
    return 0;
}

static __always_inline void record_ja4t_v4(struct iphdr *ip, struct tcphdr *tcp, void *data_end) {
    __u32 cfg_key = 1;
    __u32 *en = bpf_map_lookup_elem(&trapguard_xdp_cfg, &cfg_key);
    if (!en || *en == 0)
        return;

    struct ja4t_meta meta = {
        .src_v4    = ip->saddr,
        .window    = ntohs(tcp->window),
        .mss       = 0,
        .wscale    = 0,
        .ttl       = ip->ttl,
        .opts_mask = 0,
        .pad       = 0,
    };

    __u8 *opt = (__u8 *)(tcp + 1);
    __u8 *opt_end = (__u8 *)tcp + (tcp->doff * 4);
    if ((void *)opt_end > data_end)
        opt_end = (__u8 *)data_end;

    // Bounded unrollable loop for BPF verifier safety (max 8 TCP options)
    #pragma unroll
    for (int i = 0; i < 8; i++) {
        if (opt >= opt_end)
            break;
        __u8 kind = *opt;
        if (kind == 0) break;      // EOL
        if (kind == 1) { opt++; continue; } // NOP
        if (opt + 2 > opt_end) break;
        __u8 len = *(opt + 1);
        if (len < 2 || opt + len > opt_end) break;
        if (kind == 2 && len == 4 && opt + 4 <= opt_end) {
            meta.mss = ((__u16)opt[2] << 8) | opt[3];
            meta.opts_mask |= 0x01;
        } else if (kind == 4) {
            meta.opts_mask |= 0x02; // SACK permitted
        } else if (kind == 8) {
            meta.opts_mask |= 0x04; // Timestamps
        } else if (kind == 3 && len == 3 && opt + 3 <= opt_end) {
            meta.wscale = opt[2];
            meta.opts_mask |= 0x08;
        }
        opt += len;
    }

    bpf_map_update_elem(&trapguard_ja4t_v4, &ip->saddr, &meta, BPF_ANY);
}

SEC("xdp")
int trapguard_xdp_drop(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    __u16 proto = eth->h_proto;

    if (proto == htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > data_end)
            return XDP_PASS;

        __u32 src_ip = ip->saddr;
        __u64 *hits = bpf_map_lookup_elem(&trapguard_blocked_v4, &src_ip);
        if (hits) {
            __sync_fetch_and_add(hits, 1);
            return XDP_DROP;
        }

        struct lpm_v4_key lpm4 = { .prefixlen = 32, .addr = src_ip };
        __u64 *chits = bpf_map_lookup_elem(&trapguard_cidr_v4, &lpm4);
        if (chits) {
            __sync_fetch_and_add(chits, 1);
            return XDP_DROP;
        }

        if (ip->protocol == IPPROTO_TCP) {
            __u32 ihl = ip->ihl * 4;
            if (ihl >= sizeof(struct iphdr)) {
                struct tcphdr *tcp = (void *)((__u8 *)ip + ihl);
                if ((void *)(tcp + 1) <= data_end && tcp->syn && !tcp->ack) {
                    if (check_syn_rate_v4(src_ip))
                        return XDP_DROP;
                    record_ja4t_v4(ip, tcp, data_end);
                }
            }
        }
        return XDP_PASS;
    }

    if (proto == htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = (void *)(eth + 1);
        if ((void *)(ip6 + 1) > data_end)
            return XDP_PASS;

        struct lpm_v6_key lpm6 = { .prefixlen = 128 };
        __builtin_memcpy(lpm6.addr, &ip6->saddr, 16);
        __u64 *v6hits = bpf_map_lookup_elem(&trapguard_cidr_v6, &lpm6);
        if (v6hits) {
            __sync_fetch_and_add(v6hits, 1);
            return XDP_DROP;
        }
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
