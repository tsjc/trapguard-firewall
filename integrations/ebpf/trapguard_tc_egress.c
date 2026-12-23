// TrapGuard v8.1.0 eBPF TC-Egress C2 Beaconing & Malicious Outbound Blocker (#1517)
// Attaches to clsact/egress to drop outbound C2 callbacks & exfiltration to known-bad IPv4/CIDR targets.
// Build: clang -O2 -g -target bpf -c trapguard_tc_egress.c -o trapguard_tc_egress.o
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>

struct c2_lpm_key_v4 {
    __u32 prefixlen;
    __u32 addr;
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct c2_lpm_key_v4);
    __type(value, __u64);
} trapguard_c2_egress_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2); // 0=allowed, 1=dropped_c2
    __type(key, __u32);
    __type(value, __u64);
} trapguard_tc_stats SEC(".maps");

SEC("classifier")
int trapguard_tc_egress(struct __sk_buff *skb) {
    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    if (eth->h_proto != __builtin_bswap16(ETH_P_IP))
        return TC_ACT_OK;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_OK;

    struct c2_lpm_key_v4 key = {
        .prefixlen = 32,
        .addr      = ip->daddr,
    };

    __u64 *hit = bpf_map_lookup_elem(&trapguard_c2_egress_v4, &key);
    if (hit) {
        __sync_fetch_and_add(hit, 1);
        __u32 k = 1;
        __u64 *s = bpf_map_lookup_elem(&trapguard_tc_stats, &k);
        if (s) (*s)++;
        return TC_ACT_SHOT;
    }

    __u32 k = 0;
    __u64 *s = bpf_map_lookup_elem(&trapguard_tc_stats, &k);
    if (s) (*s)++;
    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
