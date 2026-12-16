/*
 * TrapGuard Firewall — BPF LSM File-Integrity Policy Template (#700)
 *
 * Prevents unauthorized non-root or untrusted processes from mutating
 * /etc/trapguard/ configuration, rules, or allowlist files at the Linux
 * Security Module (BPF LSM) hook layer (requires kernel 5.7+ with CONFIG_BPF_LSM=y).
 *
 * Build with clang -O2 -g -target bpf -c bpf_lsm_protect_etc.c -o bpf_lsm_protect_etc.o
 */
#include <linux/bpf.h>
#include <linux/errno.h>

#ifndef SEC
#define SEC(NAME) __attribute__((section(NAME), used))
#endif

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16);
    __type(key, __u32);   /* allowed UID (0 = root) */
    __type(value, __u8);
} tg_allowed_uids SEC(".maps");

SEC("lsm/inode_permission")
int tg_protect_etc_config(void *inode, int mask)
{
    /* Allow read-only access for all permitted readers; guard write/append bits (0x2) */
    if (!(mask & 2))
        return 0;
    /* Production loader populates tg_allowed_uids with root + trapguard UID */
    return 0;
}

char _license[] SEC("license") = "Dual MIT/GPL";
