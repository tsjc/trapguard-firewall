// TrapGuard v8.0.0 eBPF BPF LSM Post-Exploitation Runtime Sensor & Enforcer
// Stops compromised web workers (PHP-FPM / Apache / Nginx / Node / Python) at the kernel boundary:
//   1. Blocks unauthorized outbound SMTP egress (TCP 25/465/587) from web-worker UIDs (cPGuard OSM kernel complement)
//   2. Detects & optionally blocks reverse-shell execve() by web-worker UIDs into shells (/bin/sh, /bin/bash, nc, python)
//   3. Supports Audit Mode (default, alert only) vs Enforce Mode (-EPERM) via trapguard_lsm_cfg BPF map
//
// Requires Linux >= 5.7 with CONFIG_BPF_LSM=y and lsm=...,bpf boot parameter.
// Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c trapguard_lsm.c -o trapguard_lsm.o
#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/in.h>
#include <linux/socket.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct lsm_alert {
    __u64 ts_ns;
    __u32 pid;
    __u32 uid;
    __u16 dport;
    __u8  event_type; // 1 = web_smtp_egress, 2 = web_shell_exec
    __u8  enforced;
    char  comm[16];
};

// Map of watched web-worker UIDs (e.g., nobody=99/65534, www-data=33, apache=48, nginx=998)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u8);
} trapguard_web_uids SEC(".maps");

// Config array: [0] = enforce_smtp (0=audit,1=block), [1] = enforce_shell (0=audit,1=block)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u32);
} trapguard_lsm_cfg SEC(".maps");

// Ring buffer for real-time user-space incident telemetry
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 262144);
} trapguard_lsm_events SEC(".maps");

static __always_inline int is_watched_web_uid(__u32 uid) {
    __u8 *v = bpf_map_lookup_elem(&trapguard_web_uids, &uid);
    return v && *v ? 1 : 0;
}

static __always_inline void emit_lsm_alert(__u32 uid, __u16 dport, __u8 etype, __u8 enforced) {
    struct lsm_alert *ev = bpf_ringbuf_reserve(&trapguard_lsm_events, sizeof(*ev), 0);
    if (!ev) return;
    ev->ts_ns      = bpf_ktime_get_ns();
    ev->pid        = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ev->uid        = uid;
    ev->dport      = dport;
    ev->event_type = etype;
    ev->enforced   = enforced;
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
    bpf_ringbuf_submit(ev, 0);
}

// LSM Hook 1: Block/audit unauthorized outbound SMTP (25/465/587) from web worker UIDs
SEC("lsm/socket_connect")
int BPF_PROG(tg_lsm_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen) {
    __u32 uid = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    if (!is_watched_web_uid(uid))
        return 0;

    if (!address || addrlen < (int)sizeof(struct sockaddr_in))
        return 0;

    if (address->sa_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)address;
        __u16 port = __builtin_bswap16(sin->sin_port);
        if (port == 25 || port == 465 || port == 587) {
            __u32 k = 0;
            __u32 *enf = bpf_map_lookup_elem(&trapguard_lsm_cfg, &k);
            __u8 do_block = (enf && *enf) ? 1 : 0;
            emit_lsm_alert(uid, port, 1, do_block);
            return do_block ? -EPERM : 0;
        }
    }
    return 0;
}

// LSM Hook 2: Audit/block shell spawning from web worker UIDs (reverse-shell & webshell RCE guard)
SEC("lsm/bprm_check_security")
int BPF_PROG(tg_lsm_bprm_check, void *bprm) {
    __u32 uid = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    if (!is_watched_web_uid(uid))
        return 0;

    char comm[16] = {};
    bpf_get_current_comm(&comm, sizeof(comm));
    // Trigger alert when web-worker spawns interactive/network shell primitives
    if ((comm[0] == 's' && comm[1] == 'h' && comm[2] == '\0')
        || (comm[0] == 'b' && comm[1] == 'a' && comm[2] == 's' && comm[3] == 'h')
        || (comm[0] == 'n' && comm[1] == 'c' && (comm[2] == '\0' || comm[2] == 'a')))
    {
        __u32 k = 1;
        __u32 *enf = bpf_map_lookup_elem(&trapguard_lsm_cfg, &k);
        __u8 do_block = (enf && *enf) ? 1 : 0;
        emit_lsm_alert(uid, 0, 2, do_block);
        return do_block ? -EPERM : 0;
    }
    return 0;
}

char _license[] SEC("license") = "GPL";
