#!/usr/bin/env bash
# TrapGuard v8.1.0 eBPF XDP / BPF LSM / TC-Egress Capability Probe & Map Manager (#1511, #1512, #1521)
set -euo pipefail

PIN_DIR="${TRAPGUARD_BPF_PIN_DIR:-/sys/fs/bpf/trapguard}"
IFACE="${2:-eth0}"
CMD="${1:-probe}"

kernel_ver() {
    uname -r 2>/dev/null || echo "unknown"
}

check_btf_and_lsm() {
    local has_btf=0 has_lsm=0 has_bpftool=0 has_clang=0
    [[ -r /sys/kernel/btf/vmlinux ]] && has_btf=1
    if [[ -r /sys/kernel/security/lsm ]] && grep -qw "bpf" /sys/kernel/security/lsm 2>/dev/null; then
        has_lsm=1
    fi
    command -v bpftool >/dev/null 2>&1 && has_bpftool=1
    command -v clang >/dev/null 2>&1 && has_clang=1
    echo "kernel=$(kernel_ver) btf=${has_btf} bpf_lsm=${has_lsm} bpftool=${has_bpftool} clang=${has_clang}"
}

detect_xdp_mode() {
    local dev="$1"
    if ! command -v ethtool >/dev/null 2>&1; then
        echo "xdpgeneric"
        return 0
    fi
    local drv
    drv="$(ethtool -i "$dev" 2>/dev/null | awk -F': ' '/^driver:/ {print $2; exit}' || true)"
    case "$drv" in
        ixgbe|i40e|ice|mlx5_core|mlx4_en|ena|virtio_net|igb|bnxt_en|nfp|qede|sfc|veth)
            echo "xdpdrv"
            ;;
        *)
            echo "xdpgeneric"
            ;;
    esac
}

case "$CMD" in
    probe)
        echo "=== TrapGuard eBPF/XDP/LSM Kernel Compatibility Probe ==="
        check_btf_and_lsm
        echo "recommended_xdp_mode=$(detect_xdp_mode "$IFACE") iface=${IFACE} pin_dir=${PIN_DIR}"
        ;;
    attach)
        OBJ="${3:-/usr/local/trapguard/integrations/ebpf/trapguard_xdp.o}"
        MODE="$(detect_xdp_mode "$IFACE")"
        if [[ ! -f "$OBJ" ]]; then
            echo "ERROR: Compiled XDP object not found at $OBJ" >&2
            exit 1
        fi
        mkdir -p "$PIN_DIR"
        if ! bpftool prog load "$OBJ" "${PIN_DIR}/xdp_prog" type xdp pinmaps "$PIN_DIR"; then
            echo "ERROR: Failed to load XDP object $OBJ" >&2
            exit 1
        fi
        if ! ip link set dev "$IFACE" "$MODE" pinned "${PIN_DIR}/xdp_prog"; then
            echo "WARN: ${MODE} attach failed on ${IFACE}; falling back to xdpgeneric" >&2
            ip link set dev "$IFACE" xdpgeneric pinned "${PIN_DIR}/xdp_prog"
        fi
        echo "OK: Attached TrapGuard XDP to ${IFACE} (pin_dir=${PIN_DIR})"
        ;;
    detach)
        ip link set dev "$IFACE" xdp off 2>/dev/null || true
        rm -rf "$PIN_DIR"
        echo "OK: Detached TrapGuard XDP from ${IFACE}"
        ;;
    status)
        check_btf_and_lsm
        ip -details link show dev "$IFACE" 2>/dev/null | grep -i xdp || echo "xdp=not_attached"
        ls -la "$PIN_DIR" 2>/dev/null || echo "pin_dir=absent"
        ;;
    *)
        echo "Usage: $0 {probe|attach|detach|status} [iface] [xdp.o]" >&2
        exit 2
        ;;
esac
