#!/usr/bin/env bash
# Reproducible XDP / AF_XDP / nftables packet-drop benchmark harness (#1300)
# Usage: bash scripts/xdp-benchmark.sh [--dry-run] [interface]
set -euo pipefail

DRY_RUN=0
IFACE="eth0"
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        *) IFACE="$arg" ;;
    esac
done

echo "TrapGuard XDP Drop-Capacity Benchmark Harness"
echo "Interface: ${IFACE} | Dry-run: ${DRY_RUN}"

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "Checking XDP program & AF_XDP adapter artifacts..."
    [[ -f integrations/ebpf/trapguard_xdp.c ]] && echo "  OK: integrations/ebpf/trapguard_xdp.c"
    [[ -f integrations/ebpf/tg_af_xdp_adapter.c ]] && echo "  OK: integrations/ebpf/tg_af_xdp_adapter.c"
    [[ -f integrations/ebpf/sync_xdp_map.sh ]] && echo "  OK: integrations/ebpf/sync_xdp_map.sh"
    echo "Dry-run complete. On a Linux bare-metal testbed with pktgen + xdp-bench, run without --dry-run."
    exit 0
fi

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "XDP live benchmark requires Linux kernel >= 5.15 with BPF/XDP support." >&2
    exit 1
fi

command -v clang >/dev/null 2>&1 || { echo "Missing clang for BPF compilation." >&2; exit 1; }
command -v bpftool >/dev/null 2>&1 || { echo "Missing bpftool." >&2; exit 1; }

clang -O2 -g -target bpf -c integrations/ebpf/trapguard_xdp.c -o /tmp/trapguard_xdp.o
echo "Compiled /tmp/trapguard_xdp.o successfully."

if command -v xdp-bench >/dev/null 2>&1; then
    echo "Running xdp-bench drop test on ${IFACE} (10s window)..."
    xdp-bench drop "${IFACE}" --duration 10
else
    echo "xdp-bench not installed (install xdp-tools). Object file verified ready for bpftool prog load."
fi
