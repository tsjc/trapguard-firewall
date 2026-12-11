#!/usr/bin/env bash
# Sync TrapGuard active IPv4 blocklist directly into kernel XDP BPF map via bpftool
set -euo pipefail
FEED_URL="${1:-https://trapguardfirewall.com/feeds/ipv4.txt}"
MAP_NAME="${MAP_NAME:-trapguard_blocked_v4}"

command -v bpftool >/dev/null 2>&1 || { echo "bpftool not installed" >&2; exit 1; }

curl -fsSL "$FEED_URL" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | while read -r ip; do
    IFS=. read -r a b c d <<< "$ip"
    bpftool map update name "$MAP_NAME" key "$a" "$b" "$c" "$d" value 0 0 0 0 0 0 0 0 >/dev/null 2>&1 || true
done
echo "Synced TrapGuard IPv4 feed into BPF map '$MAP_NAME'."
