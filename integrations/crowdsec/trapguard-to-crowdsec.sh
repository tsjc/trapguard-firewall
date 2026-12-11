#!/usr/bin/env bash
# CrowdSec compatibility bridge: imports TrapGuard active blocklist into CrowdSec decisions
set -euo pipefail
FEED_URL="${1:-https://trapguardfirewall.com/feeds/blocklist.txt}"
DURATION="${2:-24h}"
command -v cscli >/dev/null 2>&1 || { echo "cscli not found" >&2; exit 1; }
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
curl -fsSL "$FEED_URL" | grep -vE '^\s*(#|$)' | head -n 1000 > "$TMP"
while read -r ip; do
    cscli decisions add --ip "$ip" --duration "$DURATION" --reason "trapguard-feed" --type ban >/dev/null 2>&1 || true
done < "$TMP"
echo "Imported $(wc -l < "$TMP") TrapGuard IPs into CrowdSec."
