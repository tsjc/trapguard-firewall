#!/usr/bin/env bash
# DirectAdmin Multi-Server Setup (MSS) blocklist sync helper (#582)
set -euo pipefail
PEERS="${1:-}"
if [[ -z "$PEERS" ]]; then
    echo "Usage: $0 \"root@da2.example.com root@da3.example.com\"" >&2
    exit 2
fi
TMP_LIST="$(mktemp)"
trap 'rm -f "$TMP_LIST"' EXIT
/usr/local/bin/trapguard-ctl list-bans --plain 2>/dev/null | head -n 1000 > "$TMP_LIST" || true
for peer in $PEERS; do
    scp -q "$TMP_LIST" "${peer}:/tmp/trapguard-mss-bans.txt"
    ssh -o BatchMode=yes "$peer" 'while read -r ip; do [ -n "$ip" ] && /usr/local/bin/trapguard-ctl ban "$ip" "MSS cluster sync" >/dev/null 2>&1 || true; done < /tmp/trapguard-mss-bans.txt; rm -f /tmp/trapguard-mss-bans.txt'
done
echo "DirectAdmin MSS cluster blocklist sync complete."
