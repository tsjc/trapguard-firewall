#!/usr/bin/env bash
# OpenLiteSpeed / LiteSpeed shared-memory & kernel ipset edge-drop connector (#667)
set -euo pipefail

FEED_URL="${1:-https://trapguardfirewall.com/feeds/blocklist.txt}"
SET_NAME="${TRAPGUARD_OLS_IPSET:-trapguard_ols_v4}"
TMP_LIST="$(mktemp)"
trap 'rm -f "$TMP_LIST"' EXIT

curl -fsSL --max-time 20 "$FEED_URL" | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | sort -u > "$TMP_LIST"

if command -v ipset >/dev/null 2>&1; then
    ipset create "${SET_NAME}_new" hash:ip hashsize 16384 maxelem 262144 -exist
    ipset flush "${SET_NAME}_new"
    awk -v s="${SET_NAME}_new" '{print "add " s " " $1}' "$TMP_LIST" | ipset restore -!
    ipset create "${SET_NAME}" hash:ip hashsize 16384 maxelem 262144 -exist
    ipset swap "${SET_NAME}_new" "${SET_NAME}"
    ipset destroy "${SET_NAME}_new" || true
    iptables -C INPUT -p tcp -m multiport --dports 80,443 -m set --match-set "$SET_NAME" src -j DROP 2>/dev/null \
        || iptables -I INPUT 1 -p tcp -m multiport --dports 80,443 -m set --match-set "$SET_NAME" src -j DROP
    echo "Loaded $(wc -l < "$TMP_LIST") IPs into OpenLiteSpeed edge ipset $SET_NAME"
else
    echo "ipset not installed; dry preview count=$(wc -l < "$TMP_LIST")"
fi
