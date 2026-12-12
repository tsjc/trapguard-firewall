#!/usr/bin/env bash
# Emit ExaBGP Flowspec / RTBH announcements from TrapGuard Master blocklist (#1261)
set -euo pipefail
FEED="${1:-https://trapguardfirewall.com/feeds/blocklist.txt}"
NEXTHOP="${TRAPGUARD_BGP_NEXTHOP:-192.0.2.1}"
COMMUNITY="${TRAPGUARD_BGP_COMMUNITY:-65535:666}"
curl -fsSL "$FEED" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n 500 | while read -r ip; do
    echo "announce route ${ip}/32 next-hop ${NEXTHOP} community [${COMMUNITY}]"
done
