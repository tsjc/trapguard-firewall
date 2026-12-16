#!/usr/bin/env bash
# Export TrapGuard blocklist as Linux tc flower SmartNIC hardware-offload drop rules (#679)
set -euo pipefail
IFACE="${1:-eth0}"
FEED_URL="${2:-https://trapguardfirewall.com/feeds/blocklist.txt}"

echo "#!/usr/bin/env bash"
echo "# TrapGuard tc flower hardware-offload rules for $IFACE"
echo "tc qdisc replace dev $IFACE ingress 2>/dev/null || true"
curl -fsSL "$FEED_URL" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n 2000 | while read -r ip; do
    echo "tc filter add dev $IFACE ingress protocol ip prio 100 flower skip_sw src_ip ${ip}/32 action drop"
done
