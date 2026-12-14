#!/usr/bin/env bash
# Imunify360 Graylist escalation bridge: soft-challenge suspicious IPs before hard drop (#583)
set -euo pipefail
IP="${1:?Usage: imunify360-graylist-bridge.sh <ip> [ttl_seconds]}"
TTL="${2:-3600}"
if command -v imunify360-agent >/dev/null 2>&1; then
    imunify360-agent graylist ip add "$IP" --expiration "$(( $(date +%s) + TTL ))" --comment "TrapGuard soft escalation"
else
    echo "imunify360-agent not installed; skipping graylist escalation for $IP" >&2
fi
