#!/usr/bin/env bash
# Zero-day scan-wave social alert bot for Mastodon / Bluesky (#931)
set -euo pipefail
FEED_URL="${1:-https://trapguardfirewall.com/feeds/campaigns.json}"
JSON="$(curl -fsSL "$FEED_URL")"
COUNT="$(printf '%s' "$JSON" | grep -o '"rule"' | wc -l | tr -d ' ')"
MSG="TrapGuard Threat Wave Alert: ${COUNT} active botnet/CVE scan campaigns detected across the global hosting fleet. Live feeds: https://trapguardfirewall.com/status"
if [[ -n "${MASTODON_INSTANCE:-}" && -n "${MASTODON_TOKEN:-}" ]]; then
    curl -fsS -X POST "https://${MASTODON_INSTANCE}/api/v1/statuses" \
        -H "Authorization: Bearer ${MASTODON_TOKEN}" \
        -d "status=${MSG}" >/dev/null
    echo "Posted wave alert to Mastodon (${COUNT} campaigns)."
else
    echo "DRY-RUN: ${MSG}"
fi
