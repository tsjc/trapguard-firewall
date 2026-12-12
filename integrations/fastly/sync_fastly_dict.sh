#!/usr/bin/env bash
# Sync TrapGuard active blocklist into a Fastly Edge Dictionary via Fastly API
set -euo pipefail
: "${FASTLY_API_TOKEN:?Set FASTLY_API_TOKEN}"
: "${FASTLY_SERVICE_ID:?Set FASTLY_SERVICE_ID}"
: "${FASTLY_DICT_ID:?Set FASTLY_DICT_ID}"
FEED_URL="${1:-https://trapguardfirewall.com/feeds/blocklist.txt}"

curl -fsSL "$FEED_URL" | grep -vE '^\s*(#|$)' | head -n 500 | while read -r ip; do
    curl -fsS -X PUT "https://api.fastly.com/service/${FASTLY_SERVICE_ID}/dictionary/${FASTLY_DICT_ID}/item/${ip}" \
        -H "Fastly-Key: ${FASTLY_API_TOKEN}" \
        -d "item_value=blocked" >/dev/null || true
done
echo "Synced TrapGuard blocklist to Fastly Edge Dictionary ${FASTLY_DICT_ID}."
