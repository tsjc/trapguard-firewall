#!/usr/bin/env bash
# Cloudflare Magic Transit / Account Custom IP List sync (#672)
set -euo pipefail
: "${CF_API_TOKEN:?Set CF_API_TOKEN}"
: "${CF_ACCOUNT_ID:?Set CF_ACCOUNT_ID}"
: "${CF_LIST_ID:?Set CF_LIST_ID}"
FEED_URL="${1:-https://trapguardfirewall.com/feeds/blocklist.txt}"
TMP_JSON="$(mktemp)"
trap 'rm -f "$TMP_JSON"' EXIT
curl -fsSL "$FEED_URL" | grep -vE '^\s*(#|$)' | head -n 500 | awk 'BEGIN{printf "["} NR>1{printf ","} {printf "{\"ip\":\"%s\",\"comment\":\"TrapGuard\"}", $1} END{printf "]"}' > "$TMP_JSON"
curl -fsS -X POST "https://api.cloudflare.com/client/v4/accounts/${CF_ACCOUNT_ID}/rules/lists/${CF_LIST_ID}/items" \
    -H "Authorization: Bearer ${CF_API_TOKEN}" \
    -H "Content-Type: application/json" \
    --data @"$TMP_JSON" >/dev/null
echo "Synced TrapGuard blocklist to Cloudflare IP List ${CF_LIST_ID}."
