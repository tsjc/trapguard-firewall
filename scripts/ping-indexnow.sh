#!/usr/bin/env bash
# Automatic IndexNow ping to Bing/Yandex when portal pages or rules update (#626)
set -euo pipefail
: "${INDEXNOW_KEY:?Set INDEXNOW_KEY}"
HOST="${1:-trapguardfirewall.com}"
KEY_LOC="https://${HOST}/${INDEXNOW_KEY}.txt"

curl -fsS -X POST "https://api.indexnow.org/IndexNow" \
  -H "Content-Type: application/json; charset=utf-8" \
  -d "{\"host\":\"${HOST}\",\"key\":\"${INDEXNOW_KEY}\",\"keyLocation\":\"${KEY_LOC}\",\"urlList\":[\"https://${HOST}/\",\"https://${HOST}/rules\",\"https://${HOST}/feeds\",\"https://${HOST}/status\",\"https://${HOST}/demo\"]}" >/dev/null
echo "IndexNow ping submitted for ${HOST}."
