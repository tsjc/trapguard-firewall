#!/usr/bin/env bash
# Bidirectional AbuseIPDB enrichment & evidence-backed abuse reporting helper (#437)
set -euo pipefail
: "${ABUSEIPDB_API_KEY:?Set ABUSEIPDB_API_KEY}"
CMD="${1:-check}"
IP="${2:-}"

if [[ "$CMD" == "check" && -n "$IP" ]]; then
    curl -fsS -G "https://api.abuseipdb.com/api/v2/check" \
        --data-urlencode "ipAddress=${IP}" \
        -d "maxAgeInDays=90" \
        -H "Key: ${ABUSEIPDB_API_KEY}" \
        -H "Accept: application/json"
elif [[ "$CMD" == "report" && -n "$IP" ]]; then
    COMMENT="${3:-Automated exploit probing blocked by TrapGuard Firewall}"
    curl -fsS -X POST "https://api.abuseipdb.com/api/v2/report" \
        --data-urlencode "ip=${IP}" \
        -d "categories=15,21" \
        --data-urlencode "comment=${COMMENT}" \
        -H "Key: ${ABUSEIPDB_API_KEY}" \
        -H "Accept: application/json"
else
    echo "Usage: $0 <check|report> <IP> [comment]" >&2
    exit 1
fi
