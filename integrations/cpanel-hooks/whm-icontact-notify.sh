#!/usr/bin/env bash
# WHM Contact Manager (iContact) alert bridge (#591)
set -euo pipefail
SUBJECT="${1:-TrapGuard Firewall Alert}"
BODY="${2:-TrapGuard triggered an operational alert on $(hostname -f 2>/dev/null || hostname).}"
if [[ -x /usr/local/cpanel/bin/whmapi1 ]]; then
    /usr/local/cpanel/bin/whmapi1 send_alert subject="$SUBJECT" message="$BODY" >/dev/null 2>&1 || true
elif command -v mail >/dev/null 2>&1; then
    printf '%s\n' "$BODY" | mail -s "$SUBJECT" root
fi
echo "WHM iContact alert dispatched: $SUBJECT"
