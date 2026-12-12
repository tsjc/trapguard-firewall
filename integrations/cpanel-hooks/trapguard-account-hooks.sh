#!/usr/bin/env bash
# cPanel Standardized Hooks handler for Whostmgr::Accounts::Create / Remove / Suspend (#1381)
# Register with:
#   /usr/local/cpanel/bin/manage_hooks add script /usr/local/trapguard/integrations/cpanel-hooks/trapguard-account-hooks.sh \
#     --category Whostmgr --event Accounts::Create --stage post
set -euo pipefail
ACTION="${1:-sync}"
if [[ -x /usr/local/sbin/trapguard-ctl ]]; then
    /usr/local/sbin/trapguard-ctl discover-logs --apply >/dev/null 2>&1 || true
    /usr/local/sbin/trapguard-ctl reload >/dev/null 2>&1 || true
fi
exit 0
