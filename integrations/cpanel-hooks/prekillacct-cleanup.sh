#!/usr/bin/env bash
# cPanel /scripts/prekillacct hook: removes TrapGuard honeypot manifest entries cleanly on account termination (#1378)
set -euo pipefail
USER_ARG=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --user) USER_ARG="${2:-}"; shift 2 ;;
        *) shift ;;
    esac
done
if [[ -n "$USER_ARG" && -x /usr/local/bin/trapguard-ctl ]]; then
    /usr/local/bin/trapguard-ctl disable-user "$USER_ARG" >/dev/null 2>&1 || true
fi
exit 0
