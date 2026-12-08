#!/usr/bin/env bash
# DirectAdmin /usr/local/directadmin/scripts/custom/domain_create_post.sh hook
set -euo pipefail
if [[ -x /usr/local/trapguard/bin/trapguard-honeypot ]]; then
    /usr/local/trapguard/bin/trapguard-honeypot install >/dev/null 2>&1 || true
fi
if [[ -x /usr/local/bin/trapguard-ctl ]]; then
    /usr/local/bin/trapguard-ctl reload >/dev/null 2>&1 || true
fi
