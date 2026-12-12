#!/usr/bin/env bash
# DirectAdmin CustomBuild post-rebuild hook: re-verifies Cloudflare Real-IP config
set -euo pipefail
if [[ -x /usr/local/bin/trapguard-ctl ]]; then
    /usr/local/bin/trapguard-ctl cloudflare-realip status >/dev/null 2>&1 || true
    /usr/local/bin/trapguard-ctl reload >/dev/null 2>&1 || true
fi
