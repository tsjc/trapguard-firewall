#!/usr/bin/env bash
# Unified TrapGuard hosting panel adapter for Enhance, ISPConfig, Virtualmin, RunCloud, Ploi & Forge (#1396-#1400)
set -euo pipefail
PANEL="standalone"
if [[ -d /var/local/enhance ]]; then PANEL="enhance"
elif [[ -d /usr/local/ispconfig ]]; then PANEL="ispconfig"
elif [[ -d /etc/webmin/virtual-server ]]; then PANEL="virtualmin"
elif [[ -d /etc/nginx-rc ]]; then PANEL="runcloud"
elif [[ -d /home/ploi ]]; then PANEL="ploi"
elif [[ -d /home/forge ]]; then PANEL="forge"
fi
echo "Detected panel/stack: ${PANEL}"
/usr/local/sbin/trapguard-ctl discover-logs --apply || true
/usr/local/sbin/trapguard-ctl doctor || true
