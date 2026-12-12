#!/usr/bin/env bash
# CyberPanel / OpenLiteSpeed integration helper: configures TrapGuard log discovery & OLS compatibility
set -euo pipefail
/usr/local/bin/trapguard-ctl discover-logs --apply
/usr/local/bin/trapguard-ctl preset standard
/usr/local/bin/trapguard-ctl doctor --fix
echo "CyberPanel + OpenLiteSpeed TrapGuard integration complete."
