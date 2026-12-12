#!/usr/bin/env bash
# HestiaCP / VestaCP / CloudPanel / aaPanel unified integration helper
set -euo pipefail
/usr/local/bin/trapguard-ctl discover-logs --apply
/usr/local/bin/trapguard-ctl preset standard
/usr/local/bin/trapguard-ctl doctor --fix
echo "Panel integration applied and TrapGuard reloaded."
