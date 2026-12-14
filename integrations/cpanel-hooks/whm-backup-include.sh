#!/usr/bin/env bash
# WHM Nightly Backup Transport helper: includes /etc/trapguard/ in cPanel system backups (#587)
set -euo pipefail
INC="/var/cpanel/backups/extras/trapguard.include"
mkdir -p "$(dirname "$INC")"
printf "/etc/trapguard\n" > "$INC"
echo "Added /etc/trapguard to WHM system backup extras ($INC)."
