#!/usr/bin/env bash
# cPanel Transfer Tool / Backup helper preserving /etc/trapguard/ on server migrations
set -euo pipefail
DEST="${1:-/var/backups/trapguard-migration.tar.gz}"
if [[ -d /etc/trapguard ]]; then
    tar -czf "$DEST" /etc/trapguard /var/lib/trapguard/honeypot_manifest.json 2>/dev/null || tar -czf "$DEST" /etc/trapguard
    chmod 0600 "$DEST"
    echo "Preserved TrapGuard config for migration at $DEST"
fi
