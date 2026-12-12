#!/usr/bin/env bash
# Automated nightly off-server backup push for TrapGuard Master data (#335)
# Supports AWS S3 / Backblaze B2 (aws-cli) or rsync over SSH.
set -euo pipefail
DATA_DIR="${TRAPGUARD_DATA_DIR:-/home/trapguard/trapguard_data}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
TMP_ARCHIVE="${TMPDIR:-/tmp}/trapguard-master-${STAMP}.tar.gz"
trap 'rm -f "$TMP_ARCHIVE"' EXIT

tar -C "$(dirname "$DATA_DIR")" -czf "$TMP_ARCHIVE" "$(basename "$DATA_DIR")"

if [[ -n "${BACKUP_S3_URI:-}" ]]; then
    aws s3 cp "$TMP_ARCHIVE" "${BACKUP_S3_URI%/}/trapguard-master-${STAMP}.tar.gz"
elif [[ -n "${BACKUP_RSYNC_DEST:-}" ]]; then
    rsync -az "$TMP_ARCHIVE" "${BACKUP_RSYNC_DEST%/}/"
else
    echo "Backup archive created locally at $TMP_ARCHIVE (set BACKUP_S3_URI or BACKUP_RSYNC_DEST to push off-server)."
    trap - EXIT
fi
