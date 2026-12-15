#!/usr/bin/env bash
# Quarterly disaster-recovery game-day drill verifying Master rebuild from backup (#1000)
set -euo pipefail

SRC_DIR="${1:-/home/trapguard/trapguard_data}"
TMP_DR="${TMPDIR:-/tmp}/trapguard-dr-drill-$$"
trap 'rm -rf "$TMP_DR"' EXIT

mkdir -p "$TMP_DR/backup" "$TMP_DR/restored"
START_TS=$(date +%s)

tar -C "$SRC_DIR" -czf "$TMP_DR/backup/master_snapshot.tar.gz" .
tar -C "$TMP_DR/restored" -xzf "$TMP_DR/backup/master_snapshot.tar.gz"

for f in tokens.json master_blacklist.json; do
    if [[ -f "$SRC_DIR/$f" && ! -s "$TMP_DR/restored/$f" ]]; then
        echo "DR FAIL: missing or empty restored file $f" >&2
        exit 1
    fi
done

ELAPSED=$(( $(date +%s) - START_TS ))
echo "DR PASS: Master snapshot backup + restore verified in ${ELAPSED}s"
