#!/usr/bin/env bash
# TrapGuard Firewall — Encrypted Off-Site S3/R2/B2 Backup & Point-in-Time Restore (#782, #783, #1418)
set -euo pipefail
MODE="${1:-backup}"
DATA_DIR="${TRAPGUARD_MASTER_DATA_DIR:-/home/trapguard/trapguard_data}"
DEST="${TRAPGUARD_BACKUP_URI:-}"
PASSPHRASE="${TRAPGUARD_BACKUP_PASSPHRASE:-}"

if [[ "$MODE" == "backup" ]]; then
  TS="$(date -u +%Y%m%dT%H%M%SZ)"
  OUT="/tmp/trapguard-master-${TS}.tar.gz.enc"
  [[ -n "$PASSPHRASE" ]] || { echo "Set TRAPGUARD_BACKUP_PASSPHRASE" >&2; exit 2; }
  tar -C "$DATA_DIR" -czf - . | openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:TRAPGUARD_BACKUP_PASSPHRASE -out "$OUT"
  shasum -a 256 "$OUT" > "${OUT}.sha256"
  if [[ -n "$DEST" ]] && command -v aws >/dev/null 2>&1; then
    aws s3 cp "$OUT" "$DEST/" && aws s3 cp "${OUT}.sha256" "$DEST/"
  fi
  echo "Encrypted Master snapshot ready: $OUT"
elif [[ "$MODE" == "restore" ]]; then
  ARCHIVE="${2:?Usage: $0 restore <archive.tar.gz.enc> [target_dir]}"
  TARGET="${3:-$DATA_DIR}"
  [[ -n "$PASSPHRASE" ]] || { echo "Set TRAPGUARD_BACKUP_PASSPHRASE" >&2; exit 2; }
  mkdir -p "$TARGET"
  openssl enc -d -aes-256-cbc -pbkdf2 -pass env:TRAPGUARD_BACKUP_PASSPHRASE -in "$ARCHIVE" | tar -C "$TARGET" -xzf -
  echo "Restored encrypted Master snapshot into $TARGET"
else
  echo "Usage: $0 backup | restore <archive.tar.gz.enc> [target_dir]" >&2
  exit 1
fi
