#!/usr/bin/env bash
# High-Availability Active-Active Master WAL async replication helper (#334, #773)
set -euo pipefail
LOCAL_DIR="${1:-/home/trapguard/trapguard_data}"
PEER_DEST="${2:-}"
if [[ -z "$PEER_DEST" ]]; then
    echo "Usage: $0 <local_master_data_dir> <user@peer_host:/path/to/trapguard_data>" >&2
    exit 2
fi
for f in blacklist.json master_rules.conf master_allowlist.conf tokens.json; do
    if [[ -f "${LOCAL_DIR}/${f}" ]]; then
        sha256sum "${LOCAL_DIR}/${f}" > "${LOCAL_DIR}/.${f}.sha256" 2>/dev/null || shasum -a 256 "${LOCAL_DIR}/${f}" > "${LOCAL_DIR}/.${f}.sha256"
    fi
done
rsync -az --delay-updates --include='*.json' --include='*.jsonl' --include='*.conf' --exclude='*.lock' --exclude='*.tmp.*' "${LOCAL_DIR}/" "${PEER_DEST}/"
echo "HA Master replication synced to ${PEER_DEST}."
