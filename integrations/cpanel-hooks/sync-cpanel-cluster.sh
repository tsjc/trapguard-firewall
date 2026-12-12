#!/usr/bin/env bash
# Sync TrapGuard allowlist.conf and exclusions.conf across cPanel multi-server cluster peers (#1382)
set -euo pipefail
PEERS="${TRAPGUARD_CLUSTER_PEERS:-}"
if [[ -z "$PEERS" ]]; then
    echo "Usage: TRAPGUARD_CLUSTER_PEERS='node2.example.com node3.example.com' $0" >&2
    exit 1
fi
for peer in $PEERS; do
    scp -q /etc/trapguard/allowlist.conf /etc/trapguard/exclusions.conf "root@${peer}:/etc/trapguard/"
    ssh "root@${peer}" '/usr/local/sbin/trapguard-ctl reload' >/dev/null
    echo "Synced allowlist & exclusions to $peer"
done
