#!/usr/bin/env bash
# TrapGuard Firewall — Hierarchical Master-Relay Sync for Air-Gapped / Private VPC Clusters (#772)
set -euo pipefail
UPSTREAM="${TRAPGUARD_UPSTREAM_MASTER:-https://trapguardfirewall.com}"
RELAY_DIR="${TRAPGUARD_RELAY_DIR:-/var/lib/trapguard/relay}"
mkdir -p "$RELAY_DIR/feeds" "$RELAY_DIR/rules"
curl -fsSL "$UPSTREAM/feeds/blocklist.txt" -o "$RELAY_DIR/feeds/blocklist.txt.tmp" && mv "$RELAY_DIR/feeds/blocklist.txt.tmp" "$RELAY_DIR/feeds/blocklist.txt"
curl -fsSL "$UPSTREAM/api/v1/rules" -o "$RELAY_DIR/rules/master_rules.json.tmp" && mv "$RELAY_DIR/rules/master_rules.json.tmp" "$RELAY_DIR/rules/master_rules.json"
echo "Relay mirror synchronized from $UPSTREAM -> $RELAY_DIR"
