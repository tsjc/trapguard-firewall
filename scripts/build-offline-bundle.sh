#!/usr/bin/env bash
# Build an air-gapped offline TrapGuard deployment tarball with rules, crawlers & SHA-256 manifest (#1289)
set -euo pipefail
OUT="${1:-trapguard-offline-bundle.tar.gz}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/trapguard-offline"
cp -R bin lib config whm directadmin standalone systemd completions docs integrations scripts install.sh uninstall.sh "$STAGE/trapguard-offline/"
(cd "$STAGE/trapguard-offline" && find . -type f | sort | xargs shasum -a 256 > MANIFEST.sha256)
COPYFILE_DISABLE=1 tar -C "$STAGE" -czf "$OUT" trapguard-offline
echo "Built air-gapped bundle: $OUT"
