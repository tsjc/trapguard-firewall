#!/usr/bin/env bash
# Builds a clean Debian/Ubuntu .deb package for TrapGuard Firewall
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
VER="${1:-6.4.0}"
OUT="trapguard-firewall_${VER}_all.deb"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/local/trapguard" "$STAGE/usr/local/bin" "$STAGE/etc/trapguard" "$STAGE/etc/systemd/system"
sed "s/^Version:.*/Version: ${VER}-1/" "$ROOT/integrations/packaging/deb/DEBIAN/control" > "$STAGE/DEBIAN/control"
cp -a "$ROOT/bin" "$ROOT/lib" "$ROOT/completions" "$ROOT/docs" "$STAGE/usr/local/trapguard/"
cp -a "$ROOT/config/"* "$STAGE/etc/trapguard/"
cp -f "$ROOT/systemd/trapguard.service" "$STAGE/etc/systemd/system/trapguard.service"
ln -sf /usr/local/trapguard/bin/trapguard-ctl "$STAGE/usr/local/bin/trapguard-ctl"

dpkg-deb --build "$STAGE" "$OUT"
echo "Built Debian package: $OUT"
