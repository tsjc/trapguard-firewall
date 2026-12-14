#!/usr/bin/env bash
# Detached GPG release tarball signing & SHA-256 checksum manifest generator (#332)
set -euo pipefail
TARBALL="${1:-website/downloads/trapguard-latest.tar.gz}"
if [[ ! -f "$TARBALL" ]]; then
    echo "Tarball not found: $TARBALL" >&2
    exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$TARBALL" > "${TARBALL}.sha256"
else
    shasum -a 256 "$TARBALL" > "${TARBALL}.sha256"
fi
if command -v gpg >/dev/null 2>&1 && [[ -n "${TRAPGUARD_GPG_KEY:-}" ]]; then
    gpg --batch --yes --armor --local-user "$TRAPGUARD_GPG_KEY" --detach-sign --output "${TARBALL}.asc" "$TARBALL"
    echo "Signed ${TARBALL} -> ${TARBALL}.asc"
else
    echo "Generated ${TARBALL}.sha256 (set TRAPGUARD_GPG_KEY to emit detached .asc signature)."
fi
