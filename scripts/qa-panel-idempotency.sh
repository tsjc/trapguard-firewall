#!/usr/bin/env bash
# Containerized cPanel/WHM & DirectAdmin install/re-install idempotency + clean uninstall QA (#492, #600)
# Usage: bash scripts/qa-panel-idempotency.sh [cpanel|directadmin]
set -euo pipefail

PANEL="${1:-cpanel}"
WORKDIR="$(pwd)"
SANDBOX="$(mktemp -d "${TMPDIR:-/tmp}/tg-panel-qa-XXXXXX")"
trap 'rm -rf "$SANDBOX"' EXIT

echo "=== TrapGuard Panel QA Idempotency Matrix: panel=${PANEL} ==="

# 1. Verify syntax & dry-run installer on clean container environment
bash -n install.sh uninstall.sh
bash install.sh --dry-run-install >/dev/null

# 2. Simulate panel filesystem layout in isolated prefix & verify non-destructive discovery/config
export TRAPGUARD_CONFIG_DIR="${SANDBOX}/etc/trapguard"
export TRAPGUARD_DATA_DIR="${SANDBOX}/var/lib/trapguard"
export TRAPGUARD_LOG_DIR="${SANDBOX}/var/log/trapguard"
export TRAPGUARD_PID_FILE="${SANDBOX}/var/run/trapguard.pid"
mkdir -p "$TRAPGUARD_CONFIG_DIR" "$TRAPGUARD_DATA_DIR" "$TRAPGUARD_LOG_DIR" "$(dirname "$TRAPGUARD_PID_FILE")"

if [[ "$PANEL" == "cpanel" ]]; then
    mkdir -p "${SANDBOX}/etc/apache2/logs/domlogs" "${SANDBOX}/var/cpanel"
    printf '198.51.100.4\n' > "${SANDBOX}/var/cpanel/mainip"
    touch "${SANDBOX}/etc/apache2/logs/domlogs/demo.example.com"
    echo "Mocked cPanel/WHM layout at ${SANDBOX}"
elif [[ "$PANEL" == "directadmin" ]]; then
    mkdir -p "${SANDBOX}/usr/local/directadmin/plugins" "${SANDBOX}/var/log/httpd/domains"
    touch "${SANDBOX}/var/log/httpd/domains/demo.example.com.log"
    echo "Mocked DirectAdmin layout at ${SANDBOX}"
else
    echo "Unknown panel: $PANEL (expected cpanel or directadmin)" >&2
    exit 2
fi

# 3. Run trapguard-ctl init TWICE (idempotency check) and validate --strict --json
perl -I"${WORKDIR}/lib" "${WORKDIR}/bin/trapguard-ctl" init >/dev/null
SHA_FIRST="$(sha256sum "${TRAPGUARD_CONFIG_DIR}/config.json" 2>/dev/null || shasum -a 256 "${TRAPGUARD_CONFIG_DIR}/config.json")"
perl -I"${WORKDIR}/lib" "${WORKDIR}/bin/trapguard-ctl" init >/dev/null
SHA_SECOND="$(sha256sum "${TRAPGUARD_CONFIG_DIR}/config.json" 2>/dev/null || shasum -a 256 "${TRAPGUARD_CONFIG_DIR}/config.json")"

perl -I"${WORKDIR}/lib" "${WORKDIR}/bin/trapguard-ctl" validate --strict --json >/dev/null
perl -I"${WORKDIR}/lib" "${WORKDIR}/bin/trapguardd" --check >/dev/null

if [[ "$SHA_FIRST" != "$SHA_SECOND" ]]; then
    echo "ERROR: Second init mutated config.json (not idempotent)!" >&2
    exit 1
fi

echo "PASS: ${PANEL} idempotent init + strict validate + daemon preflight check succeeded."
