#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"
umask 022

# ============================================================================
#  TrapGuard Central Master Blacklist Server + Public Blocklist Website Installer
#  Installs:
#    1) trapguard-master.service  (Private Admin Panel + Agent Ingest API, :8383)
#    2) trapguard-portal.service  (Public Blocklist & IP Lookup Website,  :8080)
#
#  Usage:
#    ./install-master.sh [--host 0.0.0.0] [--port 8383] [--portal-port 8080]
#                        [--site-name "My Blocklist"] [--public-url https://...]
#                        [--no-portal]
# ============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_PREFIX="/usr/local/trapguard"
MASTER_DATA="/var/lib/trapguard-master"
SYSTEMD_UNIT="/etc/systemd/system/trapguard-master.service"
PORTAL_UNIT="/etc/systemd/system/trapguard-portal.service"

HOST="0.0.0.0"
PORT="8383"
PORTAL_PORT="8080"
WITH_PORTAL=1
SITE_NAME="TrapGuard Threat Intel"
PUBLIC_URL=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --host)        HOST="$2"; shift 2 ;;
        --port)        PORT="$2"; shift 2 ;;
        --portal-port) PORTAL_PORT="$2"; shift 2 ;;
        --site-name)   SITE_NAME="$2"; shift 2 ;;
        --public-url)  PUBLIC_URL="$2"; shift 2 ;;
        --no-portal)   WITH_PORTAL=0; shift ;;
        -h|--help)     sed -n '6,15p' "$0"; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: install-master.sh must be run as root." >&2; exit 1; }

PERL_BIN="/usr/local/cpanel/3rdparty/bin/perl"
[[ -x "$PERL_BIN" ]] || PERL_BIN="$(command -v perl || true)"
[[ -n "$PERL_BIN" && -x "$PERL_BIN" ]] || { echo "ERROR: perl not found" >&2; exit 1; }

echo "==> Installing TrapGuard Master Server to $INSTALL_PREFIX"
install -d -m 0755 "$INSTALL_PREFIX/bin" "$INSTALL_PREFIX/lib/TrapGuard"
install -d -m 0750 "$MASTER_DATA"
install -m 0644 "$SCRIPT_DIR"/lib/TrapGuard/*.pm "$INSTALL_PREFIX/lib/TrapGuard/"
install -m 0755 "$SCRIPT_DIR/bin/trapguard-master" "$INSTALL_PREFIX/bin/trapguard-master"
install -m 0755 "$SCRIPT_DIR/bin/trapguard-portal" "$INSTALL_PREFIX/bin/trapguard-portal"
sed -i "1s|^#!.*|#!$PERL_BIN|" "$INSTALL_PREFIX/bin/trapguard-master" "$INSTALL_PREFIX/bin/trapguard-portal"

EXEC_ARGS="--host $HOST --port $PORT --data-dir $MASTER_DATA"
[[ -n "$PUBLIC_URL" ]] && EXEC_ARGS="$EXEC_ARGS --public-url $PUBLIC_URL"

if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    echo "==> Installing systemd unit trapguard-master.service"
    install -m 0644 "$SCRIPT_DIR/systemd/trapguard-master.service" "$SYSTEMD_UNIT"
    sed -i "s|^ExecStart=.*|ExecStart=$PERL_BIN $INSTALL_PREFIX/bin/trapguard-master $EXEC_ARGS|" "$SYSTEMD_UNIT"
    command -v restorecon >/dev/null 2>&1 && restorecon -F "$SYSTEMD_UNIT" 2>/dev/null || true
    systemctl daemon-reload
    systemctl enable trapguard-master.service
    systemctl restart trapguard-master.service

    if [[ "$WITH_PORTAL" -eq 1 ]]; then
        echo "==> Installing public blocklist website (trapguard-portal.service on :$PORTAL_PORT)"
        install -m 0644 "$SCRIPT_DIR/systemd/trapguard-portal.service" "$PORTAL_UNIT"
        PORTAL_ARGS="--host $HOST --port $PORTAL_PORT --data-dir $MASTER_DATA"
        [[ -n "$PUBLIC_URL" ]] && PORTAL_ARGS="$PORTAL_ARGS --public-url $PUBLIC_URL"
        sed -i "s|^ExecStart=.*|ExecStart=$PERL_BIN $INSTALL_PREFIX/bin/trapguard-portal $PORTAL_ARGS|" "$PORTAL_UNIT"
        command -v restorecon >/dev/null 2>&1 && restorecon -F "$PORTAL_UNIT" 2>/dev/null || true
        systemctl daemon-reload
        systemctl enable trapguard-portal.service
        systemctl restart trapguard-portal.service
    fi
    sleep 1
fi

ADMIN_TOKEN="$(cat "$MASTER_DATA/admin_token" 2>/dev/null || echo '(starting...)')"
AGENT_KEY="$(cat "$MASTER_DATA/agent_key" 2>/dev/null || echo '(starting...)')"

echo ""
echo "TrapGuard Master & Public Blocklist Portal installation complete!"
echo "  Private Admin Panel:  http://$(hostname -f 2>/dev/null || echo YOUR-SERVER):$PORT/?token=$ADMIN_TOKEN"
if [[ "$WITH_PORTAL" -eq 1 ]]; then
    echo "  Public Website:       http://$(hostname -f 2>/dev/null || echo YOUR-SERVER):$PORTAL_PORT/"
    echo "  Public Blocklist TXT: http://$(hostname -f 2>/dev/null || echo YOUR-SERVER):$PORTAL_PORT/feeds/blocklist.txt"
fi
echo "  Agent Ingest Key:     $AGENT_KEY"
echo "  Data Directory:       $MASTER_DATA  (daily/, ip_history/, master_blacklist.json)"
echo ""
echo "On each cPanel or standalone server:"
echo "  Open TrapGuard -> Settings -> Central Master Server Reporting, enable it,"
echo "  enter Master URL + Agent Ingest Key, and save!"
