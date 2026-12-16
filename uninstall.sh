#!/usr/bin/env bash
set -euo pipefail

PURGE=0

usage() {
    cat <<'EOF'
TrapGuard Uninstaller for cPanel/WHM

Usage:
  ./uninstall.sh [--purge]

Options:
  --purge      Also remove /etc/trapguard, /var/lib/trapguard, and /var/log/trapguard
  --keep-data  Explicitly keep /etc/trapguard and /var/lib/trapguard (default; safe for migrations)
  -h, --help   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --purge)     PURGE=1; shift ;;
        --keep-data) PURGE=0; shift ;;
        -h|--help)   usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: uninstall.sh must be run as root." >&2
    exit 1
fi

# 1. Stop and remove systemd units (both editions + master/portal if present)
if command -v systemctl >/dev/null 2>&1; then
    for svc in trapguard trapguard-web trapguard-master trapguard-portal; do
        if systemctl list-unit-files | grep -q "^${svc}\.service"; then
            echo "==> Stopping and disabling ${svc}.service"
            systemctl stop "${svc}.service" || true
            systemctl disable "${svc}.service" || true
        fi
    done
fi

rm -f /etc/systemd/system/trapguard.service /etc/systemd/system/trapguard-web.service /etc/systemd/system/trapguard-master.service /etc/systemd/system/trapguard-portal.service /etc/cron.d/trapguard-rules-sync
command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload || true

# 2. Unregister WHM AppConfig & cPanel chkservd BEFORE removing plugin files
if [[ -x /usr/local/cpanel/bin/unregister_appconfig && -f /var/cpanel/apps/trapguard.conf ]]; then
    echo "==> Unregistering TrapGuard from WHM AppConfig"
    (cd / && /usr/local/cpanel/bin/unregister_appconfig trapguard) || true
fi

if [[ -f /etc/chkserv.d/trapguard || -f /etc/chkserv.d/chkservd.conf ]]; then
    echo "==> Removing TrapGuard from cPanel chkservd (if present)"
    rm -f /etc/chkserv.d/trapguard
    if [[ -f /etc/chkserv.d/chkservd.conf ]]; then
        sed -i '/^trapguard:/d' /etc/chkserv.d/chkservd.conf 2>/dev/null || true
    fi
    /usr/local/cpanel/scripts/restartsrv_tailwatchd --restart >/dev/null 2>&1 || true
fi

# 2b. Roll back compatibility entries (only TrapGuard-managed lines/blocks)
if [[ -x /usr/bin/perl || -x /usr/local/bin/perl ]]; then
    PERL="$(command -v perl)"
    if [[ -d /usr/local/trapguard/lib ]]; then
        echo "==> Removing TrapGuard entries from /etc/csf/csf.pignore (if present)"
        "$PERL" -I/usr/local/trapguard/lib -MTrapGuard::Compat -e '
            TrapGuard::Compat::csf_pignore_update(remove => 1);
        ' 2>/dev/null || true

        echo "==> Removing TrapGuard-managed Cloudflare Real-IP drop-ins (if present)"
        "$PERL" -I/usr/local/trapguard/lib -MTrapGuard::CloudflareRealIP -e '
            TrapGuard::CloudflareRealIP::remove();
        ' 2>/dev/null || true

        echo "==> Removing TrapGuard from Imunify malware ignore list (if present)"
        "$PERL" -I/usr/local/trapguard/lib -MTrapGuard::Compat -e '
            TrapGuard::Compat::imunify_ignore_remove("/usr/local/trapguard", "/etc/trapguard");
        ' 2>/dev/null || true
    fi
fi

# 2c. Remove the fail2ban jail we provisioned (only ours)
if [[ -f /etc/fail2ban/jail.d/trapguard.conf || -f /etc/fail2ban/filter.d/trapguard.conf ]]; then
    echo "==> Removing fail2ban trapguard jail (ours only)"
    rm -f /etc/fail2ban/jail.d/trapguard.conf /etc/fail2ban/filter.d/trapguard.conf
    systemctl reload fail2ban 2>/dev/null || true
fi

# 2d. Remove TrapGuard nftables table, ipsets, orphaned honeypot decoys, and cron watchdogs cleanly (#200, #1288)
if [[ -x /usr/local/sbin/trapguard-honeypot ]]; then
    /usr/local/sbin/trapguard-honeypot remove >/dev/null 2>&1 || true
fi
if command -v nft >/dev/null 2>&1; then
    nft delete table inet trapguard 2>/dev/null || true
fi
if command -v ipset >/dev/null 2>&1; then
    ipset destroy trapguard_v4 2>/dev/null || true
    ipset destroy trapguard_v6 2>/dev/null || true
fi
rm -f /etc/cron.d/trapguard-watchdog /etc/cron.d/trapguard-backup
rm -rf /etc/systemd/system/trapguard.service.d

# 3. Remove WHM & DirectAdmin plugin files
echo "==> Removing WHM & DirectAdmin plugin files (if present)"
rm -rf /usr/local/cpanel/whostmgr/docroot/cgi/trapguard
rm -rf /usr/local/cpanel/whostmgr/docroot/templates/trapguard
rm -f  /usr/local/cpanel/whostmgr/docroot/addon_plugins/trapguard.png
rm -rf /usr/local/directadmin/plugins/trapguard
rm -f  /etc/sudoers.d/trapguard-directadmin

# 4. Remove core binaries & libraries
echo "==> Removing /usr/local/trapguard, logrotate config, and CLI symlink"
rm -f  /usr/local/sbin/trapguard-ctl /usr/local/sbin/trapguard-honeypot
rm -f  /etc/logrotate.d/trapguard
rm -rf /usr/local/trapguard
rm -f  /run/trapguard.pid /run/trapguard.pid.lock

if [[ "$PURGE" -eq 1 ]]; then
    echo "==> Purging configuration, data, and logs"
    rm -rf /etc/trapguard /var/lib/trapguard /var/log/trapguard
else
    echo "==> Preserved /etc/trapguard, /var/lib/trapguard, and /var/log/trapguard (use --purge to remove)"
fi

echo "TrapGuard uninstalled cleanly."
