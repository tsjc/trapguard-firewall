#!/usr/bin/env bash
set -euo pipefail

# Sanitize PATH and umask (CSF-style: non-login SSH/cron shells often omit /sbin)
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"
umask 022

# ============================================================================
#  TrapGuard Universal Installer & Updater (cPanel/WHM, DirectAdmin, Plesk & Linux)
#  Created by Trent Challis (@trentchallis) — https://trentchallis.com
#  Website: https://trapguardfirewall.com | GitHub: https://github.com/tsjc/trapguard-firewall
#
#  One-line remote install OR safe in-place update (re-run anytime!):
#    curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash
#
#  Adapts automatically to your OS, control panel (cPanel/WHM, DirectAdmin,
#  Plesk, CyberPanel, Virtualmin, HestiaCP, aaPanel, CloudPanel, or standalone),
#  web server stack (Apache EA4, ea-nginx, NGINX, Apache deb/rpm, LiteSpeed
#  Enterprise, OpenLiteSpeed, Caddy), init system (systemd watchdog + cPanel
#  chkservd), SELinux, and firewall backend:
#    CSF -> Imunify360 -> fail2ban -> nftables -> ufw -> firewalld -> iptables
#
#  Safe to re-run on an existing server to upgrade TrapGuard in place:
#    * Preserves config.json (non-destructively backfills new v4+ defaults)
#    * Preserves your registered Master token, allowlist, exclusions & custom rules
#    * Updates all binaries, Perl libraries, WHM/DirectAdmin plugins & systemd units
#    * Syncs latest Master Rules and cleanly restarts trapguardd
#
#  Options:
#    --upgrade / --update               Explicitly confirm in-place upgrade (auto-detected)
#    --edition auto|cpanel|directadmin|standalone  Force platform (default: auto-detect)
#    --driver auto|csf|imunify360|fail2ban|nftables|ufw|firewalld|iptables|noop
#                                       Force ban backend (default: auto)
#    --with-ui                          Install web dashboard (default on standalone)
#    --no-ui                            Skip web dashboard
#    --with-honeypot                    Deploy decoy /login.php trap (default ON)
#    --no-honeypot                      Skip decoy /login.php trap
#    --install-cloudflare-realip        Auto-install Apache/NGINX Cloudflare Real-IP config
#    --skip-cloudflare-realip           Skip Cloudflare Real-IP check/prompt
#    --master-url URL                   Central Master URL (default: https://trapguardfirewall.com)
#    --enrollment-key KEY               Optional Master enrollment key (for immediate Trusted tier)
#    --no-master-register               Skip automatic unique-token registration at install time
#    --dry-run-default                  Start in log-only dry-run mode
#    --skip-service                     Install files only; no systemd/chkservd enable
#    -h, --help                         Show this help
# ============================================================================

INSTALL_PREFIX="/usr/local/trapguard"
CONFIG_DIR="/etc/trapguard"
DATA_DIR="/var/lib/trapguard"
LOG_DIR="/var/log/trapguard"
SYSTEMD_DIR="/etc/systemd/system"
SCRIPT_SRC="${BASH_SOURCE[0]:-}"
if [[ -n "$SCRIPT_SRC" && -f "$SCRIPT_SRC" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_SRC")" && pwd)"
else
    SCRIPT_DIR=""
fi

EDITION="auto"
FORCE_DRIVER=""
WITH_UI=""
WITH_HONEYPOT=""
CF_REALIP_MODE="prompt"
MASTER_URL=""
ENROLLMENT_KEY=""
NO_MASTER_REG=0
DRY_RUN_DEFAULT=0
DRY_RUN_INSTALL=0
SKIP_SERVICE=0
REPLACE_MODE=0
RESET_CONFIG=0
AUTO_UPDATE=1
DOWNLOAD_BASE="${TRAPGUARD_DOWNLOAD_BASE:-https://trapguardfirewall.com}"
DOWNLOADED_SHA=""

usage_short() {
    cat <<'USAGE'
TrapGuard Universal Installer & Updater — by Trent Challis (@trentchallis · trentchallis.com)

One-line install OR safe in-place upgrade (re-run anytime):
  curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash

Options:
  --upgrade | --update           (auto-detected when TrapGuard is already installed)
  --replace | --reinstall        (cleanly replace installed binaries/libs while preserving config)
  --reset-config                 (with --replace: also reset config.json to clean defaults)
  --no-auto-update               (disable daily automatic TrapGuard software updates)
  --edition auto|cpanel|directadmin|standalone
  --driver auto|csf|imunify360|fail2ban|nftables|ufw|firewalld|iptables|noop
  --with-ui | --no-ui
  --with-honeypot | --no-honeypot
  --install-cloudflare-realip | --skip-cloudflare-realip
  --master-url URL               (default: https://trapguardfirewall.com)
  --enrollment-key KEY           (optional Trusted-tier fleet enrollment key)
  --no-master-register           (skip unique-token Master registration)
  --dry-run-default              (start in log-only dry-run mode)
  --dry-run-install              (print full install plan without modifying the system)
  --skip-service                 (install files only)
  -h, --help                     Show this help
USAGE
}
while [[ $# -gt 0 ]]; do
    case "$1" in
        --upgrade|--update)          shift ;;
        --replace|--reinstall)       REPLACE_MODE=1; shift ;;
        --reset-config)              RESET_CONFIG=1; shift ;;
        --no-auto-update)            AUTO_UPDATE=0; shift ;;
        --edition)                   EDITION="$2"; shift 2 ;;
        --driver)                    FORCE_DRIVER="$2"; shift 2 ;;
        --with-ui)                   WITH_UI=1; shift ;;
        --no-ui)                     WITH_UI=0; shift ;;
        --with-honeypot)             WITH_HONEYPOT=1; shift ;;
        --no-honeypot)               WITH_HONEYPOT=0; shift ;;
        --install-cloudflare-realip) CF_REALIP_MODE="yes"; shift ;;
        --skip-cloudflare-realip)    CF_REALIP_MODE="no"; shift ;;
        --master-url)                MASTER_URL="$2"; shift 2 ;;
        --enrollment-key)            ENROLLMENT_KEY="$2"; shift 2 ;;
        --no-master-register)        NO_MASTER_REG=1; shift ;;
        --dry-run-default)           DRY_RUN_DEFAULT=1; shift ;;
        --dry-run-install)           DRY_RUN_INSTALL=1; shift ;;
        --skip-service)              SKIP_SERVICE=1; shift ;;
        -h|--help)                   usage_short; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage_short; exit 1 ;;
    esac
done

if [[ "$DRY_RUN_INSTALL" -eq 1 ]]; then
    echo "[DRY-RUN INSTALL] TrapGuard Firewall — Plan Preview (zero changes made)"
    echo "  OS:            $(uname -s) $(uname -r) ($(uname -m))"
    echo "  Edition:       $EDITION"
    echo "  Driver:        ${FORCE_DRIVER:-auto}"
    echo "  Install Root:  /usr/local/trapguard"
    echo "  Config Dir:    /etc/trapguard (preserved on upgrade)"
    echo "  Data Dir:      /var/lib/trapguard"
    echo "  Log Dir:       /var/log/trapguard"
    echo "  Master URL:    ${MASTER_URL:-https://trapguardfirewall.com}"
    echo "  Dry-Run Mode:  $DRY_RUN_DEFAULT"
    exit 0
fi

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: install.sh must be run as root." >&2; exit 1; }
case "$EDITION" in auto|cpanel|directadmin|standalone) ;; *) echo "ERROR: bad --edition '$EDITION'" >&2; exit 1 ;; esac
if [[ -n "$FORCE_DRIVER" ]]; then
    case "$FORCE_DRIVER" in auto|csf|imunify360|fail2ban|nftables|ufw|firewalld|iptables|noop) ;; *) echo "ERROR: bad --driver '$FORCE_DRIVER'" >&2; exit 1 ;; esac
fi

banner() { echo ""; echo "==> $*"; }

# Self-bootstrap when piped via `curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash`
TG_BOOTSTRAP_TMP=""
cleanup_bootstrap() { [[ -n "${TG_BOOTSTRAP_TMP:-}" && -d "$TG_BOOTSTRAP_TMP" ]] && rm -rf "$TG_BOOTSTRAP_TMP"; }
trap cleanup_bootstrap EXIT

if [[ -z "$SCRIPT_DIR" || ! -f "$SCRIPT_DIR/lib/TrapGuard/Config.pm" ]]; then
    BASE_URL="${MASTER_URL:-$DOWNLOAD_BASE}"
    BASE_URL="${BASE_URL%/}"
    TG_BOOTSTRAP_TMP="$(mktemp -d /tmp/trapguard-install.XXXXXX)"
    TAR_URL="${BASE_URL}/downloads/trapguard-latest.tar.gz"
    SHA_URL="${BASE_URL}/downloads/trapguard-latest.tar.gz.sha256"

    banner "Downloading TrapGuard release package from $TAR_URL"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --connect-timeout 15 "$TAR_URL" -o "$TG_BOOTSTRAP_TMP/trapguard.tar.gz"
        curl -fsSL --retry 2 --connect-timeout 10 "$SHA_URL" -o "$TG_BOOTSTRAP_TMP/trapguard.tar.gz.sha256" 2>/dev/null || true
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$TG_BOOTSTRAP_TMP/trapguard.tar.gz" "$TAR_URL"
        wget -qO "$TG_BOOTSTRAP_TMP/trapguard.tar.gz.sha256" "$SHA_URL" 2>/dev/null || true
    else
        echo "ERROR: neither curl nor wget is installed; cannot download TrapGuard package." >&2
        exit 1
    fi

    if [[ -s "$TG_BOOTSTRAP_TMP/trapguard.tar.gz.sha256" ]]; then
        EXPECTED_SHA="$(awk '{print $1}' "$TG_BOOTSTRAP_TMP/trapguard.tar.gz.sha256" | tr -d '[:space:]')"
        ACTUAL_SHA=""
        if command -v sha256sum >/dev/null 2>&1; then
            ACTUAL_SHA="$(sha256sum "$TG_BOOTSTRAP_TMP/trapguard.tar.gz" | awk '{print $1}')"
        elif command -v shasum >/dev/null 2>&1; then
            ACTUAL_SHA="$(shasum -a 256 "$TG_BOOTSTRAP_TMP/trapguard.tar.gz" | awk '{print $1}')"
        fi
        if [[ -n "$EXPECTED_SHA" && -n "$ACTUAL_SHA" && "$EXPECTED_SHA" != "$ACTUAL_SHA" ]]; then
            echo "ERROR: SHA-256 verification failed for downloaded TrapGuard archive!" >&2
            echo "  Expected: $EXPECTED_SHA" >&2
            echo "  Actual:   $ACTUAL_SHA" >&2
            exit 1
        fi
        DOWNLOADED_SHA="${ACTUAL_SHA:-$EXPECTED_SHA}"
        echo "    Verified SHA-256: ${DOWNLOADED_SHA:0:16}..."
    fi

    tar -xzf "$TG_BOOTSTRAP_TMP/trapguard.tar.gz" -C "$TG_BOOTSTRAP_TMP"
    if [[ -f "$TG_BOOTSTRAP_TMP/trapguard/lib/TrapGuard/Config.pm" ]]; then
        SCRIPT_DIR="$TG_BOOTSTRAP_TMP/trapguard"
    elif [[ -f "$TG_BOOTSTRAP_TMP/lib/TrapGuard/Config.pm" ]]; then
        SCRIPT_DIR="$TG_BOOTSTRAP_TMP"
    else
        echo "ERROR: downloaded archive did not contain TrapGuard files." >&2
        exit 1
    fi
fi

# Helper: safely set SELinux labels on unit files / binaries (CSF pattern)
selinux_label_unit() {
    local unit="$1"
    [[ -f "$unit" ]] || return 0
    if command -v restorecon >/dev/null 2>&1; then
        restorecon -F "$unit" 2>/dev/null || true
    elif command -v chcon >/dev/null 2>&1; then
        chcon -h system_u:object_r:systemd_unit_file_t:s0 "$unit" 2>/dev/null || true
    fi
}

# Detect existing installation for safe, zero-loss in-place upgrades
UPGRADE_MODE=0
if [[ -f "$CONFIG_DIR/config.json" || -x "$INSTALL_PREFIX/bin/trapguardd" ]]; then
    UPGRADE_MODE=1
fi

# ----------------------------------------------------------------------------
# STEP 1 - OS, CONTROL PANEL & PERL DETECTION
# ----------------------------------------------------------------------------
if [[ "$UPGRADE_MODE" -eq 1 ]]; then
    banner "Existing TrapGuard installation detected — running safe in-place upgrade"
    echo "    Preserving config.json, Master token, allowlist, exclusions & custom rules."
else
    banner "Detecting system environment"
fi
OS_NAME="Linux"
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    OS_NAME="$(. /etc/os-release && echo "${PRETTY_NAME:-${NAME:-Linux}}")"
fi

IS_CPANEL=0
IS_DIRECTADMIN=0
PANEL_NAME="Standalone"
if [[ -d /var/cpanel && -x /usr/local/cpanel/bin/register_appconfig ]]; then
    IS_CPANEL=1
    CP_VER="$(cat /usr/local/cpanel/version 2>/dev/null || echo 'unknown')"
    PANEL_NAME="cPanel/WHM ($CP_VER)"
elif [[ -d /usr/local/directadmin ]]; then
    IS_DIRECTADMIN=1
    PANEL_NAME="DirectAdmin"
elif [[ -f /usr/local/psa/version ]]; then
    PANEL_NAME="Plesk ($(head -n1 /usr/local/psa/version 2>/dev/null || echo 'detected'))"
elif [[ -d /usr/local/CyberCP ]]; then
    PANEL_NAME="CyberPanel"
fi

if [[ "$EDITION" == "auto" ]]; then
    if [[ "$IS_CPANEL" -eq 1 ]]; then
        EDITION="cpanel"
    elif [[ "$IS_DIRECTADMIN" -eq 1 ]]; then
        EDITION="directadmin"
    else
        EDITION="standalone"
    fi
elif [[ "$EDITION" == "cpanel" && "$IS_CPANEL" -eq 0 ]]; then
    echo "WARNING: --edition cpanel requested but no cPanel install detected;" >&2
    echo "         continuing in standalone mode (WHM plugin step will be skipped)." >&2
    EDITION="standalone"
elif [[ "$EDITION" == "directadmin" && "$IS_DIRECTADMIN" -eq 0 ]]; then
    echo "WARNING: --edition directadmin requested but no DirectAdmin install detected;" >&2
    echo "         continuing in standalone mode (DirectAdmin plugin step will be skipped)." >&2
    EDITION="standalone"
fi

# Prefer cPanel's bundled Perl on cPanel servers (CSF-style guaranteed modules)
if [[ "$IS_CPANEL" -eq 1 && -x /usr/local/cpanel/3rdparty/bin/perl ]]; then
    PERL_BIN="/usr/local/cpanel/3rdparty/bin/perl"
else
    PERL_BIN="$(command -v perl || true)"
fi

PERL_MOD_CHECK='use strict; use FindBin; use Getopt::Long; use JSON::PP; use File::Temp; use File::Path; use File::Basename; use File::Spec; use Fcntl; use Digest::SHA; use IO::Socket::INET; use Socket; use POSIX; use Time::HiRes; use HTTP::Tiny;'

# AlmaLinux / Rocky / RHEL 8-9 split core Perl into sub-RPMs (perl-interpreter
# alone omits FindBin, JSON::PP, Digest::SHA, HTTP::Tiny, Time::HiRes, etc.).
# Auto-install perl-core (or OS equivalent) if perl or any required core module is missing!
if [[ -z "$PERL_BIN" || ! -x "$PERL_BIN" ]] || ! "$PERL_BIN" -e "$PERL_MOD_CHECK" >/dev/null 2>&1; then
    echo "    Core Perl 5 modules incomplete (common on minimal AlmaLinux/Rocky/RHEL) - installing perl-core..."
    if command -v dnf >/dev/null 2>&1; then
        dnf install -y -q perl-core 2>/dev/null || \
            dnf install -y -q perl perl-FindBin perl-JSON-PP perl-Digest-SHA perl-HTTP-Tiny perl-Time-HiRes perl-File-Temp perl-File-Path perl-Getopt-Long perl-IO-Socket-IP || true
    elif command -v yum >/dev/null 2>&1; then
        yum install -y -q perl-core 2>/dev/null || \
            yum install -y -q perl perl-FindBin perl-JSON-PP perl-Digest-SHA perl-HTTP-Tiny perl-Time-HiRes perl-File-Temp perl-File-Path perl-Getopt-Long || true
    elif command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq perl perl-modules || true
    elif command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive install -y perl || true
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache perl || true
    fi
    if [[ -z "$PERL_BIN" || ! -x "$PERL_BIN" ]]; then
        PERL_BIN="$(command -v perl || true)"
    fi
fi

[[ -n "$PERL_BIN" && -x "$PERL_BIN" ]] || { echo "ERROR: perl not found after auto-install attempt" >&2; exit 1; }
"$PERL_BIN" -e "$PERL_MOD_CHECK" \
    || { echo "ERROR: required core Perl 5 modules still missing in $PERL_BIN (install perl-core and re-run)" >&2; exit 1; }

HAS_SYSTEMD=0
[[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1 && HAS_SYSTEMD=1

echo "    OS:        $OS_NAME"
echo "    Panel:     $PANEL_NAME -> Edition: $EDITION"
echo "    Init:      $([[ $HAS_SYSTEMD -eq 1 ]] && echo 'systemd (active)' || echo 'non-systemd / container')"
echo "    Perl:      $PERL_BIN"

# ----------------------------------------------------------------------------
# STEP 2 - EXHAUSTIVE WEB SERVER & PANEL LOG DISCOVERY (via LogDiscovery.pm)
# ----------------------------------------------------------------------------
banner "Detecting web server stack & log locations"
WATCH_DIRS=(); WATCH_FILES=(); WEBSERVERS=()

while IFS=$'\t' read -r kind val; do
    [[ -z "$kind" ]] && continue
    case "$kind" in
        DIR)  WATCH_DIRS+=("$val") ;;
        FILE) WATCH_FILES+=("$val") ;;
        SRV)  WEBSERVERS+=("$val") ;;
    esac
done < <("$PERL_BIN" -I"$SCRIPT_DIR/lib" -MTrapGuard::LogDiscovery -e '
    my $d = TrapGuard::LogDiscovery::discover_log_sources();
    print "SRV\t$_\n"  for @{$d->{platform}{webservers} || []};
    print "DIR\t$_\n"  for @{$d->{watch_dirs}  || []};
    print "FILE\t$_\n" for @{$d->{watch_files} || []};
')

echo "    Detected: ${WEBSERVERS[*]:-(no known web servers - watch paths configurable later)}"
echo "    Log dirs: ${#WATCH_DIRS[@]} directory/glob source(s), ${#WATCH_FILES[@]} file source(s)"
[[ ${#WATCH_DIRS[@]} -eq 0 && ${#WATCH_FILES[@]} -eq 0 ]] && \
    echo "    WARNING: no access-log locations found; run 'trapguard-ctl discover-logs --apply' or edit $CONFIG_DIR/config.json." >&2

# ----------------------------------------------------------------------------
# STEP 3 - FIREWALL DETECTION (Simple, Works Even With Zero Firewall Installed!)
#          Priority: CSF -> Imunify360 -> fail2ban -> nftables -> ufw -> firewalld -> iptables
# ----------------------------------------------------------------------------
banner "Detecting firewall & security stack"
FW_FOUND=""
if [[ -x /usr/sbin/csf || -x /usr/local/csf/bin/csf || -x /usr/bin/csf ]]; then
    FW_FOUND="csf"
elif command -v imunify360-agent >/dev/null 2>&1 || [[ -x /usr/bin/imunify360-agent ]]; then
    FW_FOUND="imunify360"
elif command -v fail2ban-client >/dev/null 2>&1; then
    FW_FOUND="fail2ban"
elif command -v nft >/dev/null 2>&1 && nft list tables >/dev/null 2>&1; then
    FW_FOUND="nftables"
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then
    FW_FOUND="ufw"
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    FW_FOUND="firewalld"
elif command -v iptables >/dev/null 2>&1; then
    FW_FOUND="iptables"
fi

# Bare server with NO firewall installed at all? Auto-install iptables so TrapGuard works out of the box!
if [[ -z "$FW_FOUND" && ( "$FORCE_DRIVER" == "auto" || -z "$FORCE_DRIVER" ) ]]; then
    echo "    No firewall detected — installing iptables automatically so TrapGuard works immediately..."
    if command -v dnf >/dev/null 2>&1; then
        dnf install -y -q iptables 2>/dev/null || true
    elif command -v yum >/dev/null 2>&1; then
        yum install -y -q iptables 2>/dev/null || true
    elif command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iptables 2>/dev/null || true
    elif command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive install -y iptables 2>/dev/null || true
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache iptables 2>/dev/null || true
    fi
    command -v iptables >/dev/null 2>&1 && FW_FOUND="iptables"
fi

if [[ "$FORCE_DRIVER" == "auto" || -z "$FORCE_DRIVER" ]]; then
    DRIVER="${FW_FOUND:-iptables}"
else
    DRIVER="$FORCE_DRIVER"
fi

echo "    Found:    ${FW_FOUND:-(none — falling back to iptables)}"
echo "    Active:   $DRIVER"
if [[ "$IS_CPANEL" -eq 1 && "$DRIVER" != "csf" ]]; then
    echo "    TIP (cPanel/WHM): CSF (ConfigServer Security & Firewall) is not installed."
    echo "                      TrapGuard is working immediately via '$DRIVER' without it,"
    echo "                      and we recommend installing CSF for full WHM firewall management"
    echo "                      (once CSF is installed, TrapGuard switches to it automatically)."
fi
if [[ "$DRIVER" == "nftables" ]]; then
    echo "    NOTE: native nftables mode uses an isolated 'inet trapguard' O(1) set (zero conflicts)."
elif [[ "$DRIVER" == "iptables" ]]; then
    echo "    NOTE: built-in iptables mode works out of the box with zero extra firewall software."
fi

# ----------------------------------------------------------------------------
# STEP 4 - INSTALL BINARIES + LIBRARIES
# ----------------------------------------------------------------------------
banner "Installing TrapGuard to $INSTALL_PREFIX"
if [[ "$REPLACE_MODE" -eq 1 && -d "$INSTALL_PREFIX" ]]; then
    echo "    Replacing existing code in $INSTALL_PREFIX cleanly..."
    rm -rf "$INSTALL_PREFIX/bin" "$INSTALL_PREFIX/lib" "$INSTALL_PREFIX/whm"
fi
install -d -m 0755 "$INSTALL_PREFIX/bin" "$INSTALL_PREFIX/lib/TrapGuard" "$INSTALL_PREFIX/whm"
install -d -m 0750 "$CONFIG_DIR" "$DATA_DIR" "$LOG_DIR"
if [[ -n "${DOWNLOADED_SHA:-}" ]]; then
    printf '%s\n' "$DOWNLOADED_SHA" > "$DATA_DIR/installed_release.sha256"
    chmod 0644 "$DATA_DIR/installed_release.sha256"
fi
install -m 0644 "$SCRIPT_DIR"/lib/TrapGuard/*.pm "$INSTALL_PREFIX/lib/TrapGuard/"
install -m 0755 "$SCRIPT_DIR/bin/trapguardd"         "$INSTALL_PREFIX/bin/trapguardd"
install -m 0755 "$SCRIPT_DIR/bin/trapguard-ctl"      "$INSTALL_PREFIX/bin/trapguard-ctl"
install -m 0755 "$SCRIPT_DIR/bin/trapguard-honeypot" "$INSTALL_PREFIX/bin/trapguard-honeypot"
install -m 0755 "$SCRIPT_DIR/bin/trapguard-da-cgi"   "$INSTALL_PREFIX/bin/trapguard-da-cgi"
install -m 0644 "$SCRIPT_DIR/whm/trapguard.conf"     "$INSTALL_PREFIX/whm/trapguard.conf"
install -m 0755 "$SCRIPT_DIR/uninstall.sh"           "$INSTALL_PREFIX/uninstall.sh"
install -m 0644 "$SCRIPT_DIR/README.md"              "$INSTALL_PREFIX/README.md"
install -m 0644 "$SCRIPT_DIR/HOW_IT_WORKS.md"        "$INSTALL_PREFIX/HOW_IT_WORKS.md"

if [[ -z "$WITH_UI" ]]; then
    if [[ "$EDITION" == "standalone" || -f "$SYSTEMD_DIR/trapguard-web.service" ]]; then WITH_UI=1; else WITH_UI=0; fi
fi
if [[ "$WITH_UI" -eq 1 ]]; then
    install -m 0755 "$SCRIPT_DIR/bin/trapguard-web" "$INSTALL_PREFIX/bin/trapguard-web"
fi
for b in trapguardd trapguard-ctl trapguard-honeypot trapguard-da-cgi trapguard-web; do
    [[ -f "$INSTALL_PREFIX/bin/$b" ]] && sed -i "1s|^#!.*|#!$PERL_BIN|" "$INSTALL_PREFIX/bin/$b"
done
mkdir -p /usr/local/sbin
ln -sf "$INSTALL_PREFIX/bin/trapguard-ctl" /usr/local/sbin/trapguard-ctl
ln -sf "$INSTALL_PREFIX/bin/trapguard-honeypot" /usr/local/sbin/trapguard-honeypot

# ----------------------------------------------------------------------------
# STEP 5 - SEED CONFIG (never overwrite) + PATCH DETECTED PATHS ON FRESH INSTALL
# ----------------------------------------------------------------------------
FRESH_CONFIG=0
for cfg_file in config.json rules.conf allowlist.conf exclusions.conf; do
    if [[ "$RESET_CONFIG" -eq 1 && "$cfg_file" == "config.json" && -f "$CONFIG_DIR/$cfg_file" ]]; then
        cp -f "$CONFIG_DIR/$cfg_file" "$CONFIG_DIR/$cfg_file.pre-reset.bak" 2>/dev/null || true
        install -m 0640 "$SCRIPT_DIR/config/$cfg_file" "$CONFIG_DIR/$cfg_file"
        echo "    Reset $CONFIG_DIR/$cfg_file to clean defaults (backup saved)"
        FRESH_CONFIG=1
    elif [[ ! -f "$CONFIG_DIR/$cfg_file" ]]; then
        install -m 0640 "$SCRIPT_DIR/config/$cfg_file" "$CONFIG_DIR/$cfg_file"
        echo "    Created $CONFIG_DIR/$cfg_file"
        [[ "$cfg_file" == "config.json" ]] && FRESH_CONFIG=1
    else
        echo "    Preserved existing $CONFIG_DIR/$cfg_file"
    fi
done

# Auto-whitelist the server's OWN IP addresses (cPanel mainip, /etc/ips, local NICs & NAT public egress)
# so TrapGuard can NEVER lock out or block the server itself!
declare -a _SRV_IPS=()
if [[ -f /var/cpanel/mainip ]]; then
    _m="$(tr -d '[:space:]' < /var/cpanel/mainip 2>/dev/null || true)"
    [[ -n "$_m" ]] && _SRV_IPS+=("$_m")
fi
if [[ -f /etc/ips ]]; then
    while IFS=: read -r _eip _rest; do
        _eip="$(echo "${_eip:-}" | sed 's/#.*//; s/[[:space:]]//g')"
        [[ -n "$_eip" ]] && _SRV_IPS+=("$_eip")
    done < /etc/ips
fi
if command -v ip >/dev/null 2>&1; then
    while read -r _nip; do
        [[ -n "$_nip" ]] && _SRV_IPS+=("$_nip")
    done < <(ip -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -vE '^(127\.|::1$|fe80:)' || true)
elif command -v hostname >/dev/null 2>&1; then
    for _hip in $(hostname -I 2>/dev/null || true); do
        [[ ! "$_hip" =~ ^(127\.|::1$|fe80:) ]] && _SRV_IPS+=("$_hip")
    done
fi
if command -v curl >/dev/null 2>&1; then
    _pub_v4="$(curl -4fsSL --max-time 3 https://api.ipify.org 2>/dev/null | tr -d '[:space:]' || true)"
    [[ "$_pub_v4" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && _SRV_IPS+=("$_pub_v4")
fi
_ADDED_SRV=0
for _sip in "${_SRV_IPS[@]-}"; do
    [[ -z "$_sip" ]] && continue
    [[ "$_sip" =~ ^(127\.|0\.|::1$|::$|fe80:) ]] && continue
    if ! grep -qsE "^${_sip//./\\.}([[:space:]]|/32|/128|#|$)" "$CONFIG_DIR/allowlist.conf" 2>/dev/null; then
        printf '\n%s  # Auto-whitelisted server own IP\n' "$_sip" >> "$CONFIG_DIR/allowlist.conf"
        _ADDED_SRV=$((_ADDED_SRV + 1))
    fi
done
if [[ "$_ADDED_SRV" -gt 0 ]]; then
    echo "    Auto-whitelisted $_ADDED_SRV server own IP(s) in $CONFIG_DIR/allowlist.conf"
fi

# Auto-whitelist the current SSH installer session IP so admins can never lock themselves out!
SSH_ADMIN_IP=""
if [[ -n "${SSH_CLIENT:-}" ]]; then
    SSH_ADMIN_IP="$(echo "$SSH_CLIENT" | awk '{print $1}')"
elif [[ -n "${SSH_CONNECTION:-}" ]]; then
    SSH_ADMIN_IP="$(echo "$SSH_CONNECTION" | awk '{print $1}')"
fi
if [[ -n "$SSH_ADMIN_IP" ]] && [[ ! "$SSH_ADMIN_IP" =~ ^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|::1$) ]]; then
    if ! grep -qsF "$SSH_ADMIN_IP" "$CONFIG_DIR/allowlist.conf" 2>/dev/null; then
        printf '\n%s  # Auto-whitelisted installer SSH IP\n' "$SSH_ADMIN_IP" >> "$CONFIG_DIR/allowlist.conf"
        echo "    Auto-whitelisted your current SSH IP ($SSH_ADMIN_IP) in $CONFIG_DIR/allowlist.conf"
    fi
fi

if [[ "$FRESH_CONFIG" -eq 1 || "$UPGRADE_MODE" -eq 1 || -n "$FORCE_DRIVER" ]]; then
    # Keep a pre-upgrade safety backup of config.json
    [[ "$UPGRADE_MODE" -eq 1 && -f "$CONFIG_DIR/config.json" ]] && cp -f "$CONFIG_DIR/config.json" "$CONFIG_DIR/config.json.bak" 2>/dev/null || true
    CONFIG_JSON="$CONFIG_DIR/config.json" \
    FRESH_CONFIG="$FRESH_CONFIG" \
    UPGRADE_MODE="$UPGRADE_MODE" \
    WATCH_DIRS_STR="$(IFS=$'\n'; echo "${WATCH_DIRS[*]-}" | sed '/^$/d' | head -12)" \
    WATCH_FILES_STR="$(IFS=$'\n'; echo "${WATCH_FILES[*]-}" | sed '/^$/d' | head -12)" \
    DRIVER="$DRIVER" \
    FORCE_DRIVER="$FORCE_DRIVER" \
    "$PERL_BIN" -I"$INSTALL_PREFIX/lib" <<'PATCH'
use strict; use warnings; use JSON::PP; use TrapGuard::Config ();
my $file = $ENV{CONFIG_JSON};
open my $fh, '<', $file or die "open $file: $!";
local $/; my $raw = <$fh>; close $fh;
my $cfg = JSON::PP->new->utf8->decode($raw);
if ($ENV{FRESH_CONFIG}) {
    my @dirs  = grep { length } split /\n/, ($ENV{WATCH_DIRS_STR}  // '');
    my @files = grep { length } split /\n/, ($ENV{WATCH_FILES_STR} // '');
    $cfg->{watch_dirs}  = [@dirs]  if @dirs;
    $cfg->{watch_files} = [@files] if @files;
    # Keep driver='auto' unless explicitly forced so installing CSF later switches automatically!
    $cfg->{driver}      = $ENV{FORCE_DRIVER} ? $ENV{FORCE_DRIVER} : 'auto';
}
else {
    # Non-destructive upgrade backfill: add newly introduced default keys ONLY if absent
    my $defs = TrapGuard::Config::defaults();
    my $added = 0;
    for my $k (keys %{$defs}) {
        next if exists $cfg->{$k};
        $cfg->{$k} = $defs->{$k};
        $added++;
    }
    $cfg->{driver} = $ENV{FORCE_DRIVER} if $ENV{FORCE_DRIVER};
    print "    Backfilled $added new config default(s) while preserving all existing settings.\n" if $added > 0;
}
open my $out, '>', "$file.tmp" or die "write tmp: $!";
print {$out} JSON::PP->new->utf8->canonical->pretty->encode($cfg);
close $out;
rename "$file.tmp", $file;
PATCH
    if [[ "$AUTO_UPDATE" -eq 0 ]]; then
        CONFIG_JSON="$CONFIG_DIR/config.json" "$PERL_BIN" -e 'use JSON::PP; my $f=$ENV{CONFIG_JSON}; open my $i,"<",$f or exit; local $/; my $c=JSON::PP->new->utf8->decode(<$i>); close $i; $c->{auto_update}=JSON::PP::false; open my $o,">","$f.tmp" or exit; print {$o} JSON::PP->new->utf8->canonical->pretty->encode($c); close $o; rename "$f.tmp",$f;' 2>/dev/null || true
    fi
    chmod 0600 "$CONFIG_DIR/config.json"
fi

# ----------------------------------------------------------------------------
# STEP 5b - UNIQUE PER-SERVER TOKEN REGISTRATION & DAILY MASTER RULES SYNC
# ----------------------------------------------------------------------------
EXISTING_TOKEN_ID=""
if [[ -f "$CONFIG_DIR/config.json" ]]; then
    EXISTING_TOKEN_ID="$("$PERL_BIN" -MJSON::PP -e 'local $/; open my $f,"<","'"$CONFIG_DIR/config.json"'"; my $c=eval{JSON::PP->new->utf8->decode(<$f>)}||{}; print $c->{master_token_id}//"" if ($c->{master_api_key}//"") ne ""' 2>/dev/null || true)"
fi
if [[ "$NO_MASTER_REG" -eq 0 ]]; then
    if [[ -n "$EXISTING_TOKEN_ID" && -z "$ENROLLMENT_KEY" ]]; then
        banner "Master registration"
        echo "    Preserved existing registered server token ($EXISTING_TOKEN_ID)."
    else
        banner "Provisioning unique per-server token with TrapGuard Master"
        REG_ARGS=()
        [[ -n "$MASTER_URL" ]]     && REG_ARGS+=(--master-url "$MASTER_URL")
        [[ -n "$ENROLLMENT_KEY" ]] && REG_ARGS+=(--enrollment-key "$ENROLLMENT_KEY")
        if "$INSTALL_PREFIX/bin/trapguard-ctl" register "${REG_ARGS[@]}"; then
            chmod 0600 "$CONFIG_DIR/config.json"
        else
            echo "    Note: Master server unreachable right now; daemon will keep protecting locally"
            echo "          and retry automatic token registration hourly."
        fi
    fi
fi

banner "Syncing latest Master Rules from website & enabling daily auto-updates"
if [[ -n "$MASTER_URL" ]]; then
    CONFIG_JSON="$CONFIG_DIR/config.json" MASTER_URL="${MASTER_URL%/}" "$PERL_BIN" -e '
        use strict; use warnings; use JSON::PP;
        my ($file, $u) = (@ENV{qw(CONFIG_JSON MASTER_URL)});
        open my $f, "<", $file or die $!; local $/; my $c = JSON::PP->new->utf8->decode(<$f>); close $f;
        $c->{master_url}        = $u;
        $c->{master_rules_url}  = "$u/feeds/rules.txt";
        $c->{master_rules_sync} = JSON::PP::true;
        open my $o, ">", "$file.tmp" or die $!; print {$o} JSON::PP->new->utf8->canonical->pretty->encode($c); close $o;
        rename "$file.tmp", $file;
    '
    chmod 0600 "$CONFIG_DIR/config.json"
fi
"$INSTALL_PREFIX/bin/trapguard-ctl" sync-rules || \
    echo "    Note: initial Master Rules fetch deferred (local 720+ shipped rules are active immediately)."
"$INSTALL_PREFIX/bin/trapguard-ctl" sync-crawlers >/dev/null 2>&1 || true
"$INSTALL_PREFIX/bin/trapguard-ctl" sync-cloudflare >/dev/null 2>&1 || true
"$INSTALL_PREFIX/bin/trapguard-ctl" sync-cdn >/dev/null 2>&1 || true
"$INSTALL_PREFIX/bin/trapguard-ctl" sync-webhooks >/dev/null 2>&1 || true

# Install daily Master Rules sync + daily Search/AI/Browser/CDN/Webhook whitelist sync + daily Auto-Update check
if [[ -d /etc/cron.d ]]; then
    JITTER_MIN="$("$PERL_BIN" -MDigest::SHA=sha256_hex -MPOSIX=uname -e 'my (undef,$h)=uname(); print 15 + (hex(substr(sha256_hex($h||"node"),0,4)) % 40)')"
    UPG_MIN="$(( (JITTER_MIN + 17) % 55 ))"
    cat > /etc/cron.d/trapguard-rules-sync <<CRON
# TrapGuard Automated Maintenance (Rules Sync, Search/AI/Browser/CDN/Webhook Whitelist Sync & Auto-Update)
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
${JITTER_MIN} 0 * * * root /usr/local/sbin/trapguard-ctl sync-rules >/dev/null 2>&1
${JITTER_MIN} 2 * * * root /usr/local/sbin/trapguard-ctl sync-all >/dev/null 2>&1
${UPG_MIN} 3 * * * root /usr/local/sbin/trapguard-ctl upgrade --auto >/dev/null 2>&1
CRON
    chmod 0644 /etc/cron.d/trapguard-rules-sync
    echo "    Automated maintenance active in /etc/cron.d/trapguard-rules-sync:"
    echo "      * Daily Master Rules sync (00:${JITTER_MIN} UTC)"
    echo "      * Daily Search/AI/Browser/Cloudflare/CDN/Webhook whitelist sync (02:${JITTER_MIN} UTC)"
    echo "      * Daily SHA-256 verified Auto-Update check (03:${UPG_MIN} UTC; toggle via auto_update in config.json)"
fi

# ----------------------------------------------------------------------------
# STEP 6 - BACKEND, IMUNIFY & LOGROTATE COEXISTENCE SETUP
# ----------------------------------------------------------------------------
if [[ "$DRIVER" == "fail2ban" && -d /etc/fail2ban ]]; then
    banner "Configuring fail2ban 'trapguard' jail (programmatic ban target)"
    if [[ ! -f /etc/fail2ban/jail.d/trapguard.conf && ! -f /etc/fail2ban/jail.local ]] \
       || ! grep -qs '^\[trapguard\]' /etc/fail2ban/jail.d/trapguard.conf /etc/fail2ban/jail.local; then
        install -d -m 0755 /etc/fail2ban/filter.d /etc/fail2ban/jail.d /var/log/trapguard
        install -m 0644 "$SCRIPT_DIR/standalone/fail2ban/filter.d/trapguard.conf" /etc/fail2ban/filter.d/trapguard.conf
        cat > /etc/fail2ban/jail.d/trapguard.conf <<'JAIL'
[trapguard]
enabled  = true
filter   = trapguard
backend  = auto
logpath  = /var/log/trapguard/empty.log
action   = %(action_)s
bantime  = 86400
findtime = 600
maxretry = 1
JAIL
        touch /var/log/trapguard/empty.log
        [[ "$HAS_SYSTEMD" -eq 1 ]] && { systemctl reload fail2ban 2>/dev/null || systemctl restart fail2ban 2>/dev/null || true; }
        echo "    Jail written to /etc/fail2ban/jail.d/trapguard.conf (bantime 86400) and fail2ban reloaded."
    else
        echo "    Existing '[trapguard]' jail found; leaving fail2ban untouched."
    fi
fi

if [[ "$DRIVER" == "csf" && -d /etc/csf ]]; then
    banner "CSF detected - registering daemons with LFD (csf.pignore)"
    "$PERL_BIN" -I"$INSTALL_PREFIX/lib" -MTrapGuard::Compat -e '
        my ($n, $p) = TrapGuard::Compat::csf_pignore_update(add => 1);
        print "    LFD pignore: $n managed entrie(s) ensured in $p\n";
    ' || echo "    WARNING: could not update csf.pignore (non-fatal; LFD may alert on our daemons)" >&2
    if [[ "$HAS_SYSTEMD" -eq 1 ]]; then
        systemctl restart lfd 2>/dev/null || true
    elif command -v service >/dev/null 2>&1; then
        service lfd restart 2>/dev/null || true
    fi
    echo "    Bans will use: csf -d / -td (honouring /etc/csf/csf.allow + csf.ignore automatically)."
fi

if [[ "$DRIVER" == "csf" && ! -d /etc/csf ]]; then
    banner "CSF backend selected but /etc/csf missing"
    echo "    Proceeding; bans will error until CSF is installed or driver changed."
fi

# Imunify360 / ImunifyAV coexistence: register TrapGuard's own directories in
# Imunify's malware ignore list so exploit signatures in rules.conf are never
# falsely quarantined by Imunify's malware scanner!
if command -v imunify360-agent >/dev/null 2>&1 || command -v imunify-antivirus >/dev/null 2>&1; then
    banner "Imunify360 / ImunifyAV detected - registering malware scanner exclusions"
    "$PERL_BIN" -I"$INSTALL_PREFIX/lib" -MTrapGuard::Compat -e '
        my ($ok, $msg) = TrapGuard::Compat::imunify_ignore_add("/usr/local/trapguard", "/etc/trapguard");
        print "    Imunify ignore list: $msg\n";
    ' || true
    if [[ "$DRIVER" == "imunify360" ]]; then
        echo "    Firewall bans will use: imunify360-agent ip-list local add --purpose drop (harmonious with WebShield)"
    fi
fi

# Install logrotate rule so /var/log/trapguard/trapguard.log stays compact
if [[ -d /etc/logrotate.d ]]; then
    cat > /etc/logrotate.d/trapguard <<'LOGROT'
/var/log/trapguard/trapguard.log {
    daily
    rotate 14
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
    create 0640 root root
}
LOGROT
    chmod 0644 /etc/logrotate.d/trapguard
fi

# ----------------------------------------------------------------------------
# STEP 7 - CONTROL PANEL ADD-ON (cPanel WHM OR DirectAdmin Plugin)
# ----------------------------------------------------------------------------
WHM_DOCROOT="/usr/local/cpanel/whostmgr/docroot"
DA_PLUGINS="/usr/local/directadmin/plugins"
if [[ "$IS_CPANEL" -eq 1 && "$EDITION" == "cpanel" ]]; then
    banner "Installing WHM plugin (cPanel edition)"
    install -d -m 0755 /var/cpanel/apps
    install -d -m 0755 "$WHM_DOCROOT/cgi/trapguard" "$WHM_DOCROOT/templates/trapguard" "$WHM_DOCROOT/addon_plugins"
    install -m 0755 "$SCRIPT_DIR/whm/cgi/trapguard/index.cgi" "$WHM_DOCROOT/cgi/trapguard/index.cgi"
    sed -i "1s|^#!.*|#!$PERL_BIN|" "$WHM_DOCROOT/cgi/trapguard/index.cgi"
    install -m 0644 "$SCRIPT_DIR/whm/templates/trapguard/index.tmpl" "$WHM_DOCROOT/templates/trapguard/index.tmpl"
    install -m 0644 "$SCRIPT_DIR/whm/assets/trapguard.png" "$WHM_DOCROOT/addon_plugins/trapguard.png"
    # Register from installed copy (CSF pattern: survives deleting the source folder)
    (cd / && /usr/local/cpanel/bin/register_appconfig "$INSTALL_PREFIX/whm/trapguard.conf")
elif [[ "$IS_DIRECTADMIN" -eq 1 && "$EDITION" == "directadmin" ]]; then
    banner "Installing DirectAdmin native Admin plugin"
    DA_DIR="$DA_PLUGINS/trapguard"
    install -d -m 0755 "$DA_DIR/admin" "$DA_DIR/hooks" "$DA_DIR/images"
    install -m 0644 "$SCRIPT_DIR/directadmin/plugin.conf"           "$DA_DIR/plugin.conf"
    install -m 0644 "$SCRIPT_DIR/directadmin/hooks/admin_txt.html"  "$DA_DIR/hooks/admin_txt.html"
    install -m 0755 "$SCRIPT_DIR/directadmin/admin/index.html"      "$DA_DIR/admin/index.html"
    install -m 0644 "$SCRIPT_DIR/whm/assets/trapguard.png"          "$DA_DIR/images/trapguard.png"
    if id -u diradmin >/dev/null 2>&1; then
        chown -R diradmin:diradmin "$DA_DIR"
    fi

    # Install tightly-scoped sudoers rule so DirectAdmin (diradmin) can invoke
    # our root CGI runner safely with zero C compiler dependency.
    if [[ -d /etc/sudoers.d ]]; then
        SUDO_TMP="/etc/sudoers.d/.trapguard-directadmin.tmp"
        cat > "$SUDO_TMP" <<'SUDO'
Defaults:diradmin !requiretty
Defaults:diradmin env_keep += "QUERY_STRING POST REQUEST_METHOD USERNAME SESSION_ID DOCUMENT_ROOT"
diradmin ALL=(root) NOPASSWD: /usr/local/trapguard/bin/trapguard-da-cgi
SUDO
        chmod 0440 "$SUDO_TMP"
        if command -v visudo >/dev/null 2>&1; then
            if visudo -cf "$SUDO_TMP" >/dev/null 2>&1; then
                mv "$SUDO_TMP" /etc/sudoers.d/trapguard-directadmin
                echo "    Installed validated /etc/sudoers.d/trapguard-directadmin"
            else
                rm -f "$SUDO_TMP"
                echo "    WARNING: visudo check failed; skipped sudoers rule" >&2
            fi
        else
            mv "$SUDO_TMP" /etc/sudoers.d/trapguard-directadmin
        fi
    fi
    echo "    DirectAdmin plugin installed at $DA_DIR (DirectAdmin -> Admin Level -> Extra Features -> TrapGuard Firewall Blocker)"
    # Verify DirectAdmin csf + iptables + nftables auto-priority (#1375)
    if [[ -x /usr/sbin/csf ]]; then
        echo "    DirectAdmin firewall priority verified: CSF (/usr/sbin/csf) active"
    elif command -v nft >/dev/null 2>&1; then
        echo "    DirectAdmin firewall priority verified: nftables active"
    elif command -v iptables >/dev/null 2>&1; then
        echo "    DirectAdmin firewall priority verified: iptables active"
    fi
else
    banner "Skipping cPanel/DirectAdmin panel plugin (standalone edition)"
fi

# ----------------------------------------------------------------------------
# STEP 8 - SYSTEMD SERVICES (with Watchdog + OOMShield + SELinux) & CHKSERVD
# ----------------------------------------------------------------------------
if [[ "$SKIP_SERVICE" -eq 0 && "$HAS_SYSTEMD" -eq 1 && -d "$SYSTEMD_DIR" ]]; then
    banner "Installing always-on systemd services (Watchdog + OOM protection)"
    install -m 0644 "$SCRIPT_DIR/systemd/trapguard.service" "$SYSTEMD_DIR/trapguard.service"
    sed -i "s|^ExecStart=.*|ExecStart=$PERL_BIN $INSTALL_PREFIX/bin/trapguardd|" "$SYSTEMD_DIR/trapguard.service"
    selinux_label_unit "$SYSTEMD_DIR/trapguard.service"
    systemctl daemon-reload
    systemctl enable trapguard.service
    systemctl restart trapguard.service

    # Register with cPanel chkservd (TailWatch) for second-layer service monitoring in WHM
    if [[ "$IS_CPANEL" -eq 1 && -d /etc/chkserv.d ]]; then
        echo "service[trapguard]=x,x,x,/bin/systemctl restart trapguard.service,trapguardd,root" > /etc/chkserv.d/trapguard
        chmod 0644 /etc/chkserv.d/trapguard
        if [[ -f /etc/chkserv.d/chkservd.conf ]] && ! grep -qs '^trapguard:' /etc/chkserv.d/chkservd.conf; then
            echo "trapguard:1" >> /etc/chkserv.d/chkservd.conf
        fi
        /usr/local/cpanel/scripts/restartsrv_tailwatchd --restart >/dev/null 2>&1 || true
        echo "    Registered with cPanel chkservd (WHM -> Service Manager -> trapguard)"
    fi

    if [[ "$WITH_UI" -eq 1 ]]; then
        # Stop our own existing trapguard-web BEFORE probing ui_port so upgrades
        # do not treat our own running dashboard as a foreign port collision!
        systemctl stop trapguard-web.service 2>/dev/null || true

        UI_HOST="$("$PERL_BIN" -MJSON::PP -e 'local $/; open my $f,"<","'"$CONFIG_DIR/config.json"'"; my $c=JSON::PP->new->utf8->decode(<$f>); print $c->{ui_host}//"127.0.0.1"' 2>/dev/null || echo 127.0.0.1)"
        CUR_PORT="$("$PERL_BIN" -MJSON::PP -e 'local $/; open my $f,"<","'"$CONFIG_DIR/config.json"'"; my $c=JSON::PP->new->utf8->decode(<$f>); print int($c->{ui_port}//8282)' 2>/dev/null || echo 8282)"
        NEW_PORT="$("$PERL_BIN" -I"$INSTALL_PREFIX/lib" -MTrapGuard::Compat -e '
            my ($host, $cur) = @ARGV;
            if (TrapGuard::Compat::port_in_use($host, $cur)) {
                my $free = TrapGuard::Compat::pick_free_port(host => $host, start => $cur + 1);
                print $free // "";
            } else { print $cur; }
        ' "$UI_HOST" "$CUR_PORT" 2>/dev/null || echo "$CUR_PORT")"
        if [[ -n "$NEW_PORT" && "$NEW_PORT" != "$CUR_PORT" ]]; then
            echo "    Port $CUR_PORT in use by another service; dashboard moved to $NEW_PORT"
            CONFIG_JSON="$CONFIG_DIR/config.json" NEW_PORT="$NEW_PORT" "$PERL_BIN" -e '
                use strict; use warnings; use JSON::PP;
                my ($file,$np)=(@ENV{qw(CONFIG_JSON NEW_PORT)});
                open my $f,"<",$file or die $!; local $/; my $c=JSON::PP->new->utf8->decode(<$f>); close $f;
                $c->{ui_port}=int($np);
                open my $o,">","$file.tmp" or die $!; print {$o} JSON::PP->new->utf8->canonical->pretty->encode($c); close $o;
                rename "$file.tmp",$file;'
            chmod 0600 "$CONFIG_DIR/config.json"
        fi

        install -m 0644 "$SCRIPT_DIR/systemd/trapguard-web.service" "$SYSTEMD_DIR/trapguard-web.service"
        sed -i "s|^ExecStart=.*|ExecStart=$PERL_BIN $INSTALL_PREFIX/bin/trapguard-web|" "$SYSTEMD_DIR/trapguard-web.service"
        selinux_label_unit "$SYSTEMD_DIR/trapguard-web.service"
        systemctl daemon-reload
        systemctl enable trapguard-web.service
        systemctl restart trapguard-web.service
    fi
else
    banner "Skipping systemd service installation (start manually: $INSTALL_PREFIX/bin/trapguardd)"
fi

# ----------------------------------------------------------------------------
# STEP 9 - DRY RUN DEFAULT?
# ----------------------------------------------------------------------------
if [[ "$DRY_RUN_DEFAULT" -eq 1 ]]; then
    "$INSTALL_PREFIX/bin/trapguard-ctl" mode dry-run >/dev/null || true
    echo "==> Dry-run (log-only) mode enabled as requested - flip to active with:"
    echo "    trapguard-ctl mode active"
fi

# ----------------------------------------------------------------------------
# STEP 10 - HONEYPOT & CLOUDFLARE FORWARDED REAL-IP CHECK
# ----------------------------------------------------------------------------
if [[ -z "$WITH_HONEYPOT" && "$UPGRADE_MODE" -eq 1 && -f "$CONFIG_DIR/config.json" ]]; then
    HP_CUR="$("$PERL_BIN" -MJSON::PP -e 'local $/; open my $f,"<","'"$CONFIG_DIR/config.json"'"; my $c=eval{JSON::PP->new->utf8->decode(<$f>)}||{}; print(defined $c->{honeypot_enabled} && !$c->{honeypot_enabled} ? 0 : 1)' 2>/dev/null || echo 1)"
    WITH_HONEYPOT="$HP_CUR"
fi
if [[ "$WITH_HONEYPOT" != "0" ]]; then
    banner "Deploying / verifying single-file decoy /login.php honeypot"
    echo "    (domains with WordPress, existing login.php, or real admin/login surfaces are skipped automatically)"
    "$INSTALL_PREFIX/bin/trapguard-honeypot" install || true
fi

if [[ "$UPGRADE_MODE" -eq 1 && "$CF_REALIP_MODE" == "prompt" ]]; then
    # Keep re-run upgrades 100% non-interactive; refresh crawler & Cloudflare IP lists silently
    "$INSTALL_PREFIX/bin/trapguard-ctl" sync-crawlers   >/dev/null 2>&1 || true
    "$INSTALL_PREFIX/bin/trapguard-ctl" sync-cloudflare >/dev/null 2>&1 || true
    CF_REALIP_MODE="no"
fi

if [[ "$CF_REALIP_MODE" != "no" ]]; then
    CF_NEEDS_INSTALL="$("$PERL_BIN" -I"$INSTALL_PREFIX/lib" -MTrapGuard::CloudflareRealIP -e '
        my $d = TrapGuard::CloudflareRealIP::detect();
        print $d->{any_installable} ? 1 : 0;
    ' 2>/dev/null || echo 0)"

    if [[ "$CF_NEEDS_INSTALL" == "1" ]]; then
        banner "Cloudflare Forwarded IP (CF-Connecting-IP) Check"
        "$INSTALL_PREFIX/bin/trapguard-ctl" cloudflare-realip status || true

        DO_CF_INSTALL=0
        if [[ "$CF_REALIP_MODE" == "yes" ]]; then
            DO_CF_INSTALL=1
        elif [[ -t 0 ]]; then
            echo ""
            read -r -p "Install Cloudflare Real-IP config so logs record real visitor IPs behind Cloudflare? [y/N] " REPLY || true
            [[ "$REPLY" =~ ^[Yy]$ ]] && DO_CF_INSTALL=1
        else
            echo "    Tip: run 'trapguard-ctl cloudflare-realip install' (or use the Admin Panel button) to install it."
        fi

        if [[ "$DO_CF_INSTALL" -eq 1 ]]; then
            "$INSTALL_PREFIX/bin/trapguard-ctl" cloudflare-realip install || \
                echo "    WARNING: Cloudflare Real-IP install had errors (rolled back safely; check output above)." >&2
        fi
    fi
fi

# ----------------------------------------------------------------------------
# STEP 11 - POST-INSTALL LIVE HEALTH VERIFICATION (CSF csftest-style)
# ----------------------------------------------------------------------------
banner "Running post-install health check (trapguard-ctl doctor)"
sleep 1
"$INSTALL_PREFIX/bin/trapguard-ctl" doctor || true

if [[ "$UPGRADE_MODE" -eq 1 ]]; then
    banner "Upgrade summary (in-place update complete)"
else
    banner "Installation summary"
fi
SRV_HOST="$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo 'your-server')"
SRV_IP=""
if [[ -f /var/cpanel/mainip ]]; then
    SRV_IP="$(tr -d '[:space:]' < /var/cpanel/mainip 2>/dev/null || true)"
fi
if [[ -z "$SRV_IP" ]] && command -v hostname >/dev/null 2>&1; then
    SRV_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
fi
ACCESS_HOST="${SRV_IP:-$SRV_HOST}"

echo "    Edition:        $EDITION ($PANEL_NAME)"
echo "    Web servers:    ${WEBSERVERS[*]:-unknown}"
echo "    Ban backend:    $DRIVER (auto-switches if CSF is installed later)"
echo "    Config:         $CONFIG_DIR/config.json"
SRV_TOK_ID="$("$PERL_BIN" -MJSON::PP -e 'local $/; open my $f,"<","'"$CONFIG_DIR/config.json"'"; my $c=JSON::PP->new->utf8->decode(<$f>); print(($c->{master_token_id}//"")." (".uc($c->{master_trust_tier}||"pending").")") if $c->{master_token_id}' 2>/dev/null || true)"
if [[ -n "$SRV_TOK_ID" ]]; then
    echo "    Server Token:   $SRV_TOK_ID"
fi
echo "    Rules:          $CONFIG_DIR/rules.conf   (toggle categories: trapguard-ctl categories)"
echo "    CLI:            trapguard-ctl status | categories | top | doctor | blocks | unban | allow"
if [[ "$WITH_HONEYPOT" != "0" ]]; then
    echo "    Honeypot:       trapguard-honeypot status"
fi

echo ""
echo "============================================================================"
echo "  ADMIN PANEL — LOGIN & LOCATION"
echo "============================================================================"
if [[ "$IS_CPANEL" -eq 1 && "$EDITION" == "cpanel" ]]; then
    echo "  Panel:      WHM -> Plugins -> TrapGuard CSF Blocker"
    echo "  WHM URL:    https://${ACCESS_HOST}:2087/"
    echo "  Login:      Your normal WHM 'root' username & password"
    echo "  Monitor:    WHM -> Service Status -> trapguard (chkservd + systemd)"
    if [[ "$DRIVER" != "csf" ]]; then
        echo ""
        echo "  RECOMMENDATION: CSF is not installed on this cPanel server."
        echo "                  TrapGuard is already protecting via '$DRIVER', and we"
        echo "                  recommend installing CSF — TrapGuard will use it automatically."
    fi
elif [[ "$IS_DIRECTADMIN" -eq 1 && "$EDITION" == "directadmin" ]]; then
    echo "  Panel:      DirectAdmin -> Admin Level -> Extra Features -> TrapGuard Firewall Blocker"
    echo "  DA URL:     https://${ACCESS_HOST}:2222/"
    echo "  Login:      Your normal DirectAdmin 'admin' username & password"
fi
if [[ "$WITH_UI" -eq 1 ]]; then
    # Wait briefly for trapguard-web to finish creating ui_token on first boot
    for _w in 1 2 3 4 5 6 7 8; do
        [[ -s "$DATA_DIR/ui_token" ]] && break
        sleep 0.5
    done
    UI_HOST="$("$PERL_BIN" -MJSON::PP -e 'local $/; open my $f,"<","'"$CONFIG_DIR/config.json"'"; my $c=JSON::PP->new->utf8->decode(<$f>); print $c->{ui_host}//"127.0.0.1"' 2>/dev/null || echo 127.0.0.1)"
    UI_PORT="$("$PERL_BIN" -MJSON::PP -e 'local $/; open my $f,"<","'"$CONFIG_DIR/config.json"'"; my $c=JSON::PP->new->utf8->decode(<$f>); print $c->{ui_port}//8282' 2>/dev/null || echo 8282)"
    TOKEN=""
    [[ -s "$DATA_DIR/ui_token" ]] && TOKEN="$(tr -d '[:space:]' < "$DATA_DIR/ui_token")"
    if [[ -n "$TOKEN" ]]; then
        echo "  Admin URL:  http://${UI_HOST}:${UI_PORT}/?token=${TOKEN}"
        echo "  Admin Token: ${TOKEN}"
        echo "  Token File: ${DATA_DIR}/ui_token"
    else
        echo "  Admin URL:  http://${UI_HOST}:${UI_PORT}/"
        echo "  Get Token:  cat ${DATA_DIR}/ui_token   (or: journalctl -u trapguard-web | grep 'Login URL')"
    fi
    if [[ "$UI_HOST" == "127.0.0.1" || "$UI_HOST" == "localhost" ]]; then
        echo "  SSH Tunnel: ssh -L ${UI_PORT}:127.0.0.1:${UI_PORT} root@${ACCESS_HOST}"
        echo "              (run on your laptop, then open the Admin URL above in your browser)"
    fi
fi
echo "============================================================================"
echo ""
if [[ "$UPGRADE_MODE" -eq 1 ]]; then
    echo "TrapGuard has been upgraded in place and restarted cleanly. Re-run install.sh anytime to update."
else
    echo "TrapGuard is installed and protecting. Re-run install.sh anytime to upgrade in place."
fi
echo "Tail live activity: tail -f $LOG_DIR/trapguard.log"
echo "Created by Trent Challis (@trentchallis) — https://trentchallis.com"
