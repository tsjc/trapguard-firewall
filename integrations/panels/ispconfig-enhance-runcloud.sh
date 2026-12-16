#!/usr/bin/env bash
# Unified TrapGuard log-discovery & setup adapter for ISPConfig 3, Enhance, RunCloud,
# ServerPilot, Laravel Forge, InterWorx, and Webuzo hosting panels (#575-#578, #1357)
set -euo pipefail

PANEL="${1:-auto}"
detect_panel() {
    [[ -d /usr/local/ispconfig ]] && { echo "ispconfig"; return; }
    [[ -d /var/local/enhance ]]   && { echo "enhance"; return; }
    [[ -d /etc/nginx-rc ]]        && { echo "runcloud"; return; }
    [[ -d /etc/nginx-sp ]]        && { echo "serverpilot"; return; }
    [[ -d /home/forge ]]          && { echo "forge"; return; }
    [[ -d /usr/local/interworx ]] && { echo "interworx"; return; }
    [[ -d /usr/local/webuzo ]]    && { echo "webuzo"; return; }
    echo "generic"
}

[[ "$PANEL" == "auto" ]] && PANEL="$(detect_panel)"
echo "Detected panel adapter: $PANEL"

EXTRA_DIRS=()
case "$PANEL" in
    ispconfig)   EXTRA_DIRS=(/var/log/ispconfig/httpd) ;;
    enhance)     EXTRA_DIRS=(/var/local/enhance/webserver_logs /var/log/nginx /var/log/apache2) ;;
    runcloud)    EXTRA_DIRS=(/home/*/logs/nginx /home/*/logs/apache2) ;;
    serverpilot) EXTRA_DIRS=(/srv/users/*/log/*) ;;
    forge)       EXTRA_DIRS=(/var/log/nginx) ;;
    interworx)   EXTRA_DIRS=(/home/*/var/*/logs) ;;
    webuzo)      EXTRA_DIRS=(/usr/local/apps/apache/logs /usr/local/apps/nginx/logs) ;;
    *)           EXTRA_DIRS=(/var/log/nginx /var/log/apache2 /var/log/httpd) ;;
esac

echo "Candidate log directories for $PANEL: ${EXTRA_DIRS[*]}"
if [[ -x /usr/local/bin/trapguard-ctl ]]; then
    /usr/local/bin/trapguard-ctl discover-logs --apply
    /usr/local/bin/trapguard-ctl doctor --fix
fi
