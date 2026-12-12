#!/usr/bin/env bash
# Cron fallback health-check watchdog for systems without systemd (#348)
# Install via: */2 * * * * /usr/local/trapguard/scripts/trapguard-cron-watchdog.sh >/dev/null 2>&1
set -euo pipefail
PID_FILE="${TRAPGUARD_PID_FILE:-/run/trapguard.pid}"
STATUS_FILE="${TRAPGUARD_STATUS_FILE:-/var/lib/trapguard/status.json}"
DAEMON_BIN="${TRAPGUARD_DAEMON_BIN:-/usr/local/trapguard/bin/trapguardd}"

is_alive() {
    [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE" 2>/dev/null)" 2>/dev/null
}

is_stale_heartbeat() {
    [[ ! -f "$STATUS_FILE" ]] && return 0
    local now mtime
    now=$(date +%s)
    mtime=$(stat -c %Y "$STATUS_FILE" 2>/dev/null || stat -f %m "$STATUS_FILE" 2>/dev/null || echo 0)
    (( now - mtime > 180 ))
}

if ! is_alive || is_stale_heartbeat; then
    if is_alive; then
        kill -TERM "$(cat "$PID_FILE")" 2>/dev/null || true
        sleep 2
    fi
    nohup "$DAEMON_BIN" >/dev/null 2>&1 &
fi
