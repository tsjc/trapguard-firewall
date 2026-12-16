#!/usr/bin/env php
<?php
declare(strict_types=1);

// TrapGuard Master — 15-Minute Live Proxy Verification Scanner Cron
// Tests confirmed attacking IPs for live open SOCKS5, HTTP & HTTPS proxies
// and publishes verified raw feeds on /feeds/live-proxies*.txt & /live-proxies.
// Schedule (cPanel / Linux cron):
//   */15 * * * * /usr/local/bin/php -q /home/trapguard/public_html/cron_live_proxies.php >> /home/trapguard/trapguard_data/live_proxies_cron.log 2>&1

if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg' && (!empty($_SERVER['REQUEST_METHOD']) || !empty($_SERVER['REMOTE_ADDR']))) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo "CLI only\n";
    exit(1);
}

require_once __DIR__ . '/lib/Store.php';

use TrapGuard\Store;

$store = new Store();
$lockPath = $store->dataDir . '/live_proxies.lock';
$lfp = @fopen($lockPath, 'c+');
if (!$lfp || !flock($lfp, LOCK_EX | LOCK_NB)) {
    echo '[' . gmdate('Y-m-d\TH:i:s\Z') . "] Another live-proxy scan is active; skipping.\n";
    exit(0);
}

try {
    $maxIps = isset($argv[1]) && ctype_digit((string)$argv[1]) ? (int)$argv[1] : 300;
    $tcpTo  = isset($argv[2]) && is_numeric($argv[2]) ? (float)$argv[2] : 0.9;
    $verTo  = isset($argv[3]) && is_numeric($argv[3]) ? (float)$argv[3] : 2.5;
    $res = $store->scanLiveProxiesFromAttacks($maxIps, $tcpTo, $verTo);
    $bp  = $res['by_protocol'] ?? [];
    echo sprintf(
        "[%s] LiveProxies open=%d (socks5=%d socks4=%d http=%d https=%d) auth_daemons=%d ports=%d probed=%d open_ports=%d rechecked=%d new=%d pruned=%d elapsed=%.2fs\n",
        (string)($res['last_run_at'] ?? gmdate('Y-m-d\TH:i:s\Z')),
        (int)($res['total_live'] ?? 0),
        (int)($bp['socks5'] ?? 0),
        (int)($bp['socks4'] ?? 0),
        (int)($bp['http'] ?? 0),
        (int)($bp['https'] ?? 0),
        (int)($res['auth_detected'] ?? 0),
        (int)($res['ports_scanned'] ?? 0),
        (int)($res['ips_probed'] ?? 0),
        (int)($res['open_ports_found'] ?? 0),
        (int)($res['rechecked'] ?? 0),
        (int)($res['newly_found'] ?? 0),
        (int)($res['pruned'] ?? 0),
        (float)($res['elapsed_sec'] ?? 0)
    );
    // Refresh static pre-rendered feeds immediately so /feeds/live-proxies*.txt stay fresh
    $prerender = __DIR__ . '/cron_prerender_feeds.php';
    if (is_file($prerender) && function_exists('exec')) {
        $php = defined('PHP_BINARY') && PHP_BINARY !== '' ? PHP_BINARY : '/usr/local/bin/php';
        @exec(escapeshellarg($php) . ' -q ' . escapeshellarg($prerender) . ' >/dev/null 2>&1');
    }
} finally {
    @flock($lfp, LOCK_UN);
    @fclose($lfp);
}
