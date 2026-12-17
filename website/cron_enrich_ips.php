#!/usr/bin/env php
<?php
declare(strict_types=1);

// TrapGuard Master — 30-Minute IP Network Type & Open Proxy Enrichment Cron
// Schedule (cPanel / Linux cron):
//   */30 * * * * /usr/local/bin/php -q /home/trapguard/public_html/cron_enrich_ips.php >> /home/trapguard/trapguard_data/enrich_cron.log 2>&1

if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg' && (!empty($_SERVER['REQUEST_METHOD']) || !empty($_SERVER['REMOTE_ADDR']))) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo "CLI only\n";
    exit(1);
}

require_once __DIR__ . '/lib/Store.php';

use TrapGuard\Store;

$store = new Store();
$lockPath = $store->dataDir . '/enrich.lock';
$lfp = @fopen($lockPath, 'c+');
if (!$lfp || !flock($lfp, LOCK_EX | LOCK_NB)) {
    echo '[' . gmdate('Y-m-d\TH:i:s\Z') . "] Another enrichment run is already active; skipping.\n";
    exit(0);
}

try {
    // Up to 300 ISP/ASN/connection-type lookups per 30-min run; live proxy scanning is handled by cron_live_proxies.php (override $argv[2] > 0 to probe inline)
    $maxNet   = isset($argv[1]) && ctype_digit((string)$argv[1]) ? (int)$argv[1] : 300;
    $maxProxy = isset($argv[2]) && ctype_digit((string)$argv[2]) ? (int)$argv[2] : 0;
    $res = $store->enrichBlockedIps($maxNet, $maxProxy, 1.0);
    echo sprintf(
        "[%s] Enriched active=%d net_batch=%d proxy_probed=%d proxies_found=%d elapsed=%.2fs\n",
        $res['last_run_at'],
        (int)$res['active_ips'],
        (int)$res['net_enriched'],
        (int)$res['proxy_probed'],
        (int)$res['proxies_found'],
        (float)$res['elapsed_sec']
    );
} finally {
    @flock($lfp, LOCK_UN);
    @fclose($lfp);
}
