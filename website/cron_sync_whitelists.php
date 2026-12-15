#!/usr/bin/env php
<?php
declare(strict_types=1);

// TrapGuard Master — Daily Whitelisted IP Ranges Sync Cron
// Refreshes official published ranges from Cloudflare, Googlebot, Google/Gemini,
// Microsoft Bingbot, DuckDuckBot, OpenAI/ChatGPT, Anthropic/Claude, Perplexity,
// plus built-in YandexBot & Applebot, and auto-purges any newly protected IP.
//
// Schedule (cPanel / Linux cron):
//   0 2 * * * /usr/local/bin/php -q /home/trapguard/public_html/cron_sync_whitelists.php >> /home/trapguard/trapguard_data/whitelist_cron.log 2>&1

if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg' && (!empty($_SERVER['REQUEST_METHOD']) || !empty($_SERVER['REMOTE_ADDR']))) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo "CLI only\n";
    exit(1);
}

require_once __DIR__ . '/lib/Store.php';

use TrapGuard\Store;

$store = new Store();
$lockPath = $store->dataDir . '/whitelist_sync.lock';
$lfp = @fopen($lockPath, 'c+');
if (!$lfp || !flock($lfp, LOCK_EX | LOCK_NB)) {
    echo '[' . gmdate('Y-m-d\TH:i:s\Z') . "] Whitelist sync already active; skipping.\n";
    exit(0);
}

try {
    $res = $store->syncOfficialWhitelists();
    echo sprintf(
        "[%s] Synced official whitelists: total_cidrs=%d sources=%d purged_from_blacklist=%d elapsed=%.2fs\n",
        $res['synced_at'],
        (int)$res['total_cidrs'],
        (int)$res['sources_ok'],
        (int)$res['purged_from_blacklist'],
        (float)$res['elapsed_sec']
    );
} finally {
    @flock($lfp, LOCK_UN);
    @fclose($lfp);
}
