#!/usr/bin/env php
<?php
declare(strict_types=1);
// Pre-renders high-traffic plaintext/JSON/nftables feeds + .gz variants into public_html/feeds_cache/
// so NGINX/Apache can serve 10,000+ req/s with zero PHP execution overhead.
if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg' && (!empty($_SERVER['REQUEST_METHOD']) || !empty($_SERVER['REMOTE_ADDR']))) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo "CLI only\n";
    exit(1);
}

require_once __DIR__ . '/lib/Store.php';

use TrapGuard\Store;

$store = new Store();
$outDir = __DIR__ . '/feeds_cache';
if (!is_dir($outDir)) {
    @mkdir($outDir, 0755, true);
}

$ips = $store->exportActiveIps();
$v4  = array_values(array_filter($ips, fn($ip) => !str_contains($ip, ':')));
$v6  = array_values(array_filter($ips, fn($ip) => str_contains($ip, ':')));
$wlRaw   = json_decode((string)@file_get_contents($store->dataDir . '/synced_whitelists.json'), true);
$wlCidrs = (is_array($wlRaw['cidrs'] ?? null) && !empty($wlRaw['cidrs']))
    ? $wlRaw['cidrs']
    : Store::builtinBotWhitelistCidrs();
if (empty($wlCidrs)) {
    $wlCidrs = Store::builtinBotWhitelistCidrs();
}

$files = [
    'blocklist.txt'          => "# TrapGuard Firewall Pre-Rendered Blocklist (" . count($ips) . " IPs)\n" . ($ips ? implode("\n", $ips) . "\n" : ''),
    'ipv4.txt'               => "# TrapGuard Firewall IPv4 Blocklist (" . count($v4) . " IPs)\n" . ($v4 ? implode("\n", $v4) . "\n" : ''),
    'whitelisted-bots.txt'   => "# TrapGuard Firewall Official Search, AI Bot & Cloudflare Whitelist (" . count($wlCidrs) . " CIDRs)\n" . implode("\n", $wlCidrs) . "\n",
    'nginx-deny.txt'         => "# TrapGuard Firewall NGINX Deny (" . count($ips) . " IPs)\n" . ($ips ? implode("\n", array_map(fn($ip) => "deny $ip;", $ips)) . "\n" : ''),
    'ipset.txt'              => "create trapguard_feed hash:ip family inet hashsize 4096 maxelem 131072 -exist\nflush trapguard_feed\n" . ($v4 ? implode("\n", array_map(fn($ip) => "add trapguard_feed $ip -exist", $v4)) . "\n" : ''),
    'live-proxies.txt'       => $store->formatLiveProxiesRaw(null, 'ip_port'),
    'live-proxies-all.txt'   => $store->formatLiveProxiesRaw(null, 'all'),
    'live-proxies-auth.txt'  => $store->formatLiveProxiesRaw(null, 'auth'),
    'live-proxies-socks5.txt'=> $store->formatLiveProxiesRaw('socks5', 'ip_port'),
    'live-proxies-socks4.txt'=> $store->formatLiveProxiesRaw('socks4', 'ip_port'),
    'live-proxies-http.txt'  => $store->formatLiveProxiesRaw('http', 'ip_port'),
    'live-proxies-https.txt' => $store->formatLiveProxiesRaw('https', 'ip_port'),
    'live-proxies-uri.txt'   => $store->formatLiveProxiesRaw(null, 'uri'),
];

foreach ($files as $name => $content) {
    $tmp = "$outDir/$name.tmp." . getmypid();
    file_put_contents($tmp, $content);
    @chmod($tmp, 0644);
    rename($tmp, "$outDir/$name");
    if (function_exists('gzencode')) {
        $gz = gzencode($content, 6);
        if ($gz !== false) {
            file_put_contents("$tmp.gz", $gz);
            @chmod("$tmp.gz", 0644);
            rename("$tmp.gz", "$outDir/$name.gz");
        }
    }
}
echo "Pre-rendered " . count($files) . " static feeds (+ .gz) into $outDir (" . count($ips) . " IPs)\n";
