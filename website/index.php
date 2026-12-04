<?php
declare(strict_types=1);

require_once __DIR__ . '/lib/Store.php';
require_once __DIR__ . '/lib/PortalViews.php';
require_once __DIR__ . '/lib/AdminViews.php';

use TrapGuard\Store;
use TrapGuard\PortalViews;
use TrapGuard\AdminViews;

$store      = new Store();
$adminToken = $store->getOrCreateSecret('admin_token');
$agentKey   = $store->getOrCreateSecret('agent_key');
$csrfSecret = $store->getOrCreateSecret('csrf_secret');
$siteName   = 'TrapGuard Firewall';

$scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
       || strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https'
        ? 'https' : 'http';
if ($scheme === 'https') {
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
}
$host   = (string)($_SERVER['HTTP_HOST'] ?? 'trapguardfirewall.com');
$pubUrl = $scheme . '://' . preg_replace('/[^A-Za-z0-9.\-:]/', '', $host);

$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
$uri    = (string)($_SERVER['REQUEST_URI'] ?? '/');
$path   = parse_url($uri, PHP_URL_PATH) ?: '/';
$path   = '/' . ltrim($path, '/');

// Real client IP: NEVER blindly trust X-Forwarded-For or CF-Connecting-IP.
// Only unwrap CF-Connecting-IP when REMOTE_ADDR is verified to be an official Cloudflare edge!
$rawPeer = (string)($_SERVER['REMOTE_ADDR'] ?? '');
$peerIp  = Store::normalizeIp($rawPeer) ?? 'unknown';
if ($peerIp !== 'unknown' && Store::isCloudflareIp($peerIp) && !empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
    $cfIp = Store::normalizeIp((string)$_SERVER['HTTP_CF_CONNECTING_IP']);
    if ($cfIp !== null) $peerIp = $cfIp;
}

function getBearerToken(): string
{
    $hdr = (string)($_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
    if (preg_match('/^Bearer\s+(\S+)$/i', trim($hdr), $m)) {
        return $m[1];
    }
    return '';
}

function isAdminAuthed(string $adminToken): array
{
    if (!empty($_COOKIE['tg_master_session']) && hash_equals($adminToken, (string)$_COOKIE['tg_master_session'])) {
        return [true, 'cookie'];
    }
    if (!empty($_GET['token']) && hash_equals($adminToken, (string)$_GET['token'])) {
        return [true, 'query'];
    }
    $bt = getBearerToken();
    if ($bt !== '' && hash_equals($adminToken, $bt)) {
        return [true, 'bearer'];
    }
    return [false, ''];
}

function sendJson(int $code, array $data, bool $cors = false, array $extraHeaders = []): never
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    if ($cors) header('Access-Control-Allow-Origin: *');
    foreach ($extraHeaders as $h) header($h);
    echo json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    exit;
}

function sendCachedBody(string $contentType, string $body, int $maxAge = 60, bool $cors = true, ?string $etag = null): never
{
    $tag = '"' . ($etag ?: hash('sha256', $body)) . '"';
    header('Content-Type: ' . $contentType);
    if ($cors) header('Access-Control-Allow-Origin: *');
    header('Cache-Control: public, max-age=' . $maxAge);
    header('ETag: ' . $tag);
    $inm = trim((string)($_SERVER['HTTP_IF_NONE_MATCH'] ?? ''));
    if ($inm !== '' && ($inm === $tag || $inm === 'W/' . $tag)) {
        http_response_code(304);
        exit;
    }
    echo $body;
    exit;
}

function setAdminCookie(string $val, int $expires, bool $isHttps): void
{
    setcookie('tg_master_session', $val, [
        'expires'  => $expires,
        'path'     => '/',
        'httponly' => true,
        'secure'   => $isHttps,
        'samesite' => 'Strict',
    ]);
}

// ---------------------------------------------------------------------------
// 1. Health & Public Machine-Readable Feeds + Public JSON Lookup API
// ---------------------------------------------------------------------------
if ($path === '/healthz') {
    header('Content-Type: text/plain; charset=utf-8');
    echo "ok\n";
    exit;
}

if ($path === '/feeds/rules.txt' || $path === '/feeds/rules.conf') {
    [$txt, $meta] = $store->getMasterRules();
    sendCachedBody('text/plain; charset=utf-8', $txt, 300, true, (string)($meta['sha256'] ?? ''));
}

if ($path === '/feeds/rules.json') {
    [$txt, $meta] = $store->getMasterRules();
    sendJson(200, [
        'service'    => $siteName,
        'sha256'     => (string)($meta['sha256'] ?? ''),
        'rule_count' => (int)($meta['rule_count'] ?? 0),
        'updated_at' => (string)($meta['updated_at'] ?? ''),
        'rules_text' => $txt,
    ], true);
}

if ($path === '/feeds/blocklist.txt' || $path === '/api/v1/blacklist.txt') {
    $ips = $store->exportActiveIps();
    $out = "# $siteName — Live Active Exploit Blocklist (" . count($ips) . " IPs)\n"
         . "# Compatible with CSF /etc/csf/csf.blocklists and ipset\n"
         . ($ips ? implode("\n", $ips) . "\n" : '');
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/nginx-deny.txt' || $path === '/feeds/nginx.conf') {
    $ips = $store->exportActiveIps();
    $out = "# $siteName — NGINX Deny Rules (" . count($ips) . " IPs)\n";
    foreach ($ips as $ip) $out .= "deny $ip;\n";
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/apache-deny.txt' || $path === '/feeds/apache.conf') {
    $ips = $store->exportActiveIps();
    $out = "# $siteName — Apache 2.4 Blocklist (" . count($ips) . " IPs)\n<RequireAll>\n    Require all granted\n";
    foreach ($ips as $ip) $out .= "    Require not ip $ip\n";
    $out .= "</RequireAll>\n";
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/blocklist.json' || $path === '/api/v1/blacklist.json') {
    $raw = $store->queryBlacklist(['status' => 'blocked', 'limit' => 5000]);
    $pub = array_map(fn($r) => Store::publicIpRecord($r, false), $raw);
    sendJson(200, ['service' => $siteName, 'count' => count($pub), 'items' => $pub], true);
}

if ($path === '/feeds/blocklist.csv') {
    $raw = $store->queryBlacklist(['status' => 'blocked', 'limit' => 5000]);
    header('Content-Type: text/csv; charset=utf-8');
    header('Access-Control-Allow-Origin: *');
    header('Cache-Control: public, max-age=60');
    echo "ip,status,risk_score,hit_count,first_seen,last_seen,categories,last_reason\n";
    foreach ($raw as $r) {
        $p = Store::publicIpRecord($r, false);
        $cols = [$p['ip'], $p['status'], (string)$p['risk_score'], (string)$p['hit_count'], $p['first_seen'], $p['last_seen'], implode('|', $p['categories']), $p['last_reason']];
        echo implode(',', array_map(fn($v) => '"' . str_replace('"', '""', $v) . '"', $cols)) . "\n";
    }
    exit;
}

if ($path === '/feeds/blocklist-detailed.txt') {
    $rows     = $store->queryBlacklist(['status' => 'blocked', 'limit' => 50000]);
    $intelMap = $store->getIpIntelMap(array_map(fn($r) => (string)$r['ip'], $rows));
    $lines    = [
        "# $siteName — Annotated Plaintext Master Blocklist (" . count($rows) . " active IPs)",
        "# Generated: " . gmdate('Y-m-d\TH:i:s\Z'),
        "# Columns: IP | COUNTRY | CONNECTION_TYPE | PROXY | ISP | HITS | LAST_RULE",
        "# For pure IP-per-line CSF/firewall import use: $pubUrl/feeds/blocklist.txt",
    ];
    foreach ($rows as $r) {
        $ip  = (string)$r['ip'];
        $in  = $intelMap[$ip] ?? [];
        $cc  = strtoupper((string)($in['country_code'] ?? $r['country_code'] ?? '--'));
        $ct  = (string)($in['connection_type'] ?? 'Unknown');
        $prx = !empty($in['open_proxies'])
            ? implode(',', array_map(fn($p) => (string)($p['label'] ?? ''), (array)$in['open_proxies']))
            : (!empty($in['is_proxy_intel']) ? 'VPN/Proxy' : 'None');
        $isp = str_replace('|', '/', (string)($in['isp'] ?? '-'));
        $lines[] = sprintf("%s | %s | %s | %s | %s | %d | %s",
            $ip, $cc, $ct, $prx, $isp, (int)($r['hit_count'] ?? 0), (string)($r['last_reason'] ?? '-')
        );
    }
    sendCachedBody('text/plain; charset=utf-8', implode("\n", $lines) . "\n", 60);
}

if (preg_match('#^/feeds/(proxies|datacenter|isp|mobile)\.txt$#', $path, $fm)) {
    $want = $fm[1];
    $rows = $store->queryBlacklist(['status' => 'blocked', 'limit' => 50000]);
    $intelMap = $store->getIpIntelMap(array_map(fn($r) => (string)$r['ip'], $rows));
    $matchedIps = [];
    foreach ($rows as $r) {
        $ip = (string)$r['ip'];
        $in = $intelMap[$ip] ?? null;
        if (!is_array($in)) continue;
        if ($want === 'proxies') {
            if (!empty($in['has_any_proxy']) || !empty($in['is_proxy_intel']) || ($in['conn_slug'] ?? '') === 'vpn_proxy') {
                $matchedIps[] = $ip;
            }
        } elseif (($in['conn_slug'] ?? '') === $want) {
            $matchedIps[] = $ip;
        }
    }
    $body = "# $siteName — Plaintext " . strtoupper($want) . " Attacker Blocklist (" . count($matchedIps) . " IPs)\n"
          . "# Generated: " . gmdate('Y-m-d\TH:i:s\Z') . "\n"
          . implode("\n", $matchedIps) . "\n";
    sendCachedBody('text/plain; charset=utf-8', $body, 60);
}

if ($path === '/feeds/whitelisted-bots.txt') {
    $d     = $store->whitelistSyncMeta();
    $raw   = json_decode((string)@file_get_contents($store->dataDir . '/synced_whitelists.json'), true);
    $cidrs = is_array($raw['cidrs'] ?? null) ? $raw['cidrs'] : [];
    $out   = "# $siteName — Daily Synced Official Search, AI Bot & Cloudflare Whitelist (" . count($cidrs) . " CIDRs)\n"
           . "# Last Synced: " . ($d['synced_at'] ?: gmdate('Y-m-d\TH:i:s\Z')) . " (" . (int)$d['sources_ok'] . " official vendor feeds)\n"
           . "# Updated automatically every day at 02:00 UTC via cron_sync_whitelists.php\n"
           . implode("\n", $cidrs) . "\n";
    sendCachedBody('text/plain; charset=utf-8', $out, 300, true);
}

if ($path === '/feeds/open-proxies.txt') {
    $rows = $store->queryBlacklist(['status' => 'blocked', 'limit' => 50000]);
    $intelMap = $store->getIpIntelMap(array_map(fn($r) => (string)$r['ip'], $rows));
    $matchedIps = [];
    foreach ($rows as $r) {
        $ip = (string)$r['ip'];
        if (!empty($intelMap[$ip]['has_any_proxy'])) $matchedIps[] = $ip;
    }
    $body = "# $siteName — Confirmed Open SOCKS/HTTP/HTTPS Proxy Attackers (" . count($matchedIps) . " IPs)\n"
          . "# Generated: " . gmdate('Y-m-d\TH:i:s\Z') . "\n"
          . implode("\n", $matchedIps) . "\n";
    sendCachedBody('text/plain; charset=utf-8', $body, 60);
}

if (preg_match('#^/feeds/country/([A-Za-z]{2})\.txt$#', $path, $cm)) {
    $cc   = strtoupper($cm[1]);
    $rows = $store->queryBlacklist(['status' => 'blocked', 'country' => $cc, 'limit' => 50000]);
    $ips  = array_map(fn($r) => (string)$r['ip'], $rows);
    $body = "# $siteName — Plaintext Attacker Blocklist for Country $cc (" . count($ips) . " IPs)\n"
          . "# Generated: " . gmdate('Y-m-d\TH:i:s\Z') . "\n"
          . implode("\n", $ips) . "\n";
    sendCachedBody('text/plain; charset=utf-8', $body, 120);
}

if ($path === '/feeds/nftables.txt') {
    $ips = $store->exportActiveIps();
    $v4 = array_values(array_filter($ips, fn($ip) => !str_contains($ip, ':')));
    $v6 = array_values(array_filter($ips, fn($ip) => str_contains($ip, ':')));
    header('Content-Type: text/plain; charset=utf-8');
    header('Access-Control-Allow-Origin: *');
    header('Cache-Control: public, max-age=60');
    echo "# $siteName — Native Linux nftables O(1) Hash-Set (" . count($ips) . " IPs)\n";
    echo "add table inet trapguard_feed\n";
    echo "add set inet trapguard_feed blocked_v4 { type ipv4_addr; }\n";
    echo "add set inet trapguard_feed blocked_v6 { type ipv6_addr; }\n";
    echo "flush set inet trapguard_feed blocked_v4\n";
    echo "flush set inet trapguard_feed blocked_v6\n";
    if ($v4) echo 'add element inet trapguard_feed blocked_v4 { ' . implode(', ', $v4) . " }\n";
    if ($v6) echo 'add element inet trapguard_feed blocked_v6 { ' . implode(', ', $v6) . " }\n";
    exit;
}

if ($path === '/feeds/ipset.txt') {
    $ips = $store->exportActiveIps();
    $v4 = array_values(array_filter($ips, fn($ip) => !str_contains($ip, ':')));
    header('Content-Type: text/plain; charset=utf-8');
    header('Access-Control-Allow-Origin: *');
    header('Cache-Control: public, max-age=60');
    echo "create trapguard_feed hash:ip family inet hashsize 4096 maxelem 131072 -exist\n";
    echo "flush trapguard_feed\n";
    foreach ($v4 as $ip) echo "add trapguard_feed $ip -exist\n";
    exit;
}

if ($path === '/feeds/cloudflare-waf.txt') {
    $ips = array_slice($store->exportActiveIps(), 0, 500);
    header('Content-Type: text/plain; charset=utf-8');
    header('Access-Control-Allow-Origin: *');
    header('Cache-Control: public, max-age=60');
    echo "# $siteName — Cloudflare WAF Custom Rule Expression (up to 500 newest IPs)\n";
    echo $ips ? '(ip.src in {' . implode(' ', $ips) . "})\n" : "# No active IPs yet\n";
    exit;
}

if ($path === '/feeds/cidr24.txt') {
    $cidrs = $store->exportHostileCidrs(3);
    $out = "# $siteName — Hostile /24 Subnets (>= 3 active blocked IPs: " . count($cidrs) . " CIDRs)\n"
         . ($cidrs ? implode("\n", $cidrs) . "\n" : '');
    sendCachedBody('text/plain; charset=utf-8', $out, 120, true);
}

if ($path === '/feeds/mikrotik.rsc') {
    $ips = array_values(array_filter($store->exportActiveIps(), fn($ip) => !str_contains($ip, ':')));
    $out = "# $siteName — MikroTik RouterOS Firewall Address-List (" . count($ips) . " IPv4s)\n"
         . "/ip firewall address-list remove [find list=trapguard]\n"
         . "/ip firewall address-list\n";
    foreach ($ips as $ip) $out .= "add list=trapguard address=$ip comment=\"TrapGuard\"\n";
    sendCachedBody('text/plain; charset=utf-8', $out, 120, true);
}

if ($path === '/feeds/pf.txt') {
    $ips = $store->exportActiveIps();
    $out = "# $siteName — BSD pf / pfSense / OPNsense Table Alias (" . count($ips) . " IPs)\n"
         . ($ips ? implode("\n", $ips) . "\n" : '');
    sendCachedBody('text/plain; charset=utf-8', $out, 120, true);
}

if ($path === '/feeds/stix2.json') {
    $raw = $store->queryBlacklist(['status' => 'blocked', 'limit' => 500]);
    $objs = [];
    foreach ($raw as $r) {
        $p = Store::publicIpRecord($r, false);
        $is6 = str_contains($p['ip'], ':');
        $pat = $is6 ? "[ipv6-addr:value = '{$p['ip']}']" : "[ipv4-addr:value = '{$p['ip']}']";
        $idHash = substr(hash('sha256', 'trapguard-stix:' . $p['ip']), 0, 32);
        $uuid = sprintf('%s-%s-4%s-a%s-%s', substr($idHash,0,8), substr($idHash,8,4), substr($idHash,13,3), substr($idHash,17,3), substr($idHash,20,12));
        $objs[] = [
            'type'            => 'indicator',
            'spec_version'    => '2.1',
            'id'              => 'indicator--' . $uuid,
            'created'         => $p['first_seen'] ?: gmdate('Y-m-d\TH:i:s\Z'),
            'modified'        => $p['last_seen']  ?: gmdate('Y-m-d\TH:i:s\Z'),
            'name'            => "TrapGuard Hostile IP {$p['ip']}",
            'description'     => 'Blocked for ' . implode(', ', $p['categories']) . " (rule: {$p['last_reason']})",
            'indicator_types' => ['malicious-activity'],
            'pattern'         => $pat,
            'pattern_type'    => 'stix',
            'valid_from'      => $p['first_seen'] ?: gmdate('Y-m-d\TH:i:s\Z'),
            'confidence'      => (int)$p['risk_score'],
        ];
    }
    sendJson(200, [
        'type'    => 'bundle',
        'id'      => 'bundle--' . substr(hash('sha256', $siteName), 0, 8) . '-4000-a000-000000000001',
        'objects' => $objs,
    ], true);
}

if ($path === '/metrics') {
    $stats = $store->computeStats();
    [, $rmeta] = $store->getMasterRules();
    $out = "# HELP trapguard_master_active_blacklisted Active confirmed hostile IPs\n"
         . "# TYPE trapguard_master_active_blacklisted gauge\n"
         . "trapguard_master_active_blacklisted " . (int)$stats['active_blacklisted'] . "\n"
         . "# TYPE trapguard_master_pending_ips gauge\n"
         . "trapguard_master_pending_ips " . (int)($stats['pending_ips'] ?? 0) . "\n"
         . "# TYPE trapguard_master_today_blocks gauge\n"
         . "trapguard_master_today_blocks " . (int)$stats['today_blocks'] . "\n"
         . "# TYPE trapguard_master_total_hits counter\n"
         . "trapguard_master_total_hits " . (int)$stats['total_hits'] . "\n"
         . "# TYPE trapguard_master_rules_count gauge\n"
         . "trapguard_master_rules_count " . (int)($rmeta['rule_count'] ?? 0) . "\n"
         . "# TYPE trapguard_master_connected_nodes gauge\n"
         . "trapguard_master_connected_nodes " . (int)$stats['connected_nodes'] . "\n"
         . "# TYPE trapguard_master_blocked_submitters gauge\n"
         . "trapguard_master_blocked_submitters " . (int)($stats['blocked_submitters'] ?? 0) . "\n";
    header('Content-Type: text/plain; version=0.0.4; charset=utf-8');
    header('Cache-Control: public, max-age=30');
    echo $out;
    exit;
}

if ($path === '/feeds/recent.xml') {
    $raw = $store->queryBlacklist(['status' => 'blocked', 'limit' => 50]);
    header('Content-Type: application/rss+xml; charset=utf-8');
    header('Cache-Control: public, max-age=120');
    $esc = fn(string $s): string => htmlspecialchars($s, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n<rss version=\"2.0\"><channel>\n";
    echo '<title>' . $esc("$siteName — Live Exploit Blocklist") . "</title>\n";
    echo '<link>' . $esc($pubUrl) . "/</link>\n";
    echo '<description>Real-time cross-platform web exploit intelligence feed.</description>' . "\n";
    foreach ($raw as $r) {
        $p = Store::publicIpRecord($r, false);
        $link = $pubUrl . '/ip/' . rawurlencode($p['ip']);
        echo "<item><title>" . $esc($p['ip'] . ' — ' . implode(', ', $p['categories']) . " (Risk {$p['risk_score']}/100)") . "</title>"
           . "<link>" . $esc($link) . "</link><guid>" . $esc($link . '#' . $p['last_seen']) . "</guid>"
           . "<description>" . $esc("Rule: {$p['last_reason']} | Path: {$p['last_path']} | Platforms: " . implode(', ', $p['platforms'])) . "</description>"
           . "</item>\n";
    }
    echo "</channel></rss>\n";
    exit;
}

if ($path === '/badge.svg') {
    $stats = $store->computeStats();
    [, $rmeta] = $store->getMasterRules();
    $lbl   = (int)$stats['active_blacklisted'] . ' IPs · ' . (int)($rmeta['rule_count'] ?? 0) . ' rules';
    $light = strtolower((string)($_GET['theme'] ?? '')) === 'light';
    $bgL   = $light ? '#f1f5f9' : '#0f172a';
    $fgL   = $light ? '#0f172a' : '#ffffff';
    $bgR   = $light ? '#10b981' : '#e11d48';
    $fgR   = $light ? '#022c22' : '#ffffff';
    header('Content-Type: image/svg+xml; charset=utf-8');
    header('Cache-Control: public, max-age=120');
    echo '<svg xmlns="http://www.w3.org/2000/svg" width="248" height="22" role="img" aria-label="TrapGuard Firewall: ' . htmlspecialchars($lbl, ENT_XML1) . '">'
       . '<rect width="120" height="22" rx="4" fill="' . $bgL . '"/><rect x="116" width="132" height="22" rx="4" fill="' . $bgR . '"/>'
       . '<text x="60" y="15" text-anchor="middle" fill="' . $fgL . '" font-family="Verdana,sans-serif" font-size="11" font-weight="700">TrapGuard Live</text>'
       . '<text x="182" y="15" text-anchor="middle" fill="' . $fgR . '" font-family="Verdana,sans-serif" font-size="11" font-weight="700">' . htmlspecialchars($lbl, ENT_XML1) . '</text></svg>';
    exit;
}

if ($path === '/.well-known/security.txt') {
    header('Content-Type: text/plain; charset=utf-8');
    echo "Contact: $pubUrl/support\n";
    echo "Canonical: $pubUrl/.well-known/security.txt\n";
    echo "Policy: $pubUrl/privacy\n";
    echo "Expires: " . gmdate('Y-m-d\TH:i:s\Z', time() + 180 * 86400) . "\n";
    echo "Preferred-Languages: en\n";
    exit;
}

if ($path === '/api/rules/categories') {
    [$rulesTxt] = $store->getMasterRules();
    $cats = [];
    $cur  = null;
    foreach (preg_split('/\r?\n/', $rulesTxt) ?: [] as $ln) {
        $t = trim($ln);
        if ($t === '') continue;
        if (preg_match('/^#\s*@section\s+(.+)$/i', $t, $m)) {
            $parts = array_map('trim', explode('|', $m[1], 4));
            $slug  = strtolower($parts[0] ?? '');
            if ($slug !== '' && preg_match('/^[a-z0-9_\-]{1,48}$/', $slug)) {
                $cur = [
                    'slug'            => $slug,
                    'title'           => ($parts[1] ?? '') !== '' ? $parts[1] : ucfirst($slug),
                    'default_enabled' => strtolower($parts[2] ?? 'on') !== 'off',
                    'description'     => $parts[3] ?? '',
                    'rule_count'      => 0,
                ];
                $cats[$slug] = $cur;
            }
            continue;
        }
        if (preg_match('/^#\s*@rule\s+(.+)$/i', $t) || !str_starts_with($t, '#')) {
            if ($cur !== null) $cats[$cur['slug']]['rule_count']++;
        }
    }
    sendJson(200, ['ok' => true, 'count' => count($cats), 'categories' => array_values($cats)], true);
}

if ($path === '/api/test-rule') {
    if ($method !== 'POST') sendJson(405, ['ok' => false, 'error' => 'method_not_allowed'], true);
    [$rlOk] = $store->checkPublicApiRateLimit($peerIp);
    if (!$rlOk) sendJson(429, ['ok' => false, 'error' => 'rate_limit_exceeded'], true, ['Retry-After: 60']);
    $p = json_decode((string)file_get_contents('php://input'), true);
    if (!is_array($p)) sendJson(400, ['ok' => false, 'error' => 'invalid_json'], true);
    $testPath = trim((string)($p['path'] ?? '/'));
    $testUa   = trim((string)($p['user_agent'] ?? ''));
    [$rulesTxt] = $store->getMasterRules();
    $matched = null;
    foreach (preg_split('/\r?\n/', $rulesTxt) ?: [] as $rl) {
        $rl = trim($rl);
        if ($rl === '' || str_starts_with($rl, '#')) continue;
        if (Store::ruleMatchesEvent($rl, $testPath, $testUa)) { $matched = $rl; break; }
    }
    sendJson(200, [
        'ok'              => true,
        'matched'         => $matched !== null,
        'rule'            => $matched,
        'normalized_path' => Store::normalizeUrlPath($testPath),
    ], true);
}

if ($path === '/robots.txt') {
    header('Content-Type: text/plain; charset=utf-8');
    echo "User-agent: *\nAllow: /\nAllow: /assets/\nDisallow: /admin\nDisallow: /lib/\nDisallow: /data/\nDisallow: /storage/\nSitemap: $pubUrl/sitemap.xml\n";
    exit;
}

if ($path === '/sitemap.xml') {
    header('Content-Type: application/xml; charset=utf-8');
    header('Cache-Control: public, max-age=300');
    $esc = fn(string $s): string => htmlspecialchars($s, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    $today = gmdate('Y-m-d');
    echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n";
    $core = [
        ['/',        'hourly',  '1.0'],
        ['/install', 'weekly',  '0.9'],
        ['/cpanel-plugin',  'weekly',  '0.9'],
        ['/rules',   'daily',   '0.9'],
        ['/feeds',   'daily',   '0.8'],
        ['/lookup',  'weekly',  '0.8'],
        ['/bulk',    'weekly',  '0.7'],
        ['/daily',   'daily',   '0.8'],
        ['/status',  'hourly',  '0.6'],
        ['/support', 'monthly', '0.6'],
        ['/privacy', 'monthly', '0.5'],
        ['/appeal',  'monthly', '0.5'],
    ];
    foreach ($core as [$u, $freq, $prio]) {
        echo '<url><loc>' . $esc($pubUrl . $u) . "</loc><lastmod>$today</lastmod><changefreq>$freq</changefreq><priority>$prio</priority></url>\n";
    }
    foreach (array_slice($store->listDays(), 0, 14) as $d) {
        echo '<url><loc>' . $esc($pubUrl . '/daily/' . $d['date']) . '</loc><lastmod>' . $esc($d['date']) . "</lastmod><changefreq>daily</changefreq><priority>0.6</priority></url>\n";
    }
    foreach (array_slice($store->exportActiveIps(), 0, 100) as $ip) {
        echo '<url><loc>' . $esc($pubUrl . '/ip/' . rawurlencode($ip)) . "</loc><lastmod>$today</lastmod><changefreq>daily</changefreq><priority>0.5</priority></url>\n";
    }
    echo "</urlset>\n";
    exit;
}

if ($path === '/api/stats') {
    $stats = $store->computeStats();
    [, $rmeta] = $store->getMasterRules();
    sendJson(200, [
        'service'            => $siteName,
        'active_blacklisted' => $stats['active_blacklisted'],
        'today_blocks'       => $stats['today_blocks'],
        'total_hits'         => $stats['total_hits'],
        'connected_nodes'    => $stats['connected_nodes'],
        'master_rules_count' => (int)($rmeta['rule_count'] ?? 0),
        'master_rules_sha256'=> (string)($rmeta['sha256'] ?? ''),
        'top_countries'      => array_slice($store->countryBreakdown(), 0, 10),
        'ip_intel'           => $store->intelStats(),
        'whitelists'         => $store->whitelistSyncMeta(),
        'utc_time'           => gmdate('Y-m-d\TH:i:s\Z'),
    ], true);
}

if ($path === '/api/bulk-lookup') {
    if ($method !== 'POST') sendJson(405, ['ok' => false, 'error' => 'method_not_allowed'], true);
    [$rlOk, $rlRem] = $store->checkPublicApiRateLimit($peerIp);
    if (!$rlOk) sendJson(429, ['ok' => false, 'error' => 'rate_limit_exceeded'], true, ['Retry-After: 60']);
    $payload = json_decode((string)file_get_contents('php://input'), true);
    if (!is_array($payload) || !is_array($payload['ips'] ?? null)) sendJson(400, ['ok' => false, 'error' => 'expected_ips_array'], true);
    $res = $store->bulkLookup($payload['ips'], 50);
    sendJson(200, ['ok' => true, 'count' => count($res), 'results' => $res], true, ['X-RateLimit-Remaining-Minute: ' . $rlRem]);
}

if ($path === '/api/lookup' || $path === '/api/v1/lookup') {
    [$rlOk, $rlRem] = $store->checkPublicApiRateLimit($peerIp);
    if (!$rlOk) sendJson(429, ['valid' => false, 'error' => 'rate_limit_exceeded'], true, ['Retry-After: 60']);
    $res = $store->lookupIp((string)($_GET['ip'] ?? ''), 250);
    if (!$res['valid']) sendJson(400, ['valid' => false, 'error' => 'invalid_ip'], true);
    $pubHist = array_map(function (array $ev): array {
        $sp  = Store::sanitizePublicPath((string)($ev['path'] ?? '/'), (string)($ev['domain'] ?? ''));
        $cls = Store::classifyAttack((string)($ev['rule'] ?? ''), $sp, (string)($ev['user_agent'] ?? ''));
        return [
            'iso_time'   => $ev['iso_time'] ?? '',
            'day'        => $ev['day'] ?? '',
            'platform'   => $ev['platform'] ?? ($ev['driver'] ?? 'Linux'),
            'action'     => $ev['action'] ?? '',
            'category'   => $cls['category'],
            'severity'   => $cls['severity'],
            'method'     => $ev['method'] ?? 'GET',
            'path'       => $sp,
            'status'     => (int)($ev['status'] ?? 0),
            'rule'       => $ev['rule'] ?? '',
            'user_agent' => $ev['user_agent'] ?? '',
        ];
    }, $res['history']);
    sendJson(200, [
        'valid'         => true,
        'ip'            => $res['ip'],
        'found'         => $res['found'],
        'summary'       => $res['found'] ? Store::publicIpRecord($res['summary'], false) : null,
        'network_intel' => $store->getIpIntel((string)$res['ip']),
        'history'       => $pubHist,
    ], true);
}

// ---------------------------------------------------------------------------
// 2. Install-Time Unique Token Registration & Authenticated Agent API
// ---------------------------------------------------------------------------
if ($path === '/api/v1/register') {
    if ($method !== 'POST') sendJson(405, ['ok' => false, 'error' => 'method_not_allowed']);
    $rawBody = (string)file_get_contents('php://input');
    if (strlen($rawBody) > 32768) sendJson(413, ['ok' => false, 'error' => 'payload_too_large']);
    $payload = json_decode($rawBody, true);
    if (!is_array($payload)) sendJson(400, ['ok' => false, 'error' => 'invalid_json']);

    $ekey = (string)($payload['enrollment_key'] ?? getBearerToken());
    $enrolled = $ekey !== '' && (hash_equals($agentKey, $ekey) || hash_equals($adminToken, $ekey));
    $res = $store->registerServerToken($payload, $peerIp, $enrolled, false);
    $code = (int)($res['http_code'] ?? ($res['ok'] ? 201 : 400));
    unset($res['http_code']);
    $hdrs = !empty($res['retry_after']) ? ['Retry-After: ' . (int)$res['retry_after']] : [];
    sendJson($code, $res, false, $hdrs);
}

if ($path === '/api/v1/ping') {
    $auth = $store->authenticateAgent(getBearerToken(), $peerIp, $agentKey, true);
    if (!$auth['ok']) {
        sendJson((int)($auth['http_code'] ?? 401), array_filter([
            'ok' => false, 'error' => $auth['error'], 'reason' => $auth['reason'] ?? null,
        ], fn($v) => $v !== null));
    }
    sendJson(200, [
        'ok'         => true,
        'service'    => 'trapguard-master',
        'token_id'   => $auth['token_id'],
        'trust_tier' => $auth['trust_tier'],
        'node'       => $auth['node'],
    ]);
}

if ($path === '/api/v1/checkin') {
    if ($method !== 'POST') sendJson(405, ['ok' => false, 'error' => 'method_not_allowed']);
    $auth = $store->authenticateAgent(getBearerToken(), $peerIp, $agentKey, true);
    if (!$auth['ok']) {
        sendJson((int)($auth['http_code'] ?? 401), array_filter([
            'ok' => false, 'error' => $auth['error'], 'reason' => $auth['reason'] ?? null,
        ], fn($v) => $v !== null));
    }
    $rawBody = (string)file_get_contents('php://input');
    [$sigOk, $sigErr] = $store->verifyRequestSignature($auth, $rawBody, $peerIp);
    if (!$sigOk) sendJson(401, ['ok' => false, 'error' => 'invalid_signature', 'reason' => $sigErr]);

    $payload = json_decode($rawBody, true);
    if (!is_array($payload)) sendJson(400, ['ok' => false, 'error' => 'invalid_json']);
    [$ok, $node, $rmeta] = $store->recordCheckin($payload, $peerIp, $auth);
    sendJson(200, [
        'ok'               => $ok,
        'registered'       => true,
        'node'             => $node,
        'token_id'         => $auth['token_id'],
        'trust_tier'       => $auth['trust_tier'],
        'rules_sha256'     => (string)($rmeta['sha256'] ?? ''),
        'rules_updated_at' => (string)($rmeta['updated_at'] ?? ''),
        'rules_count'      => (int)($rmeta['rule_count'] ?? 0),
    ]);
}

if ($path === '/api/v1/events') {
    if ($method !== 'POST') sendJson(405, ['ok' => false, 'error' => 'method_not_allowed']);
    $auth = $store->authenticateAgent(getBearerToken(), $peerIp, $agentKey, true);
    if (!$auth['ok']) {
        sendJson((int)($auth['http_code'] ?? 401), array_filter([
            'ok' => false, 'error' => $auth['error'], 'reason' => $auth['reason'] ?? null,
        ], fn($v) => $v !== null));
    }
    $rawBody = (string)file_get_contents('php://input');
    if (strlen($rawBody) > 524288) sendJson(413, ['ok' => false, 'error' => 'payload_too_large']);
    [$sigOk, $sigErr] = $store->verifyRequestSignature($auth, $rawBody, $peerIp);
    if (!$sigOk) sendJson(401, ['ok' => false, 'error' => 'invalid_signature', 'reason' => $sigErr]);

    $payload = json_decode($rawBody, true);
    if (!is_array($payload)) sendJson(400, ['ok' => false, 'error' => 'invalid_json']);
    $events = isset($payload['events']) && is_array($payload['events']) ? array_slice($payload['events'], 0, 200) : [$payload];

    $res  = $store->ingestEvents($events, (string)($payload['node'] ?? 'unknown-node'), $peerIp, $auth);
    $code = (int)($res['http_code'] ?? 200);
    unset($res['http_code']);

    $hdrs = [];
    if (!empty($res['retry_after'])) $hdrs[] = 'Retry-After: ' . (int)$res['retry_after'];
    if (is_array($res['quota'] ?? null)) {
        $q = $res['quota'];
        $hdrs[] = 'X-RateLimit-Limit-Hour: '     . (int)$q['hour_limit'];
        $hdrs[] = 'X-RateLimit-Remaining-Hour: ' . (int)$q['hour_remaining'];
        $hdrs[] = 'X-RateLimit-Limit-Day: '      . (int)$q['day_limit'];
        $hdrs[] = 'X-RateLimit-Remaining-Day: '  . (int)$q['day_remaining'];
    }
    sendJson($code, $res, false, $hdrs);
}

// ---------------------------------------------------------------------------
// 3. Private Master Admin Panel (/admin, /admin/login, /admin/logout)
// ---------------------------------------------------------------------------
if ($path === '/admin/logout') {
    setAdminCookie('', time() - 3600, $scheme === 'https');
    header('Location: /admin', true, 302);
    exit;
}

if ($path === '/admin/login' && $method === 'POST') {
    if ($store->isLoginRateLimited($peerIp)) {
        http_response_code(429);
        header('Retry-After: 60');
        header('Content-Type: text/html; charset=utf-8');
        echo AdminViews::renderLogin('Too many failed attempts. Please wait 60 seconds.');
        exit;
    }
    $sub = trim((string)($_POST['token'] ?? ''));
    if ($sub !== '' && hash_equals($adminToken, $sub)) {
        $store->clearLoginFailures($peerIp);
        setAdminCookie($adminToken, 0, $scheme === 'https');
        header('Location: /admin', true, 302);
        exit;
    }
    $store->recordLoginFailure($peerIp);
    http_response_code(401);
    header('Content-Type: text/html; charset=utf-8');
    echo AdminViews::renderLogin('Invalid Master Admin Token.');
    exit;
}

if ($path === '/admin' || $path === '/admin/') {
    [$authed, $src] = isAdminAuthed($adminToken);
    if (!$authed) {
        http_response_code(401);
        header('Content-Type: text/html; charset=utf-8');
        echo AdminViews::renderLogin(!empty($_GET['token']) ? 'Invalid admin token.' : '');
        exit;
    }
    if ($src === 'query') {
        setAdminCookie($adminToken, 0, $scheme === 'https');
    }

    if (($_GET['action'] ?? '') === 'export_backup') {
        $store->appendAudit('export_backup', 'Downloaded JSON backup snapshot', $peerIp);
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename="trapguard-master-backup-' . gmdate('Y-m-d') . '.json"');
        echo json_encode($store->exportBackupSnapshot(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
        exit;
    }

    $csrf   = hash_hmac('sha256', 'tg-master:' . $adminToken, $csrfSecret);
    $tab    = (string)($_POST['tab'] ?? $_GET['tab'] ?? 'blacklist');
    if (!in_array($tab, ['blacklist', 'rules', 'fleet', 'security', 'appeals', 'daily', 'lookup'], true)) $tab = 'blacklist';
    $alerts = [];
    $minted = null;

    if ($method === 'POST') {
        $provCsrf = (string)($_POST['csrf_token'] ?? '');
        if (!hash_equals($csrf, $provCsrf)) {
            $alerts[] = ['type' => 'danger', 'text' => 'Security token verification failed. Reload and try again.'];
        } else {
            $act = (string)($_POST['action'] ?? '');
            if ($act === 'save_master_rules') {
                $tab = 'rules';
                [$ok, $msg] = $store->saveMasterRules((string)($_POST['rules_text'] ?? ''));
                if ($ok) $store->appendAudit('save_master_rules', $msg, $peerIp);
                $alerts[] = ['type' => $ok ? 'success' : 'danger', 'text' => $msg];
            } elseif ($act === 'master_ban') {
                [$ok, $res] = $store->setIpStatus((string)($_POST['ip'] ?? ''), 'blocked', (string)($_POST['reason'] ?? 'master-manual-block'));
                if ($ok) $store->appendAudit('master_ban', "Blocked/approved $res", $peerIp);
                $alerts[] = ['type' => $ok ? 'success' : 'danger', 'text' => $ok ? "Added / approved $res on Master Blacklist." : $res];
            } elseif ($act === 'master_unban') {
                [$ok, $res] = $store->setIpStatus((string)($_POST['ip'] ?? ''), 'unbanned', 'master-unban');
                if ($ok) $store->appendAudit('master_unban', "Unbanned $res", $peerIp);
                $alerts[] = ['type' => $ok ? 'success' : 'danger', 'text' => $ok ? "Marked $res as unbanned in Master Blacklist." : $res];
            } elseif ($act === 'token_op') {
                $tab = 'fleet';
                [$ok, $msg] = $store->updateTokenState((string)($_POST['token_id'] ?? ''), (string)($_POST['op'] ?? ''));
                if ($ok) $store->appendAudit('token_op', $msg, $peerIp);
                $alerts[] = ['type' => $ok ? 'success' : 'danger', 'text' => $msg];
            } elseif ($act === 'mint_token') {
                $tab = 'fleet';
                $res = $store->registerServerToken([
                    'node'       => (string)($_POST['node'] ?? ''),
                    'trust_tier' => (string)($_POST['trust_tier'] ?? 'trusted'),
                    'platform'   => 'Admin-Provisioned',
                ], '', false, true);
                if (!empty($res['ok'])) {
                    $minted = $res;
                    $store->appendAudit('mint_token', "Minted {$res['token_id']} for {$res['node']} ({$res['trust_tier']})", $peerIp);
                    $alerts[] = ['type' => 'success', 'text' => "Minted unique server token {$res['token_id']} for '{$res['node']}' ({$res['trust_tier']}). Copy credentials below — shown once!"];
                } else {
                    $alerts[] = ['type' => 'danger', 'text' => (string)($res['reason'] ?? $res['error'] ?? 'Failed to mint token')];
                }
            } elseif ($act === 'save_security') {
                $tab = 'security';
                [$ok, $msg] = $store->saveSecuritySettings([
                    'open_registration'         => !empty($_POST['open_registration']),
                    'require_log_proof'         => !empty($_POST['require_log_proof']),
                    'auto_blacklist_flooders'   => !empty($_POST['auto_blacklist_flooders']),
                    'quorum_required'           => $_POST['quorum_required'] ?? 2,
                    'probation_per_min'         => $_POST['probation_per_min'] ?? 10,
                    'probation_per_hour'        => $_POST['probation_per_hour'] ?? 50,
                    'probation_per_day'         => $_POST['probation_per_day'] ?? 200,
                    'trusted_per_min'           => $_POST['trusted_per_min'] ?? 30,
                    'trusted_per_hour'          => $_POST['trusted_per_hour'] ?? 250,
                    'trusted_per_day'           => $_POST['trusted_per_day'] ?? 1500,
                    'dup_cooldown_sec'          => $_POST['dup_cooldown_sec'] ?? 600,
                    'submitter_block_threshold' => $_POST['submitter_block_threshold'] ?? 10,
                    'reg_per_ip_24h'            => $_POST['reg_per_ip_24h'] ?? 3,
                    'ip_decay_days'             => $_POST['ip_decay_days'] ?? 90,
                    'public_api_per_min'        => $_POST['public_api_per_min'] ?? 60,
                ]);
                if ($ok) $store->appendAudit('save_security', $msg, $peerIp);
                $alerts[] = ['type' => $ok ? 'success' : 'danger', 'text' => $msg];
            } elseif ($act === 'save_allowlist') {
                $tab = 'security';
                [$ok, $msg] = $store->saveMasterAllowlist((string)($_POST['allowlist_text'] ?? ''));
                if ($ok) $store->appendAudit('save_allowlist', $msg, $peerIp);
                $alerts[] = ['type' => $ok ? 'success' : 'danger', 'text' => $msg];
            } elseif ($act === 'unblock_submitter') {
                $tab = 'security';
                [$ok, $msg] = $store->unblockSubmitterIp((string)($_POST['ip'] ?? ''));
                if ($ok) $store->appendAudit('unblock_submitter', $msg, $peerIp);
                $alerts[] = ['type' => $ok ? 'success' : 'danger', 'text' => $msg];
            } elseif ($act === 'prune_expired') {
                $tab = 'security';
                [, $msg] = $store->pruneExpiredIps();
                $store->appendAudit('prune_expired', $msg, $peerIp);
                $alerts[] = ['type' => 'success', 'text' => $msg];
            } elseif ($act === 'resolve_appeal') {
                $tab = 'appeals';
                [$ok, $msg] = $store->resolveAppeal((string)($_POST['appeal_id'] ?? ''), (string)($_POST['decision'] ?? 'reject'));
                if ($ok) $store->appendAudit('resolve_appeal', $msg, $peerIp);
                $alerts[] = ['type' => $ok ? 'success' : 'danger', 'text' => $msg];
            } elseif ($act === 'run_intel_enrich') {
                $tab = 'blacklist';
                @set_time_limit(90);
                $res = $store->enrichBlockedIps(250, 25, 0.8);
                $msg = sprintf(
                    'IP Intel enrichment complete: %d network/ISP lookups, %d proxy probes (%d open/auth proxies found) in %.1fs.',
                    (int)$res['net_enriched'], (int)$res['proxy_probed'], (int)$res['proxies_found'], (float)$res['elapsed_sec']
                );
                $store->appendAudit('run_intel_enrich', $msg, $peerIp);
                $alerts[] = ['type' => 'success', 'text' => $msg];
            } elseif ($act === 'sync_whitelists') {
                $tab = 'allowlist';
                @set_time_limit(60);
                $res = $store->syncOfficialWhitelists();
                $msg = sprintf(
                    'Official whitelists synced: %d CIDRs from %d vendor feeds (Cloudflare, Google/Gemini, Bing, DuckDuckGo, ChatGPT, Claude, Perplexity); %d purged from blacklist in %.1fs.',
                    (int)$res['total_cidrs'], (int)$res['sources_ok'], (int)$res['purged_from_blacklist'], (float)$res['elapsed_sec']
                );
                $store->appendAudit('sync_whitelists', $msg, $peerIp);
                $alerts[] = ['type' => 'success', 'text' => $msg];
            }
        }
    }

    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store, private');
    header('X-Robots-Tag: noindex, nofollow');
    echo AdminViews::renderAdmin($store, [
        'tab'        => $tab,
        'alerts'     => $alerts,
        'minted'     => $minted,
        'csrf'       => $csrf,
        'agent_key'  => $agentKey,
        'public_url' => $pubUrl,
        'site_name'  => $siteName,
        'query'      => $_GET,
    ]);
    exit;
}

// ---------------------------------------------------------------------------
// 4. Public Threat-Intelligence Website Routes
// ---------------------------------------------------------------------------
if ($path === '/bulk') {
    header('Content-Type: text/html; charset=utf-8');
    $raw = $method === 'POST' ? (string)($_POST['ips'] ?? '') : (string)($_GET['ips'] ?? '');
    echo PortalViews::renderBulkPage($store, $raw, $siteName);
    exit;
}

if ($path === '/appeal') {
    header('Content-Type: text/html; charset=utf-8');
    $flash = null;
    if ($method === 'POST') {
        if (trim((string)($_POST['website_url'] ?? '')) !== '') {
            // Silent anti-spam honeypot trap tripped by automated form spammers
            $flash = ['ok' => true, 'msg' => 'Appeal received for review.'];
        } else {
            [$ok, $msg] = $store->submitAppeal((string)($_POST['ip'] ?? ''), (string)($_POST['contact'] ?? ''), (string)($_POST['reason'] ?? ''), $peerIp);
            $flash = ['ok' => $ok, 'msg' => $msg];
        }
    }
    echo PortalViews::renderAppealPage((string)($_GET['ip'] ?? $_POST['ip'] ?? ''), $flash, $siteName);
    exit;
}

if ($method !== 'GET' && $method !== 'HEAD') {
    http_response_code(405);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Method Not Allowed\n";
    exit;
}

header('Content-Type: text/html; charset=utf-8');

if ($path === '/' || $path === '/index.php' || $path === '/index.html') {
    echo PortalViews::renderHome($store, $_GET, $siteName, $pubUrl);
    exit;
}

if ($path === '/status' || $path === '/stats') {
    echo PortalViews::renderStatusPage($store, $pubUrl, $siteName);
    exit;
}

if ($path === '/install') {
    echo PortalViews::renderInstallPage($store, $pubUrl, $siteName);
    exit;
}

if ($path === '/cpanel-plugin' || $path === '/whm-plugin') {
    echo PortalViews::renderCpanelPage($store, $pubUrl, $siteName);
    exit;
}

if ($path === '/privacy') {
    echo PortalViews::renderPrivacyPage($pubUrl, $siteName);
    exit;
}

if ($path === '/support') {
    echo PortalViews::renderSupportPage($pubUrl, $siteName);
    exit;
}

if ($path === '/docs/api') {
    echo PortalViews::renderApiDocsPage($pubUrl, $siteName);
    exit;
}

if ($path === '/lookup') {
    echo PortalViews::renderIpPage($store, (string)($_GET['ip'] ?? ''), $siteName, $peerIp);
    exit;
}

if ($path === '/countries') {
    echo PortalViews::renderCountriesPage($store, $pubUrl, $siteName);
    exit;
}

if (preg_match('#^/country/([A-Za-z]{2})$#', $path, $m)) {
    echo PortalViews::renderCountriesPage($store, $pubUrl, $siteName, strtoupper($m[1]));
    exit;
}

if (preg_match('#^/ip/(.+)$#', $path, $m)) {
    echo PortalViews::renderIpPage($store, rawurldecode($m[1]), $siteName);
    exit;
}

if ($path === '/daily' || preg_match('#^/daily/(\d{4}-\d{2}-\d{2})$#', $path, $m)) {
    $date = $m[1] ?? (string)($_GET['date'] ?? '');
    echo PortalViews::renderDailyPage($store, $date, (string)($_GET['search'] ?? ''), $siteName);
    exit;
}

if ($path === '/rules') {
    echo PortalViews::renderRulesPage($store, $siteName);
    exit;
}

if ($path === '/feeds') {
    echo PortalViews::renderFeedsPage($store, $pubUrl, $siteName);
    exit;
}

http_response_code(404);
echo PortalViews::shell("404 Not Found — $siteName", 'home', '<div class="tp-container tp-main"><div class="tp-empty"><div class="tp-empty-title">Page not found</div><a class="tp-btn tp-btn-primary" href="/">Return to Live Blocklist</a></div></div>', $siteName);
