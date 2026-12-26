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
    header('Strict-Transport-Security: max-age=63072000; includeSubDomains; preload');
}
// Per-request cryptographic CSP nonce for executable <script> tags (#875)
$cspNonce = bin2hex(random_bytes(16));
PortalViews::setCspNonce($cspNonce);
header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'nonce-{$cspNonce}' 'unsafe-inline'; script-src-elem 'self' 'nonce-{$cspNonce}'; script-src-attr 'unsafe-inline'; img-src 'self' data:; base-uri 'self'; form-action 'self'; frame-ancestors 'none'");
$rawHost = strtolower(trim((string)($_SERVER['HTTP_HOST'] ?? 'trapguardfirewall.com')));
$rawHost = (string)preg_replace('/:\d+$/', '', $rawHost);
$safeHost = preg_match('/^(?:www\.)?trapguardfirewall\.com$|^(?:localhost|127\.0\.0\.1)$/', $rawHost)
    ? $rawHost
    : 'trapguardfirewall.com';
$pubUrl = $scheme . '://' . $safeHost;

$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
$uri    = (string)($_SERVER['REQUEST_URI'] ?? '/');
$path   = parse_url($uri, PHP_URL_PATH) ?: '/';
$path   = '/' . ltrim($path, '/');

// CORS preflight support for browser-based security dashboards calling public JSON APIs/feeds
if ($method === 'OPTIONS' && (str_starts_with($path, '/api/') || str_starts_with($path, '/feeds/') || str_starts_with($path, '/schemas/') || $path === '/openapi.json')) {
    http_response_code(204);
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Methods: GET, POST, HEAD, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization');
    header('Access-Control-Max-Age: 86400');
    exit;
}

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

function isAdminAuthed(string $adminToken, string $peerIp = 'unknown'): array
{
    if (!empty($_COOKIE['tg_master_session']) && Store::verifyAdminSessionCookie((string)$_COOKIE['tg_master_session'], $adminToken, $peerIp, 1800)) {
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
    $body = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Content-Length: ' . strlen($body));
    if ($cors) {
        header('Access-Control-Allow-Origin: *');
        header('Cross-Origin-Resource-Policy: cross-origin');
    } else {
        header('Cache-Control: no-store');
    }
    foreach ($extraHeaders as $h) header($h);
    if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) !== 'HEAD') {
        echo $body;
    }
    exit;
}

function sendHtml(int $code, string $html, int $maxAge = 60): never
{
    http_response_code($code);
    header('Content-Type: text/html; charset=utf-8');
    header('Vary: Accept-Encoding');
    header($maxAge > 0 ? ('Cache-Control: public, max-age=' . $maxAge) : 'Cache-Control: no-store');
    header('Content-Length: ' . strlen($html));
    if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) !== 'HEAD') {
        echo $html;
    }
    exit;
}

function sendCachedBody(string $contentType, string $body, int $maxAge = 60, bool $cors = true, ?string $etag = null): never
{
    $tag = '"' . ($etag ?: hash('sha256', $body)) . '"';
    header('Content-Type: ' . $contentType);
    if ($cors) {
        header('Access-Control-Allow-Origin: *');
        header('Cross-Origin-Resource-Policy: cross-origin');
    }
    header('Cache-Control: public, max-age=' . $maxAge);
    header('Vary: Accept-Encoding');
    header('ETag: ' . $tag);
    header('Content-Length: ' . strlen($body));
    $inm = trim((string)($_SERVER['HTTP_IF_NONE_MATCH'] ?? ''));
    if ($inm !== '') {
        foreach (explode(',', $inm) as $cand) {
            $c = trim($cand);
            if ($c === '*' || $c === $tag || $c === 'W/' . $tag || preg_replace('/^W\//', '', $c) === $tag) {
                http_response_code(304);
                exit;
            }
        }
    }
    if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) !== 'HEAD') {
        echo $body;
    }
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

if ($path === '/api/health') {
    sendJson(200, ['ok' => true, 'status' => 'ok'], true);
}

if ($path === '/feeds/rules.txt' || $path === '/feeds/rules.conf') {
    [$txt, $meta] = $store->getMasterRules();
    $catsParam = trim((string)($_GET['categories'] ?? ''));
    if ($catsParam !== '') {
        $wanted = array_values(array_filter(explode(',', $catsParam), fn($c) => preg_match('/^[a-z0-9_\-]+$/i', trim($c))));
        if ($wanted) {
            $txt = Store::filterRulesByCategories($txt, $wanted);
            sendCachedBody('text/plain; charset=utf-8', $txt, 300, true);
        }
    }
    sendCachedBody('text/plain; charset=utf-8', $txt, 300, true, (string)($meta['sha256'] ?? ''));
}

if ($path === '/feeds/delta.json') {
    $since = max(0, (int)($_GET['since'] ?? 0));
    $items = $store->exportDeltaSince($since);
    $body  = json_encode([
        'service' => $siteName,
        'since'   => $since,
        'now'     => time(),
        'count'   => count($items),
        'items'   => $items,
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    sendCachedBody('application/json; charset=utf-8', $body, 30, true);
}

if ($path === '/feeds/cloudflare-list.csv') {
    $ips = $store->exportActiveIps();
    $out = $ips ? implode("\n", array_map(fn($ip) => "$ip,TrapGuard Active Threat", $ips)) . "\n" : '';
    sendCachedBody('text/csv; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/suricata.list') {
    $rows = $store->queryBlacklist(['status' => 'blocked', 'limit' => 5000]);
    $lines = ["# $siteName — Suricata/Snort IP Reputation List (ip,category_id,score)"];
    foreach ($rows as $r) {
        $lines[] = ($r['ip'] ?? '') . ',1,' . (int)($r['risk_score'] ?? 85);
    }
    sendCachedBody('text/plain; charset=utf-8', implode("\n", $lines) . "\n", 60, true);
}

if ($path === '/feeds/siem-sentinel.csv') {
    $rows = $store->queryBlacklist(['status' => 'blocked', 'limit' => 5000]);
    $lines = ['indicator,type,confidence,tlp,description,last_seen'];
    foreach ($rows as $r) {
        $p = Store::publicIpRecord($r);
        $t = str_contains($p['ip'], ':') ? 'ipv6-addr' : 'ipv4-addr';
        $desc = str_replace('"', '""', implode('; ', $p['categories'] ?? []));
        $lines[] = sprintf('"%s","%s",%d,"TLP:CLEAR","%s","%s"', $p['ip'], $t, (int)($p['risk_score'] ?? 80), $desc, (string)($p['last_seen'] ?? ''));
    }
    sendCachedBody('text/csv; charset=utf-8', implode("\n", $lines) . "\n", 60, true);
}

if ($path === '/feeds/subnets.txt') {
    $cidrs = $store->exportHostileCidrs(12);
    $out = "# $siteName — High-density hostile /24 subnets (>= 12 blocked IPs: " . count($cidrs) . ")\n"
         . ($cidrs ? implode("\n", $cidrs) . "\n" : '');
    sendCachedBody('text/plain; charset=utf-8', $out, 120, true);
}

if ($path === '/feeds/honeypot-only.txt' || $path === '/feeds/cve-rce-only.txt' || $path === '/feeds/login-brute.txt') {
    $rx = $path === '/feeds/honeypot-only.txt' ? '/honeypot|decoy/i'
        : ($path === '/feeds/cve-rce-only.txt' ? '/rce|cve|webshell|injection|sqli/i' : '/login|brute|xmlrpc|auth-spray/i');
    $rows = $store->exportByCategory($rx);
    $ips  = array_map(fn($r) => (string)$r['ip'], $rows);
    $out  = "# $siteName — Category Feed ($path, " . count($ips) . " IPs)\n"
          . ($ips ? implode("\n", $ips) . "\n" : '');
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/ai-agents.json') {
    $rows = $store->exportByCategory('/ai|artex|norma|pentestgpt|hexstrike|strix|cai-agent|scanner/i');
    $pub  = array_map(fn($r) => Store::publicIpRecord($r), $rows);
    $body = json_encode(['service' => $siteName, 'feed' => 'ai-agents', 'count' => count($pub), 'items' => $pub], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    sendCachedBody('application/json; charset=utf-8', $body, 60, true);
}

if ($path === '/schemas/event.v1.json') {
    $schema = json_encode([
        '$schema'  => 'https://json-schema.org/draft/2020-12/schema',
        '$id'      => $pubUrl . '/schemas/event.v1.json',
        'title'    => 'TrapGuard Block Event v1',
        'type'     => 'object',
        'required' => ['ip', 'rule', 'action', 'ts', 'source', 'log_source_hash', 'log_excerpt'],
        'properties' => [
            'ip'              => ['type' => 'string'],
            'rule'            => ['type' => 'string'],
            'action'          => ['type' => 'string', 'enum' => ['permanent', 'temporary', 'dry_run']],
            'ts'              => ['type' => 'integer'],
            'path'            => ['type' => 'string'],
            'method'          => ['type' => 'string'],
            'status'          => ['type' => 'integer'],
            'source'          => ['type' => 'string', 'const' => 'logwatcher'],
            'log_source_hash' => ['type' => 'string', 'pattern' => '^[0-9a-f]{64}$'],
            'log_excerpt'     => ['type' => 'string'],
        ],
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    sendCachedBody('application/schema+json; charset=utf-8', $schema, 3600, true);
}

if ($path === '/feeds/rules.json') {
    [$txt, $meta] = $store->getMasterRules();
    $body = json_encode([
        'service'    => $siteName,
        'sha256'     => (string)($meta['sha256'] ?? ''),
        'rule_count' => (int)($meta['rule_count'] ?? 0),
        'updated_at' => (string)($meta['updated_at'] ?? ''),
        'rules_text' => $txt,
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    sendCachedBody('application/json; charset=utf-8', $body, 300, true, (string)($meta['sha256'] ?? ''));
}

if ($path === '/feeds/blocklist.txt' || $path === '/api/v1/blacklist.txt') {
    $ips = $store->exportActiveIps();
    $out = "# $siteName — Live Active Exploit Blocklist (" . count($ips) . " IPs)\n"
         . "# Compatible with CSF /etc/csf/csf.blocklists and ipset\n"
         . ($ips ? implode("\n", $ips) . "\n" : '');
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/ipv4.txt') {
    $ips = array_values(array_filter($store->exportActiveIps(), fn($ip) => !str_contains($ip, ':')));
    $out = "# $siteName — Active IPv4-Only Exploit Blocklist (" . count($ips) . " IPv4s)\n"
         . ($ips ? implode("\n", $ips) . "\n" : '');
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/ipv6.txt') {
    $ips = array_values(array_filter($store->exportActiveIps(), fn($ip) => str_contains($ip, ':')));
    $out = "# $siteName — Active IPv6-Only Exploit Blocklist (" . count($ips) . " IPv6s)\n"
         . ($ips ? implode("\n", $ips) . "\n" : '');
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/haproxy.lst') {
    $ips = $store->exportActiveIps();
    $out = "# $siteName — HAProxy ACL Blocklist (" . count($ips) . " IPs)\n"
         . "# Usage: acl trapguard_bad src -f /etc/haproxy/trapguard.lst && http-request deny if trapguard_bad\n"
         . ($ips ? implode("\n", $ips) . "\n" : '');
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/caddy.txt') {
    $ips = array_slice($store->exportActiveIps(), 0, 2000);
    $out = "# $siteName — Caddy remote_ip Matcher Blocklist (" . count($ips) . " IPs)\n"
         . "@trapguard_blocked {\n"
         . ($ips ? "    remote_ip " . implode(' ', $ips) . "\n" : "    # no active IPs\n")
         . "}\nrespond @trapguard_blocked 403\n";
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/fail2ban.txt') {
    $ips = $store->exportActiveIps();
    $out = "# $siteName — fail2ban / ipset Import Feed (" . count($ips) . " IPs)\n"
         . "# Example: xargs -r -n1 fail2ban-client set trapguard banip < fail2ban.txt\n"
         . ($ips ? implode("\n", $ips) . "\n" : '');
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/asn-top.json') {
    $asns = $store->topAsns(25);
    $body = json_encode([
        'service'  => $siteName,
        'count'    => count($asns),
        'utc_time' => gmdate('Y-m-d\TH:i:s\Z'),
        'items'    => $asns,
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    sendCachedBody('application/json; charset=utf-8', $body, 120, true);
}

if (preg_match('#^/feeds/daily/(\d{4}-\d{2}-\d{2})\.json$#', $path, $dm)) {
    $date   = $dm[1];
    $events = $store->readDay($date, ['public' => true, 'limit' => 500]);
    $pubEvs = array_map(static function (array $ev): array {
        $sp  = Store::sanitizePublicPath((string)($ev['path'] ?? '/'), (string)($ev['domain'] ?? ''));
        $cls = Store::classifyAttack((string)($ev['rule'] ?? ''), $sp, (string)($ev['user_agent'] ?? ''));
        return [
            'iso_time'   => (string)($ev['iso_time'] ?? ''),
            'ip'         => (string)($ev['ip'] ?? ''),
            'platform'   => (string)($ev['platform'] ?? 'Linux'),
            'action'     => (string)($ev['action'] ?? ''),
            'category'   => $cls['category'],
            'severity'   => $cls['severity'],
            'method'     => (string)($ev['method'] ?? 'GET'),
            'path'       => $sp,
            'status'     => (int)($ev['status'] ?? 0),
            'rule'       => (string)($ev['rule'] ?? ''),
            'user_agent' => (string)($ev['user_agent'] ?? ''),
        ];
    }, $events);
    $body = json_encode([
        'service' => $siteName,
        'date'    => $date,
        'count'   => count($pubEvs),
        'events'  => $pubEvs,
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    sendCachedBody('application/json; charset=utf-8', $body, 60, true);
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
    $body = json_encode(['service' => $siteName, 'count' => count($pub), 'items' => $pub], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    sendCachedBody('application/json; charset=utf-8', $body, 60, true);
}

if ($path === '/feeds/blocklist.csv') {
    $raw = $store->queryBlacklist(['status' => 'blocked', 'limit' => 5000]);
    $lines = ["ip,status,risk_score,hit_count,first_seen,last_seen,categories,last_reason,last_path"];
    foreach ($raw as $r) {
        $p = Store::publicIpRecord($r, false);
        $cols = [$p['ip'], $p['status'], (string)$p['risk_score'], (string)$p['hit_count'], $p['first_seen'], $p['last_seen'], implode('|', $p['categories']), $p['last_reason'], $p['last_path']];
        $lines[] = implode(',', array_map(fn($v) => '"' . str_replace('"', '""', $v) . '"', $cols));
    }
    sendCachedBody('text/csv; charset=utf-8', implode("\n", $lines) . "\n", 60, true);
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
    $cidrs = (is_array($raw['cidrs'] ?? null) && !empty($raw['cidrs']))
        ? $raw['cidrs']
        : Store::builtinBotWhitelistCidrs();
    $out   = "# $siteName — Auto-Synced Official Search, AI Bot & Cloudflare Whitelist (" . count($cidrs) . " CIDRs)\n"
           . "# Last Synced: " . ($d['synced_at'] ?: gmdate('Y-m-d\TH:i:s\Z')) . " (" . max(1, (int)$d['sources_ok']) . " official vendor feeds + built-in baseline)\n"
           . "# Updated automatically every 6 hours via cron_sync_whitelists.php\n"
           . implode("\n", $cidrs) . "\n";
    sendCachedBody('text/plain; charset=utf-8', $out, 300, true);
}

if ($path === '/feeds/open-proxies.txt') {
    $rows = $store->queryBlacklist(['status' => 'blocked', 'limit' => 50000]);
    $intelMap = $store->getIpIntelMap(array_map(fn($r) => (string)$r['ip'], $rows));
    $seenIp = [];
    $matchedIps = [];
    foreach ($rows as $r) {
        $ip = (string)$r['ip'];
        if (!empty($intelMap[$ip]['has_any_proxy']) && !isset($seenIp[$ip])) {
            $seenIp[$ip] = true;
            $matchedIps[] = $ip;
        }
    }
    $lp = $store->getLiveProxies();
    foreach (array_merge($lp['proxies'] ?? [], $lp['auth_proxies'] ?? []) as $pr) {
        $ip = (string)($pr['ip'] ?? '');
        if ($ip !== '' && !isset($seenIp[$ip])) {
            $seenIp[$ip] = true;
            $matchedIps[] = $ip;
        }
    }
    $body = "# $siteName — Verified Open & Attacker Proxy IPs (" . count($matchedIps) . " IPs)\n"
          . "# Generated: " . gmdate('Y-m-d\TH:i:s\Z') . "\n"
          . implode("\n", $matchedIps) . "\n";
    sendCachedBody('text/plain; charset=utf-8', $body, 60);
}

// Verified Live Proxies raw feeds & API plaintext aliases (pure IP:PORT or protocol://IP:PORT — zero comment lines)
if ($path === '/feeds/live-proxies.txt'
    || $path === '/feeds/live-proxies-socks5.txt'
    || $path === '/feeds/live-proxies-socks4.txt'
    || $path === '/feeds/live-proxies-http.txt'
    || $path === '/feeds/live-proxies-https.txt'
    || $path === '/feeds/live-proxies-uri.txt'
    || $path === '/feeds/live-proxies-auth.txt'
    || $path === '/feeds/live-proxies-all.txt'
    || $path === '/api/live-proxies.txt'
    || $path === '/api/live-proxies-auth.txt'
    || $path === '/api/live-proxies-all.txt'
    || $path === '/api/v1/live-proxies.txt')
{
    if ($path === '/feeds/live-proxies-auth.txt' || $path === '/api/live-proxies-auth.txt') {
        $body = $store->formatLiveProxiesRaw(null, 'auth');
        sendCachedBody('text/plain; charset=utf-8', $body, 60, true);
    }
    if ($path === '/feeds/live-proxies-all.txt' || $path === '/api/live-proxies-all.txt') {
        $body = $store->formatLiveProxiesRaw(null, 'all');
        sendCachedBody('text/plain; charset=utf-8', $body, 60, true);
    }
    $proto = null;
    if ($path === '/feeds/live-proxies-socks5.txt') $proto = 'socks5';
    elseif ($path === '/feeds/live-proxies-socks4.txt') $proto = 'socks4';
    elseif ($path === '/feeds/live-proxies-http.txt') $proto = 'http';
    elseif ($path === '/feeds/live-proxies-https.txt') $proto = 'https';
    elseif (isset($_GET['proto']) && in_array(strtolower((string)$_GET['proto']), ['socks5', 'socks4', 'http', 'https'], true)) {
        $proto = strtolower((string)$_GET['proto']);
    }
    $reqFmt = strtolower(trim((string)($_GET['mode'] ?? ($_GET['format'] ?? ''))));
    $fmt = ($path === '/feeds/live-proxies-uri.txt' || $reqFmt === 'uri')
        ? 'uri'
        : ($reqFmt === 'auth' ? 'auth' : ($reqFmt === 'all' ? 'all' : 'ip_port'));
    $body = $store->formatLiveProxiesRaw($proto, $fmt);
    sendCachedBody('text/plain; charset=utf-8', $body, 60, true);
}

// On-Demand Proxy Type Verifier API (SOCKS5 TCP+UDP, SOCKS4, HTTP, HTTPS CONNECT & Auth detection)
if ($path === '/api/verify-proxy' || $path === '/api/v1/verify-proxy') {
    [$rlOk] = $store->checkPublicApiRateLimit('verify_proxy:' . $peerIp);
    if (!$rlOk) {
        sendJson(429, ['ok' => false, 'error' => 'Rate limit exceeded. Try again shortly.'], true);
    }
    $bodyData = [];
    if ($method === 'POST') {
        $rawBody = (string)file_get_contents('php://input');
        $dec = json_decode($rawBody, true);
        if (is_array($dec)) $bodyData = $dec;
        else $bodyData = $_POST;
    }
    $target = trim((string)($bodyData['target'] ?? ($_GET['target'] ?? '')));
    $ipIn   = trim((string)($bodyData['ip'] ?? ($_GET['ip'] ?? '')));
    $portIn = (int)($bodyData['port'] ?? ($_GET['port'] ?? 0));
    if ($target !== '' && $ipIn === '') {
        $tClean = (string)preg_replace('#^[a-z0-9+.\-]+://#i', '', $target);
        $tClean = (string)preg_replace('#/.*$#', '', $tClean);
        if (preg_match('/^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/', $tClean, $tm)) {
            $ipIn = $tm[1]; $portIn = (int)$tm[2];
        } elseif (preg_match('/^([0-9.]+):(\d{1,5})$/', $tClean, $tm)) {
            $ipIn = $tm[1]; $portIn = (int)$tm[2];
        }
    }
    if ($ipIn === '' || $portIn < 1 || $portIn > 65535) {
        sendJson(400, ['ok' => false, 'error' => 'Provide ?target=IP:PORT (e.g. ?target=46.29.236.87:1080)'], true);
    }
    $pubHost = (string)(parse_url($pubUrl, PHP_URL_HOST) ?: 'trapguardfirewall.com');
    $res = $store->verifyProxyEndpoint($ipIn, $portIn, 2.5, $pubHost);
    sendJson(!empty($res['ok']) ? 200 : 400, $res, true);
}

if ($path === '/feeds/live-proxies.json' || $path === '/api/live-proxies' || $path === '/api/v1/live-proxies') {
    $proto = isset($_GET['proto']) && in_array(strtolower((string)$_GET['proto']), ['socks5', 'socks4', 'http', 'https'], true)
        ? strtolower((string)$_GET['proto']) : null;
    $reqFmt = strtolower((string)($_GET['format'] ?? ''));
    if (in_array($reqFmt, ['txt', 'raw', 'ip_port', 'uri', 'auth', 'all'], true)) {
        $mapped = ($reqFmt === 'txt' || $reqFmt === 'raw') ? 'ip_port' : $reqFmt;
        sendCachedBody('text/plain; charset=utf-8', $store->formatLiveProxiesRaw($proto, $mapped), 60, true);
    }
    $lp = $store->getLiveProxies($proto);
    $rawOpen = array_values(array_unique(array_filter(array_map(fn($r) => (string)($r['endpoint'] ?? ''), $lp['proxies']))));
    $rawAuth = array_values(array_unique(array_filter(array_map(fn($r) => (string)($r['endpoint'] ?? ''), $lp['auth_proxies'] ?? []))));
    $rawAll  = array_values(array_unique(array_merge($rawOpen, $rawAuth)));
    sendJson(200, [
        'ok'               => true,
        'protocol'         => $proto ?? 'all',
        'count'            => count($lp['proxies']),
        'auth_count'       => count($lp['auth_proxies'] ?? []),
        'total_detected'   => count($rawAll),
        'meta'             => $lp['meta'],
        'raw_ip_port'      => $rawOpen,
        'raw_auth_ip_port' => $rawAuth,
        'raw_all_ip_port'  => $rawAll,
        'raw_feeds'        => [
            'all_ip_port'      => $pubUrl . '/feeds/live-proxies.txt',
            'all_detected_raw' => $pubUrl . '/feeds/live-proxies-all.txt',
            'auth_daemons'     => $pubUrl . '/feeds/live-proxies-auth.txt',
            'all_uri'          => $pubUrl . '/feeds/live-proxies-uri.txt',
            'socks5'           => $pubUrl . '/feeds/live-proxies-socks5.txt',
            'socks4'           => $pubUrl . '/feeds/live-proxies-socks4.txt',
            'http'             => $pubUrl . '/feeds/live-proxies-http.txt',
            'https'            => $pubUrl . '/feeds/live-proxies-https.txt',
            'api_raw'          => $pubUrl . '/api/live-proxies.txt',
            'api_raw_all'      => $pubUrl . '/api/live-proxies-all.txt',
            'api_raw_auth'     => $pubUrl . '/api/live-proxies-auth.txt',
            'json'             => $pubUrl . '/feeds/live-proxies.json',
        ],
        'proxies'      => $lp['proxies'],
        'auth_proxies' => $lp['auth_proxies'] ?? [],
    ], true);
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
    $out = "# $siteName — Native Linux nftables O(1) Hash-Set (" . count($ips) . " IPs)\n"
         . "add table inet trapguard_feed\n"
         . "add set inet trapguard_feed blocked_v4 { type ipv4_addr; }\n"
         . "add set inet trapguard_feed blocked_v6 { type ipv6_addr; }\n"
         . "flush set inet trapguard_feed blocked_v4\n"
         . "flush set inet trapguard_feed blocked_v6\n"
         . ($v4 ? 'add element inet trapguard_feed blocked_v4 { ' . implode(', ', $v4) . " }\n" : '')
         . ($v6 ? 'add element inet trapguard_feed blocked_v6 { ' . implode(', ', $v6) . " }\n" : '');
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/ipset.txt') {
    $ips = $store->exportActiveIps();
    $v4 = array_values(array_filter($ips, fn($ip) => !str_contains($ip, ':')));
    $out = "create trapguard_feed hash:ip family inet hashsize 4096 maxelem 131072 -exist\nflush trapguard_feed\n";
    foreach ($v4 as $ip) $out .= "add trapguard_feed $ip -exist\n";
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
}

if ($path === '/feeds/cloudflare-waf.txt') {
    $ips = array_slice($store->exportActiveIps(), 0, 500);
    $out = "# $siteName — Cloudflare WAF Custom Rule Expression (up to 500 newest IPs)\n"
         . ($ips ? '(ip.src in {' . implode(' ', $ips) . "})\n" : "# No active IPs yet\n");
    sendCachedBody('text/plain; charset=utf-8', $out, 60, true);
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
    $stixBody = json_encode([
        'type'    => 'bundle',
        'id'      => 'bundle--' . substr(hash('sha256', $siteName), 0, 8) . '-4000-a000-000000000001',
        'objects' => $objs,
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    sendCachedBody('application/json; charset=utf-8', $stixBody, 60, true);
}

if ($path === '/metrics') {
    $stats = $store->computeStats();
    $ipv   = $store->ipVersionStats();
    $intel = $store->intelStats();
    [, $rmeta] = $store->getMasterRules();
    $out = "# HELP trapguard_master_active_blacklisted Active confirmed hostile IPs\n"
         . "# TYPE trapguard_master_active_blacklisted gauge\n"
         . "trapguard_master_active_blacklisted " . (int)$stats['active_blacklisted'] . "\n"
         . "# TYPE trapguard_master_active_ipv4 gauge\n"
         . "trapguard_master_active_ipv4 " . (int)$ipv['ipv4'] . "\n"
         . "# TYPE trapguard_master_active_ipv6 gauge\n"
         . "trapguard_master_active_ipv6 " . (int)$ipv['ipv6'] . "\n"
         . "# TYPE trapguard_master_open_proxies gauge\n"
         . "trapguard_master_open_proxies " . (int)($intel['open_proxy_ips'] ?? 0) . "\n"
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
    sendCachedBody('text/plain; version=0.0.4; charset=utf-8', $out, 30, true);
}

if ($path === '/taxii2/' || $path === '/taxii2') {
    sendCachedBody('application/taxii+json;version=2.1', json_encode([
        'title'       => "$siteName TAXII 2.1 Server",
        'description' => 'STIX 2.1 / TAXII 2.1 web exploit threat-intelligence feed.',
        'default'     => $pubUrl . '/taxii2/api/',
        'api_roots'   => [$pubUrl . '/taxii2/api/'],
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 300, true);
}

if ($path === '/taxii2/api/collections/' || $path === '/taxii2/api/collections') {
    sendCachedBody('application/taxii+json;version=2.1', json_encode([
        'collections' => [[
            'id'          => 'trapguard-active-blocklist',
            'title'       => 'TrapGuard Active Blocklist (STIX 2.1)',
            'can_read'    => true,
            'can_write'   => false,
            'media_types' => ['application/stix+json;version=2.1'],
            'objects_url' => $pubUrl . '/feeds/stix2.json',
        ]],
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 300, true);
}

if ($path === '/feeds/misp-manifest.json') {
    $body = json_encode($store->exportMispManifest(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    sendCachedBody('application/json; charset=utf-8', $body, 120, true);
}

if ($path === '/api/stream') {
    header('Content-Type: text/event-stream; charset=utf-8');
    header('Cache-Control: no-cache');
    header('X-Accel-Buffering: no');
    header('Access-Control-Allow-Origin: *');
    $rows = $store->queryBlacklist(['status' => 'blocked', 'limit' => 15]);
    foreach ($rows as $r) {
        $p = Store::publicIpRecord($r, false);
        echo "event: block\n";
        echo 'data: ' . json_encode(['ip' => $p['ip'], 'risk_score' => $p['risk_score'], 'rule' => $p['last_reason'], 'last_seen' => $p['last_seen']], JSON_UNESCAPED_SLASHES) . "\n\n";
    }
    exit;
}

if ($path === '/sitemap-index.xml') {
    $xml = '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
         . '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
         . '<sitemap><loc>' . htmlspecialchars($pubUrl . '/sitemap.xml', ENT_XML1, 'UTF-8') . '</loc></sitemap>'
         . '<sitemap><loc>' . htmlspecialchars($pubUrl . '/sitemap-ips.xml', ENT_XML1, 'UTF-8') . '</loc></sitemap>'
         . "</sitemapindex>\n";
    sendCachedBody('application/xml; charset=utf-8', $xml, 600, true);
}

if ($path === '/sitemap-ips.xml') {
    $ips = array_slice($store->exportActiveIps(), 0, 10000);
    $xml = '<?xml version="1.0" encoding="UTF-8"?>' . "\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n";
    foreach ($ips as $ip) {
        $xml .= '<url><loc>' . htmlspecialchars($pubUrl . '/ip/' . rawurlencode($ip), ENT_XML1, 'UTF-8') . "</loc><changefreq>daily</changefreq></url>\n";
    }
    $xml .= "</urlset>\n";
    sendCachedBody('application/xml; charset=utf-8', $xml, 600, true);
}

if (preg_match('#^/og/ip/([^/]+)\.svg$#', $path, $ogm)) {
    $res = $store->lookupIp(rawurldecode($ogm[1]), 1);
    $ipTxt = htmlspecialchars((string)($res['ip'] ?? 'Unknown'), ENT_XML1, 'UTF-8');
    $score = (int)($res['summary']['risk_score'] ?? 0);
    $badge = !empty($res['found']) ? "ACTIVE THREAT · RISK $score/100" : 'NOT LISTED · CLEAN';
    $col   = !empty($res['found']) ? '#dc2626' : '#16a34a';
    $svg   = '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630">'
           . '<rect width="1200" height="630" fill="#0f172a"/>'
           . '<text x="70" y="130" fill="#94a3b8" font-family="system-ui,sans-serif" font-size="34" font-weight="700">TRAPGUARD FIREWALL · IP THREAT DOSSIER</text>'
           . '<text x="70" y="290" fill="#ffffff" font-family="monospace" font-size="78" font-weight="700">' . $ipTxt . '</text>'
           . '<rect x="70" y="340" width="540" height="72" rx="12" fill="' . $col . '"/>'
           . '<text x="100" y="388" fill="#ffffff" font-family="system-ui,sans-serif" font-size="32" font-weight="700">' . $badge . '</text>'
           . '<text x="70" y="540" fill="#64748b" font-family="system-ui,sans-serif" font-size="28">trapguardfirewall.com</text></svg>';
    sendCachedBody('image/svg+xml; charset=utf-8', $svg, 300, true);
}

if (preg_match('#^/ip/([^/]+)\.md$#', $path, $mdm)) {
    $res = $store->lookupIp(rawurldecode($mdm[1]), 50);
    if (!$res['valid']) { http_response_code(400); exit("Invalid IP\n"); }
    $sum = $res['summary'] ?? [];
    $md  = "# TrapGuard Incident Report: `{$res['ip']}`\n\n"
         . "- **Status:** " . (!empty($res['found']) ? strtoupper((string)($sum['status'] ?? 'blocked')) : 'NOT LISTED') . "\n"
         . "- **Risk Score:** " . (int)($sum['risk_score'] ?? 0) . "/100\n"
         . "- **Incidents:** " . (int)($sum['hit_count'] ?? 0) . "\n"
         . "- **Last Seen:** " . (string)($sum['last_seen'] ?? '-') . "\n"
         . "- **Last Rule:** `" . (string)($sum['last_reason'] ?? '-') . "`\n";
    sendCachedBody('text/markdown; charset=utf-8', $md, 60, true);
}

if ($path === '/feeds/campaigns.json') {
    $camps = $store->detectFleetCampaigns(3);
    $body  = json_encode(['service' => $siteName, 'count' => count($camps), 'campaigns' => $camps], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    sendCachedBody('application/json; charset=utf-8', $body, 60, true);
}

// CrowdSec bouncer-compatible HTTP LAPI mirror (#1285)
if ($path === '/v1/decisions' || $path === '/v1/decisions/stream') {
    $decs = $store->crowdsecLapiDecisions(1000);
    $payload = ($path === '/v1/decisions/stream')
        ? ['new' => $decs, 'deleted' => []]
        : $decs;
    sendCachedBody('application/json; charset=utf-8', json_encode($payload, JSON_UNESCAPED_SLASHES) . "\n", 60, true);
}

// Public rule-change RSS feed (#946)
if ($path === '/feeds/rules-changelog.xml') {
    [, $rmeta] = $store->getMasterRules();
    $esc = fn(string $s): string => htmlspecialchars($s, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    $ver = (string)($rmeta['version'] ?? '7.2.0');
    $cnt = (int)($rmeta['rule_count'] ?? 0);
    $upd = (string)($rmeta['updated_at'] ?? gmdate('Y-m-d\TH:i:s\Z'));
    $xml = '<?xml version="1.0" encoding="UTF-8"?>' . "\n<rss version=\"2.0\"><channel>\n"
         . '<title>' . $esc("$siteName — Master Rules Changelog") . "</title>\n"
         . '<link>' . $esc($pubUrl . '/rules') . "</link>\n"
         . "<description>Updates to TrapGuard Master Rules signatures.</description>\n"
         . '<item><title>' . $esc("Master Ruleset $ver ($cnt active rules)") . '</title>'
         . '<link>' . $esc($pubUrl . '/rules') . '</link>'
         . '<guid>' . $esc($pubUrl . '/rules#' . $ver . '-' . $cnt) . '</guid>'
         . '<description>' . $esc("Updated $upd — $cnt verified zero-FP rules active.") . "</description></item>\n"
         . "</channel></rss>\n";
    sendCachedBody('application/rss+xml; charset=utf-8', $xml, 300, true);
}

// Public appeal/unban transparency log (PII redacted, #1419)
if ($path === '/api/appeals-log') {
    $log = $store->publicAppealTransparencyLog(100);
    sendCachedBody('application/json; charset=utf-8', json_encode(['service' => $siteName, 'count' => count($log), 'decisions' => $log], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 60, true);
}

// Fleet rule effectiveness & false-appeal telemetry (#1145, #1233)
if ($path === '/api/rule-effectiveness') {
    $eff = $store->computeRuleEffectiveness(30);
    sendCachedBody('application/json; charset=utf-8', json_encode(['service' => $siteName, 'count' => count($eff), 'rules' => $eff], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 120, true);
}

// Distributed botnet campaign clustering (#710, #729, #736)
if ($path === '/api/botnet-campaigns') {
    $bot = $store->clusterBotnetCampaigns(3);
    sendCachedBody('application/json; charset=utf-8', json_encode(['service' => $siteName, 'count' => count($bot), 'clusters' => $bot], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 120, true);
}

// Public benchmark comparison & ROI calculator (#932, #936, #1475)
if ($path === '/benchmarks') {
    sendHtml(200, PortalViews::renderBenchmarksPage($store, $pubUrl, $siteName));
}

// Public zero-day exploit campaigns RSS feed (#1430)
if ($path === '/feeds/campaigns.xml') {
    $camps = $store->detectFleetCampaigns(2);
    $esc = fn(string $s): string => htmlspecialchars($s, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    $xml = '<?xml version="1.0" encoding="UTF-8"?>' . "\n<rss version=\"2.0\"><channel>\n"
         . '<title>' . $esc("$siteName — Emerging Exploit Campaigns") . "</title>\n"
         . '<link>' . $esc($pubUrl . '/status') . "</link>\n"
         . "<description>Live distributed exploit waves observed across the TrapGuard fleet.</description>\n";
    foreach (array_slice($camps, 0, 25) as $c) {
        $r = (string)($c['rule'] ?? 'probe');
        $n = (int)($c['ip_count'] ?? 0);
        $xml .= '<item><title>' . $esc("Campaign: $r ($n attacker IPs)") . '</title>'
              . '<link>' . $esc($pubUrl . '/status') . '</link>'
              . '<guid>' . $esc($pubUrl . '/feeds/campaigns.xml#' . md5($r . ':' . $n)) . '</guid>'
              . '<description>' . $esc("Active multi-server exploit wave targeting signature $r across $n unique IPs.") . "</description></item>\n";
    }
    $xml .= "</channel></rss>\n";
    sendCachedBody('application/rss+xml; charset=utf-8', $xml, 120, true);
}

// Master self-diagnostics health API (#800) + read-only SOC/NOC scoped status (#762, #1374)
if ($path === '/api/master-health') {
    $diag = $store->masterSelfDiagnostics();
    sendCachedBody('application/json; charset=utf-8', json_encode($diag, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 30, true);
}

// Interactive Public API Playground endpoint (5 free test lookups/min, #938)
if ($path === '/api/playground') {
    $ipQ = trim((string)($_GET['ip'] ?? $peerIp));
    $res = $store->lookupIp($ipQ, 10);
    $res['playground'] = true;
    $res['dwell'] = !empty($res['summary']) && is_array($res['summary']) ? Store::computeAttackerDwellScore($res['summary']) : null;
    sendJson(200, $res, true);
}

// Webhook Integration Directory (#939), Public Roadmap Board (#1496) & Partners (#650, #928)
if ($path === '/webhooks') {
    sendHtml(200, PortalViews::renderWebhooksDirectoryPage($pubUrl, $siteName));
}
if ($path === '/roadmap') {
    sendHtml(200, PortalViews::renderRoadmapPage($pubUrl, $siteName));
}
if ($path === '/partners') {
    sendHtml(200, PortalViews::renderPartnersPage($store, $pubUrl, $siteName));
}

// CVE-to-Exploitation-Wave Trends (#737)
if ($path === '/api/cve-trends') {
    sendJson(200, ['ok' => true, 'trends' => $store->cveExploitationTrends(25)], true);
}

// SQL-like Forensic Query Endpoint (#796, #797)
if ($path === '/api/forensic') {
    $q = trim((string)($_GET['q'] ?? ''));
    $parsed = Store::parseForensicQuery($q);
    $res = $store->queryBlacklist([
        'status'   => 'blocked',
        'country'  => $parsed['country'] ?? '',
        'category' => $parsed['category'] ?? '',
        'limit'    => $parsed['limit'],
    ]);
    $rows = $res['items'] ?? [];
    if (!empty($parsed['asn'])) {
        $wantAsn = strtoupper($parsed['asn']);
        $rows = array_values(array_filter($rows, fn($r) => strtoupper((string)($r['asn'] ?? '')) === $wantAsn));
    }
    if (!empty($parsed['min_score'])) {
        $ms = (int)$parsed['min_score'];
        $rows = array_values(array_filter($rows, fn($r) => (int)($r['risk_score'] ?? 0) >= $ms));
    }
    sendJson(200, ['ok' => true, 'query' => $q, 'parsed' => $parsed, 'count' => count($rows), 'items' => $rows], true);
}

// Fleet Compliance Control Evidence Export (#776)
if ($path === '/api/compliance') {
    $fw = (string)($_GET['framework'] ?? 'SOC2');
    $stats = $store->computeStats();
    sendJson(200, Store::exportComplianceEvidence($stats, $fw), true);
}

// Historical Daily CSV export for BigQuery / Snowflake / DuckDB (#798)
if ($path === '/api/export/daily.csv') {
    $day = preg_replace('/[^0-9\-]/', '', (string)($_GET['date'] ?? gmdate('Y-m-d')));
    sendCachedBody('text/csv; charset=utf-8', $store->exportHistoricalCsv($day), 120, true);
}

// Feed 304 Not Modified Bandwidth Savings & API Usage Analytics (#645, #799)
if ($path === '/api/usage') {
    sendJson(200, ['ok' => true, 'feed_cache' => $store->feedCacheHitStats()], true);
}

// Monthly State of Web Exploit & AI Scanning Report (#917, #1322)
if ($path === '/api/monthly-report') {
    sendJson(200, ['ok' => true, 'report' => $store->computeMonthlyAiReport()], true);
}

// Slack & Discord interactive /tg slash command responder (#779)
if ($path === '/api/slash') {
    $cmdText = (string)($_POST['text'] ?? $_GET['text'] ?? 'status');
    sendJson(200, $store->slackDiscordSlashCommand($cmdText), true);
}

if ($path === '/api/cf-check') {
    $viaCf = !empty($_SERVER['HTTP_CF_CONNECTING_IP']) || !empty($_SERVER['HTTP_CF_RAY']);
    sendJson(200, [
        'ok'                => true,
        'your_ip'           => $peerIp,
        'behind_cloudflare' => $viaCf,
        'cf_ray'            => (string)($_SERVER['HTTP_CF_RAY'] ?? ''),
        'cf_ipcountry'      => (string)($_SERVER['HTTP_CF_IPCOUNTRY'] ?? ''),
    ], true);
}

if ($path === '/api/transparency') {
    $stats = $store->computeStats();
    sendJson(200, [
        'ok'                 => true,
        'active_blacklisted' => (int)$stats['active_blacklisted'],
        'pending_quorum'     => (int)($stats['pending_ips'] ?? 0),
        'blocked_submitters' => (int)($stats['blocked_submitters'] ?? 0),
        'open_appeals'       => (int)($stats['open_appeals'] ?? 0),
        'connected_nodes'    => (int)$stats['connected_nodes'],
    ], true);
}

if (preg_match('#^/api/xarf/(.+)$#', $path, $xm)) {
    $res = $store->lookupIp(rawurldecode($xm[1]), 25);
    if (!$res['valid'] || empty($res['found'])) sendJson(404, ['ok' => false, 'error' => 'not_listed'], true);
    $sum = $res['summary'] ?? [];
    sendJson(200, [
        'Version'       => '0.2',
        'ReporterInfo'  => ['ReporterOrg' => $siteName, 'ReporterOrgDomain' => 'trapguardfirewall.com'],
        'Report'        => [
            'ReportClass' => 'Abuse',
            'ReportType'  => 'Login-Attack',
            'Date'        => (string)($sum['last_seen'] ?? gmdate('Y-m-d\TH:i:s\Z')),
            'SourceIp'    => $res['ip'],
            'RiskScore'   => (int)($sum['risk_score'] ?? 80),
            'Categories'  => $sum['categories'] ?? [],
            'Evidence'    => array_slice(array_map(fn($e) => (string)($e['rule'] ?? ''), $res['history'] ?? []), 0, 5),
        ],
    ], true);
}

if ($path === '/feeds/top-rules.json') {
    $top  = $store->topRules(20);
    $body = json_encode(['service' => $siteName, 'count' => count($top), 'rules' => $top], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    sendCachedBody('application/json; charset=utf-8', $body, 60, true);
}

if ($path === '/feeds/honeypot.xml' || $path === '/feeds/sqli.xml') {
    $isHp = ($path === '/feeds/honeypot.xml');
    $rows = array_slice($store->exportByCategory($isHp ? '/honeypot|decoy/i' : '/sqli|injection|query:/i'), 0, 50);
    $esc  = fn(string $s): string => htmlspecialchars($s, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    $title = $isHp ? "$siteName — Honeypot Decoy Threat Feed" : "$siteName — SQLi & Injection Threat Feed";
    $xml  = '<?xml version="1.0" encoding="UTF-8"?>' . "\n<rss version=\"2.0\"><channel>\n"
          . '<title>' . $esc($title) . "</title>\n"
          . '<link>' . $esc($pubUrl) . "/</link>\n"
          . "<description>Category-filtered real-time TrapGuard threat feed.</description>\n";
    foreach ($rows as $r) {
        $p = Store::publicIpRecord($r, false);
        $xml .= '<item><title>' . $esc($p['ip'] . ' — ' . ($p['last_reason'] ?? 'probe')) . '</title>'
              . '<link>' . $esc($pubUrl . '/ip/' . rawurlencode($p['ip'])) . '</link>'
              . '<description>' . $esc('Path: ' . ($p['last_path'] ?? '/')) . "</description></item>\n";
    }
    $xml .= "</channel></rss>\n";
    sendCachedBody('application/rss+xml; charset=utf-8', $xml, 120, true);
}

if ($path === '/feeds/recent.xml') {
    $raw = $store->queryBlacklist(['status' => 'blocked', 'limit' => 50]);
    $esc = fn(string $s): string => htmlspecialchars($s, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    $xml = '<?xml version="1.0" encoding="UTF-8"?>' . "\n<rss version=\"2.0\"><channel>\n"
         . '<title>' . $esc("$siteName — Live Exploit Blocklist") . "</title>\n"
         . '<link>' . $esc($pubUrl) . "/</link>\n"
         . "<description>Real-time cross-platform web exploit intelligence feed.</description>\n";
    foreach ($raw as $r) {
        $p = Store::publicIpRecord($r, false);
        $link = $pubUrl . '/ip/' . rawurlencode($p['ip']);
        $xml .= "<item><title>" . $esc($p['ip'] . ' — ' . implode(', ', $p['categories']) . " (Risk {$p['risk_score']}/100)") . "</title>"
              . "<link>" . $esc($link) . "</link><guid>" . $esc($link . '#' . $p['last_seen']) . "</guid>"
              . "<description>" . $esc("Rule: {$p['last_reason']} | Path: {$p['last_path']} | Platforms: " . implode(', ', $p['platforms'])) . "</description>"
              . "</item>\n";
    }
    $xml .= "</channel></rss>\n";
    sendCachedBody('application/rss+xml; charset=utf-8', $xml, 120, true);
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
    $svg = '<svg xmlns="http://www.w3.org/2000/svg" width="248" height="22" role="img" aria-label="TrapGuard Firewall: ' . htmlspecialchars($lbl, ENT_XML1) . '">'
         . '<rect width="120" height="22" rx="4" fill="' . $bgL . '"/><rect x="116" width="132" height="22" rx="4" fill="' . $bgR . '"/>'
         . '<text x="60" y="15" text-anchor="middle" fill="' . $fgL . '" font-family="Verdana,sans-serif" font-size="11" font-weight="700">TrapGuard Live</text>'
         . '<text x="182" y="15" text-anchor="middle" fill="' . $fgR . '" font-family="Verdana,sans-serif" font-size="11" font-weight="700">' . htmlspecialchars($lbl, ENT_XML1) . '</text></svg>';
    sendCachedBody('image/svg+xml; charset=utf-8', $svg, 120, true);
}

if ($path === '/openapi.json') {
    $spec = [
        'openapi' => '3.1.0',
        'info'    => [
            'title'       => "$siteName Public Threat Intelligence API",
            'version'     => '5.1.0',
            'description' => 'Real-time privacy-sanitized exploit blocklist, IP reputation lookup, bulk check, daily logs, and multi-firewall blocklist feeds.',
            'contact'     => ['url' => "$pubUrl/support"],
            'license'     => ['name' => 'MIT', 'url' => 'https://github.com/tsjc/trapguard-firewall/blob/main/LICENSE'],
        ],
        'servers' => [['url' => $pubUrl]],
        'paths'   => [
            '/api/stats'                => ['get' => ['summary' => 'Global threat stats, top countries, top ASNs, IPv4/IPv6 split & whitelist sync status']],
            '/api/check/{ip}'           => ['get' => ['summary' => 'Compact single-IP reputation & proxy check', 'parameters' => [['name' => 'ip', 'in' => 'path', 'required' => true, 'schema' => ['type' => 'string']]]]],
            '/api/lookup'               => ['get' => ['summary' => 'Full IP dossier & privacy-sanitized attack history', 'parameters' => [['name' => 'ip', 'in' => 'query', 'required' => true, 'schema' => ['type' => 'string']]]]],
            '/api/bulk-lookup'          => ['post' => ['summary' => 'Bulk check up to 50 IPv4/IPv6 addresses in one request']],
            '/api/rules/categories'     => ['get' => ['summary' => 'List toggleable Master Rule categories and rule counts']],
            '/api/test-rule'            => ['post' => ['summary' => 'Evaluate a URL path and User-Agent against live Master Rules']],
            '/feeds/blocklist.txt'      => ['get' => ['summary' => 'Plaintext / CSF active hostile IP blocklist']],
            '/feeds/ipv4.txt'           => ['get' => ['summary' => 'Plaintext active IPv4-only blocklist']],
            '/feeds/ipv6.txt'           => ['get' => ['summary' => 'Plaintext active IPv6-only blocklist']],
            '/feeds/blocklist.json'     => ['get' => ['summary' => 'Structured JSON active blocklist (privacy-sanitized)']],
            '/feeds/blocklist.csv'      => ['get' => ['summary' => 'CSV active blocklist export']],
            '/feeds/blocklist-detailed.txt' => ['get' => ['summary' => 'Annotated plaintext blocklist with Country, Proxy & ISP']],
            '/feeds/nftables.txt'       => ['get' => ['summary' => 'Linux nftables O(1) hash-set ruleset']],
            '/feeds/ipset.txt'          => ['get' => ['summary' => 'Linux ipset restore feed']],
            '/feeds/nginx-deny.txt'     => ['get' => ['summary' => 'NGINX deny directives']],
            '/feeds/apache-deny.txt'    => ['get' => ['summary' => 'Apache 2.4 Require not ip block']],
            '/feeds/haproxy.lst'        => ['get' => ['summary' => 'HAProxy ACL IP list']],
            '/feeds/caddy.txt'          => ['get' => ['summary' => 'Caddy remote_ip matcher block']],
            '/feeds/fail2ban.txt'       => ['get' => ['summary' => 'fail2ban / ipset plaintext import feed']],
            '/feeds/cloudflare-waf.txt' => ['get' => ['summary' => 'Cloudflare WAF expression (newest 500 IPs)']],
            '/feeds/cidr24.txt'         => ['get' => ['summary' => 'Hostile /24 subnets (>= 3 active IPs)']],
            '/feeds/stix2.json'         => ['get' => ['summary' => 'STIX 2.1 threat intelligence bundle']],
            '/feeds/asn-top.json'       => ['get' => ['summary' => 'Top attacking ASNs and networks']],
            '/feeds/daily/{date}.json'  => ['get' => ['summary' => 'Privacy-sanitized daily UTC attack log (YYYY-MM-DD)']],
            '/feeds/rules.txt'          => ['get' => ['summary' => 'Daily Master Rules plaintext feed']],
            '/feeds/whitelisted-bots.txt' => ['get' => ['summary' => 'Official Search, AI Bot & Cloudflare whitelist CIDRs']],
            '/feeds/live-proxies.txt'        => ['get' => ['summary' => 'Raw IP:PORT feed of verified open live SOCKS5/SOCKS4/HTTP/HTTPS proxies from attacking IPs']],
            '/feeds/live-proxies-all.txt'    => ['get' => ['summary' => 'Raw IP:PORT feed of all detected attacking proxy servers (open + auth)']],
            '/feeds/live-proxies-auth.txt'   => ['get' => ['summary' => 'Raw IP:PORT feed of auth-protected attacker proxy servers']],
            '/feeds/live-proxies-socks5.txt' => ['get' => ['summary' => 'Raw IP:PORT feed of verified live SOCKS5 proxies']],
            '/feeds/live-proxies-socks4.txt' => ['get' => ['summary' => 'Raw IP:PORT feed of verified live SOCKS4 proxies']],
            '/feeds/live-proxies-http.txt'   => ['get' => ['summary' => 'Raw IP:PORT feed of verified live HTTP proxies']],
            '/feeds/live-proxies-https.txt'  => ['get' => ['summary' => 'Raw IP:PORT feed of verified live HTTPS CONNECT proxies']],
            '/feeds/live-proxies-uri.txt'    => ['get' => ['summary' => 'Raw protocol://IP:PORT feed of verified live proxies']],
            '/feeds/live-proxies.json'       => ['get' => ['summary' => 'JSON feed of verified live proxies + raw_ip_port arrays']],
            '/api/live-proxies'              => ['get' => ['summary' => 'Live proxies JSON API (supports ?proto=socks5|socks4|http|https & ?format=raw|all|auth|uri)']],
            '/api/live-proxies.txt'          => ['get' => ['summary' => 'Live proxies raw IP:PORT API endpoint']],
            '/api/live-proxies-all.txt'      => ['get' => ['summary' => 'All detected attacker proxies (open + auth) raw IP:PORT API endpoint']],
            '/api/live-proxies-auth.txt'     => ['get' => ['summary' => 'Auth-protected attacker proxies raw IP:PORT API endpoint']],
            '/metrics'                  => ['get' => ['summary' => 'Prometheus metrics exposition']],
        ],
    ];
    sendCachedBody('application/json; charset=utf-8', json_encode($spec, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 600, true);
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
        ['/live-proxies', 'hourly', '0.9'],
        ['/countries','hourly', '0.8'],
        ['/stats',   'hourly',  '0.8'],
        ['/docs/api','weekly',  '0.8'],
        ['/lookup',  'weekly',  '0.8'],
        ['/bulk',    'weekly',  '0.7'],
        ['/daily',   'daily',   '0.8'],
        ['/status',  'hourly',  '0.6'],
        ['/support', 'monthly', '0.6'],
        ['/privacy', 'monthly', '0.5'],
        ['/appeal',  'monthly', '0.5'],
        ['/openapi.json', 'weekly', '0.6'],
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

// Tiny plain-text proxy verification echo used by TrapGuard Live Proxy Scanner (zero-FP proof)
if ($path === '/api/proxy-check') {
    http_response_code(200);
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-TrapGuard-Proxy-Check: ok');
    echo "TRAPGUARD-PROXY-PROBE-OK:$peerIp\n";
    exit;
}

if ($path === '/api/stats' || $path === '/feeds/summary.json') {
    $stats = $store->computeStats();
    $ipv   = $store->ipVersionStats();
    [, $rmeta] = $store->getMasterRules();
    $body = json_encode([
        'service'            => $siteName,
        'active_blacklisted' => $stats['active_blacklisted'],
        'ipv4_count'         => $ipv['ipv4'],
        'ipv6_count'         => $ipv['ipv6'],
        'today_blocks'       => $stats['today_blocks'],
        'total_hits'         => $stats['total_hits'],
        'connected_nodes'    => $stats['connected_nodes'],
        'master_rules_count' => (int)($rmeta['rule_count'] ?? 0),
        'master_rules_sha256'=> (string)($rmeta['sha256'] ?? ''),
        'top_countries'      => array_slice($store->countryBreakdown(), 0, 10),
        'top_asns'           => $store->topAsns(10),
        'top_paths'          => $store->topPaths(10),
        'top_subnets'        => $store->topSubnets(10),
        'daily_trend_14d'    => $store->dailyTrend(14),
        'ip_intel'           => $store->intelStats(),
        'whitelists'         => $store->whitelistSyncMeta(),
        'utc_time'           => gmdate('Y-m-d\TH:i:s\Z'),
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    sendCachedBody('application/json; charset=utf-8', $body, 60, true);
}

if (preg_match('#^/api/check/(.+)$#', $path, $cm)) {
    [$rlOk, $rlRem] = $store->checkPublicApiRateLimit($peerIp);
    if (!$rlOk) sendJson(429, ['valid' => false, 'error' => 'rate_limit_exceeded'], true, ['Retry-After: 60']);
    $res = $store->quickCheckIp(rawurldecode($cm[1]));
    if (!$res['valid']) sendJson(400, ['valid' => false, 'error' => 'invalid_ip'], true);
    sendJson(200, $res, true, ['Cache-Control: public, max-age=30', 'X-RateLimit-Remaining-Minute: ' . $rlRem]);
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
        'valid'            => true,
        'ip'               => $res['ip'],
        'found'            => $res['found'],
        'protected'        => !empty($res['protected']),
        'protected_reason' => (string)($res['protected_reason'] ?? ''),
        'summary'          => is_array($res['summary'] ?? null) ? Store::publicIpRecord($res['summary'], false) : null,
        'network_intel'    => $store->getIpIntel((string)$res['ip']),
        'history'          => $pubHist,
    ], true, ['X-RateLimit-Remaining-Minute: ' . $rlRem]);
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

if ($path === '/api/v1/token/rotate') {
    if ($method !== 'POST') sendJson(405, ['ok' => false, 'error' => 'method_not_allowed']);
    $auth = $store->authenticateAgent(getBearerToken(), $peerIp, $agentKey, true);
    if (!$auth['ok']) {
        sendJson((int)($auth['http_code'] ?? 401), ['ok' => false, 'error' => $auth['error']]);
    }
    $rawBody = (string)file_get_contents('php://input');
    [$sigOk, $sigErr] = $store->verifyRequestSignature($auth, $rawBody, $peerIp);
    if (!$sigOk) sendJson(401, ['ok' => false, 'error' => 'invalid_signature', 'reason' => $sigErr]);
    $res = $store->rotateServerToken($auth, $peerIp);
    $code = (int)($res['http_code'] ?? ($res['ok'] ? 200 : 400));
    unset($res['http_code']);
    sendJson($code, $res);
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
    header('Cache-Control: no-store');
    header('X-Robots-Tag: noindex, nofollow');
    [$rlAdminOk, $retrySec] = $store->checkAdminLoginRateLimit($peerIp);
    if (!$rlAdminOk || $store->isLoginRateLimited($peerIp)) {
        http_response_code(429);
        header('Retry-After: ' . max(60, (int)$retrySec));
        header('Content-Type: text/html; charset=utf-8');
        echo AdminViews::renderLogin('Too many failed attempts. Please wait and try again.');
        exit;
    }
    $sub = trim((string)($_POST['token'] ?? ''));
    if ($sub !== '' && hash_equals($adminToken, $sub)) {
        $store->clearLoginFailures($peerIp);
        $store->clearAdminLoginFailures($peerIp);
        $store->appendAudit('admin_login', 'Authenticated admin session (IP-bound v2)', $peerIp);
        setAdminCookie(Store::signAdminSessionCookie($adminToken, $peerIp), 0, $scheme === 'https');
        header('Location: /admin', true, 302);
        exit;
    }
    $store->recordLoginFailure($peerIp);
    $store->recordAdminLoginFailure($peerIp);
    $store->appendAudit('admin_login_failed', 'Failed admin login attempt', $peerIp);
    http_response_code(401);
    header('Content-Type: text/html; charset=utf-8');
    echo AdminViews::renderLogin('Invalid Master Admin Token.');
    exit;
}

if ($path === '/admin' || $path === '/admin/') {
    header('Cache-Control: no-store');
    header('X-Robots-Tag: noindex, nofollow');
    [$authed, $src] = isAdminAuthed($adminToken, $peerIp);
    if (!$authed) {
        if (!empty($_GET['token'])) {
            $store->recordAdminLoginFailure($peerIp);
            $store->appendAudit('admin_login_failed', 'Invalid query-token admin attempt', $peerIp);
        }
        http_response_code(401);
        header('Content-Type: text/html; charset=utf-8');
        echo AdminViews::renderLogin(!empty($_GET['token']) ? 'Invalid admin token.' : '');
        exit;
    }
    // Rolling 30-min idle renewal & IP-bound v2 cookie (#884, #885)
    if ($src === 'query' || $src === 'cookie') {
        setAdminCookie(Store::signAdminSessionCookie($adminToken, $peerIp), 0, $scheme === 'https');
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

// Core Web Vitals RUM beacon ingestion & P75 telemetry summary (#628)
if ($path === '/api/rum') {
    if ($method === 'POST') {
        $rawBody = file_get_contents('php://input');
        $payload = is_string($rawBody) ? json_decode($rawBody, true) : null;
        if (!is_array($payload)) {
            sendJson(400, ['ok' => false, 'error' => 'Invalid JSON payload']);
        }
        $res = $store->recordRumMetric($payload);
        sendJson(!empty($res['ok']) ? 202 : 400, $res);
    }
    if ($method === 'GET' || $method === 'HEAD') {
        sendJson(200, ['ok' => true, 'rum' => $store->getRumSummary()], true);
    }
    http_response_code(405);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Method Not Allowed\n";
    exit;
}

// v8.3.0 Fleet False-Positive Quorum Reporting API (#85)
if ($path === '/api/fp-report') {
    if ($method === 'POST') {
        $rawBody = file_get_contents('php://input');
        $payload = is_string($rawBody) ? json_decode($rawBody, true) : null;
        if (!is_array($payload)) {
            sendJson(400, ['ok' => false, 'error' => 'Invalid JSON payload']);
        }
        $res = $store->recordFalsePositiveReport($payload);
        sendJson(!empty($res['ok']) ? 202 : 400, $res);
    }
    if ($method === 'GET' || $method === 'HEAD') {
        sendJson(200, $store->getFalsePositiveLeaderboard(30), true);
    }
    http_response_code(405);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Method Not Allowed\n";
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
    echo PortalViews::renderHome($store, $_GET, $siteName, $pubUrl, $peerIp);
    exit;
}

if ($path === '/demo') {
    echo PortalViews::renderDemoPage($store, $pubUrl, $siteName);
    exit;
}

if ($path === '/widget') {
    header('X-Frame-Options: ALLOWALL');
    header('Cache-Control: public, max-age=60');
    echo PortalViews::renderWidgetPage($store, $pubUrl, $siteName);
    exit;
}

if ($path === '/api/top-cves') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: public, max-age=300');
    echo json_encode(['ok' => true, 'top_cves' => PortalViews::topProbedCves($store)], JSON_UNESCAPED_SLASHES);
    exit;
}

if ($path === '/api/fleet-versions') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: public, max-age=120');
    echo json_encode(['ok' => true, 'inventory' => $store->fleetVersionInventory()], JSON_UNESCAPED_SLASHES);
    exit;
}

// Geographic fleet datacenter health & per-server telemetry rollup (#765, #766)
if ($path === '/api/fleet-map') {
    sendJson(200, ['ok' => true, 'fleet_map' => $store->buildFleetGeoMap()], true);
}

// Opt-in anonymous global telemetry map aggregate (#947)
if ($path === '/api/telemetry-map') {
    sendJson(200, ['ok' => true, 'telemetry' => $store->getGlobalAnonymousTelemetry()], true);
}

// v8.0.0 Predictive Threat Forecast Blocklist API & Plain-Text Feed (#2201)
if ($path === '/api/threat-forecast') {
    $lim = max(1, min(5000, (int)($_GET['limit'] ?? 500)));
    $min = max(1, min(100, (int)($_GET['min_score'] ?? 55)));
    sendJson(200, ['ok' => true, 'forecast' => $store->getThreatForecast($lim, $min)], true);
}
if ($path === '/feeds/forecast.txt') {
    $fc = $store->getThreatForecast(2000, 60);
    $lines = ["# TrapGuard v8.0.0 Predictive Threat Forecast Blocklist", "# Generated: " . $fc['generated_at'] . " | Count: " . $fc['count']];
    foreach ($fc['items'] as $it) {
        $lines[] = $it['ip'];
    }
    sendCachedBody('text/plain; charset=utf-8', implode("\n", $lines) . "\n", 180, true);
}

// v8.0.0 "Am I Attacking?" Fleet Self-Compromise Canary (#2202)
if ($path === '/api/self-compromise') {
    sendJson(200, $store->checkSelfCompromise(), true);
}

// v8.0.0 Explainable CTI Decision Breakdown (#2203)
if ($path === '/api/explain') {
    $ipQ = trim((string)($_GET['ip'] ?? ''));
    $exp = $store->explainIpDecision($ipQ);
    sendJson(!empty($exp['ok']) ? 200 : 400, $exp, !empty($exp['ok']));
}

// v8.1.0 Delta Blocklist Feed (#2006)
if ($path === '/feeds/blocklist.delta') {
    $since = max(0, (int)($_GET['since'] ?? 0));
    $delta = $store->getDeltaFeed($since);
    if (($_GET['format'] ?? '') === 'json') {
        sendJson(200, $delta, true);
    }
    $lines = ["# TrapGuard v8.1.0 Delta Feed | since=$since | cursor=" . $delta['cursor']];
    foreach ($delta['added'] as $ip)   $lines[] = "+$ip";
    foreach ($delta['removed'] as $ip) $lines[] = "-$ip";
    sendCachedBody('text/plain; charset=utf-8', implode("\n", $lines) . "\n", 60, true);
}

// v8.1.0 Score-Tiered Blocklist Feeds (#2007)
if ($path === '/feeds/blocklist-critical.txt' || $path === '/feeds/blocklist-high.txt') {
    $tier = ($path === '/feeds/blocklist-critical.txt') ? 'critical' : 'high';
    $tf = $store->getTieredFeed($tier, 3000);
    $lines = ["# TrapGuard v8.1.0 Tiered Blocklist ($tier) | count=" . $tf['count']];
    foreach ($tf['items'] as $it) $lines[] = $it['ip'];
    sendCachedBody('text/plain; charset=utf-8', implode("\n", $lines) . "\n", 180, true);
}

// v8.1.0 Vendor-Native Edge Feeds (#2009)
if ($path === '/feeds/nftables.nft' || $path === '/feeds/nginx-deny.conf' || $path === '/feeds/mikrotik.rsc') {
    $fmt = match ($path) {
        '/feeds/nginx-deny.conf' => 'nginx',
        '/feeds/mikrotik.rsc'    => 'mikrotik',
        default                  => 'nftables',
    };
    sendCachedBody('text/plain; charset=utf-8', $store->exportVendorFeed($fmt, 3000), 180, true);
}

// v8.1.0 STIX 2.1, OCSF v1.3, ASN Scorecard, Trending CVEs & IP History (#2015, #2018, #2021, #2023, #2025)
if ($path === '/api/stix') {
    $lim = max(1, min(1000, (int)($_GET['limit'] ?? 250)));
    sendJson(200, $store->exportStixBundle($lim), true);
}
if ($path === '/api/ocsf') {
    $lim = max(1, min(1000, (int)($_GET['limit'] ?? 200)));
    sendJson(200, $store->exportOcsfEvents($lim), true);
}
if ($path === '/api/asn-scorecard') {
    $lim = max(1, min(200, (int)($_GET['limit'] ?? 50)));
    sendJson(200, $store->getAsnScorecard($lim), true);
}
if ($path === '/api/trending-cves') {
    $lim = max(1, min(100, (int)($_GET['limit'] ?? 30)));
    sendJson(200, $store->getTrendingCves($lim), true);
}
if ($path === '/api/ip-history') {
    $ipQ = trim((string)($_GET['ip'] ?? ''));
    $res = $store->getIpHistory($ipQ);
    sendJson(!empty($res['ok']) ? 200 : 400, $res, !empty($res['ok']));
}

// v8.2.0 Country Threat Heatmap, Fleet Health & Multi-Vendor Feeds (#2006, #2011-#2014, #2023)
if ($path === '/api/country-heatmap') {
    $lim = max(1, min(200, (int)($_GET['limit'] ?? 40)));
    sendJson(200, $store->getCountryThreatHeatmap($lim), true);
}
if ($path === '/api/fleet-health') {
    sendJson(200, $store->getFleetHealthSummary(), true);
}
if ($path === '/api/fp-leaderboard') {
    $lim = max(1, min(100, (int)($_GET['limit'] ?? 30)));
    sendJson(200, $store->getFalsePositiveLeaderboard($lim), true);
}
if ($path === '/feeds/cloudflare-ips.json' || $path === '/feeds/crowdsec-compat.json') {
    $fmt = ($path === '/feeds/cloudflare-ips.json') ? 'cloudflare' : 'crowdsec';
    sendCachedBody('application/json; charset=utf-8', $store->exportFeedFormat($fmt, 2000), 180, true);
}
if ($path === '/feeds/haproxy.acl' || $path === '/feeds/bind-rpz.zone') {
    $fmt = ($path === '/feeds/haproxy.acl') ? 'haproxy' : 'rpz';
    sendCachedBody('text/plain; charset=utf-8', $store->exportFeedFormat($fmt, 2000), 180, true);
}

// Multi-node push config template preview (#390, #752)
if ($path === '/api/push-template') {
    $grp = trim((string)($_GET['group'] ?? 'default'));
    sendJson(200, ['ok' => true, 'template' => Store::buildPushConfigTemplate($grp)], true);
}

if (in_array($path, ['/es', '/de', '/fr', '/ar'], true)) {
    echo PortalViews::renderLocalizedLandingPage($store, $pubUrl, $siteName, ltrim($path, '/'));
    exit;
}

if ($path === '/status' || $path === '/stats') {
    echo PortalViews::renderStatusPage($store, $pubUrl, $siteName);
    exit;
}

if ($path === '/cves') {
    echo PortalViews::renderCvesPage($store, $pubUrl, $siteName);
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
    echo PortalViews::renderIpPage($store, rawurldecode($m[1]), $siteName, $peerIp);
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

if ($path === '/changelog') {
    $clPath = is_file(__DIR__ . '/data/CHANGELOG.md') ? (__DIR__ . '/data/CHANGELOG.md') : (dirname(__DIR__) . '/CHANGELOG.md');
    $clTxt  = is_file($clPath) ? (string)file_get_contents($clPath) : 'Changelog unavailable.';
    $body   = '<div class="tp-container tp-main"><div class="tp-card"><h1>TrapGuard Firewall Changelog</h1>'
            . '<pre style="white-space:pre-wrap;font-size:13px;line-height:1.55">' . htmlspecialchars($clTxt, ENT_QUOTES, 'UTF-8') . '</pre></div></div>';
    echo PortalViews::shell("Changelog — $siteName", 'home', $body, $siteName);
    exit;
}

if ($path === '/security') {
    $body = '<div class="tp-container tp-main"><div class="tp-card">'
          . '<h1>Security Policy &amp; Responsible Disclosure</h1>'
          . '<p>TrapGuard Firewall follows a zero-dependency, passive log-tailing architecture with zero listening ports on the agent daemon, strict <code>O_NOFOLLOW</code> honeypot deployment, HMAC-SHA256 signed server telemetry, and hash-chained admin audit logs.</p>'
          . '<h3>Reporting a Vulnerability</h3>'
          . '<p>Please report security issues privately via <a href="/.well-known/security.txt">/.well-known/security.txt</a> or GitHub Security Advisories on <code>tsjc/trapguard-firewall</code>.</p>'
          . '</div></div>';
    echo PortalViews::shell("Security Policy — $siteName", 'home', $body, $siteName);
    exit;
}

if ($path === '/directadmin' || $path === '/linux') {
    $isDa  = ($path === '/directadmin');
    $title = $isDa ? 'DirectAdmin Security Plugin' : 'Standalone Linux (NGINX, Apache, OpenLiteSpeed)';
    $body  = '<div class="tp-container tp-main"><div class="tp-card">'
           . '<h1>TrapGuard for ' . htmlspecialchars($title, ENT_QUOTES, 'UTF-8') . '</h1>'
           . '<p>Install in 30 seconds with automatic firewall backend detection (CSF, Imunify360, fail2ban, nftables, ipset, ufw, firewalld, pf, iptables) and zero web-server restarts:</p>'
           . '<pre>curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash</pre>'
           . '<p><a class="tp-btn tp-btn-primary" href="/install">Full Install Guide</a> <a class="tp-btn" href="/docs/api">API &amp; Feeds</a></p>'
           . '</div></div>';
    echo PortalViews::shell("$title — $siteName", 'install', $body, $siteName);
    exit;
}

if (preg_match('#^/asn/AS(\d{1,10})$#i', $path, $asnm)) {
    $asn = 'AS' . $asnm[1];
    $topAsns = $store->topAsns(200);
    $found = null;
    foreach ($topAsns as $a) { if (strcasecmp((string)($a['asn'] ?? ''), $asn) === 0) { $found = $a; break; } }
    $body = '<div class="tp-container tp-main"><div class="tp-card">'
          . '<h1>Autonomous System Dossier: <code>' . htmlspecialchars($asn, ENT_QUOTES, 'UTF-8') . '</code></h1>'
          . ($found ? '<p>Organization: <strong>' . htmlspecialchars((string)($found['org'] ?? '-'), ENT_QUOTES, 'UTF-8') . '</strong> · Active Blocked IPs: <strong>' . (int)($found['count'] ?? 0) . '</strong></p>' : '<p>No active attacking clusters ranked for ' . htmlspecialchars($asn, ENT_QUOTES, 'UTF-8') . '.</p>')
          . '<p><a class="tp-btn tp-btn-primary" href="/stats">Back to Network Stats</a></p></div></div>';
    echo PortalViews::shell("$asn Network Profile — $siteName", 'stats', $body, $siteName);
    exit;
}

if ($path === '/vs-fail2ban' || $path === '/vs-crowdsec' || $path === '/vs-modsecurity') {
    $comp = $path === '/vs-fail2ban' ? 'Fail2ban' : ($path === '/vs-crowdsec' ? 'CrowdSec' : 'ModSecurity');
    $body = '<div class="tp-container tp-main"><div class="tp-card">'
          . '<h1>TrapGuard Firewall vs ' . $comp . '</h1>'
          . '<p>TrapGuard runs with zero external dependencies, 722+ zero-false-positive exploit signatures + 20 behavioral detectors, built-in Cloudflare/Googlebot/Bingbot/AI-bot/server-IP vetoes, native WHM &amp; DirectAdmin plugins, and 0.0ms added HTTP latency.</p>'
          . '<pre>curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash</pre>'
          . '<p><a class="tp-btn tp-btn-primary" href="/install">Install TrapGuard</a></p></div></div>';
    echo PortalViews::shell("TrapGuard vs $comp — $siteName", 'home', $body, $siteName);
    exit;
}

if (preg_match('#^/cve/(CVE-\d{4}-\d{4,7})$#i', $path, $cvem)) {
    $cve = strtoupper($cvem[1]);
    [$rtxt] = $store->getMasterRules();
    $matched = array_values(array_filter(preg_split('/\r?\n/', $rtxt), fn($l) => stripos($l, $cve) !== false));
    $body = '<div class="tp-container tp-main"><div class="tp-card">'
          . '<h1>CVE Signature Reference: <code>' . htmlspecialchars($cve, ENT_QUOTES, 'UTF-8') . '</code></h1>'
          . '<p><a href="https://nvd.nist.gov/vuln/detail/' . rawurlencode($cve) . '" target="_blank" rel="noopener">View on NIST NVD &rarr;</a></p>'
          . ($matched ? '<pre>' . htmlspecialchars(implode("\n", $matched), ENT_QUOTES, 'UTF-8') . '</pre>' : '<p>Covered via TrapGuard generic exploit &amp; behavioral signatures. See <a href="/rules">Master Rules</a>.</p>')
          . '</div></div>';
    echo PortalViews::shell("$cve — $siteName", 'rules', $body, $siteName);
    exit;
}

if (preg_match('#^/cidr/([0-9a-fA-F:.]+)/(\d{1,3})$#', $path, $cm)) {
    $cidr = $cm[1] . '/' . $cm[2];
    $hits = $store->queryCidr($cidr);
    $rowsHtml = '';
    foreach (array_slice($hits, 0, 200) as $r) {
        $ipEsc = htmlspecialchars((string)$r['ip'], ENT_QUOTES, 'UTF-8');
        $rsEsc = htmlspecialchars((string)($r['last_reason'] ?? ''), ENT_QUOTES, 'UTF-8');
        $rowsHtml .= "<tr><td><a href=\"/ip/$ipEsc\"><code>$ipEsc</code></a></td><td>" . (int)($r['risk_score'] ?? 0) . "/100</td><td>$rsEsc</td></tr>";
    }
    $body = '<div class="tp-container tp-main"><div class="tp-card">'
          . '<h1>CIDR Subnet Threat Lookup: <code>' . htmlspecialchars($cidr, ENT_QUOTES, 'UTF-8') . '</code></h1>'
          . '<p>Active blocked IPs in subnet: <strong>' . count($hits) . '</strong></p>'
          . ($rowsHtml !== '' ? "<table class=\"tp-table\"><thead><tr><th>IP</th><th>Risk</th><th>Last Rule</th></tr></thead><tbody>$rowsHtml</tbody></table>" : '<p>No active blocked IPs found in this CIDR range.</p>')
          . '</div></div>';
    echo PortalViews::shell("CIDR $cidr — $siteName", 'home', $body, $siteName);
    exit;
}

if ($path === '/live-proxies' || $path === '/proxies') {
    $proto = isset($_GET['proto']) && in_array(strtolower((string)$_GET['proto']), ['socks5', 'socks4', 'http', 'https'], true)
        ? strtolower((string)$_GET['proto']) : null;
    sendHtml(200, PortalViews::renderLiveProxiesPage($store, $pubUrl, $siteName, $proto));
}

http_response_code(404);
$nfBody = '<div class="tp-container tp-main"><div class="tp-empty"><div class="tp-empty-title">404 — Page Not Found</div>'
        . '<form method="get" action="/lookup" style="margin:14px auto;max-width:420px;display:flex;gap:8px">'
        . '<input type="text" name="ip" placeholder="Lookup any IPv4 or IPv6 address..." style="flex:1;padding:8px 12px;border-radius:6px;border:1px solid #cbd5e1">'
        . '<button type="submit" class="tp-btn tp-btn-primary">Lookup IP</button></form>'
        . '<a class="tp-btn" href="/">Return to Live Blocklist</a></div></div>';
echo PortalViews::shell("404 Not Found — $siteName", 'home', $nfBody, $siteName);
