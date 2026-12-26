#!/usr/bin/env php
<?php
declare(strict_types=1);
/**
 * PHPUnit-free smoke & regression test for website/lib/Store.php (#1444).
 * Runs standalone via `php t/php_store_smoke.php`.
 */
$webDir = getenv('TRAPGUARD_SMOKE_WEBSITE') ?: (__DIR__ . '/../website');
require_once $webDir . '/lib/Store.php';
require_once $webDir . '/lib/PortalViews.php';

use TrapGuard\Store;
use TrapGuard\PortalViews;

$tmp = sys_get_temp_dir() . '/tg-php-smoke-' . getmypid();
@mkdir($tmp, 0700, true);
$store = new Store($tmp);

$pass = 0; $fail = 0;
$assert = function (bool $cond, string $msg) use (&$pass, &$fail): void {
    if ($cond) { $pass++; echo "ok - $msg\n"; }
    else       { $fail++; fwrite(STDERR, "NOT OK - $msg\n"); }
};

$assert(Store::ruleMatchesEvent('/.env # ttl=3600 cve=CVE-2024-0001', '/.env', 'Mozilla/5.0'), 'ruleMatchesEvent strips v6 inline metadata');
$assert(Store::ruleMatchesEvent('ua:Nuclei # mitre=T1595', '/', 'Nuclei - Open-source project'), 'ruleMatchesEvent matches ua: rule with metadata');
$assert(Store::normalizeUrlPath('/a//b/../.env') === '/a/.env', 'normalizeUrlPath collapses traversal');

$reg  = $store->registerServerToken(['server_name' => 'php-smoke-node'], '198.51.100.10', true, true);
$tok  = (string)($reg['token'] ?? '');
$assert($tok !== '', 'registerServerToken minted server token');
$auth = $store->authenticateAgent($tok, '198.51.100.10', '', false);
$assert(!empty($auth['ok']), 'authenticateAgent verified token (' . ($auth['error'] ?? '') . ')');
$settings = $store->getSecuritySettings();

$cases = [
    ['error-ratio:100pct-over-25-paths', 'GET',  '/css.php',          404],
    ['error-ratio:95pct-30/60s',         'GET',  '/probe',            404],
    ['nginx-499-burst:10/60s',           'GET',  '/slow',             499],
    ['api-429-abuse:5/60s',              'GET',  '/api/v1/users',     429],
    ['crash-fuzz-burst:5-paths/60s',     'GET',  '/crash1',           500],
    ['wp-comment-flood:10/60s',          'POST', '/wp-comments-post.php', 200],
    ['ws-flood:10/60s',                  'GET',  '/ws',               101],
    ['upload-webshell-probe',            'GET',  '/uploads/shell.php',404],
    ['direct-ip-raw-scan',               'GET',  '/admin',            404],
    ['verb-fuzzer:4-methods/15s',        'POST', '/probe',            404],
    ['cloud-key-harvest',                'GET',  '/.aws/credentials', 404],
    ['git-repo-dump:2/60s',              'GET',  '/.git/HEAD',        404],
    ['rag-html-scrape:100/60s',          'GET',  '/docs/page-1',      200],
    ['sqli-timing-probe',                'GET',  '/id?q=SLEEP(5)',    200],
    ['auth-retry-lockout:15/60s',        'POST', '/api/v1/auth',      401],
    ['xmlrpc-pingback-ddos:10/60s',      'POST', '/xmlrpc.php',       200],
];
foreach ($cases as [$rule, $meth, $path, $st]) {
    $ex = sprintf('45.9.20.44 - - [12/Dec/2026:12:00:00 +0000] "%s %s HTTP/1.1" %d 100 "-" "Bot"', $meth, $path, $st);
    [$ok, $err] = $store->verifyEventEvidence([
        'ip' => '45.9.20.44', 'rule' => $rule, 'method' => $meth, 'path' => $path,
        'status' => $st, 'user_agent' => 'Bot', 'source' => 'logwatcher',
        'log_excerpt' => $ex, 'log_source_hash' => hash('sha256', 'access_log'),
    ], $auth, $settings);
    $assert($ok, "verifyEventEvidence accepts behavioral rule $rule ($err)");
}

// v7.1 Store helpers
$assert(Store::batchContainsCanary([['ip' => '203.0.113.99']], ['203.0.113.99']), 'batchContainsCanary detects canary IP');
$assert(Store::shouldEscalateCrossFleetHoneypot([['source' => 'honeypot', 'server' => 's1'], ['source' => 'honeypot', 'server' => 's2']]), 'shouldEscalateCrossFleetHoneypot requires >=2 servers');
$assert(strlen(Store::hmacPseudonymizeIp('45.9.20.44', 'secret-key')) === 64, 'hmacPseudonymizeIp returns 64-hex HMAC');
$sig = hash_hmac('sha256', 'payload-bytes', 'topsecret');
$assert(Store::verifySignedPayload('payload-bytes', $sig, 'topsecret'), 'verifySignedPayload validates HMAC-SHA256');
$assert(count(Store::parseBulkServerCsv("hostname,tags,group\nsrv1.example,env:prod;region:eu,strict\n")) === 1, 'parseBulkServerCsv parses CSV rows');
$inv = $store->fleetVersionInventory('7.1.0');
$assert(isset($inv['latest']) && $inv['latest'] === '7.1.0', 'fleetVersionInventory returns version matrix');

// PortalViews smoke tests (catches undefined Store method calls!)
$statusHtml = PortalViews::renderStatusPage($store, 'https://trapguardfirewall.com', 'TrapGuard Firewall');
$assert(str_contains($statusHtml, 'ACTIVE THREATS BY UTC HOUR'), 'PortalViews::renderStatusPage renders without fatal error');
$assert(str_contains($statusHtml, 'Global Attack-Origin Choropleth Map'), 'PortalViews::renderStatusPage includes inline SVG world map');
$widgetHtml = PortalViews::renderWidgetPage($store, 'https://trapguardfirewall.com', 'TrapGuard Firewall');
$assert(str_contains($widgetHtml, 'active attackers blocked'), 'PortalViews::renderWidgetPage renders without fatal error');
$arHtml = PortalViews::renderLocalizedLandingPage($store, 'https://trapguardfirewall.com', 'TrapGuard Firewall', 'ar');
$assert(str_contains($arHtml, 'dir="rtl"'), 'PortalViews::renderLocalizedLandingPage renders Arabic RTL');
$cves = PortalViews::topProbedCves($store);
$assert(is_array($cves) && count($cves) >= 1, 'PortalViews::topProbedCves returns non-empty array');

// Legacy 320-char truncated log_excerpt backward compatibility
$legacyTrunc = substr('45.9.20.77 - - [14/Dec/2026:12:00:00 +0000] "GET /wp-login.php?' . str_repeat('a=1&', 80) . ' HTTP/1.1" 404 12 "-" "Bot"', 0, 320);
$parsedLegacy = Store::parseAccessLogExcerpt($legacyTrunc);
$assert(is_array($parsedLegacy) && ($parsedLegacy['ip'] ?? '') === '45.9.20.77', 'parseAccessLogExcerpt accepts legacy 320-char truncated excerpt');

// Synced official whitelist does not add abuse strikes
file_put_contents($tmp . '/synced_whitelists.json', json_encode(['cidrs' => ['107.178.193.64/27'], 'updated_at' => gmdate('c')]));
$exSync = '107.178.193.70 - - [14/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 12 "-" "Bot"';
$ingRes = $store->ingestEvents([[
    'ip' => '107.178.193.70', 'rule' => '/.env', 'path' => '/.env', 'method' => 'GET', 'status' => 404,
    'source' => 'logwatcher', 'log_source_hash' => hash('sha256', 'smoke'), 'log_excerpt' => $exSync,
]], 'smoke-node', '45.9.20.200', $auth);
$assert(($ingRes['reject_reasons']['protected_range_skipped'] ?? 0) === 1, 'synced_official_whitelist skips without penalty');
$authPost = $store->authenticateAgent($tok, '198.51.100.10', '', false);
$assert((int)($authPost['fraud_strikes'] ?? 0) === 0, 'synced_official_whitelist adds zero fraud strikes');

// 6. Standard search-engine & AI discovery path immunity + auto-purge (0 abuse penalty)
$assert(Store::isBenignDiscoveryPath('/robots.txt') === true, 'isBenignDiscoveryPath matches /robots.txt');
$assert(Store::isBenignDiscoveryPath('/sitemap_index.xml') === true, 'isBenignDiscoveryPath matches /sitemap_index.xml');
$assert(Store::isBenignDiscoveryPath('/post-sitemap.xml') === true, 'isBenignDiscoveryPath matches /post-sitemap.xml');
$assert(Store::isBenignDiscoveryPath('/llms.txt') === true, 'isBenignDiscoveryPath matches /llms.txt');
$assert(Store::isBenignDiscoveryPath('/ads.txt') === true, 'isBenignDiscoveryPath matches /ads.txt');
$assert(Store::isBenignDiscoveryPath('/.well-known/ai-plugin.json') === true, 'isBenignDiscoveryPath matches /.well-known/ai-plugin.json');
$assert(Store::isBenignDiscoveryPath('/.env') === false, 'isBenignDiscoveryPath does not match /.env');

$ingRob = $store->ingestEvents([[
    'ip' => '136.22.10.21',
    'rule' => 'fake-crawler-spoof:Googlebot',
    'path' => '/robots.txt',
    'method' => 'GET',
    'status' => 200,
    'user_agent' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    'source' => 'logwatcher',
    'log_excerpt' => '136.22.10.21 - - [14/Dec/2026:10:00:00 +0000] "GET /robots.txt HTTP/1.1" 200 24 "-" "Googlebot/2.1"',
    'log_hash' => hash('sha256', 'r'),
]], 'smoke-node', '45.9.20.200', $auth);
$assert(($ingRob['rejected'] ?? 0) === 1 && ($ingRob['reject_reasons']['benign_discovery_path_skipped'] ?? 0) === 1,
    'Master skips /robots.txt remote submission as benign_discovery_path_skipped');
$authAfterRob = $store->authenticateAgent($tok, '198.51.100.10', '', false);
$assert((int)($authAfterRob['abuse_points'] ?? 0) === 0, 'Skipping /robots.txt adds 0 abuse points');

// Test purgeBenignDiscoveryPaths on seeded blacklist entries (both list format & legacy map format)
$blPath = $tmp . '/master_blacklist.json';
$blSeed = [
    '136.22.10.22' => ['ip' => '136.22.10.22', 'status' => 'blocked', 'paths' => ['/robots.txt'], 'last_path' => '/robots.txt'],
    '136.22.10.23' => ['ip' => '136.22.10.23', 'status' => 'blocked', 'paths' => ['/llms.txt', '/sitemap.xml'], 'last_path' => '/sitemap.xml'],
    '45.9.20.99'   => ['ip' => '45.9.20.99',   'status' => 'blocked', 'paths' => ['/.env'], 'last_path' => '/.env'],
];
file_put_contents($blPath, json_encode($blSeed));
$purgedBenign = $store->purgeBenignDiscoveryPaths();
$assert($purgedBenign === 2, 'purgeBenignDiscoveryPaths unlists robots.txt & llms/sitemap IPs while preserving /.env attacker');
$blAfter = json_decode((string)file_get_contents($blPath), true);
$assert(($blAfter['136.22.10.22']['status'] ?? '') === 'unbanned'
    && ($blAfter['136.22.10.23']['status'] ?? '') === 'unbanned'
    && ($blAfter['45.9.20.99']['status'] ?? '') === 'blocked',
    'purgeBenignDiscoveryPaths sets benign-only IPs to unbanned and keeps /.env IP blocked');

// Verify expanded Google LLC (AS36040, user-triggered-agents, AS15169) & AI/Search crawler IP protection
foreach (['136.22.10.21', '136.121.16.10', '142.250.32.10', '130.131.229.130', '3.41.188.33'] as $gip) {
    [$isP, $whyP] = $store->isProtectedIp($gip);
    $assert($isP === true, "Store::isProtectedIp protects expanded Google/Search/AI IP $gip ($whyP)");
}
[$isGcp, $whyGcp] = $store->isProtectedIp('35.200.10.10');
$assert($isGcp === false, 'Store::isProtectedIp does NOT broadly whitelist GCP customer VM 35.200.10.10');

// Verify expanded browser & Googlebot discovery paths
foreach ([
    '/favicon-32x32.png', '/.well-known/traffic-advice', '/sitemaps/post-sitemap.xml',
    '/google1234567890abcdef.html', '/BingSiteAuth.xml', '/manifest.webmanifest',
    '/android-chrome-192x192.png', '/opensearch.xml', '/comments/feed',
] as $bp) {
    $assert(Store::isBenignDiscoveryPath($bp) === true, "Store::isBenignDiscoveryPath protects $bp");
}
foreach (['/wso.php', '/backup.sql.txt', '/admin-login.php', '/aws-credentials.json'] as $np) {
    $assert(Store::isBenignDiscoveryPath($np) === false, "Store::isBenignDiscoveryPath does not exempt $np");
}

// v7.2 Store & PortalViews features (CrowdSec LAPI, Rule Effectiveness, Botnet Clustering, Appeals Log, Benchmarks)
$decs = $store->crowdsecLapiDecisions(50);
$assert(is_array($decs) && count($decs) >= 1 && ($decs[0]['type'] ?? '') === 'ban' && ($decs[0]['scope'] ?? '') === 'Ip',
    'v7.2 crowdsecLapiDecisions emits CrowdSec bouncer format');

$eff = $store->computeRuleEffectiveness(20);
$assert(is_array($eff) && count($eff) >= 1 && isset($eff[0]['effectiveness']),
    'v7.2 computeRuleEffectiveness calculates rule effectiveness');

$clusters = $store->clusterBotnetCampaigns(1);
$assert(is_array($clusters), 'v7.2 clusterBotnetCampaigns returns campaign clusters array');

$appLog = $store->publicAppealTransparencyLog(20);
$assert(is_array($appLog), 'v7.2 publicAppealTransparencyLog returns PII-redacted decisions');

$benchHtml = \TrapGuard\PortalViews::renderBenchmarksPage($store, 'https://trapguardfirewall.com', 'TrapGuard Firewall');
$assert(strpos($benchHtml, 'TrapGuard vs Fail2ban vs CrowdSec') !== false && strpos($benchHtml, 'Calculate Savings') !== false,
    'v7.2 renderBenchmarksPage renders comparison table and ROI calculator');

$countriesHtml = \TrapGuard\PortalViews::renderCountriesPage($store, 'https://trapguardfirewall.com', 'TrapGuard Firewall');
$assert(strpos($countriesHtml, '<svg') !== false, 'v7.2 renderCountriesPage embeds inline SVG world map');

foreach (['multistage-chain-24:12/120s', 'zero-asset-scraper:25/60s'] as $v72Rule) {
    [$okV72, $errV72] = $store->verifyEventEvidence([
        'ip' => '45.10.22.5', 'rule' => $v72Rule, 'method' => 'GET', 'path' => '/docs/page-25', 'status' => 200,
        'source' => 'logwatcher',
        'log_excerpt' => '45.10.22.5 - - [15/Dec/2026:12:00:00 +0000] "GET /docs/page-25 HTTP/1.1" 200 100 "-" "Mozilla/5.0"',
        'log_source_hash' => hash('sha256', 'v72'),
    ], $auth, $settings);
    $assert($okV72 === true, "v7.2 Master verifies behavioral rule '$v72Rule' (err=" . ($errV72 ?? '') . ')');
}

// v7.3.0 Store & PortalViews smoke assertions
$nowTs = time();
$dw = Store::computeAttackerDwellScore(['first_ts' => $nowTs - 86400 * 60, 'last_ts' => $nowTs, 'hits' => 80], $nowTs);
$assert(($dw['dwell_days'] ?? 0) >= 59 && ($dw['persistence_score'] ?? 0) >= 60, 'v7.3 computeAttackerDwellScore scores repeat attacker');

$tagged = Store::filterServersByTag([['name' => 's1', 'tags' => ['env:prod', 'panel:cpanel']], ['name' => 's2', 'tags' => ['env:staging']]], 'env:prod');
$assert(count($tagged) === 1 && $tagged[0]['name'] === 's1', 'v7.3 filterServersByTag filters fleet nodes');

$hpAud = Store::auditHoneypotMarkerUniqueness(['s1' => ['honeypot_marker' => 'm1'], 's2' => ['honeypot_marker' => 'm1'], 's3' => ['honeypot_marker' => 'm2']]);
$assert(($hpAud['ok'] ?? true) === false && count($hpAud['duplicates'] ?? []) === 1, 'v7.3 auditHoneypotMarkerUniqueness catches duplicate markers');

$eolOld = Store::checkOsEolAdvisory('CentOS 7.9');
$eolOk  = Store::checkOsEolAdvisory('AlmaLinux 9.4');
$assert(($eolOld['eol'] ?? false) === true && ($eolOk['eol'] ?? true) === false, 'v7.3 checkOsEolAdvisory detects EOL OS');

$rbYes = Store::shouldAutoRollbackRules(10, 65);
$rbNo  = Store::shouldAutoRollbackRules(10, 20);
$assert($rbYes === true && $rbNo === false, 'v7.3 shouldAutoRollbackRules triggers on >500% spike');

$mh = $store->masterSelfDiagnostics();
$assert(($mh['ok'] ?? false) === true && isset($mh['read_latency_ms']), 'v7.3 masterSelfDiagnostics returns healthy');

$admTok = 'super-secret-admin-token';
$cookie = Store::signAdminSessionCookie($admTok, '203.0.113.50', $nowTs);
$assert(Store::verifyAdminSessionCookie($cookie, $admTok, '203.0.113.50', 1800, $nowTs) === true, 'v7.3 IP-bound rolling admin cookie verifies for same IP');
$assert(Store::verifyAdminSessionCookie($cookie, $admTok, '198.51.100.9', 1800, $nowTs) === false, 'v7.3 IP-bound rolling admin cookie rejects stolen IP');
$assert(Store::verifyAdminSessionCookie($cookie, $admTok, '203.0.113.50', 1800, $nowTs + 2000) === false, 'v7.3 rolling admin cookie expires after 30m idle');

file_put_contents($tmp . '/scoped_api_tokens.json', json_encode([
    'soc1' => ['status' => 'active', 'label' => 'SOC RO', 'token_sha256' => hash('sha256', 'tok-ro'), 'scopes' => ['readonly'], 'expires_ts' => $nowTs + 300],
]));
$scOk = $store->verifyScopedApiToken('tok-ro', 'readonly');
$scNo = $store->verifyScopedApiToken('tok-ro', 'admin:write');
$assert(is_array($scOk) && $scOk['id'] === 'soc1' && $scNo === null, 'v7.3 verifyScopedApiToken enforces RBAC scope & expiry');

foreach (['ssr-middleware-bypass', 'ai-agent-retry-loop:6/45s'] as $v73Rule) {
    [$okV73, $errV73] = $store->verifyEventEvidence([
        'ip' => '45.60.1.5', 'rule' => $v73Rule, 'method' => 'GET', 'path' => '/_next/image', 'status' => 404,
        'source' => 'logwatcher',
        'log_excerpt' => '45.60.1.5 - - [16/Dec/2026:12:00:00 +0000] "GET /_next/image HTTP/1.1" 404 10 "-" "LangChain/0.3"',
        'log_source_hash' => hash('sha256', 'v73'),
    ], $auth, $settings);
    $assert($okV73 === true, "v7.3 Master verifies behavioral rule '$v73Rule' (err=" . ($errV73 ?? '') . ')');
}

$whHtml = \TrapGuard\PortalViews::renderWebhooksDirectoryPage('https://trapguardfirewall.com', 'TrapGuard Firewall');
$assert(strpos($whHtml, 'Webhook Integration Directory') !== false, 'v7.3 renderWebhooksDirectoryPage renders cleanly');
$rmHtml = \TrapGuard\PortalViews::renderRoadmapPage('https://trapguardfirewall.com', 'TrapGuard Firewall');
$assert(strpos($rmHtml, 'Public Roadmap') !== false, 'v7.3 renderRoadmapPage renders cleanly');

// v7.4.0 Store & PortalViews assertions
$assert(Store::computeExternalIntelBoost(40, ['spamhaus_drop' => true, 'abuseipdb_confidence' => 85]) === 85, 'v7.4 computeExternalIntelBoost boosts Spamhaus+AbuseIPDB');
$assert(strpos(Store::sqliteWalSchema(), 'PRAGMA journal_mode=WAL') !== false, 'v7.4 sqliteWalSchema enables WAL mode');
$effAl = Store::resolveEffectiveAllowlist(['1.1.1.1'], ['2.2.2.2'], ['3.3.3.3']);
$assert(count($effAl) === 3, 'v7.4 resolveEffectiveAllowlist merges global+corp+tenant');
$assert(Store::isInAllowlistRemovalShadow($nowTs - 60, $nowTs, 86400) === true, 'v7.4 isInAllowlistRemovalShadow holds 24h shadow');
$corr = Store::applyAppealRuleWeightCorrection(1.0, 3, 20);
$assert($corr < 1.0, 'v7.4 applyAppealRuleWeightCorrection downgrades noisy rule weight');
$tw = Store::resolveTenantWorkspace(['msp-acme' => ['brand_name' => 'AcmeShield']], 'msp-acme');
$assert($tw['brand_name'] === 'AcmeShield', 'v7.4 resolveTenantWorkspace resolves MSP branding');
$drift = Store::detectFleetConfigDrift(['ban_mode' => 'perm'], [['server' => 's1', 'config' => ['ban_mode' => 'temp']]]);
$assert(count($drift) === 1 && $drift[0]['server'] === 's1', 'v7.4 detectFleetConfigDrift detects mismatch');
$canOk = Store::promoteCanaryRuleRing(['nodes' => 3, 'hits' => 100, 'false_positives' => 0], 0.01);
$canNo = Store::promoteCanaryRuleRing(['nodes' => 3, 'hits' => 100, 'false_positives' => 10], 0.01);
$assert(($canOk['promote'] ?? false) === true && ($canNo['promote'] ?? true) === false, 'v7.4 promoteCanaryRuleRing promotes clean & rejects noisy canary');
$assert(Store::isGroupInMaintenance(['prod' => ['start_ts' => $nowTs - 60, 'end_ts' => $nowTs + 300]], 'prod', $nowTs) === true, 'v7.4 isGroupInMaintenance active');
$comp = $store->exportComplianceEvidence('SOC2');
$assert(($comp['framework'] ?? '') === 'SOC2' && !empty($comp['controls']), 'v7.4 exportComplianceEvidence emits SOC2 bundle');
$fq = Store::parseForensicQuery('country:DE asn:AS24940 NOT status:unbanned');
$assert(($fq['include']['country'] ?? '') === 'DE' && ($fq['include']['asn'] ?? '') === 'AS24940' && ($fq['exclude']['status'] ?? '') === 'unbanned', 'v7.4 parseForensicQuery parses Lucene DSL');
$newIp = Store::detectNewAdminLoginIp(['198.51.100.1'], '203.0.113.9');
$assert(($newIp['is_new'] ?? false) === true, 'v7.4 detectNewAdminLoginIp alerts on unseen admin IP');
$ptHtml = \TrapGuard\PortalViews::renderPartnersPage($store, 'https://trapguardfirewall.com', 'TrapGuard Firewall');
$assert(strpos($ptHtml, 'Trusted Hosting Partners') !== false, 'v7.4 renderPartnersPage renders cleanly');

// v7.5 tests: SRI, CSV export, cache hit stats, monthly AI report, slash commands, CISA KEV fast-track, community AI sig
$assert(strpos(Store::sriIntegrityHash('trapguard'), 'sha384-') === 0, 'v7.5 sriIntegrityHash computes sha384 SRI');
$csvOut = $store->exportHistoricalCsv(gmdate('Y-m-d'));
$assert(strpos($csvOut, 'iso_time,ip,country_code') === 0, 'v7.5 exportHistoricalCsv emits CSV header');
$usage = $store->feedCacheHitStats();
$assert(isset($usage['estimated_304_ratio']), 'v7.5 feedCacheHitStats returns 304 cache metric');
$mrep = $store->computeMonthlyAiReport();
$assert(isset($mrep['active_blacklisted']) && isset($mrep['month_utc']), 'v7.5 computeMonthlyAiReport summarizes fleet stats');
$slash = $store->slackDiscordSlashCommand('/tg status');
$assert(strpos((string)($slash['text'] ?? ''), 'TrapGuard Status:') === 0, 'v7.5 slackDiscordSlashCommand handles /tg status');
$kev = Store::checkCisaKevFastTrack(['cve' => 'CVE-2026-9999', 'cisa_kev' => true, 'cvss' => 9.8]);
$assert(!empty($kev['fast_track']) && ($kev['sla_minutes'] ?? 0) === 15, 'v7.5 checkCisaKevFastTrack flags critical CISA KEV');
$cai = Store::validateCommunityAiSignature('MyNewBot/1.0');
$assert(!empty($cai['accepted']), 'v7.5 validateCommunityAiSignature accepts clean bot UA');
$caiBad = Store::validateCommunityAiSignature('Googlebot');
$assert(empty($caiBad['accepted']), 'v7.5 validateCommunityAiSignature rejects core search engine UA');

// v7.6 fleet templates, canary eval, fleet geo map, mTLS metadata, digest plan, CSP nonce
$tpl = \TrapGuard\Store::buildPushConfigTemplate('edge-eu', ['ban_mode' => 'perm']);
$assert($tpl['group'] === 'edge-eu' && ($tpl['settings']['ban_mode'] ?? '') === 'perm', 'v7.6 buildPushConfigTemplate builds group policy');
$cEval = \TrapGuard\Store::canaryShadowRuleEval('/wp-config.php.bak', [['path' => '/wp-config.php.bak'], ['path' => '/index.html']]);
$assert(($cEval['total_hits'] ?? 0) === 1 && !empty($cEval['safe_to_promote']), 'v7.6 canaryShadowRuleEval approves low-FP canary rule');
$fmap = $store->buildFleetGeoMap();
$assert(isset($fmap['datacenters']) && isset($fmap['servers']), 'v7.6 buildFleetGeoMap aggregates per-datacenter metrics');
$mtls = \TrapGuard\Store::generateMtlsClientBundleMeta('edge-1');
$assert(($mtls['common_name'] ?? '') === 'edge-1' && ($mtls['key_algo'] ?? '') === 'ECDSA-P256', 'v7.6 generateMtlsClientBundleMeta generates node cert metadata');
$dig = \TrapGuard\Store::scheduledDigestPlan('ops-team', 'weekly');
$assert(($dig['cadence'] ?? '') === 'weekly' && ($dig['cron'] ?? '') === '0 7 * * 1', 'v7.6 scheduledDigestPlan computes weekly cron');
\TrapGuard\PortalViews::setCspNonce('testnonce1234567890abcdef');
$hpHtml = \TrapGuard\PortalViews::renderHome($store, [], 'TrapGuard');
$assert(strpos($hpHtml, 'nonce="testnonce1234567890abcdef"') !== false, 'v7.6 PortalViews injects cryptographic CSP nonce onto inline scripts');

// Live Proxies list, filtering, raw feed formatting & PortalViews page
$lpData = [
    'meta' => [
        'last_run_at'      => gmdate('Y-m-d\TH:i:s\Z'),
        'total_live'       => 3,
        'by_protocol'      => ['socks5' => 1, 'http' => 1, 'https' => 1],
        'ips_probed'       => 50,
        'total_probed_ips' => 50,
    ],
    'proxies' => [
        ['ip' => '45.9.20.11', 'port' => 1080, 'protocol' => 'socks5', 'uri' => 'socks5://45.9.20.11:1080', 'endpoint' => '45.9.20.11:1080', 'udp' => true, 'latency_ms' => 120, 'country' => 'NL', 'isp' => 'Hostinger', 'attack_count' => 14, 'last_verified_at' => gmdate('Y-m-d\TH:i:s\Z')],
        ['ip' => '45.9.20.12', 'port' => 8080, 'protocol' => 'http', 'uri' => 'http://45.9.20.12:8080', 'endpoint' => '45.9.20.12:8080', 'udp' => false, 'latency_ms' => 240, 'country' => 'DE', 'isp' => 'Hetzner', 'attack_count' => 7, 'last_verified_at' => gmdate('Y-m-d\TH:i:s\Z')],
        ['ip' => '45.9.20.13', 'port' => 3128, 'protocol' => 'https', 'uri' => 'https://45.9.20.13:3128', 'endpoint' => '45.9.20.13:3128', 'udp' => false, 'latency_ms' => 190, 'country' => 'US', 'isp' => 'DigitalOcean', 'attack_count' => 22, 'last_verified_at' => gmdate('Y-m-d\TH:i:s\Z')],
    ],
    'auth_proxies' => [
        ['ip' => '46.29.236.87', 'port' => 1080, 'protocol' => 'socks5-auth', 'endpoint' => '46.29.236.87:1080', 'banner' => 'SOCKS5 auth required', 'attack_count' => 5, 'last_seen_at' => gmdate('Y-m-d\TH:i:s\Z')],
        ['ip' => '46.29.236.87', 'port' => 3128, 'protocol' => 'http-auth', 'endpoint' => '46.29.236.87:3128', 'banner' => 'HTTP 407 tinyproxy', 'attack_count' => 5, 'last_seen_at' => gmdate('Y-m-d\TH:i:s\Z')],
    ],
];
file_put_contents($tmp . '/live_proxies.json', json_encode($lpData));
$lpAll = $store->getLiveProxies();
$assert(count($lpAll['proxies'] ?? []) === 3 && ($lpAll['meta']['total_live'] ?? 0) === 3, 'Live Proxies getLiveProxies returns all 3 entries');
$lpS5 = $store->getLiveProxies('socks5');
$assert(count($lpS5['proxies'] ?? []) === 1 && ($lpS5['proxies'][0]['port'] ?? 0) === 1080, 'Live Proxies protocol filter returns only SOCKS5');
$rawAll = $store->formatLiveProxiesRaw(null, 'ip_port');
$assert(trim($rawAll) === "45.9.20.11:1080\n45.9.20.12:8080\n45.9.20.13:3128", 'Live Proxies raw host:port feed emits exact clean IP:PORT lines');
$rawAuth = $store->formatLiveProxiesRaw('all', 'auth');
$assert(trim($rawAuth) === "46.29.236.87:1080\n46.29.236.87:3128", 'Live Proxies raw auth feed emits auth-protected IP:PORT lines');
$rawCombined = $store->formatLiveProxiesRaw('all', 'all');
$assert(substr_count(trim($rawCombined), "\n") === 4 && strpos($rawCombined, '46.29.236.87:3128') !== false, 'Live Proxies combined all raw feed merges open + auth IP:PORT lines');
$rawUri = $store->formatLiveProxiesRaw(null, 'uri');
$assert(strpos($rawUri, 'socks5://45.9.20.11:1080') !== false && strpos($rawUri, 'https://45.9.20.13:3128') !== false, 'Live Proxies raw URI feed emits protocol://IP:PORT lines');
$rawHttps = $store->formatLiveProxiesRaw('https', 'ip_port');
$assert(trim($rawHttps) === '45.9.20.13:3128', 'Live Proxies raw HTTPS feed filters accurately');
$lpHtml = \TrapGuard\PortalViews::renderLiveProxiesPage($store, 'https://trapguardfirewall.com', 'TrapGuard');
$assert(strpos($lpHtml, 'Live Proxies') !== false && strpos($lpHtml, '45.9.20.11:1080') !== false && strpos($lpHtml, '/feeds/live-proxies-all.txt') !== false && strpos($lpHtml, '46.29.236.87:3128') !== false && strpos($lpHtml, 'Verify Proxy Type') !== false, 'PortalViews renderLiveProxiesPage renders live table, auth table, Verify Proxy Type widget and raw feed URLs');
$vpPriv = $store->verifyProxyEndpoint('127.0.0.1', 1080);
$assert(empty($vpPriv['ok']), 'Live Proxies verifyProxyEndpoint refuses loopback/private IPs (SSRF guard)');
$vpProt = $store->verifyProxyEndpoint('8.8.8.8', 1080);
$assert(empty($vpProt['ok']), 'Live Proxies verifyProxyEndpoint refuses protected infrastructure IPs');
$rawS5All = $store->formatLiveProxiesRaw('socks5', 'all');
$assert(strpos($rawS5All, '45.9.20.11:1080') !== false && strpos($rawS5All, '46.29.236.87:1080') !== false && strpos($rawS5All, '46.29.236.87:3128') === false, 'Live Proxies formatLiveProxiesRaw filters combined open+auth by protocol');
$botBase = \TrapGuard\Store::builtinBotWhitelistCidrs();
$assert(count($botBase) >= 50 && in_array('66.249.64.0/19', $botBase, true) && in_array('173.245.48.0/20', $botBase, true), 'Store::builtinBotWhitelistCidrs always returns Googlebot & Cloudflare CIDRs');
$assert(!in_array('127.0.0.0/8', $botBase, true) && !in_array('10.0.0.0/8', $botBase, true), 'Store::builtinBotWhitelistCidrs excludes RFC1918/loopback private ranges');

// Core Web Vitals RUM telemetry (#628) & Opt-In Anonymous Global Telemetry (#947)
$rumBad = $store->recordRumMetric(['path' => '/']);
$assert(empty($rumBad['ok']), 'Store::recordRumMetric rejects empty payload');
$rumOk1 = $store->recordRumMetric(['path' => '/', 'lcp_ms' => 280, 'cls' => 0.0, 'inp_ms' => 14, 'ttfb_ms' => 42]);
$rumOk2 = $store->recordRumMetric(['path' => '/status', 'lcp_ms' => 390, 'cls' => 0.0, 'inp_ms' => 22, 'ttfb_ms' => 55]);
$rumSum = $store->getRumSummary();
$assert(!empty($rumOk1['ok']) && !empty($rumOk2['ok']) && ($rumSum['sample_count'] ?? 0) === 2 && !empty($rumSum['passing']['lcp']) && !empty($rumSum['passing']['cls']) && !empty($rumSum['passing']['inp']), 'Store::getRumSummary computes P75 Web Vitals & target compliance');
$gTel = $store->getGlobalAnonymousTelemetry();
$assert(($gTel['privacy_mode'] ?? '') === 'anonymous_aggregate_only' && isset($gTel['regions']), 'Store::getGlobalAnonymousTelemetry returns privacy-safe aggregate');
$stHtml = \TrapGuard\PortalViews::renderStatusPage($store, 'https://trapguardfirewall.com', 'TrapGuard');
$assert(strpos($stHtml, 'Anonymous Global Fleet Telemetry') !== false && strpos($stHtml, 'Core Web Vitals (RUM P75)') !== false && strpos($stHtml, '/api/rum') !== false, 'PortalViews::renderStatusPage renders RUM P75 & Anonymous Global Telemetry cards');

// v8.0.0 Predictive Threat Forecast (#2201), Fleet Self-Compromise Canary (#2202) & Explainable CTI (#2203)
$fc = $store->getThreatForecast(100, 40);
$assert(isset($fc['items']) && is_array($fc['items']) && isset($fc['generated_at']), 'Store::getThreatForecast returns ranked predictive threat items');
$sc = $store->checkSelfCompromise();
$assert(!empty($sc['ok']) && isset($sc['compromised_cnt']) && is_array($sc['alerts']), 'Store::checkSelfCompromise checks fleet nodes for outbound compromise');
$expProt = $store->explainIpDecision('8.8.8.8');
$assert(!empty($expProt['ok']) && ($expProt['verdict'] ?? '') === 'allow_protected' && ($expProt['risk_score'] ?? -1) === 0, 'Store::explainIpDecision explains protected infrastructure immunity');
$expClean = $store->explainIpDecision('198.51.100.77');
$assert(!empty($expClean['ok']) && ($expClean['verdict'] ?? '') === 'clean' && is_array($expClean['signals']), 'Store::explainIpDecision explains clean IP with transparent signals');
$expBad = $store->explainIpDecision('not-an-ip');
$assert(empty($expBad['ok']), 'Store::explainIpDecision rejects invalid IP input');

// v8.1.0 Domain 6: Delta, Tiered, Vendor, STIX 2.1, OCSF 1.3, ASN Scorecard, Trending CVEs, IP History & Anti-Poisoning
$delta = $store->getDeltaFeed(0, 100);
$assert(!empty($delta['ok']) && isset($delta['added'], $delta['removed'], $delta['cursor']), 'Store::getDeltaFeed returns incremental +IP/-IP delta payload');
$tiered = $store->getTieredFeed('critical', 100);
$assert(($tiered['tier'] ?? '') === 'critical' && is_array($tiered['items']), 'Store::getTieredFeed returns score-tiered critical feed');
$nftFeed = $store->exportVendorFeed('nftables', 50);
$assert(strpos($nftFeed, 'table inet trapguard_feed') !== false, 'Store::exportVendorFeed generates nftables set syntax');
$ngxFeed = $store->exportVendorFeed('nginx', 50);
$assert(strpos($ngxFeed, 'Nginx/OpenResty deny list') !== false, 'Store::exportVendorFeed generates nginx deny syntax');
$mkFeed = $store->exportVendorFeed('mikrotik', 50);
$assert(strpos($mkFeed, '/ip firewall address-list') !== false, 'Store::exportVendorFeed generates MikroTik RouterOS syntax');
$stix = $store->exportStixBundle(50);
$assert(($stix['type'] ?? '') === 'bundle' && is_array($stix['objects']), 'Store::exportStixBundle exports valid STIX 2.1 bundle');
$ocsf = $store->exportOcsfEvents(50);
$assert(!empty($ocsf['ok']) && ($ocsf['schema'] ?? '') === 'ocsf-1.3.0' && is_array($ocsf['events']), 'Store::exportOcsfEvents exports OCSF v1.3.0 events');
$asnCard = $store->getAsnScorecard(20);
$assert(!empty($asnCard['ok']) && is_array($asnCard['asns']), 'Store::getAsnScorecard returns hostile ASN rollup');
$trend = $store->getTrendingCves(20);
$assert(!empty($trend['ok']) && is_array($trend['trending']), 'Store::getTrendingCves returns trending rule/CVE leaderboard');
$hist = $store->getIpHistory('198.51.100.77');
$assert(!empty($hist['ok']) && isset($hist['timeline']) && is_array($hist['timeline']), 'Store::getIpHistory returns IP reputation timeline');
$qOk = Store::evaluateAntiPoisoningQuorum([['org' => 'orgA', 'trust' => 0.9], ['org' => 'orgB', 'trust' => 0.8]]);
$assert(!empty($qOk['accepted']) && $qOk['distinct_orgs'] === 2, 'Store::evaluateAntiPoisoningQuorum accepts multi-org trusted quorum');
$qFail = Store::evaluateAntiPoisoningQuorum([['org' => 'orgA', 'trust' => 0.9], ['org' => 'orgA', 'trust' => 0.9]]);
$assert(empty($qFail['accepted']) && $qFail['distinct_orgs'] === 1, 'Store::evaluateAntiPoisoningQuorum blocks single-org Sybil poisoning');
$cbTrip = Store::checkUndoStormCircuitBreaker(8, 12, 0.25, 5);
$assert(!empty($cbTrip['tripped']) && ($cbTrip['action'] ?? '') === 'downgrade_rule_to_monitor', 'Store::checkUndoStormCircuitBreaker trips on high undo ratio');
$cvesHtml = PortalViews::renderCvesPage($store, 'https://trapguardfirewall.com', 'TrapGuard');
$assert(strpos($cvesHtml, 'CVE &amp; CISA KEV Coverage Matrix') !== false, 'PortalViews::renderCvesPage renders CVE coverage matrix');
$statusHtml2 = PortalViews::renderStatusPage($store, 'https://trapguardfirewall.com', 'TrapGuard');
$assert(strpos($statusHtml2, 'Predictive Threat Forecast') !== false && strpos($statusHtml2, '/cves') !== false, 'PortalViews::renderStatusPage renders Predictive Threat Forecast & CVE Matrix cards');

// v8.2.0 Wave 3 Store tests (#2006, #2011-#2014, #2023)
$heat = $store->getCountryThreatHeatmap(20);
$assert(!empty($heat['ok']) && is_array($heat['countries']), 'Store::getCountryThreatHeatmap returns country threat intensity rollup');
$fh = $store->getFleetHealthSummary();
$assert(!empty($fh['ok']) && isset($fh['total_nodes']) && isset($fh['online_nodes']), 'Store::getFleetHealthSummary returns fleet heartbeat freshness summary');
$cfJson = json_decode($store->exportFeedFormat('cloudflare', 50), true);
$assert(is_array($cfJson) && ($cfJson['format'] ?? '') === 'cloudflare_ip_list', 'Store::exportFeedFormat generates Cloudflare JSON IP list');
$csJson = json_decode($store->exportFeedFormat('crowdsec', 50), true);
$assert(is_array($csJson) && isset($csJson['new']), 'Store::exportFeedFormat generates CrowdSec-compatible decision stream');
$hapAcl = $store->exportFeedFormat('haproxy', 50);
$assert(strpos($hapAcl, 'HAProxy ACL Blocklist') !== false, 'Store::exportFeedFormat generates HAProxy ACL blocklist');
$rpzZone = $store->exportFeedFormat('rpz', 50);
$assert(strpos($rpzZone, 'TrapGuard BIND RPZ') !== false, 'Store::exportFeedFormat generates BIND RPZ trigger zone');

// v8.3.0 Zero-FP Fleet Quorum & Leaderboard (#84, #85)
$fp1 = $store->recordFalsePositiveReport(['rule' => 'noisy-demo-rule', 'node' => 'srv-a', 'path' => '/shop/widget']);
$fp2 = $store->recordFalsePositiveReport(['rule' => 'noisy-demo-rule', 'node' => 'srv-b', 'path' => '/shop/widget']);
$fp3 = $store->recordFalsePositiveReport(['rule' => 'noisy-demo-rule', 'node' => 'srv-c', 'path' => '/shop/widget']);
$assert(!empty($fp1['ok']) && $fp1['auto_demote_recommended'] === false, 'Store::recordFalsePositiveReport waits for 3-node quorum');
$assert(!empty($fp3['ok']) && $fp3['quorum_nodes_24h'] === 3 && $fp3['auto_demote_recommended'] === true, 'Store::recordFalsePositiveReport triggers auto-demote at 3-node quorum');
$fplb = $store->getFalsePositiveLeaderboard(10);
$assert(!empty($fplb['ok']) && count($fplb['rules']) >= 1 && $fplb['rules'][0]['rule'] === 'noisy-demo-rule', 'Store::getFalsePositiveLeaderboard ranks top noisy rules');

// Cleanup
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname()); }
@rmdir($tmp);

echo "PHP smoke results: $pass passed, $fail failed\n";
exit($fail > 0 ? 1 : 0);
