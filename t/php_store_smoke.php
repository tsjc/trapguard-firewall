#!/usr/bin/env php
<?php
declare(strict_types=1);
/**
 * PHPUnit-free smoke & regression test for website/lib/Store.php (#1444).
 * Runs standalone via `php t/php_store_smoke.php`.
 */
require_once __DIR__ . '/../website/lib/Store.php';

use TrapGuard\Store;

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
    ['error-ratio:95pct-30/60s', 'GET',  '/probe',           404],
    ['verb-fuzzer:4-methods/15s','POST', '/probe',           404],
    ['cloud-key-harvest',        'GET',  '/.aws/credentials',404],
    ['git-repo-dump:2/60s',      'GET',  '/.git/HEAD',       404],
    ['rag-html-scrape:100/60s',  'GET',  '/docs/page-1',     200],
];
foreach ($cases as [$rule, $meth, $path, $st]) {
    $ex = sprintf('45.9.20.44 - - [12/Dec/2026:12:00:00 +0000] "%s %s HTTP/1.1" %d 100 "-" "Bot"', $meth, $path, $st);
    [$ok, $err] = $store->verifyEventEvidence([
        'ip' => '45.9.20.44', 'rule' => $rule, 'method' => $meth, 'path' => $path,
        'status' => $st, 'user_agent' => 'Bot', 'source' => 'logwatcher',
        'log_excerpt' => $ex, 'log_source_hash' => hash('sha256', 'access_log'),
    ], $auth, $settings);
    $assert($ok, "verifyEventEvidence accepts v6.9 behavioral rule $rule ($err)");
}

// Cleanup
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname()); }
@rmdir($tmp);

echo "PHP smoke results: $pass passed, $fail failed\n";
exit($fail > 0 ? 1 : 0);
