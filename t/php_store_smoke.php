#!/usr/bin/env php
<?php
declare(strict_types=1);
/**
 * PHPUnit-free smoke & regression test for website/lib/Store.php (#1444).
 * Runs standalone via `php t/php_store_smoke.php`.
 */
require_once __DIR__ . '/../website/lib/Store.php';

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

$tok = $store->createToken('php-smoke-node');
$auth = $store->authenticateToken($tok['token']);
$settings = $store->getSettings();
$ex = '45.9.20.44 - - [12/Dec/2026:12:00:00 +0000] "GET /probe HTTP/1.1" 404 100 "-" "Bot"';
foreach (['error-ratio:95pct-30/60s', 'verb-fuzzer:4-methods/15s', 'cloud-key-harvest', 'git-repo-dump', 'rag-html-scrape:30/60s'] as $rule) {
    [$ok, $err] = $store->verifyEventEvidence([
        'ip' => '45.9.20.44', 'rule' => $rule, 'method' => 'GET', 'path' => '/probe',
        'status' => 404, 'user_agent' => 'Bot', 'source' => 'logwatcher',
        'log_excerpt' => $ex, 'log_hash' => hash('sha256', $ex),
    ], $auth, $settings);
    $assert($ok, "verifyEventEvidence accepts v6.9 behavioral rule $rule ($err)");
}

// Cleanup
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname()); }
@rmdir($tmp);

echo "PHP smoke results: $pass passed, $fail failed\n";
exit($fail > 0 ? 1 : 0);
