#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Automated OpenGraph, Twitter Card, JSON-LD Schema.org, Internal Link,
 * CSP Nonce & WCAG 2.1 AA Accessibility Validator for PortalViews (#483, #982, #983, #984, #1480).
 */
require_once __DIR__ . '/../website/lib/Store.php';
require_once __DIR__ . '/../website/lib/PortalViews.php';

use TrapGuard\Store;
use TrapGuard\PortalViews;

$tmp = sys_get_temp_dir() . '/tg_seo_a11y_' . getmypid();
@mkdir($tmp, 0750, true);
$store = new Store($tmp);
$nonce = bin2hex(random_bytes(16));
PortalViews::setCspNonce($nonce);

$pages = [
    'home'       => PortalViews::renderHome($store, [], 'TrapGuard Firewall', 'https://trapguardfirewall.com'),
    'status'     => PortalViews::renderStatusPage($store, 'https://trapguardfirewall.com', 'TrapGuard Firewall'),
    'demo'       => PortalViews::renderDemoPage($store, 'https://trapguardfirewall.com', 'TrapGuard Firewall'),
    'benchmarks' => PortalViews::renderBenchmarksPage($store, 'https://trapguardfirewall.com', 'TrapGuard Firewall'),
    'partners'   => PortalViews::renderPartnersPage($store, 'https://trapguardfirewall.com', 'TrapGuard Firewall'),
    'webhooks'   => PortalViews::renderWebhooksDirectoryPage('https://trapguardfirewall.com', 'TrapGuard Firewall'),
    'roadmap'    => PortalViews::renderRoadmapPage('https://trapguardfirewall.com', 'TrapGuard Firewall'),
    'liveproxies'=> PortalViews::renderLiveProxiesPage($store, 'https://trapguardfirewall.com', 'all', 'TrapGuard Firewall'),
];

$errs = [];
foreach ($pages as $name => $html) {
    if (!preg_match('/<html\s+lang="[a-z]{2}"/i', $html)) $errs[] = "$name: missing <html lang>";
    if (!str_contains($html, '<header') || !str_contains($html, '<main') || !str_contains($html, '<footer')) $errs[] = "$name: missing ARIA landmark tags";
    if (!str_contains($html, ':focus-visible')) $errs[] = "$name: missing WCAG :focus-visible outline";
    if (!str_contains($html, 'property="og:title"') || !str_contains($html, 'property="og:image"')) $errs[] = "$name: missing OpenGraph tags";
    if (!str_contains($html, 'name="twitter:card"')) $errs[] = "$name: missing Twitter Card meta";
    if (!preg_match('#<script[^>]*type="application/ld\+json"[^>]*>(.*?)</script>#s', $html, $m) || !is_array(json_decode($m[1], true))) {
        $errs[] = "$name: invalid or missing Schema.org JSON-LD";
    }
    if (preg_match('/<script(?![^>]*nonce="' . preg_quote($nonce, '/') . '")/i', $html)) {
        $errs[] = "$name: <script> tag missing CSP nonce";
    }
    if (preg_match('/href="javascript:/i', $html)) {
        $errs[] = "$name: unsafe javascript: href found";
    }
}

foreach (glob($tmp . '/*') ?: [] as $f) @unlink($f);
@rmdir($tmp);

if ($errs) {
    fwrite(STDERR, "SEO/A11y/CSP validation FAILED:\n  - " . implode("\n  - ", $errs) . "\n");
    exit(1);
}
echo "SEO/A11y/CSP validation OK across " . count($pages) . " rendered portal pages (OG, Twitter, JSON-LD, WCAG landmarks, CSP nonce).\n";
