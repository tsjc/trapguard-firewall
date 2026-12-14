#!/usr/bin/env perl
# Zero-false-positive benign web URL corpus verifier against config/rules.conf (#490, #1453)
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use TrapGuard::RuleEngine ();

my $eng = TrapGuard::RuleEngine->new(
    case_insensitive => 1,
    rules_file       => "$RealBin/../config/rules.conf",
    exclusions_file  => "$RealBin/../config/exclusions.conf",
);

my @benign = (
    '/', '/index.html', '/about-us', '/contact', '/pricing', '/blog/how-to-install-wordpress',
    '/wp-content/themes/astra/style.css', '/wp-content/uploads/2026/12/banner.webp',
    '/wp-json/wp/v2/posts?per_page=10', '/wp-admin/admin-ajax.php', '/feed/', '/sitemap.xml',
    '/robots.txt', '/favicon.ico', '/.well-known/acme-challenge/Token_123456',
    '/.well-known/security.txt', '/shop/cart', '/checkout/order-received/12345/',
    '/api/v1/users/profile', '/api/v2/search?q=environment+science', '/docs/getting-started',
    '/assets/js/app.bundle.min.js', '/static/img/logo.svg', '/healthz', '/readyz', '/metrics',
    '/search?q=php+tutorial+2026', '/category/news/page/3/', '/products/wireless-mouse-pro',
    '/account/settings', '/billing/invoices/2026-12', '/support/ticket/98765',
    '/cdn-cgi/trace', '/_next/static/chunks/main-abc123.js', '/manifest.json',
    '/en/services/web-hosting', '/ar/contact', '/es/precios', '/de/impressum', '/fr/mentions-legales',
);

my @fps;
for my $u (@benign) {
    my $m = $eng->match($u, 'benign.example', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0');
    push @fps, "$u -> $m->{rule}" if $m;
}
if (@fps) {
    die "FALSE POSITIVES DETECTED:\n  " . join("\n  ", @fps) . "\n";
}
printf "Benign Corpus OK: %d/%d benign URLs passed with 0 false positives\n", scalar(@benign), scalar(@benign);
