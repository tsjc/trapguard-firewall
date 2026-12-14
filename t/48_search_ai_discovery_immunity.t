#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use Test::More;
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use JSON::PP ();
use Digest::SHA ();

use TrapGuard::Config ();
use TrapGuard::RuleEngine ();
use TrapGuard::Daemon ();
use TrapGuard::MasterStore ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
my $bin_dir  = File::Spec->catdir($tmp, 'bin');
make_path($cfg_dir, $data_dir, $log_dir, $bin_dir);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($bin_dir, 'pfctl'), "#!/bin/sh\nexit 0\n", 0755);

local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}   = File::Spec->catfile($tmp, 'tg.pid');
local $ENV{PATH}                 = "$bin_dir:$ENV{PATH}";

# 1. RuleEngine::is_search_discovery_path & built-in immunity
for my $p (qw(
    /robots.txt /ROBOTS.TXT /robots.txt?v=1
    /sitemap.xml /sitemap_index.xml /sitemap-index.xml /wp-sitemap.xml /post-sitemap.xml /sitemap1.xml.gz
    /ads.txt /app-ads.txt /sellers.json /humans.txt
    /llms.txt /llms-full.txt /ai.txt /.well-known/ai-plugin.json /.well-known/security.txt
    /favicon.ico /apple-touch-icon.png /manifest.json /site.webmanifest /feed /rss.xml /atom.xml
)) {
    ok(TrapGuard::RuleEngine::is_search_discovery_path($p), "is_search_discovery_path protects $p");
}
for my $p (qw(/.env /wp-login.php /admin /xmlrpc.php /api/v1/users /robots.txt.bak)) {
    ok(!TrapGuard::RuleEngine::is_search_discovery_path($p), "is_search_discovery_path does not exempt $p");
}

my $eng = TrapGuard::RuleEngine->new(rules_text => "/robots.txt\n/llms.txt\n/sitemap.xml\n/.env\n");
my $ex_rob = $eng->explain('/robots.txt', 'example.com', 'Googlebot/2.1');
ok($ex_rob->{excluded} && $ex_rob->{excluded_by} eq 'builtin:search-ai-discovery-immunity',
   'RuleEngine built-in immunity blocks accidental /robots.txt rules');
my $ex_llms = $eng->explain('/llms.txt', 'example.com', 'ClaudeBot/1.0');
ok($ex_llms->{excluded} && $ex_llms->{excluded_by} eq 'builtin:search-ai-discovery-immunity',
   'RuleEngine built-in immunity blocks accidental /llms.txt rules');
my $ex_env = $eng->explain('/.env', 'example.com', 'curl/8.0');
ok($ex_env->{matched}, 'RuleEngine still blocks /.env');

# 2. Daemon behavioral detectors never ban Google LLC / search / AI fetchers on discovery files
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'pf';
$cfg->{dry_run} = JSON::PP::false;
$cfg->{watch_dirs} = [];
$cfg->{watch_files} = [];
$cfg->{detect_fake_crawler_spoofing} = JSON::PP::true;
$cfg->{cross_domain_scan_enabled} = JSON::PP::true;
$cfg->{cross_domain_scan_threshold} = 4;
$cfg->{burst_scan_enabled} = JSON::PP::true;
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);

my $d = TrapGuard::Daemon->new(paths => TrapGuard::Config::default_paths(), server_ip_files => []);
my $t = time();

# 2a. Non-Googlebot-CIDR Google LLC IP (e.g. AS36040 136.22.x.x) fetching /robots.txt with Googlebot UA
my $r1 = $d->process_line(
    '136.22.10.21 - - [14/Dec/2026:12:00:00 +0000] "GET /robots.txt HTTP/1.1" 200 120 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"',
    'site1.example', $t
);
ok(!defined $r1, 'fake-crawler-spoof does not block /robots.txt');

# 2b. Cross-domain 404s on /robots.txt, /ads.txt, /llms.txt, /sitemap.xml across 5 domains never trigger cross-domain-scan
my $r_cd;
for my $i (1 .. 5) {
    $r_cd = $d->process_line(
        "136.22.10.22 - - [14/Dec/2026:12:00:00 +0000] \"GET /robots.txt HTTP/1.1\" 404 100 \"-\" \"Google-InspectionTool\"",
        "domain$i.example", $t
    );
}
ok(!defined $r_cd, 'cross-domain-scan does not trigger on /robots.txt 404s across multiple domains');

# 2c. 105 GET 200 requests to /robots.txt & /sitemap.xml never trigger rag-html-scrape
my $r_rag;
for my $i (1 .. 105) {
    my $p = ($i % 2 == 0) ? '/robots.txt' : '/sitemap.xml';
    $r_rag = $d->process_line(
        "136.22.10.23 - - [14/Dec/2026:12:00:00 +0000] \"GET $p HTTP/1.1\" 200 100 \"-\" \"CustomFetcher/1.0\"",
        'site1.example', $t
    );
}
ok(!defined $r_rag, 'rag-html-scrape ignores /robots.txt and /sitemap.xml');

# 3. MasterStore rejects remote /robots.txt & /llms.txt submissions cleanly with 0 abuse points
my $ms = TrapGuard::MasterStore->new(data_dir => File::Spec->catdir($tmp, 'master_data'));
my $tok = $ms->register_server_token({ node => 'legacy-node-1' }, admin_mint => 1);
my $auth = $ms->authenticate_agent($tok->{token});

my $ing = $ms->ingest_events([
    {
        ip => '136.22.10.30', rule => 'fake-crawler-spoof:Googlebot', path => '/robots.txt',
        method => 'GET', status => 200, source => 'logwatcher',
        log_excerpt => '136.22.10.30 - - [14/Dec/2026:12:00:00 +0000] "GET /robots.txt HTTP/1.1" 200 40 "-" "Googlebot/2.1"',
        log_hash => Digest::SHA::sha256_hex('rob'),
    },
    {
        ip => '136.22.10.31', rule => 'cross-domain-scan:4-domains/60s', path => '/llms.txt',
        method => 'GET', status => 404, source => 'logwatcher',
        log_excerpt => '136.22.10.31 - - [14/Dec/2026:12:00:00 +0000] "GET /llms.txt HTTP/1.1" 404 40 "-" "AI-Fetcher/1.0"',
        log_hash => Digest::SHA::sha256_hex('llms'),
    },
], auth => $auth, remote_addr => '45.9.20.200');

is($ing->{rejected}, 2, 'MasterStore rejects /robots.txt and /llms.txt remote submissions');
is($ing->{reject_reasons}{benign_discovery_path_skipped}, 2, 'MasterStore records benign_discovery_path_skipped');
my $auth_after = $ms->authenticate_agent($tok->{token});
is($auth_after->{abuse_points} || 0, 0, 'MasterStore adds 0 abuse points for skipped discovery paths');

done_testing();
