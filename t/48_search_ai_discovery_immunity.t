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
    /sitemaps/main-sitemap.xml /sitemap.txt /sitemap.rss /sitemap.xsl /main-sitemap.xsl
    /ads.txt /app-ads.txt /sellers.json /humans.txt /trust.txt /.well-known/trust.txt
    /llms.txt /llms-full.txt /ai.txt /.well-known/ai-plugin.json /.well-known/security.txt
    /.well-known/traffic-advice /.well-known/assetlinks.json /.well-known/apple-app-site-association
    /.well-known/change-password /.well-known/gpc.json /.well-known/dnt-policy.txt
    /.well-known/mta-sts.txt /.well-known/webfinger /.well-known/host-meta /.well-known/nodeinfo
    /.well-known/openid-configuration /.well-known/jwks.json
    /favicon.ico /favicon.png /favicon.svg /favicon.gif /favicon-32x32.png /favicon-16x16.png
    /apple-touch-icon.png /apple-touch-icon-180x180.png /android-chrome-192x192.png
    /mstile-150x150.png /safari-pinned-tab.svg /browserconfig.xml
    /manifest.json /manifest.webmanifest /site.webmanifest /opensearch.xml /service-worker.js /sw.js
    /crossdomain.xml /clientaccesspolicy.xml
    /google1234567890abcdef.html /BingSiteAuth.xml /yandex_1234567890abcdef.html
    /feed /feed/ /feed/atom /feed/rss /comments/feed /rss /rss.xml /rss2.xml /atom.xml /index.xml /rdf.xml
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

# 4. Expanded Google LLC (AS15169/AS36040 non-cloud, user-triggered-agents) & Search/AI crawler IP protection
use TrapGuard::IP ();
for my $gip (qw(
    136.22.10.21
    136.22.186.10
    136.121.16.10
    136.122.40.5
    142.250.32.10
    172.217.20.14
    216.58.200.10
    2001:4860:c::5
    130.131.229.130
    135.225.57.92
    3.41.188.33
)) {
    ok(TrapGuard::IP::is_search_crawler_ip($gip), "Expanded Google/Search/AI crawler IP protected: $gip");
}
ok(!TrapGuard::IP::is_search_crawler_ip('35.200.10.10'), 'GCP customer VM range 35.200.x.x is NOT broadly whitelisted');

# 5. sync_crawler_ips dynamically computes goog.json minus cloud.json (excluding GCP customer VM ranges)
my $cache_f = File::Spec->catfile($data_dir, 'crawler_ips_test.conf');
my ($sok, $smsg, $scnt) = TrapGuard::IP::sync_crawler_ips(
    cache_file => $cache_f,
    fetcher    => sub {
        my ($url) = @_;
        if ($url =~ /common-crawlers\.json|bingbot\.json/) {
            return (1, '{"prefixes":[{"ipv4Prefix":"66.249.66.0/24"}]}', 'OK');
        }
        if ($url =~ /user-triggered-agents\.json/) {
            return (1, '{"prefixes":[{"ipv4Prefix":"136.121.16.0/24"}]}', 'OK');
        }
        if ($url =~ /duckassistbot\.json/) {
            return (1, '{"prefixes":[{"ipv4Prefix":"104.43.54.127/32"}]}', 'OK');
        }
        if ($url =~ /goog\.json/) {
            return (1, '{"prefixes":[{"ipv4Prefix":"136.22.186.0/24"},{"ipv4Prefix":"35.192.0.0/14"}]}', 'OK');
        }
        if ($url =~ /cloud\.json/) {
            return (1, '{"prefixes":[{"ipv4Prefix":"35.192.0.0/14"}]}', 'OK');
        }
        return (0, '', '404');
    },
);
ok($sok && $scnt >= 40, "sync_crawler_ips succeeded ($smsg)");
my $synced_txt = TrapGuard::Config::read_text_file($cache_f);
like($synced_txt, qr/104\.43\.54\.127\/32/, 'sync_crawler_ips includes DuckAssistBot feed');
like($synced_txt, qr/136\.22\.186\.0\/24/, 'sync_crawler_ips includes non-cloud Google prefix from goog.json');
unlike($synced_txt, qr/35\.192\.0\.0\/14/, 'sync_crawler_ips excludes GCP customer cloud.json prefix');

# 9. Allowlist loads synced cdn_ips.conf and webhook_ips.conf + Honeypot decoy packs (logins, shells, files)
{
    my $cdn_f = File::Spec->catfile($data_dir, 'cdn_ips.conf');
    my $wh_f  = File::Spec->catfile($data_dir, 'webhook_ips.conf');
    TrapGuard::Config::write_file_atomic($cdn_f, "198.51.100.64/28\n", 0644);
    TrapGuard::Config::write_file_atomic($wh_f,  "203.0.113.128/28\n", 0644);
    my $al2 = TrapGuard::IP->new(
        allowlist_file       => File::Spec->catfile($cfg_dir, 'allowlist.conf'),
        protect_cdn_webhooks => 1,
        cdn_file             => $cdn_f,
        webhook_file         => $wh_f,
    );
    my ($p1, $r1) = $al2->is_protected('198.51.100.70');
    ok($p1 && $r1 eq 'cdn_webhook', 'Allowlist loads synced cdn_ips.conf');
    my ($p2, $r2) = $al2->is_protected('203.0.113.130');
    ok($p2 && $r2 eq 'cdn_webhook', 'Allowlist loads synced webhook_ips.conf');

    require TrapGuard::Honeypot;
    my $cat = TrapGuard::Honeypot::decoy_pack_catalog();
    ok(scalar(@{$cat->{logins}}) >= 6, 'Honeypot logins pack has >= 6 fake login targets');
    ok(scalar(@{$cat->{shells}}) >= 8, 'Honeypot shells pack has >= 8 fake webshell targets');
    ok(scalar(@{$cat->{files}})  >= 6, 'Honeypot files pack has >= 6 fake sensitive file targets');

    my $hp_root = File::Spec->catdir($tmp, 'hp_site');
    my $wp_root = File::Spec->catdir($tmp, 'wp_site');
    make_path($hp_root, $wp_root);
    TrapGuard::Config::write_file_atomic(File::Spec->catfile($wp_root, 'wp-login.php'), "<?php // real wp\n", 0644);
    TrapGuard::Config::write_file_atomic(File::Spec->catfile($hp_root, 'existing.txt'), "keep\n", 0644);

    my $hp_paths = {
        userdata_dir  => File::Spec->catdir($tmp, 'no_ud'),
        da_users_dir  => File::Spec->catdir($tmp, 'no_da'),
        manifest_file => File::Spec->catfile($data_dir, 'hp_packs_manifest.json'),
    };
    my $hp_cfg = TrapGuard::Config::defaults();
    $hp_cfg->{web_roots} = [
        { user => 'u1', domain => 'plain.example', docroot => $hp_root },
        { user => 'u2', domain => 'blog.example',  docroot => $wp_root },
    ];
    my ($dep, $sk, $herr) = TrapGuard::Honeypot::deploy(
        paths               => $hp_paths,
        config              => $hp_cfg,
        marker              => 'tgdecoytest999',
        packs               => ['logins', 'shells', 'files'],
        skip_imunify_ignore => 1,
    );
    ok(!$herr && $dep == 2, 'Honeypot deploy with logins,shells,files packs succeeds on both plain and WP sites');
    ok(-f File::Spec->catfile($hp_root, 'login.php') && -f File::Spec->catfile($hp_root, 'admin-login.php'), 'Plain site gets fake logins');
    ok(-f File::Spec->catfile($hp_root, 'wso.php') && -f File::Spec->catfile($hp_root, 'alfa.php') && -f File::Spec->catfile($hp_root, 'c99.php'), 'Plain site gets fake shells');
    ok(-f File::Spec->catfile($hp_root, 'config.php.bak') && -f File::Spec->catfile($hp_root, '.env.bak') && -f File::Spec->catfile($hp_root, 'backup.sql.txt'), 'Plain site gets fake files');
    ok(!-f File::Spec->catfile($wp_root, 'login.php') && !-f File::Spec->catfile($wp_root, 'admin-login.php'), 'WordPress site never gets shadowed fake logins');
    ok(-f File::Spec->catfile($wp_root, 'wso.php') && -f File::Spec->catfile($wp_root, 'config.php.bak'), 'WordPress site safely receives non-colliding fake shells & files');
    my $wso_body = TrapGuard::Config::read_text_file(File::Spec->catfile($hp_root, 'wso.php'));
    unlike($wso_body, qr/<\?php/i, 'Fake webshell wso.php contains ZERO executable PHP tags');
    like($wso_body, qr/tgdecoytest999/, 'Fake webshell wso.php submits to honeypot marker');

    my $int = TrapGuard::Honeypot::verify_integrity(paths => $hp_paths);
    ok($int->{healthy}, 'Honeypot::verify_integrity recognizes all decoy pack files');

    my ($rem, $rsk, $rerr) = TrapGuard::Honeypot::remove(paths => $hp_paths, skip_imunify_ignore => 1);
    ok(!$rerr && $rem == 2, 'Honeypot::remove cleanly deletes all planted decoy pack files');
    ok(!-f File::Spec->catfile($hp_root, 'wso.php') && !-f File::Spec->catfile($wp_root, 'wso.php'), 'Removed fake shells cleanly');
    ok(-f File::Spec->catfile($wp_root, 'wp-login.php'), 'Real wp-login.php left completely untouched');
}

# 10. Full shipped rules.conf never matches any standard search/browser discovery path
{
    my $shipped_rules = TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'config', 'rules.conf'));
    my $shipped_excl  = TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'config', 'exclusions.conf'));
    my $full_eng = TrapGuard::RuleEngine->new(rules_text => $shipped_rules, exclusions_text => $shipped_excl);
    for my $gp (qw(/robots.txt /sitemap.xml /sitemap_index.xml /wp-sitemap.xml /favicon-32x32.png /.well-known/traffic-advice /ads.txt /llms.txt /feed /manifest.webmanifest)) {
        ok(!$full_eng->match($gp, 'example.com', 'Googlebot/2.1'), "Full shipped rules.conf never blocks $gp");
    }
    for my $bad (qw(/wso.php /tinyfilemanager.php /foxwso.php /admin-login.php /cpanel-login.php /backup.sql.txt /aws-credentials.json /docker-compose.yml.bak)) {
        ok($full_eng->match($bad, 'example.com', 'Mozilla/5.0'), "Full shipped rules.conf catches new fake shell/login/file probe $bad");
    }
}

done_testing();
