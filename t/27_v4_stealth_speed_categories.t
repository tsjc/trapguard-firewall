#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use JSON::PP ();
use Digest::SHA ();
use Test::More;

use TrapGuard::Config ();
use TrapGuard::RuleEngine ();
use TrapGuard::Daemon ();
use TrapGuard::MasterStore ();
use TrapGuard::UI ();

my $tmp = tempdir(CLEANUP => 1);
my $etc  = File::Spec->catdir($tmp, 'etc');
my $data = File::Spec->catdir($tmp, 'data');
my $log  = File::Spec->catdir($tmp, 'log');
make_path($etc, $data, $log);

my $src_rules = File::Spec->catfile($RealBin, '..', 'config', 'rules.conf');
my $rules_txt = do {
    open my $rfh, '<', $src_rules or die "Cannot read $src_rules: $!";
    local $/;
    my $c = <$rfh>;
    close $rfh;
    $c;
};

# ---------------------------------------------------------------------------
# 1. Modular Rule Categories & Opt-In AI Scrapers Pack
# ---------------------------------------------------------------------------
my $eng_def = TrapGuard::RuleEngine->new(rules_text => $rules_txt);
my $cats = $eng_def->list_categories();
cmp_ok(scalar(@{$cats}), '>=', 21, 'discovered all 21 built-in rule categories (12 default-ON + 9 opt-in)');
cmp_ok($eng_def->rule_count(), '>=', 711, 'default config activates all 711+ zero-FP rules');

my ($ai_cat) = grep { $_->{slug} eq 'ai_scrapers' } @{$cats};
ok($ai_cat && !$ai_cat->{enabled} && !$ai_cat->{default_enabled}, 'ai_scrapers category defaults to OFF (opt-in)');
is($ai_cat->{total_rules}, 18, 'ai_scrapers contains 18 AI dataset harvester rules');

ok(defined $eng_def->match('/.env', 'example.com', 'Mozilla/5.0'), '/.env matches when env_secrets is ON');
is($eng_def->match('/.env', 'example.com', 'Mozilla/5.0')->{category}, 'env_secrets', 'match reports category=env_secrets');
ok(!defined $eng_def->match('/', 'example.com', 'GPTBot/1.0 (+https://openai.com/gptbot)'), 'GPTBot allowed by default when ai_scrapers is OFF');

# Disable env_secrets and enable ai_scrapers
my $eng_custom = TrapGuard::RuleEngine->new(
    rules_text          => $rules_txt,
    disabled_categories => ['env_secrets'],
    enabled_categories  => ['ai_scrapers'],
);
ok(!defined $eng_custom->match('/.env', 'example.com', 'Mozilla/5.0'), '/.env NOT matched once env_secrets is disabled');
ok(defined $eng_custom->match('/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php', 'example.com', 'Mozilla/5.0'), 'other categories (cve_webshells) remain active');
my $m_gpt = $eng_custom->match('/', 'example.com', 'GPTBot/1.0 (+https://openai.com/gptbot)');
ok(defined $m_gpt, 'GPTBot blocked immediately once ai_scrapers category is enabled');
is($m_gpt->{category}, 'ai_scrapers', 'GPTBot match reports category=ai_scrapers');

# Custom user section alongside Master rules
my $custom_txt = $rules_txt . "\n# \@section my_shop_traps | My Shop Traps | on | Custom store honeypots\n/internal-erp-export.csv\n";
my $eng_user_on  = TrapGuard::RuleEngine->new(rules_text => $custom_txt);
my $eng_user_off = TrapGuard::RuleEngine->new(rules_text => $custom_txt, disabled_categories => ['my_shop_traps']);
ok(defined $eng_user_on->match('/internal-erp-export.csv', 'shop.example.com', 'Mozilla/5.0'), 'custom section rule matches when ON');
ok(!defined $eng_user_off->match('/internal-erp-export.csv', 'shop.example.com', 'Mozilla/5.0'), 'custom section rule cleanly disabled when toggled OFF');

# ---------------------------------------------------------------------------
# 2. v4 Behavioral Detectors: Login Brute, XML-RPC Brute, 401 Auth Spray, Cross-Domain Scan
# ---------------------------------------------------------------------------
my $paths = {
    config_dir        => $etc,
    data_dir          => $data,
    log_dir           => $log,
    pid_file          => File::Spec->catfile($tmp, 'tg.pid'),
    config_file       => File::Spec->catfile($etc, 'config.json'),
    rules_file        => File::Spec->catfile($etc, 'rules.conf'),
    allowlist_file    => File::Spec->catfile($etc, 'allowlist.conf'),
    exclusions_file   => File::Spec->catfile($etc, 'exclusions.conf'),
    history_file      => File::Spec->catfile($data, 'blocks.jsonl'),
    status_file       => File::Spec->catfile($data, 'status.json'),
    secret_file       => File::Spec->catfile($data, 'ui_secret'),
    cloudflare_file   => File::Spec->catfile($data, 'cloudflare_ips.conf'),
    master_queue_file => File::Spec->catfile($data, 'master_queue.jsonl'),
    master_rules_file => File::Spec->catfile($data, 'master_rules.conf'),
    master_meta_file  => File::Spec->catfile($data, 'master_sync.json'),
    log_file          => File::Spec->catfile($log, 'trapguard.log'),
};

TrapGuard::Config::write_file_atomic($paths->{rules_file}, $rules_txt, 0640);
TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, "", 0640);
TrapGuard::Config::write_file_atomic($paths->{exclusions_file}, "", 0640);
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver}                  = 'noop';
$cfg->{watch_dirs}              = [];
$cfg->{watch_files}             = [];
$cfg->{master_rules_sync}       = JSON::PP::false;
$cfg->{login_brute_threshold}   = 6;
$cfg->{xmlrpc_brute_threshold}  = 5;
$cfg->{auth_spray_threshold}    = 10;
$cfg->{cross_domain_scan_threshold} = 4;
TrapGuard::Config::save_config($cfg, $paths->{config_file});

my $d = TrapGuard::Daemon->new(paths => $paths, server_ip_files => []);
my $base_ts = 1764700000;

# 2a. Login brute-force: 5 mistypes allowed, 6th triggers login-brute
for my $i (1 .. 5) {
    my $ln = "185.220.101.201 - - [02/Dec/2026:12:00:0$i +0000] \"POST /wp-login.php HTTP/1.1\" 200 1200 \"-\" \"Mozilla/5.0\"";
    ok(!defined $d->process_line($ln, 'blog.example.com', $base_ts + $i), "login POST #$i below threshold allowed");
}
my $rlb = $d->process_line('185.220.101.201 - - [02/Dec/2026:12:00:06 +0000] "POST /wp-login.php HTTP/1.1" 200 1200 "-" "Mozilla/5.0"', 'blog.example.com', $base_ts + 6);
like($rlb->{status}, qr/\A(?:blocked|dry_run)\z/, '6th rapid POST /wp-login.php triggered login-brute ban');
like($rlb->{record}{rule}, qr/\Alogin-brute:6-posts\/60s\z/, 'recorded login-brute rule');

# 2b. XML-RPC POST brute-force
my $rxml;
for my $i (1 .. 5) {
    $rxml = $d->process_line("185.220.101.202 - - [02/Dec/2026:12:00:1$i +0000] \"POST /xmlrpc.php HTTP/1.1\" 200 500 \"-\" \"Mozilla/5.0\"", 'blog.example.com', $base_ts + 10 + $i);
}
like($rxml->{status}, qr/\A(?:blocked|dry_run)\z/, '5th rapid POST /xmlrpc.php triggered xmlrpc-brute ban');
like($rxml->{record}{rule}, qr/\Axmlrpc-brute:5-posts\/60s\z/, 'recorded xmlrpc-brute rule');

# 2c. HTTP 401 Auth-Spray
my $ras;
for my $i (1 .. 10) {
    $ras = $d->process_line("185.220.101.203 - - [02/Dec/2026:12:01:00 +0000] \"GET /api/private/$i HTTP/1.1\" 401 90 \"-\" \"Mozilla/5.0\"", 'api.example.com', $base_ts + 20 + $i);
}
like($ras->{status}, qr/\A(?:blocked|dry_run)\z/, '10th rapid HTTP 401 triggered auth-spray ban');
like($ras->{record}{rule}, qr/\Aauth-spray:10-401s\/60s\z/, 'recorded auth-spray rule');

# 2d. Shared-hosting cross-domain 404 scanner
my $rcd;
my @doms = qw(site-one.com site-two.net site-three.org site-four.io);
for my $i (0 .. 3) {
    $rcd = $d->process_line("185.220.101.204 - - [02/Dec/2026:12:02:0$i +0000] \"GET /missing-page-$i HTTP/1.1\" 404 180 \"-\" \"Mozilla/5.0\"", $doms[$i], $base_ts + 40 + $i);
}
like($rcd->{status}, qr/\A(?:blocked|dry_run)\z/, '404 sweep across 4 distinct customer domains triggered cross-domain-scan ban');
like($rcd->{record}{rule}, qr/\Across-domain-scan:4-domains\/60s\z/, 'recorded cross-domain-scan rule');

# ---------------------------------------------------------------------------
# 3. MasterStore Verification for all 4 v4 Behavioral Detections
# ---------------------------------------------------------------------------
my $ms  = TrapGuard::MasterStore->new(data_dir => File::Spec->catdir($tmp, 'ms_v4'));
my $reg = $ms->register_server_token({ node => 'srv-v4' }, remote_addr => '198.18.4.10');
my $au  = $ms->authenticate_agent($reg->{token}, remote_addr => '198.18.4.10');
my $sh  = Digest::SHA::sha256_hex('/etc/apache2/logs/domlogs/site.log');

my $ing = $ms->ingest_events([
    { ip => '185.220.101.201', action => 'permanent', driver => 'csf', path => '/wp-login.php', method => 'POST', status => 200, rule => 'login-brute:12-posts/60s', source => 'logwatcher', log_source_hash => $sh, log_excerpt => '185.220.101.201 - - [02/Dec/2026:12:00:06 +0000] "POST /wp-login.php HTTP/1.1" 200 1200 "-" "Mozilla/5.0"' },
    { ip => '185.220.101.202', action => 'permanent', driver => 'csf', path => '/xmlrpc.php',   method => 'POST', status => 200, rule => 'xmlrpc-brute:8-posts/60s', source => 'logwatcher', log_source_hash => $sh, log_excerpt => '185.220.101.202 - - [02/Dec/2026:12:00:15 +0000] "POST /xmlrpc.php HTTP/1.1" 200 500 "-" "Mozilla/5.0"' },
    { ip => '185.220.101.203', action => 'permanent', driver => 'csf', path => '/api/private/1', method => 'GET', status => 401, rule => 'auth-spray:20-401s/60s',   source => 'logwatcher', log_source_hash => $sh, log_excerpt => '185.220.101.203 - - [02/Dec/2026:12:01:00 +0000] "GET /api/private/1 HTTP/1.1" 401 90 "-" "Mozilla/5.0"' },
    { ip => '185.220.101.204', action => 'permanent', driver => 'csf', path => '/missing-3',     method => 'GET', status => 404, rule => 'cross-domain-scan:4-domains/60s', source => 'logwatcher', log_source_hash => $sh, log_excerpt => '185.220.101.204 - - [02/Dec/2026:12:02:03 +0000] "GET /missing-3 HTTP/1.1" 404 180 "-" "Mozilla/5.0"' },
], auth => $au, remote_addr => '198.18.4.10');
is($ing->{accepted}, 4, 'MasterStore verified & accepted all 4 v4 behavioral detections!');
is($ing->{rejected}, 0, 'zero v4 behavioral detections falsely rejected');

# ---------------------------------------------------------------------------
# 4. UI Category Toggle + Custom Section Persistence
# ---------------------------------------------------------------------------
my $csrf = TrapGuard::UI::csrf_token($paths, 'test-sess');
my $body_toggle = join('&',
    "csrf_token=$csrf",
    'tab=rules',
    'action=save_categories',
    map { "cat_$_=1" } qw(
        env_secrets ssh_keys wordlists cms_backups db_dumps site_archives
        vcs_dev java_containers cve_webshells query_exploits offensive_scanners ai_scrapers
    )
);
my $st_toggle = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    session_key => 'test-sess',
    body        => $body_toggle,
);
my $saved_cfg = TrapGuard::Config::load_config($paths->{config_file});
is_deeply($saved_cfg->{disabled_categories}, ['editor_swap'], 'UI save_categories persisted disabled editor_swap');
is_deeply($saved_cfg->{enabled_categories},  ['ai_scrapers'], 'UI save_categories persisted opt-in ai_scrapers');

my $st_sec = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    session_key => 'test-sess',
    body        => "csrf_token=$csrf&tab=rules&action=add_custom_section&section_slug=my_custom_pack&section_title=My+Custom+Pack&section_rule=%2Fsuper-secret-trap.json",
);
my ($found_custom) = grep { $_->{slug} eq 'my_custom_pack' } @{$st_sec->{rule_categories} || []};
ok($found_custom && $found_custom->{enabled}, 'UI add_custom_section created & enabled custom section immediately');

# ---------------------------------------------------------------------------
# 5. CLI categories, rules add/remove, replay (read-only), and top
# ---------------------------------------------------------------------------
{
    local $ENV{TRAPGUARD_CONFIG_DIR} = $etc;
    local $ENV{TRAPGUARD_DATA_DIR}   = $data;
    local $ENV{TRAPGUARD_LOG_DIR}    = $log;
    my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');

    my $cat_out = `$^X "$ctl" categories`;
    like($cat_out, qr/env_secrets.*ON/, 'CLI categories lists env_secrets as ON');
    like($cat_out, qr/my_custom_pack.*ON/, 'CLI categories lists custom user section');

    my $dis_out = `$^X "$ctl" categories disable java_containers`;
    like($dis_out, qr/java_containers.*DISABLED/, 'CLI categories disable works');

    my $add_out = `$^X "$ctl" rules add /my-cli-trap.txt`;
    like($add_out, qr/Added custom rule/, 'CLI rules add works');
    my $rem_out = `$^X "$ctl" rules remove /my-cli-trap.txt`;
    like($rem_out, qr/Removed 1 matching rule/, 'CLI rules remove works');

    # Read-only log replay simulation
    my $sample_log = File::Spec->catfile($tmp, 'sample_access.log');
    TrapGuard::Config::write_file_atomic($sample_log, join("\n",
        '203.0.113.10 - - [02/Dec/2026:12:00:00 +0000] "GET /about HTTP/1.1" 200 1200 "-" "Mozilla/5.0"',
        '185.220.101.88 - - [02/Dec/2026:12:00:01 +0000] "GET /.env HTTP/1.1" 404 160 "-" "Mozilla/5.0"',
        '66.249.79.150 - - [02/Dec/2026:12:00:02 +0000] "GET /.env HTTP/1.1" 404 160 "-" "Googlebot/2.1"',
    ) . "\n", 0644);
    my $rep_out = `$^X "$ctl" replay "$sample_log"`;
    like($rep_out, qr/Lines scanned:\s+3/, 'CLI replay scanned all 3 lines');
    like($rep_out, qr/protected IPs safely skipped: 1/, 'CLI replay safely skipped Googlebot IP');
    like($rep_out, qr/Unique IPs banned:\s+1/, 'CLI replay reported exact 1 attacker IP without touching firewall');

    $d->write_status();
    my $top_out = `$^X "$ctl" top`;
    like($top_out, qr/Fast-Path Skips:/, 'CLI top renders live efficiency telemetry');
}

# ---------------------------------------------------------------------------
# 6. Verify YandexBot, Bingbot, Googlebot & Applebot Protection
# ---------------------------------------------------------------------------
ok(TrapGuard::IP::is_search_crawler_ip('5.255.250.10'),       'YandexBot IPv4 (5.255.192.0/18) protected');
ok(TrapGuard::IP::is_search_crawler_ip('77.88.5.100'),        'YandexBot IPv4 (77.88.0.0/18) protected');
ok(TrapGuard::IP::is_search_crawler_ip('2a02:6b8::10'),       'YandexBot IPv6 (2a02:6b8::/29) protected');
ok(TrapGuard::IP::is_search_crawler_ip('40.77.167.20'),       'Bingbot IPv4 protected');
ok(TrapGuard::IP::is_search_crawler_ip('66.249.79.150'),      'Googlebot IPv4 protected');
ok(TrapGuard::IP::is_search_crawler_ip('17.58.101.10'),       'Applebot IPv4 protected');
ok(TrapGuard::IP::is_search_crawler_ip('74.7.228.50'),        'OpenAI / ChatGPT (OAI-SearchBot/GPTBot) IPv4 protected');
ok(TrapGuard::IP::is_search_crawler_ip('216.73.216.50'),      'Anthropic / Claude (ClaudeBot) IPv4 protected');
ok(TrapGuard::IP::is_search_crawler_ip('34.162.86.102'),      'Anthropic / Claude official single-IP prefix protected');
ok(TrapGuard::IP::is_search_crawler_ip('66.249.88.25'),       'Google / Gemini special-crawler IPv4 protected');
ok(TrapGuard::IP::is_search_crawler_ip('2001:4860:4801:2010::5'), 'Google / Gemini IPv6 protected');
ok(TrapGuard::IP::is_search_crawler_ip('18.97.9.98'),         'PerplexityBot IPv4 protected');
ok(TrapGuard::IP::is_search_crawler_ip('20.240.160.161'),     'Mistral AI official IP protected');
ok(TrapGuard::IP::is_search_crawler_ip('5.102.173.71'),       'MojeekBot official IP protected');
ok(TrapGuard::IP::is_search_crawler_ip('68.67.112.10'),       'You.com AI (YouBot) official IP protected');
ok(TrapGuard::IP::is_search_crawler_ip('77.75.77.50'),        'SeznamBot official IP protected');
ok(TrapGuard::IP::is_search_crawler_ip('194.187.168.50'),     'Qwantbot official IP protected');
ok(TrapGuard::IP::is_search_crawler_ip('180.76.15.20'),       'Baiduspider official IP protected');
ok(TrapGuard::IP::is_search_crawler_ip('125.209.235.10'),     'Naver Yeti official IP protected');
ok(TrapGuard::IP::is_search_crawler_ip('207.241.224.50'),     'Internet Archive (ia_archiver) IP protected');
ok(TrapGuard::IP::is_search_crawler_ip('157.240.1.35'),       'Meta AI / Facebook official IP protected');
is(scalar(@{ TrapGuard::IP::builtin_yandexbot_cidrs() }), 16, '16 official YandexBot CIDRs built-in');
is(scalar(@{ TrapGuard::IP::builtin_claude_cidrs() }),    14, '14 official Anthropic/Claude CIDRs built-in');
is(scalar(@{ TrapGuard::IP::builtin_openai_cidrs() }),    42, '42 official OpenAI/ChatGPT CIDRs built-in');
is(scalar(@{ TrapGuard::IP::builtin_gemini_cidrs() }),   120, '120 official Google/Gemini CIDRs built-in');
is(scalar(@{ TrapGuard::IP::builtin_mistral_cidrs() }),    4, '4 official Mistral AI CIDRs built-in');

my $real_yb = '77.88.5.100 - - [02/Dec/2026:12:05:00 +0000] "GET / HTTP/1.1" 200 120 "-" "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)"';
ok(!defined $d->process_line($real_yb, 'shop.example.com'), 'real YandexBot IP is never flagged as spoofed');
my $fake_yb = '185.220.101.210 - - [02/Dec/2026:12:05:01 +0000] "GET / HTTP/1.1" 200 120 "-" "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)"';
my $rfy = $d->process_line($fake_yb, 'shop.example.com');
like($rfy->{status}, qr/\A(?:blocked|dry_run)\z/, 'fake YandexBot spoofer caught immediately');
is($rfy->{record}{rule}, 'fake-crawler-spoof:YandexBot', 'rule recorded as fake-crawler-spoof:YandexBot');

# ---------------------------------------------------------------------------
# 7. Verify ROADMAP_1500_IMPROVEMENTS.md contains all 1,500 concrete items
# ---------------------------------------------------------------------------
my $rm1500 = File::Spec->catfile($RealBin, '..', 'ROADMAP_1500_IMPROVEMENTS.md');
ok(-f $rm1500, 'ROADMAP_1500_IMPROVEMENTS.md exists');
open my $rmfh, '<', $rm1500 or die "Cannot read $rm1500: $!";
my $rm_cnt = 0;
while (my $l = <$rmfh>) { $rm_cnt++ if $l =~ /\A\d+\.\s+\[[ x]\]\s+\S/; }
close $rmfh;
is($rm_cnt, 1500, 'ROADMAP_1500_IMPROVEMENTS.md contains exactly 1,500 concrete numbered improvements');

done_testing();
