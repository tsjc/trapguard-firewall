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

use TrapGuard::Config ();
use TrapGuard::IP ();
use TrapGuard::CloudflareRealIP ();
use TrapGuard::RuleEngine ();
use TrapGuard::Firewall ();
use TrapGuard::Daemon ();
use TrapGuard::MasterStore ();
use TrapGuard::UI ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
my $bin_dir  = File::Spec->catdir($tmp, 'bin');
make_path($cfg_dir, $data_dir, $log_dir, $bin_dir);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($bin_dir, 'pfctl'), "#!/bin/sh\nexit 0\n", 0755);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($bin_dir, 'ufw'), "#!/bin/sh\nexit 0\n", 0755);

local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}   = File::Spec->catfile($tmp, 'tg.pid');
local $ENV{PATH}                 = "$bin_dir:$ENV{PATH}";

# 1. IP: RFC 5737 TEST-NET & dual-stack helper (#1243, #1244)
ok(TrapGuard::IP::is_rfc5737_ip('192.0.2.42'), 'is_rfc5737_ip matches TEST-NET-1');
ok(TrapGuard::IP::is_rfc5737_ip('203.0.113.9'), 'is_rfc5737_ip matches TEST-NET-3');
ok(!TrapGuard::IP::is_rfc5737_ip('45.9.20.44'), 'is_rfc5737_ip allows public routable IP');
my $ds = TrapGuard::IP::resolve_dual_stack_ips('localhost');
ok(ref($ds) eq 'ARRAY', 'resolve_dual_stack_ips returns arrayref cleanly');

# 2. Multi-CDN Real-IP generator (#518, #1236)
my $ng_fastly = TrapGuard::CloudflareRealIP::render_cdn_realip_snippet('fastly', 'nginx');
like($ng_fastly, qr/Fastly-Client-IP/, 'render_cdn_realip_snippet generates NGINX Fastly Real-IP');
my $ap_bunny = TrapGuard::CloudflareRealIP::render_cdn_realip_snippet('bunnycdn', 'apache');
like($ap_bunny, qr/RemoteIPHeader\s+X-Forwarded-For/, 'render_cdn_realip_snippet generates Apache BunnyCDN Real-IP');
my $ng_cf = TrapGuard::CloudflareRealIP::render_cdn_realip_snippet('cloudflare', 'nginx');
like($ng_cf, qr/CF-Connecting-IP/, 'render_cdn_realip_snippet generates NGINX Cloudflare Real-IP');

# 3. RuleEngine AI Bot Policy & SEO separation (#1305, #1336, #1338)
is(TrapGuard::RuleEngine::classify_ai_crawler('GPTBot/1.0'), 'ai_training_harvester', 'GPTBot classified as ai_training_harvester');
is(TrapGuard::RuleEngine::classify_ai_crawler('ChatGPT-User/1.0'), 'ai_search_citation', 'ChatGPT-User classified as ai_search_citation');
is(TrapGuard::RuleEngine::classify_ai_crawler('PerplexityBot/1.0'), 'ai_search_citation', 'PerplexityBot classified as ai_search_citation');
is(TrapGuard::RuleEngine::classify_ai_crawler('Googlebot/2.1'), 'search_index', 'Googlebot strictly classified as search_index');
ok(TrapGuard::RuleEngine::should_block_ai_crawler('GPTBot/1.0', 'block_training'), 'block_training blocks GPTBot');
ok(!TrapGuard::RuleEngine::should_block_ai_crawler('ChatGPT-User/1.0', 'block_training'), 'block_training allows live ChatGPT-User fetch');
ok(!TrapGuard::RuleEngine::should_block_ai_crawler('Googlebot/2.1', 'block_all_ai'), 'block_all_ai NEVER blocks Googlebot');

# 4. Firewall: dry-run tx log (#1282), temp ban reconciliation (#1274), fanout (#1257), AWS WAF (#135), port-scoped (#1281), firewalld ipset (#1278), SSH & ICMPv6 ND guards (#1295, #677)
my $fw_cfg = TrapGuard::Config::defaults();
$fw_cfg->{driver}  = 'pf';
$fw_cfg->{dry_run} = JSON::PP::true;
my $fw = TrapGuard::Firewall->new(config => $fw_cfg, data_dir => $data_dir, history_file => File::Spec->catfile($data_dir, 'blocks.jsonl'));
$fw->ban_ip(ip => '45.9.20.77', domain => 'ex.com', path => '/.env', rule => '/.env');
ok(-f File::Spec->catfile($data_dir, 'dry_run_tx.jsonl'), 'dry-run ban appends dry_run_tx.jsonl (#1282)');

my $ng_out = File::Spec->catfile($tmp, 'tg_nginx_deny.conf');
my $fo = $fw->fanout_ban('45.9.20.78', drivers => ['nginx_deny'], nginx_file => $ng_out);
ok(ref($fo) eq 'HASH' && $fo->{nginx_deny}{ok}, 'fanout_ban executes across secondary edge export driver (#1257)');

my $waf = $fw->aws_waf_ipset_payload(['45.9.20.1', '2001:db8::1'], name => 'tg-edge');
is(scalar(@{$waf->{Addresses}}), 1, 'aws_waf_ipset_payload emits IPv4 /32 CIDR (#135)');
is(scalar(@{$waf->{AddressesV6}}), 1, 'aws_waf_ipset_payload emits IPv6 /128 CIDR (#135)');

my @pargs = TrapGuard::Firewall::format_port_scoped_args('80,443');
ok((grep { $_ eq '80,443' } @pargs), 'format_port_scoped_args builds multiport TCP args (#1281)');

my $fd_cmds = TrapGuard::Firewall::firewalld_ipset_commands('45.9.20.1', 'trapguard_v4');
ok(ref($fd_cmds) eq 'ARRAY' && scalar(@{$fd_cmds}) == 2 && (grep { $_ eq '--new-ipset=trapguard_v4' } @{$fd_cmds->[0]}), 'firewalld_ipset_commands emits firewall-cmd ipset setup (#1278)');

my $ssh_ok = TrapGuard::Firewall::verify_ssh_port_safe(ban_ports => '80,443', sshd_config => File::Spec->catfile($tmp, 'missing_sshd'));
ok($ssh_ok->{safe}, 'verify_ssh_port_safe confirms web-only ports do not block SSH (#1295)');
my $ssh_bad = TrapGuard::Firewall::verify_ssh_port_safe(ban_ports => '22,80', sshd_config => File::Spec->catfile($tmp, 'missing_sshd'));
ok(!$ssh_bad->{safe}, 'verify_ssh_port_safe warns if ban_ports overlaps SSH port 22 (#1295)');

my $nd_ok = TrapGuard::Firewall::verify_icmpv6_nd_safe("icmpv6 type { nd-neighbor-solicit, nd-router-advert } accept\n");
ok($nd_ok->{safe}, 'verify_icmpv6_nd_safe confirms NDP preserved (#677)');
my $nd_bad = TrapGuard::Firewall::verify_icmpv6_nd_safe("icmpv6 type { nd-neighbor-solicit } drop\n");
ok(!$nd_bad->{safe}, 'verify_icmpv6_nd_safe detects unsafe NDP drop rule (#677)');

# 5. Daemon: Bloom filter (#675), conntrack (#676), category savings (#1335), domain dominance (#1363), stale tmp sweep (#1498), cPanel/WPTK auto-ignore (#1383/#1384), 10 v6.9 behavioral detectors
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'pf';
$cfg->{dry_run} = JSON::PP::false;
$cfg->{watch_dirs} = [];
$cfg->{watch_files} = [];
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);

my $d = TrapGuard::Daemon->new(paths => TrapGuard::Config::default_paths(), server_ip_files => []);
my $t = time();

# Localhost cPanel healthcheck & WPTK auto-ignored (#1383, #1384)
ok(!defined $d->process_line('127.0.0.1 - - [12/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 200 10 "-" "chkservd"', 'ex.com', $t), 'localhost chkservd auto-ignored (#1383)');
ok(!defined $d->process_line('127.0.0.1 - - [12/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 200 10 "-" "WP-Toolkit/6.0"', 'ex.com', $t), 'local WP-Toolkit auto-ignored (#1384)');

# 10 new v6.9 behavioral detectors (distinct /24s so they don't trip the /24 subnet-burst detector)
my $r_hb;
for my $i (1 .. 5) {
    $r_hb = $d->process_line("45.10.1.1 - - [12/Dec/2026:12:00:00 +0000] \"GET /probe-$i HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0 HeadlessChrome/128.0\"", 'ex.com', $t);
}
like($r_hb->{record}{rule}, qr/\Aheadless-browser-leak:/, 'headless browser leak blocked (#1308)');

my $r_ck = $d->process_line('45.10.2.1 - - [12/Dec/2026:12:00:00 +0000] "GET /.aws/credentials HTTP/1.1" 404 100 "-" "curl/8"', 'ex.com', $t);
is($r_ck->{record}{rule}, 'cloud-key-harvest', 'cloud credential/IAM key probe blocked (#1326)');

my $r_git;
for my $p (qw(/.git/HEAD /.git/config)) {
    $r_git = $d->process_line("45.10.3.1 - - [12/Dec/2026:12:00:00 +0000] \"GET $p HTTP/1.1\" 404 100 \"-\" \"curl/8\"", 'ex.com', $t);
}
like($r_git->{record}{rule}, qr/\Agit-repo-dump:/, '.git repository dumper blocked (#1327)');

$d->process_line('45.10.4.1 - - [12/Dec/2026:12:00:00 +0000] "GET /wp-content/plugins/bricks/readme.txt HTTP/1.1" 200 100 "-" "Mozilla/5.0"', 'ex.com', $t);
my $r_wp = $d->process_line('45.10.4.1 - - [12/Dec/2026:12:00:00 +0000] "POST /wp-admin/admin-ajax.php HTTP/1.1" 200 100 "-" "Mozilla/5.0"', 'ex.com', $t);
is($r_wp->{record}{rule}, 'wp-plugin-cve-chain', 'WP plugin CVE probe chain blocked (#1328)');

my $r_api;
for (1 .. 15) {
    $r_api = $d->process_line('45.10.5.1 - - [12/Dec/2026:12:00:00 +0000] "POST /api/v1/auth HTTP/1.1" 401 100 "-" "python-requests/2.31"', 'ex.com', $t);
}
like($r_api->{record}{rule}, qr/\Aapi-auth-brute:/, 'API auth endpoint brute-force blocked (#1330)');

my $r_gql;
for (1 .. 20) {
    $r_gql = $d->process_line('45.10.6.1 - - [12/Dec/2026:12:00:00 +0000] "POST /graphql HTTP/1.1" 200 100 "-" "curl/8"', 'ex.com', $t);
}
like($r_gql->{record}{rule}, qr/\Agraphql-mutation-brute:/, 'GraphQL mutation brute-force blocked (#1332)');

my $r_nx;
for my $i (1 .. 10) {
    $r_nx = $d->process_line("45.10.7.1 - - [12/Dec/2026:12:00:00 +0000] \"GET /_next/data/build123/page$i.json HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
like($r_nx->{record}{rule}, qr/\Anextjs-rsc-probe:/, 'Next.js RSC/data probe burst blocked (#1342)');

my $r_inf;
for my $p (qw(/metrics /_cat/indices /kibana)) {
    $r_inf = $d->process_line("45.10.8.1 - - [12/Dec/2026:12:00:00 +0000] \"GET $p HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
like($r_inf->{record}{rule}, qr/\Ainfra-panel-probe:/, 'multi-panel infra probe blocked (#1343)');

my $r_nuc;
for my $p (qw(/cgi-bin/test /actuator/env /geoserver/web /jmx-console/HtmlAdaptor /solr/admin)) {
    $r_nuc = $d->process_line("45.10.9.1 - - [12/Dec/2026:12:00:00 +0000] \"GET $p HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
like($r_nuc->{record}{rule}, qr/\Anuclei-template-burst:/, 'Nuclei multi-tech template burst blocked (#1347)');

my $r_rag;
for my $i (1 .. 100) {
    $r_rag = $d->process_line("45.10.10.1 - - [12/Dec/2026:12:00:00 +0000] \"GET /docs/article-$i HTTP/1.1\" 200 4096 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
like($r_rag->{record}{rule}, qr/\Arag-html-scrape:/, 'RAG HTML scraper burst blocked (#1309)');

# Bloom filter fast-path (#675), category savings (#1335), domain dominance (#1363), stale tmp sweep (#1498)
ok($d->{_banned_bloom}->might_contain('45.10.1.1'), 'Bloom filter records banned IP for O(1) short-circuit (#675)');
my $cat_sav = TrapGuard::Daemon::estimate_category_savings({ 'rag-html-scrape:100/60s' => 10, '/.env' => 20 });
ok($cat_sav->{estimated_mb_saved}{ai_scrapers} > 0 && $cat_sav->{estimated_mb_saved}{exploit_scanners} > 0, 'estimate_category_savings breaks down bandwidth saved by category (#1335)');
my $dom_dom = TrapGuard::Daemon::detect_domain_dominance({ 'attacked.test' => 90, 'quiet.test' => 10 });
ok($dom_dom->{alert} && $dom_dom->{domain} eq 'attacked.test', 'detect_domain_dominance flags >80% single-domain spike (#1363)');
my $stale_f = File::Spec->catfile($data_dir, 'old.tmp.99999');
TrapGuard::Config::write_file_atomic($stale_f, "stale", 0640);
utime($t - 7200, $t - 7200, $stale_f);
is(TrapGuard::Daemon::sweep_stale_temp_files($data_dir, 3600, $t), 1, 'sweep_stale_temp_files removes orphaned .tmp.* files (#1498)');

# 6. Fuzzing harness (#1456) & v6.9 integration artifacts
my $root = File::Spec->catdir($RealBin, '..');
my $fuzz_rc = system($^X, File::Spec->catfile($root, 'scripts', 'fuzz-logparser.pl'), '500');
is($fuzz_rc, 0, 'fuzz-logparser.pl parses 500 randomized/malformed lines with 0 crashes (#1456)');

for my $f (qw(
    t/php_store_smoke.php
    integrations/cpanel-hooks/trapguard-account-hooks.sh
    integrations/cpanel-hooks/sync-cpanel-cluster.sh
    integrations/nginx/trapguard-geo.conf
    integrations/kubernetes/networkpolicy-blocklist.sh
    integrations/bgp/exabgp-flowspec.sh
    integrations/panels/panel-adapters.sh
    scripts/build-offline-bundle.sh
    scripts/fuzz-logparser.pl
    docs/LTS_POLICY.md
)) {
    ok(-f File::Spec->catfile($root, $f), "v6.9 artifact exists: $f");
}

done_testing();
