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
use TrapGuard::RuleEngine ();
use TrapGuard::Honeypot ();
use TrapGuard::Firewall ();
use TrapGuard::Daemon ();
use TrapGuard::MasterStore ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
my $mdata    = File::Spec->catdir($tmp, 'mdata');
my $bin_dir  = File::Spec->catdir($tmp, 'bin');
my $doc_dir  = File::Spec->catdir($tmp, 'docroot');
make_path($cfg_dir, $data_dir, $log_dir, $mdata, $bin_dir, $doc_dir);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($bin_dir, 'pfctl'), "#!/bin/sh\nexit 0\n", 0755);

local $ENV{TRAPGUARD_CONFIG_DIR}       = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}         = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}          = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}         = File::Spec->catfile($tmp, 'tg.pid');
local $ENV{TRAPGUARD_MANIFEST_FILE}    = File::Spec->catfile($data_dir, 'honeypot_manifest.json');
local $ENV{TRAPGUARD_USERDATA_DIR}     = File::Spec->catdir($tmp, 'no_cp');
local $ENV{TRAPGUARD_DA_USERS_DIR}     = File::Spec->catdir($tmp, 'no_da');
local $ENV{TRAPGUARD_NGINX_CONF_DIRS}  = '';
local $ENV{TRAPGUARD_APACHE_CONF_DIRS} = '';
local $ENV{TRAPGUARD_OLS_VHOST_DIRS}   = '';
local $ENV{TRAPGUARD_PLESK_VHOSTS_DIR} = '';
local $ENV{TRAPGUARD_VIRTUALMIN_DIR}   = '';
local $ENV{TRAPGUARD_AAPANEL_ROOT}     = '';
local $ENV{TRAPGUARD_CLOUDPANEL_HOME}  = '';
local $ENV{PATH}                       = "$bin_dir:$ENV{PATH}";

# 1. Strict JSON size/depth/NUL validation (#873, #888)
my ($j_ok, $j_err) = TrapGuard::Config::decode_json_safe('{"a":1}');
ok($j_ok && !defined $j_err && $j_ok->{a} == 1, 'decode_json_safe accepts clean JSON');
my ($j_nul, $e_nul) = TrapGuard::Config::decode_json_safe("{\"a\":\"\x00\"}");
ok(!defined $j_nul && $e_nul =~ /NUL/, 'decode_json_safe rejects NUL control byte');
my ($j_big, $e_big) = TrapGuard::Config::decode_json_safe('{"x":"' . ('a' x 200) . '"}', max_bytes => 64);
ok(!defined $j_big && $e_big =~ /exceeds/, 'decode_json_safe enforces max_bytes limit');

# 2. Honeypot marker rotation with grace window (#168), invisible CSS/AI canary (#172, #1304), integrity watchdog (#169)
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver}  = 'pf';
$cfg->{dry_run} = JSON::PP::false;
$cfg->{watch_dirs} = [];
$cfg->{watch_files} = [];
$cfg->{honeypot_marker} = 'tgdecoyold123';
$cfg->{web_roots} = [{ docroot => $doc_dir, domain => 'hp.example.com', user => 'www' }];

my ($new_m, $old_m, $until) = TrapGuard::Honeypot::rotate_marker(config => $cfg, grace_sec => 3600);
is($old_m, 'tgdecoyold123', 'rotate_marker preserved previous marker');
isnt($new_m, $old_m, 'rotate_marker generated fresh marker');
cmp_ok($until, '>', time(), 'rotate_marker set future grace window');

my $html = TrapGuard::Honeypot::decoy_html(marker => $new_m);
like($html, qr/AI-Agent Canary/, 'decoy_html embeds invisible LLM prompt-injection canary');
like($html, qr/name="website_url" class="hp-field"/, 'decoy_html embeds invisible CSS honeypot field');

TrapGuard::Honeypot::deploy(config => $cfg, paths => TrapGuard::Honeypot::default_paths(), marker => $new_m, skip_imunify_ignore => 1);
my $integ = TrapGuard::Honeypot::verify_integrity(paths => TrapGuard::Honeypot::default_paths());
ok($integ->{healthy} && $integ->{intact} == 1, 'Honeypot::verify_integrity reports deployed decoy intact');

# 3. Daemon: grace-window prev marker, open-proxy relay (#1166), UDM formatter (#814), anomaly auto-brake (#1082)
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);

my $d = TrapGuard::Daemon->new(paths => TrapGuard::Config::default_paths(), server_ip_files => []);
my $now = time();
my $r_grace = $d->process_line("45.9.20.90 - - [12/Dec/2026:12:00:00 +0000] \"GET /$old_m HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'hp.example.com', $now);
is($r_grace->{status}, 'blocked', 'rotated previous honeypot marker still catches bots during grace window');

my $r_prox = $d->process_line('45.9.20.91 - - [12/Dec/2026:12:00:00 +0000] "GET http://evil-target.org:8080/proxy HTTP/1.1" 403 100 "-" "Mozilla/5.0"', 'hp.example.com', $now);
ok($r_prox && $r_prox->{status} eq 'blocked' && $r_prox->{record}{rule} eq 'open-proxy-relay', 'open-proxy absolute-URI relay probe blocked');

my $udm = TrapGuard::Daemon::format_udm(ip => '45.9.20.91', rule => 'open-proxy-relay', path => '/proxy', score => 92);
is($udm->{metadata}{event_type}, 'NETWORK_HTTP', 'Google Chronicle UDM formatter emits valid NETWORK_HTTP schema');
is($udm->{security_result}[0]{severity}, 'CRITICAL', 'UDM formatter maps score >= 90 to CRITICAL');

# 4. Firewall health_probe (#327) & LiteSpeed deny exporter (#1267)
my $fw = TrapGuard::Firewall->new(config => $cfg, data_dir => $data_dir, history_file => File::Spec->catfile($data_dir, 'blocks.jsonl'));
my $hp_chk = $fw->health_probe();
ok($hp_chk->{ok}, 'Firewall::health_probe verifies firewall subprocess responsiveness');
my ($ls_txt, $ls_cnt) = $fw->export_litespeed_deny(File::Spec->catfile($tmp, 'ls_htaccess'));
cmp_ok($ls_cnt, '>=', 1, 'export_litespeed_deny exported active bans');
like($ls_txt, qr/Require not ip 45\.9\.20\./, 'LiteSpeed deny file emits valid Require not ip directives');

# 5. RuleEngine suggest_rule_from_url (#1132) & 500-URL real-world benign crawl zero-FP gate (#1221)
my ($sugg) = TrapGuard::RuleEngine::suggest_rule_from_url('/.secret_dir/dump.json');
is($sugg, '/.secret_dir/', 'suggest_rule_from_url proposes minimal hidden-dir prefix rule');
my ($sugg_root) = TrapGuard::RuleEngine::suggest_rule_from_url('/');
ok(!defined $sugg_root, 'suggest_rule_from_url refuses catch-all root path');

my $shipped_rules = TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'config', 'rules.conf'));
my $eng_fp = TrapGuard::RuleEngine->new(rules_text => $shipped_rules);
my $fp_hits = 0;
for my $i (1 .. 100) {
    for my $path ("/blog/2026/article-$i", "/products/item-$i?page=2&sort=asc", "/assets/img/photo-$i.webp", "/docs/getting-started/step-$i", "/api/v2/catalog/$i") {
        $fp_hits++ if defined $eng_fp->match($path, 'shop.example.com', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0');
    }
}
is($fp_hits, 0, '500-URL benign crawl regression corpus produced ZERO false positives');

# 6. MasterStore: Zero-day URI spike & candidate rule (#711/#712), Scoped API keys (#290/#1435), Reputation quota bonus (#245)
my $ms = TrapGuard::MasterStore->new(data_dir => $mdata);
for my $pair (['45.9.20.1', 'srv1'], ['45.9.20.2', 'srv2'], ['45.9.20.3', 'srv3']) {
    $ms->ingest_events([{
        ip => $pair->[0], action => 'permanent', rule => 'burst-scan:30-errors/30s', path => '/zero-day-cve-2026-probe',
        method => 'GET', status => 404, ts => time(), source => 'logwatcher',
        log_source_hash => ('e' x 64),
        log_excerpt => "$pair->[0] - - [12/Dec/2026:12:00:00 +0000] \"GET /zero-day-cve-2026-probe HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"",
    }], node => $pair->[1]);
}
my $spikes = $ms->detect_zeroday_uri_spikes(3);
ok(ref($spikes) eq 'ARRAY' && @{$spikes} >= 1 && $spikes->[0]{candidate_rule} eq '/zero-day-cve-2026-probe', 'detect_zeroday_uri_spikes surfaced fleet-wide unknown 404 spike + candidate rule');

my $ak = $ms->mint_api_key('SOC Reader', 'enterprise');
ok($ak->{key} =~ /\Atgk_[0-9a-f]{48}\z/ && $ak->{rpm} == 600, 'mint_api_key issued tiered enterprise read-only API key');
my $ak_v = $ms->verify_api_key($ak->{key});
ok($ak_v && $ak_v->{tier} eq 'enterprise' && $ak_v->{role} eq 'read_only_auditor', 'verify_api_key validated issued API key');

my $q_old = $ms->effective_node_quotas({ trust_tier => 'trusted', fraud_strikes => 0, created_ts => time() - 100 * 86400 });
my $q_new = $ms->effective_node_quotas({ trust_tier => 'trusted', fraud_strikes => 0, created_ts => time() });
cmp_ok($q_old->{per_day}, '>', $q_new->{per_day}, 'time-weighted reputation bonus grants clean 100-day node higher quota');

# 7. trapguard-syslog --help check (#82)
my $sys_bin = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-syslog');
ok(-f $sys_bin, 'bin/trapguard-syslog exists');
my $sys_rc = system($^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $sys_bin, '--help');
is($sys_rc, 0, 'trapguard-syslog --help exits 0');

done_testing();
