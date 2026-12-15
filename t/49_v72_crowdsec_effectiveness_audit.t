#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use Test::More;
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Digest::SHA qw(sha256_hex);
use JSON::PP ();

use TrapGuard::Config ();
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

local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}   = File::Spec->catfile($tmp, 'tg.pid');
local $ENV{PATH}                 = "$bin_dir:$ENV{PATH}";

# 1. RuleEngine: SHA-256 rule feed verification (#1123) & ReDoS latency check (#988)
my $sample_feed = "/.env\n/wp-config.php.bak\n";
ok(TrapGuard::RuleEngine::verify_rule_feed_sha256($sample_feed, sha256_hex($sample_feed))->{ok},
   'verify_rule_feed_sha256 validates matching digest (#1123)');
ok(!TrapGuard::RuleEngine::verify_rule_feed_sha256($sample_feed, '0' x 64)->{ok},
   'verify_rule_feed_sha256 rejects tampered feed (#1123)');

my $eng = TrapGuard::RuleEngine->new(rules_text => TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'config', 'rules.conf')));
my $rd = $eng->check_redos_latency(max_ms => 5.0);
ok($rd->{ok} && $rd->{checked} > 0, "check_redos_latency passes on full rules.conf ($rd->{checked} regexes) (#988)");

# 2. Firewall: drop-counter hammering TTL (#1296, #1297), Imunify coexistence (#1077), FIPS crypto audit (#1399)
my $delta = TrapGuard::Firewall::check_drop_counter_delta(100, 260, 60);
ok($delta->{delta_packets} == 160 && $delta->{packets_per_min} == 160 && $delta->{hammering},
   'check_drop_counter_delta computes packets/min (#1296)');
my $ext_hi = TrapGuard::Firewall::should_extend_hammering_ttl(100, 260, 60, 3600);
ok($ext_hi->{extend} && $ext_hi->{new_ttl_sec} == 7200, 'should_extend_hammering_ttl extends TTL for >100 ppm hammering (#1297)');
my $ext_lo = TrapGuard::Firewall::should_extend_hammering_ttl(100, 120, 60, 3600);
ok(!$ext_lo->{extend} && $ext_lo->{new_ttl_sec} == 3600, 'should_extend_hammering_ttl ignores quiet banned IP');
ok(TrapGuard::Firewall::is_imunify_already_dropped('45.10.22.5', "45.10.22.5\n"), 'is_imunify_already_dropped detects Imunify duplicate (#1077)');
ok(!TrapGuard::Firewall::is_imunify_already_dropped('45.10.22.6', "45.10.22.5\n"), 'is_imunify_already_dropped allows non-listed IP');

my $fips = TrapGuard::Firewall::check_fips_crypto_audit(File::Spec->catdir($RealBin, '..', 'lib', 'TrapGuard'));
ok($fips->{ok} && $fips->{checked} >= 15, "check_fips_crypto_audit confirms zero MD5/SHA1 across $fips->{checked} modules (#1399)");

# 3. Daemon: calibrate_thresholds (#1193), detect_journald_ratelimit (#1074), blocks_summary (#1039),
#    multistage-chain-24 (#1190), zero-asset-scraper (#1319)
my $cal = TrapGuard::Daemon::calibrate_thresholds([10, 12, 11, 14, 13, 12, 15]);
ok($cal->{p95_baseline} >= 14 && $cal->{burst_scan_threshold} >= 20 && $cal->{error_ratio_min_reqs} >= 25,
   'calibrate_thresholds computes 7-day rolling baseline (#1193)');
my $jl = TrapGuard::Daemon::detect_journald_ratelimit("RateLimitBurst=1000\nRateLimitIntervalSec=30s\n");
ok($jl->{rate_limited} && $jl->{burst} == 1000, 'detect_journald_ratelimit parses journald.conf (#1074)');
my $sum_f = File::Spec->catfile($data_dir, 'blocks_summary.json');
my $sum_n = TrapGuard::Daemon::update_blocks_summary_index($sum_f, { domain => 'ex.com', rule => '/.env' });
is($sum_n, 1, 'update_blocks_summary_index increments incremental summary (#1039)');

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

# Multi-stage /24 recon + CVE probe chain (#1190)
$d->process_line('45.10.40.1 - - [15/Dec/2026:12:00:00 +0000] "GET /server-status HTTP/1.1" 404 100 "-" "Scanner"', 'ex.com', $t);
my $r_ms = $d->process_line('45.10.40.4 - - [15/Dec/2026:12:00:03 +0000] "GET /cgi-bin/eval-stdin.php HTTP/1.1" 404 100 "-" "Scanner"', 'ex.com', $t);
ok($r_ms && $r_ms->{status} eq 'blocked' && $r_ms->{record}{rule} =~ /\Amultistage-chain-24:/,
   'multistage-chain-24 blocks /24 recon+CVE chain (#1190)');

# Zero-asset HTML-only stealth scraper (#1319) using non-sequential slugs so idor-enum doesn't overlap
my @slugs = qw(alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november oscar papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu amber coral jade onyx);
my $r_za;
for my $s (@slugs) {
    $r_za = $d->process_line("45.10.41.5 - - [15/Dec/2026:12:00:00 +0000] \"GET /guides/$s HTTP/1.1\" 200 4096 \"-\" \"Mozilla/5.0 Chrome/130\"", 'ex.com', $t);
}
ok($r_za && $r_za->{status} eq 'blocked' && $r_za->{record}{rule} =~ /\Azero-asset-scraper:/,
   'zero-asset-scraper blocks 30+ HTML pages with zero CSS/JS/img fetches (#1319)');

# Browser that loads a real asset (.css) is NOT flagged as zero-asset-scraper
$d->process_line('45.10.42.5 - - [15/Dec/2026:12:00:00 +0000] "GET /static/app.css HTTP/1.1" 200 1024 "-" "Mozilla/5.0"', 'ex.com', $t);
my $r_legit;
for my $s (@slugs) {
    $r_legit = $d->process_line("45.10.42.5 - - [15/Dec/2026:12:00:00 +0000] \"GET /guides/$s HTTP/1.1\" 200 4096 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
ok(!defined $r_legit, 'zero-asset-scraper skips normal browser that loaded CSS/assets');

# 4. MasterStore: rule effectiveness (#1145), botnet clustering (#710), appeal transparency log (#1419)
my $ms = TrapGuard::MasterStore->new(data_dir => File::Spec->catdir($tmp, 'master_data'));
my $raw_tok = 'tg_v72_' . ('a' x 40);
$ms->register_server_token($raw_tok, server_id => 'v72-node', status => 'active', trust_level => 'trusted');
my $auth = $ms->authenticate_agent($raw_tok);
my $settings = $ms->get_security_settings();
for my $v72_rule ('multistage-chain-24:4/120s', 'zero-asset-scraper:30-html/60s') {
    my ($ok, $err) = $ms->verify_event_evidence({
        ip => '45.10.45.1', rule => $v72_rule, method => 'GET', path => '/guides/onyx', status => 200,
        source => 'logwatcher',
        log_excerpt => '45.10.45.1 - - [15/Dec/2026:12:00:00 +0000] "GET /guides/onyx HTTP/1.1" 200 100 "-" "Bot"',
        log_source_hash => sha256_hex('x'),
    }, $auth, $settings);
    ok($ok, "MasterStore verifies v7.2 rule '$v72_rule' (err=" . ($err // '') . ")");
}
my $eff = $ms->compute_rule_effectiveness(10);
ok(ref($eff) eq 'ARRAY', 'MasterStore::compute_rule_effectiveness returns arrayref (#1145)');
my $bot = $ms->cluster_botnet_campaigns(2);
ok(ref($bot) eq 'ARRAY', 'MasterStore::cluster_botnet_campaigns returns arrayref (#710)');
my $applog = $ms->public_appeal_transparency_log(10);
ok(ref($applog) eq 'ARRAY', 'MasterStore::public_appeal_transparency_log returns arrayref (#1419)');

# 5. UI: reseller & DirectAdmin scoped dashboards (#564, #1360, #395, #1359)
my $res_html = TrapGuard::UI::render_reseller_scoped_dashboard('resellerA', ['a.test'], [
    { ip => '45.10.50.1', domain => 'a.test', rule => '/.env' },
    { ip => '45.10.50.2', domain => 'other.test', rule => '/.env' },
]);
like($res_html, qr/45\.10\.50\.1/, 'reseller scoped dashboard includes owned domain block (#564)');
unlike($res_html, qr/45\.10\.50\.2/, 'reseller scoped dashboard hides non-owned domain block (#1360)');
my $da_html = TrapGuard::UI::render_directadmin_user_widget('dauser1', ['da.test'], [
    { ip => '45.10.50.3', domain => 'da.test', rule => '/.env' },
]);
like($da_html, qr/DirectAdmin:dauser1/, 'DirectAdmin user widget renders scoped summary (#1359)');

# 6. CLI commands: fips-audit, redos-check, calibrate
my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
my $run_ctl = sub {
    open my $fh, '-|', $^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $ctl, @_ or die $!;
    local $/; my $o = <$fh>; close $fh;
    return ($? >> 8, $o // '');
};
my ($rc, $out) = $run_ctl->('fips-audit');
is($rc, 0, 'trapguard-ctl fips-audit exits 0 (#1399)');
($rc, $out) = $run_ctl->('redos-check');
is($rc, 0, 'trapguard-ctl redos-check exits 0 (#988)');
($rc, $out) = $run_ctl->('calibrate');
is($rc, 0, 'trapguard-ctl calibrate exits 0 (#1193)');

# 7. v7.2 artifacts
my $root = File::Spec->catdir($RealBin, '..');
for my $f (qw(
    scripts/verify-release.pl
    scripts/dr-gameday-drill.sh
    scripts/export-academic-dataset.pl
    integrations/cloudflare/turnstile-challenge.js
    integrations/cpanel-hooks/prekillacct-cleanup.sh
    docs/audits/2026-SECURITY-AUDIT.md
)) {
    ok(-f File::Spec->catfile($root, $f), "v7.2 artifact exists: $f");
}

done_testing();
