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
use TrapGuard::MasterStore ();
use TrapGuard::RuleEngine ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
my $mdata    = File::Spec->catdir($tmp, 'mdata');
make_path($cfg_dir, $data_dir, $log_dir, $mdata);

local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}   = File::Spec->catfile($tmp, 'tg.pid');

my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'noop';
$cfg->{master_rules_sync} = JSON::PP::false;
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n/wp-config.php.bak\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);

# 1. Residential ISP 7-day decay vs Datacenter 90-day decay (#1405) & Cross-fleet campaign clustering (#1406)
my $isp_score = TrapGuard::MasterStore::compute_decayed_risk_score({ risk_score => 90, connection_type => 'isp', last_ts => time() - 10 * 86400 });
my $dc_score  = TrapGuard::MasterStore::compute_decayed_risk_score({ risk_score => 90, connection_type => 'datacenter', last_ts => time() - 10 * 86400 });
cmp_ok($isp_score, '<', $dc_score, 'residential ISP IPs decay faster (7d) than datacenter scanners (90d)');

my $ms = TrapGuard::MasterStore->new(data_dir => $mdata);
for my $n (qw(node-a node-b node-c)) {
    $ms->ingest_events([{
        ip => '45.9.20.111', action => 'permanent', rule => '.env', path => '/.env',
        method => 'GET', status => 404, ts => time(), source => 'logwatcher',
        log_source_hash => ('c' x 64),
        log_excerpt => '45.9.20.111 - - [11/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"',
    }], node => $n);
}
my $camps = $ms->detect_fleet_campaigns(3);
ok(ref($camps) eq 'ARRAY' && @{$camps} >= 1 && $camps->[0]{rule} eq '.env', 'detect_fleet_campaigns clustered multi-server attack campaign');

# 2. CDN & Webhook mock sync (#1205, #1206)
my ($cdn_ok, $cdn_msg, $cdn_n) = TrapGuard::IP::sync_cdn_ips(
    cache_file => File::Spec->catfile($data_dir, 'cdn_ips.conf'),
    fetcher => sub {
        my ($u) = @_;
        return (1, '{"addresses":["23.235.32.0/20"],"ipv6_addresses":["2a04:4e40::/32"]}', 'OK') if $u =~ /fastly/;
        return (1, '{"CLOUDFRONT_GLOBAL_IP_LIST":["13.32.0.0/15"]}', 'OK');
    },
);
ok($cdn_ok && $cdn_n >= 3, "sync_cdn_ips succeeded: $cdn_msg");

my ($wh_ok, $wh_msg, $wh_n) = TrapGuard::IP::sync_webhook_ips(
    cache_file => File::Spec->catfile($data_dir, 'webhook_ips.conf'),
    fetcher => sub {
        my ($u) = @_;
        return (1, '{"hooks":["192.30.252.0/22"]}', 'OK') if $u =~ /github/;
        return (1, '{"WEBHOOKS":["3.18.12.63"]}', 'OK');
    },
);
ok($wh_ok && $wh_n >= 2, "sync_webhook_ips succeeded: $wh_msg");

# 3. CLI v6.3 commands: config-drift, ab-test, gen-ai-policy, export-tester
my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
my $run_ctl = sub {
    open my $fh, '-|', $^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $ctl, @_ or die $!;
    local $/; my $o = <$fh>; close $fh;
    return ($? >> 8, $o // '');
};

my ($rc, $out) = $run_ctl->('config-drift', '--record', '--json');
is($rc, 0, 'config-drift --record exits 0');
($rc, $out) = $run_ctl->('config-drift', '--json');
is($rc, 0, 'config-drift detects 0 drift on unchanged config.json');

my $cand_r = File::Spec->catfile($tmp, 'cand.conf');
my $alog   = File::Spec->catfile($tmp, 'acc.log');
TrapGuard::Config::write_file_atomic($cand_r, "/.env\n/new-candidate.php\n", 0640);
TrapGuard::Config::write_file_atomic($alog, join("\n",
    '45.9.20.1 - - [11/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"',
    '45.9.20.2 - - [11/Dec/2026:12:00:00 +0000] "GET /new-candidate.php HTTP/1.1" 404 100 "-" "Mozilla/5.0"',
) . "\n", 0644);
($rc, $out) = $run_ctl->('ab-test', $cand_r, $alog, '--json');
is($rc, 0, 'ab-test --json exits 0');
my $ab = eval { JSON::PP->new->utf8->decode($out) };
is($ab->{live_matches}, 1, 'ab-test reports 1 live match');
is($ab->{candidate_matches}, 2, 'ab-test reports 2 candidate matches (+1 new)');

($rc, $out) = $run_ctl->('gen-ai-policy');
is($rc, 0, 'gen-ai-policy exits 0');
like($out, qr/User-agent: GPTBot/, 'gen-ai-policy emits robots.txt AI policy');

my $tester_html = File::Spec->catfile($tmp, 'offline_tester.html');
($rc, $out) = $run_ctl->('export-tester', $tester_html);
is($rc, 0, 'export-tester exits 0');
ok(-f $tester_html && TrapGuard::Config::read_text_file($tester_html) =~ /TrapGuard Offline Rule Tester/, 'offline single-file HTML rule tester generated');

# 4. New CVE rules in shipped config/rules.conf pass zero-FP audit
my $shipped = TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'config', 'rules.conf'));
my $aud = TrapGuard::RuleEngine::audit_rules($shipped, 1);
ok($aud->{valid} && @{$aud->{warnings}} == 0, 'v6.3 shipped rules.conf passes audit with 0 errors and 0 warnings');

# 5. Shipped v6.3 packaging & CI files exist
my $root = File::Spec->catdir($RealBin, '..');
for my $f (qw(
    .github/workflows/nightly.yml
    integrations/terraform/main.tf
    integrations/github-action/action.yml
    integrations/homebrew/trapguard-ctl.rb
    integrations/arch/PKGBUILD
    integrations/vagrant/Vagrantfile
)) {
    ok(-f File::Spec->catfile($root, $f), "v6.3 artifact exists: $f");
}

done_testing();
