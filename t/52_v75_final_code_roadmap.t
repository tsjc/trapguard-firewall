#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use Test::More;
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);

use TrapGuard::Config ();
use TrapGuard::LogWatcher ();
use TrapGuard::LogDiscovery ();
use TrapGuard::MasterClient ();
use TrapGuard::Daemon ();
use TrapGuard::UI ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
make_path($cfg_dir, $data_dir, $log_dir);

local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}   = File::Spec->catfile($tmp, 'tg.pid');

# 1. LogWatcher event backend & multi-worker sharding (#76, #92, #674, #699, #1017, #1018)
my $be = TrapGuard::LogWatcher::detect_event_backend();
ok($be->{backend} =~ /\A(?:inotify|kqueue|stat_poll)\z/, "detect_event_backend returns valid backend ($be->{backend})");
my @all_paths = map { "/var/log/dom$_.log" } (1..12);
my $s0 = TrapGuard::LogWatcher::shard_paths(\@all_paths, 0, 3);
my $s1 = TrapGuard::LogWatcher::shard_paths(\@all_paths, 1, 3);
my $s2 = TrapGuard::LogWatcher::shard_paths(\@all_paths, 2, 3);
is(scalar(@$s0) + scalar(@$s1) + scalar(@$s2), 12, 'shard_paths partitions all 12 logs across 3 workers without loss (#92)');
ok(@$s0 > 0 && @$s1 > 0 && @$s2 > 0, 'shard_paths distributes load across every shard (#674)');

# 2. LogDiscovery cPanel UAPI fallback & CloudLinux LVE (#586, #592)
my $uapi = TrapGuard::LogDiscovery::discover_cpanel_uapi_domains();
is(ref($uapi), 'ARRAY', 'discover_cpanel_uapi_domains returns arrayref safely (#592)');
my $lve = TrapGuard::LogDiscovery::detect_cloudlinux_lve();
ok(exists $lve->{cloudlinux_lve} && exists $lve->{cagefs_enabled}, 'detect_cloudlinux_lve reports LVE capability (#586)');

# 3. MasterClient offline Ed25519 verification (#792)
my ($ev_ok, $ev_msg) = TrapGuard::MasterClient::verify_ed25519_bundle('', '', '');
ok(!$ev_ok && $ev_msg =~ /Missing/, 'verify_ed25519_bundle rejects missing inputs cleanly (#792)');

# 4. Daemon robots trap correlation, RFC 5424 syslog, RO-root check, monthly bandwidth ROI (#693, #833, #1088, #1191)
ok(TrapGuard::Daemon::detect_robots_trap_hit('/tg-trap-do-not-visit/', '/tg-trap-do-not-visit/'), 'detect_robots_trap_hit matches Disallow trap path (#1191)');
ok(!TrapGuard::Daemon::detect_robots_trap_hit('/about', '/tg-trap-do-not-visit/'), 'detect_robots_trap_hit ignores normal paths');
my $sl = TrapGuard::Daemon::format_syslog_rfc5424(ip => '45.9.20.44', rule => '/.env', domain => 'ex.com', host => 'web01');
like($sl, qr/\A<132>1 .* web01 trapguardd .* \[trapguard\@32473 ip="45\.9\.20\.44" rule="\/\.env" domain="ex\.com"\]/, 'format_syslog_rfc5424 formats valid RFC 5424 message (#833)');
my $ro = TrapGuard::Daemon::check_read_only_root(TrapGuard::Config::default_paths());
ok($ro->{immutable_root_ready} && $ro->{data_dir} eq $data_dir, 'check_read_only_root validates mutable state under data_dir (#1088)');
my $roi = TrapGuard::Daemon::compute_monthly_bandwidth_roi(500);
ok($roi->{gb_saved_month} > 0 && $roi->{estimated_requests} == 90000, 'compute_monthly_bandwidth_roi calculates GB/month saved (#693)');

# 5. UI: DirectAdmin user table (#590), WHM self-updater (#595), 30/90/365 trend toggle (#295)
like(TrapGuard::UI::render_da_user_attack_table_html([{ user => 'alice', domain => 'a.test' }, { user => 'alice', domain => 'b.test' }, { user => 'bob', domain => 'c.test' }]), qr/alice.*>2<.*bob.*>1</s, 'render_da_user_attack_table_html renders per-user breakdown (#590)');
like(TrapGuard::UI::render_whm_self_update_card_html('7.5.0', '7.5.0', 'stable'), qr/Zero-Downtime Self-Updater.*7\.5\.0/s, 'render_whm_self_update_card_html renders updater card (#595)');
like(TrapGuard::UI::render_30_90_365_trend_toggle_html(90), qr/30 Days.*90 Days.*1 Year/s, 'render_30_90_365_trend_toggle_html renders trend selector (#295)');

# 6. CLI: whois-xarf (#943, #1413) and cve-release-notes (#1137)
my $cfg = TrapGuard::Config::defaults();
$cfg->{watch_dirs} = [];
$cfg->{watch_files} = [];
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env # cve=CVE-2026-1234\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);

my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
my $run_ctl = sub {
    open my $fh, '-|', $^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $ctl, @_ or die $!;
    local $/; my $o = <$fh>; close $fh;
    return ($? >> 8, $o // '');
};
my ($rc, $out) = $run_ctl->('whois-xarf', '45.9.20.44');
is($rc, 0, 'trapguard-ctl whois-xarf exits 0 (#943, #1413)');
like($out, qr/"Source_IP"\s*:\s*"45\.9\.20\.44"/, 'whois-xarf emits RFC 5965 / X-ARF JSON payload');

($rc, $out) = $run_ctl->('cve-release-notes');
is($rc, 0, 'trapguard-ctl cve-release-notes exits 0 (#1137)');
like($out, qr/CVE-2026-1234.*nvd\.nist\.gov/, 'cve-release-notes links CVEs to NVD advisories');

# 7. v7.5 systemd, middleware, edge, browser extension, Sentinel, backup, relay, CI & docs artifacts
my $root = File::Spec->catdir($RealBin, '..');
for my $f (qw(
    systemd/trapguard-restore.service
    systemd/trapguard-hardened.conf
    integrations/middleware/rack_trapguard.rb
    integrations/middleware/tower_trapguard.rs
    integrations/edge/cloudflare-worker-feed-mirror.js
    integrations/browser-extension/manifest.json
    integrations/browser-extension/background.js
    integrations/sentinel/sentinel-dcr-template.json
    scripts/encrypted-backup-restore.sh
    scripts/master-relay-sync.sh
    .github/workflows/security-gitops.yml
    docs/SECURITY_OPS_AND_ECOSYSTEM.md
)) {
    ok(-f File::Spec->catfile($root, $f), "v7.5 artifact exists: $f");
}

done_testing();
