#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use Test::More;
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use IO::Socket::INET ();
use HTTP::Tiny ();
use JSON::PP ();
use Time::HiRes qw(sleep);

use TrapGuard::Config ();
use TrapGuard::Daemon ();
use TrapGuard::Firewall ();
use TrapGuard::Honeypot ();
use TrapGuard::MasterStore ();
use TrapGuard::UI ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
my $bin_dir  = File::Spec->catdir($tmp, 'bin');
my $doc_ok   = File::Spec->catdir($tmp, 'doc_ok');
my $doc_ex   = File::Spec->catdir($tmp, 'doc_ex');
my $mdata    = File::Spec->catdir($tmp, 'mdata');
make_path($cfg_dir, $data_dir, $log_dir, $bin_dir, $doc_ok, $doc_ex, $mdata);

local $ENV{TRAPGUARD_CONFIG_DIR}   = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}     = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}      = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}     = File::Spec->catfile($tmp, 'tg.pid');
local $ENV{TRAPGUARD_MANIFEST_FILE}= File::Spec->catfile($data_dir, 'honeypot_manifest.json');
local $ENV{TRAPGUARD_USERDATA_DIR} = File::Spec->catdir($tmp, 'no_cpanel');
local $ENV{TRAPGUARD_DA_USERS_DIR} = File::Spec->catdir($tmp, 'no_da');
local $ENV{TRAPGUARD_NGINX_CONF_DIRS}  = '';
local $ENV{TRAPGUARD_APACHE_CONF_DIRS} = '';
local $ENV{TRAPGUARD_OLS_VHOST_DIRS}   = '';
local $ENV{TRAPGUARD_PLESK_VHOSTS_DIR} = '';
local $ENV{TRAPGUARD_VIRTUALMIN_DIR}   = '';
local $ENV{TRAPGUARD_AAPANEL_ROOT}     = '';
local $ENV{TRAPGUARD_CLOUDPANEL_HOME}  = '';

my $paths = TrapGuard::Config::default_paths();
my $fw_log = File::Spec->catfile($tmp, 'fw.log');

# Mock fail2ban (intentionally DOWN!) + nft (UP) to test hot-fallback (#145)
TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($bin_dir, 'fail2ban-client'),
    "#!/bin/sh\necho 'ERROR Failed to access socket path: is fail2ban running?' >&2\nexit 255\n",
    0755,
);
TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($bin_dir, 'nft'),
    "#!/bin/sh\necho \"nft \$*\" >> \"$fw_log\"\nexit 0\n",
    0755,
);
TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($bin_dir, 'pfctl'),
    "#!/bin/sh\necho \"pfctl \$*\" >> \"$fw_log\"\nexit 0\n",
    0755,
);
local $ENV{PATH} = "$bin_dir:$ENV{PATH}";

# 1. Firewall hot-fallback (fail2ban down -> nftables fallback) & CIDR /24 auto-promotion (#142, #145)
my $cfg_fb = TrapGuard::Config::defaults();
$cfg_fb->{driver} = 'fail2ban';
my $fw_fb = TrapGuard::Firewall->new(config => $cfg_fb, data_dir => $data_dir, history_file => $paths->{history_file});
my $fb_res = $fw_fb->ban_ip(ip => '45.9.20.44', domain => 'ex.com', path => '/.env', rule => '.env');
ok($fb_res->{ok} && $fb_res->{status} eq 'blocked' && $fb_res->{message} =~ /hot-fallback\(nftables\)/, 'fail2ban socket error cleanly hot-falls back to nftables');

# 2. Daemon: fast_static_skip, category_threshold, subnet_autopromote, quiet hours
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver}  = 'pf';
$cfg->{dry_run} = JSON::PP::false;
$cfg->{watch_dirs} = [];
$cfg->{watch_files} = [];
$cfg->{category_threshold} = { noisy_cat => 2 };
$cfg->{subnet_autopromote_enabled}   = JSON::PP::true;
$cfg->{subnet_autopromote_threshold} = 3;
$cfg->{subnet_autopromote_ttl}       = 1800;
$cfg->{honeypot_exclude_domains}     = ['skip-hp.example.com'];
$cfg->{web_roots} = [
    { docroot => $doc_ok, domain => 'active-hp.example.com', user => 'www' },
    { docroot => $doc_ex, domain => 'skip-hp.example.com',   user => 'www' },
];
TrapGuard::Config::save_config($cfg, $paths->{config_file});
TrapGuard::Config::write_file_atomic($paths->{rules_file}, "# \@section noisy_cat | Noisy | on | Test\n/noisy-item\n# \@end-section\n/.env\n", 0640);
TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, "", 0640);
TrapGuard::Config::write_file_atomic($paths->{exclusions_file}, "", 0640);

my $d = TrapGuard::Daemon->new(paths => $paths, server_ip_files => []);
my $t = 1765100000;

# Fast static skip
ok(!defined $d->process_line('45.9.20.50 - - [07/Dec/2026:12:00:00 +0000] "GET /img/hero.webp HTTP/1.1" 200 4096 "-" "Mozilla/5.0 Chrome/131"', 'ex.com', $t), 'fast_static_skip short-circuits 200 .webp clean browser hit');

# Per-category hit threshold (noisy_cat requires 2 hits)
my $r_cat1 = $d->process_line('45.9.20.51 - - [07/Dec/2026:12:00:00 +0000] "GET /noisy-item HTTP/1.1" 404 100 "-" "Mozilla/5.0"', 'ex.com', $t);
is($r_cat1->{status}, 'below_threshold', 'category_threshold=2 holds on first hit');
my $r_cat2 = $d->process_line('45.9.20.51 - - [07/Dec/2026:12:00:01 +0000] "GET /noisy-item HTTP/1.1" 404 100 "-" "Mozilla/5.0"', 'ex.com', $t + 1);
is($r_cat2->{status}, 'blocked', 'category_threshold=2 bans on second hit');

# CIDR /24 auto-promotion on 3 distinct attackers in 198.51.100.0/24
for my $last (11, 12, 13) {
    $d->process_line("198.51.100.$last - - [07/Dec/2026:12:00:01 +0000] \"GET /.env HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t + 2);
}
my $fw_calls = TrapGuard::Config::read_text_file($fw_log);
like($fw_calls, qr/pfctl -t trapguard -T add 198\.51\.100\.0\/24/, 'CIDR /24 auto-promotion triggered temporary /24 ban after 3 attackers');

# Webhook quiet hours helper
ok(TrapGuard::Daemon::_in_quiet_hours('00:00-23:59', $t), '_in_quiet_hours matches active UTC window');
ok(!TrapGuard::Daemon::_in_quiet_hours('', $t), '_in_quiet_hours false when unset');

# 3. Honeypot: custom decoy.tmpl (#180), honeypot_exclude_domains (#179), audit (#1084), repair (#194)
TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($cfg_dir, 'decoy.tmpl'),
    "<!DOCTYPE html><meta name=\"robots\" content=\"noindex, nofollow\"><title>Staff Login</title><form action=\"/{{MARKER}}\"></form>\n",
    0644,
);
my $aud = TrapGuard::Honeypot::audit(config => $cfg, paths => TrapGuard::Honeypot::default_paths());
is(scalar(@{$aud->{eligible}}), 1, 'Honeypot::audit found 1 eligible docroot without planting files');
is(scalar(@{$aud->{skipped}}),  1, 'Honeypot::audit skipped honeypot_exclude_domains entry');

my ($dep, $skip, $err) = TrapGuard::Honeypot::deploy(config => $cfg, paths => TrapGuard::Honeypot::default_paths(), marker => 'tgdecoycustom1', skip_imunify_ignore => 1);
is($dep, 1, 'Honeypot::deploy planted 1 custom template decoy');
like(TrapGuard::Config::read_text_file(File::Spec->catfile($doc_ok, 'login.php')), qr/action="\/tgdecoycustom1"/, 'custom decoy.tmpl template applied with {{MARKER}} substituted');

unlink File::Spec->catfile($doc_ok, 'login.php');
my $rep = TrapGuard::Honeypot::repair(paths => TrapGuard::Honeypot::default_paths());
is($rep->{pruned_missing}, 1, 'Honeypot::repair pruned deleted decoy from manifest');

# 4. CLI: verify-integrity, benchmark --percentiles, init --yes
my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
my $run_ctl = sub {
    open my $fh, '-|', $^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $ctl, @_ or die $!;
    local $/; my $o = <$fh>; close $fh;
    return ($? >> 8, $o // '');
};
my ($rc, $out) = $run_ctl->('verify-integrity', '--record', '--json');
is($rc, 0, 'verify-integrity --record exits 0');
($rc, $out) = $run_ctl->('verify-integrity', '--json');
is($rc, 0, 'verify-integrity passes CLEAN on unmodified bin/lib');

($rc, $out) = $run_ctl->('benchmark', '--lines', '200', '--percentiles', '--json');
is($rc, 0, 'benchmark --percentiles --json exits 0');
my $bj = eval { JSON::PP->new->utf8->decode($out) };
ok(ref($bj) eq 'HASH' && defined $bj->{latency}{p99_us}, 'benchmark reports p50/p95/p99 latency microseconds');

# 5. UI: Dark Mode button + Suppress Rule action
my $csrf = TrapGuard::UI::csrf_token($paths, 'cpsess_v61');
my $st_ui = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    body        => "csrf_token=$csrf&tab=activity&action=suppress_rule&rule=%2F.env",
    session_key => 'cpsess_v61',
);
my $html = TrapGuard::UI::render_body($st_ui);
like($html, qr/tgToggleDark/, 'Admin UI includes Dark Mode toggle');
like($html, qr/Suppressed rule &#39;\/\.env&#39;/, 'Admin UI one-click Suppress Rule action succeeded');

# 6. Portal new feeds: /feeds/top-rules.json, /feeds/honeypot.xml, /feeds/sqli.xml
my $store = TrapGuard::MasterStore->new(data_dir => $mdata);
$store->ingest_events([{
    ip => '45.9.20.99', action => 'permanent', rule => 'honeypot-decoy-login', path => '/login.php',
    method => 'POST', status => 200, ts => time(), source => 'logwatcher',
    log_source_hash => ('a' x 64),
    log_excerpt => '45.9.20.99 - - [07/Dec/2026:12:00:00 +0000] "POST /login.php HTTP/1.1" 200 120 "-" "Mozilla/5.0"',
}], node => 'seed-node');

my $pprobe = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp');
my $pport  = $pprobe->sockport;
close $pprobe;
my $portal_bin = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-portal');
system(qq{"$^X" "$portal_bin" --host 127.0.0.1 --port $pport --data-dir "$mdata" --public-url http://127.0.0.1:$pport >/dev/null 2>&1 &});
my $pup = 0;
for (1 .. 50) {
    my $r = HTTP::Tiny->new(timeout => 1)->get("http://127.0.0.1:$pport/healthz");
    if ($r->{success}) { $pup = 1; last; }
    sleep(0.1);
}
ok($pup, 'trapguard-portal started for v6.1 feeds test');
my $http = HTTP::Tiny->new(timeout => 4);
for my $ep (qw(/feeds/top-rules.json /feeds/honeypot.xml /feeds/sqli.xml)) {
    my $r = $http->get("http://127.0.0.1:$pport$ep");
    is($r->{status}, 200, "GET $ep returns 200");
}
system("pkill -f 'trapguard-portal --host 127.0.0.1 --port $pport' >/dev/null 2>&1");

done_testing();
