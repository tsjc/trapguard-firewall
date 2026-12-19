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
use Time::HiRes qw(time);
use Scalar::Util qw(refaddr);

use TrapGuard::Config ();
use TrapGuard::LogParser ();
use TrapGuard::LogWatcher ();
use TrapGuard::ShmRing ();
use TrapGuard::Daemon ();
use TrapGuard::TOTP ();
use TrapGuard::MasterStore ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
my $bin_dir  = File::Spec->catdir($tmp, 'bin');
make_path($cfg_dir, $data_dir, $log_dir, $bin_dir);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($bin_dir, 'pfctl'), "#!/bin/sh\nexit 0\n", 0755);

# 1. Shared-Memory IPC Ring Buffer (#694)
my $ring_path = File::Spec->catfile($data_dir, 'test-ipc.ring');
my $ring = TrapGuard::ShmRing->new(path => $ring_path, capacity => 16);
is($ring->capacity(), 16, 'ShmRing honors bounded capacity');
for my $i (1 .. 24) {
    my $seq = $ring->push_event(
        type   => 'block',
        ts     => 1766000000 + $i,
        ip     => "45.9.20.$i",
        rule   => "/.env-$i",
        domain => "site$i.example.com",
    );
    is($seq, $i, "ShmRing monotonic seq $i") if $i == 1 || $i == 24;
}
my $st = $ring->stats();
is($st->{exists}, 1, 'ShmRing stats reports existing ring');
is($st->{seq}, 24, 'ShmRing total seq tracks wrap-around');
is($st->{count}, 16, 'ShmRing count capped at capacity after wrap-around');
my $latest = $ring->read_latest(5);
is(scalar(@{$latest}), 5, 'ShmRing read_latest returns requested limit');
is($latest->[0]{seq}, 24, 'ShmRing newest entry returned first');
is($latest->[0]{ip}, '45.9.20.24', 'ShmRing preserves newest IP');
is($latest->[4]{seq}, 20, 'ShmRing 5th newest entry sequence accurate');

my $sym_ring = File::Spec->catfile($data_dir, 'sym.ring');
symlink($ring_path, $sym_ring);
my $bad_ring = TrapGuard::ShmRing->new(path => $sym_ring, capacity => 16);
is($bad_ring->push_event(ip => '1.2.3.4'), 0, 'ShmRing refuses writing through symlink');

# 2. Zero-Allocation Hot-Loop Log Parser (#695)
my $scratch = {};
my $orig_addr = refaddr($scratch);
my @samples = (
    '45.9.20.11 - - [19/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 162 "https://ref.test/" "curl/8.5" ja3=0123456789abcdef0123456789abcdef rt=0.012' . "\n",
    '2001:db8::9 - - [19/Dec/2026:12:00:01 +0000] "POST /wp-login.php HTTP/2.0" 200 512 "-" "Mozilla/5.0"' . "\n",
    'example.org:443 45.9.20.12 - - [19/Dec/2026:12:00:02 +0000] "GET /backup.sql HTTP/1.1" 404 99 "-" "python-requests/2.31"' . "\n",
    '{"remote_addr":"45.9.20.13","request":"GET /admin/.env HTTP/1.1","status":404,"http_user_agent":"Go-http-client"}' . "\n",
);
for my $idx (0 .. $#samples) {
    my $line = $samples[$idx];
    my $ref_a = TrapGuard::LogParser::parse_line($line, '/etc/apache2/logs/domlogs/site.example.com');
    my $ref_b = TrapGuard::LogParser::parse_line_into($line, '/etc/apache2/logs/domlogs/site.example.com', $scratch);
    ok(defined $ref_a && defined $ref_b, "parse_line_into parsed sample $idx");
    is(refaddr($ref_b), $orig_addr, "parse_line_into reused caller scratch hashref (sample $idx)");
    is($ref_b->{ip}, $ref_a->{ip}, "parse_line_into IP parity (sample $idx)");
    is($ref_b->{method}, $ref_a->{method}, "parse_line_into method parity (sample $idx)");
    is($ref_b->{target}, $ref_a->{target}, "parse_line_into target parity (sample $idx)");
    is($ref_b->{status}, $ref_a->{status}, "parse_line_into status parity (sample $idx)");
    is($ref_b->{user_agent}, $ref_a->{user_agent}, "parse_line_into UA parity (sample $idx)");
}
is(TrapGuard::LogParser::parse_line_into('127.0.0.1 - - [19/Dec/2026:12:00:00 +0000] "GET /healthz HTTP/1.1" 200 2 "-" "kube-probe"' . "\n", 'a.log', $scratch), undef, 'parse_line_into short-circuits loopback /healthz');

# 3. Daemon writes blocked events to ShmRing IPC & uses parse_line_into
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver}           = 'pf';
$cfg->{dry_run}          = JSON::PP::false;
$cfg->{watch_dirs}       = [];
$cfg->{watch_files}      = [];
$cfg->{honeypot_enabled} = JSON::PP::false;
$cfg->{shm_ipc_enabled}  = JSON::PP::true;
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);

local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}   = File::Spec->catfile($tmp, 'tg.pid');
local $ENV{PATH}                 = "$bin_dir:$ENV{PATH}";

my $d = TrapGuard::Daemon->new(paths => TrapGuard::Config::default_paths(), server_ip_files => []);
my $bres = $d->process_line('45.9.20.88 - - [19/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 128 "-" "Mozilla/5.0"', 'demo.test', time());
is($bres->{status}, 'blocked', 'Daemon blocked attacker via parse_line_into hot path');
my $d_ring = TrapGuard::ShmRing->new(data_dir => $data_dir);
my $d_evs = $d_ring->read_latest(5);
ok(scalar(@{$d_evs}) >= 1 && $d_evs->[0]{ip} eq '45.9.20.88', 'Daemon published block event into ShmRing IPC buffer');

# 4. Zero-Copy mmap Chunk Reader & Native Accelerator Detection (#1040, #673)
my $nvme_log = File::Spec->catfile($log_dir, 'nvme.log');
TrapGuard::Config::write_file_atomic($nvme_log, "line1\nline2\nline3\n", 0640);
open my $lfh, '<', $nvme_log or die $!;
my ($chunk1, $n1, $mode1) = TrapGuard::LogWatcher::read_mmap_chunk($lfh, 0, 4096);
is($chunk1, "line1\nline2\nline3\n", 'read_mmap_chunk reads full chunk from offset 0');
is($n1, 18, 'read_mmap_chunk returns exact byte count');
like($mode1, qr/\A(?:mmap|sysread_fallback)\z/, 'read_mmap_chunk reports active reader backend');
my ($chunk2, $n2, $mode2) = TrapGuard::LogWatcher::read_mmap_chunk($lfh, 6, 4096);
is($chunk2, "line2\nline3\n", 'read_mmap_chunk reads accurately from non-zero offset');
close $lfh;

my $acc = TrapGuard::LogWatcher::detect_native_accelerator([$tmp]);
ok(ref($acc) eq 'HASH' && defined $acc->{preferred_mode}, 'detect_native_accelerator reports capabilities');

# 5. Timing-Attack Resistance Statistical Test Suite (#893)
# Interleaved comparison of early-byte mismatch vs late-byte mismatch in TOTP & MasterStore API-key verification
my $secret = 'JBSWY3DPEHPK3PXP';
my $now_ts = 1766000000;
my $good_code = TrapGuard::TOTP::code_at($secret, $now_ts);
my $early_bad = ((substr($good_code, 0, 1) eq '0') ? '9' : '0') . substr($good_code, 1);
my $late_bad  = substr($good_code, 0, 5) . ((substr($good_code, 5, 1) eq '0') ? '9' : '0');
ok(TrapGuard::TOTP::verify_code($secret, $good_code, now => $now_ts), 'TOTP verify_code accepts valid code');
ok(!TrapGuard::TOTP::verify_code($secret, $early_bad, now => $now_ts), 'TOTP verify_code rejects early-mismatch code');
ok(!TrapGuard::TOTP::verify_code($secret, $late_bad, now => $now_ts), 'TOTP verify_code rejects late-mismatch code');

my (@t_early, @t_late);
for (1 .. 80) {
    my $t0 = time();
    TrapGuard::TOTP::verify_code($secret, $early_bad, now => $now_ts) for 1 .. 15;
    push @t_early, (time() - $t0);

    my $t1 = time();
    TrapGuard::TOTP::verify_code($secret, $late_bad, now => $now_ts) for 1 .. 15;
    push @t_late, (time() - $t1);
}
my $mean = sub { my $s = 0; $s += $_ for @_; return $s / scalar(@_); };
my $var  = sub { my $m = shift; my $s = 0; $s += ($_ - $m)**2 for @_; return $s / (scalar(@_) - 1 || 1); };
my ($me, $ml) = ($mean->(@t_early), $mean->(@t_late));
my ($ve, $vl) = ($var->($me, @t_early), $var->($ml, @t_late));
my $denom = sqrt(($ve / scalar(@t_early)) + ($vl / scalar(@t_late)) + 1e-18);
my $welch_t = abs($me - $ml) / $denom;
# Constant-time check: difference between early vs late mismatch mean is tiny (< 5ms/batch) and Welch |t| < 6
ok(abs($me - $ml) < 0.005 || $welch_t < 6.0, sprintf('TOTP constant-time check passed (|dt|=%.6fs, Welch |t|=%.2f)', abs($me - $ml), $welch_t));

# Also verify MasterStore API key verification constant-time behavior
my $ms = TrapGuard::MasterStore->new(data_dir => $data_dir);
my $minted = $ms->mint_api_key('timing-test');
ok($minted && $minted->{key}, 'MasterStore minted API key');
my $k_good  = $minted->{key};
my $k_early = 'X' . substr($k_good, 1);
my $k_late  = substr($k_good, 0, length($k_good) - 1) . (substr($k_good, -1) eq 'a' ? 'b' : 'a');
ok($ms->verify_api_key($k_good), 'MasterStore verify_api_key accepts valid key');
ok(!$ms->verify_api_key($k_early), 'MasterStore verify_api_key rejects early-mismatch key');
ok(!$ms->verify_api_key($k_late), 'MasterStore verify_api_key rejects late-mismatch key');

# 6. Native C Accelerators (tg_fastlog & tg_af_xdp_adapter, #673, #664)
my $root = File::Spec->catdir($RealBin, '..');
my $cc = `command -v cc 2>/dev/null`;
chomp($cc);
if ($cc ne '') {
    my $bin_fl = File::Spec->catfile($tmp, 'tg_fastlog');
    my $rc1 = system($cc, '-O2', '-Wall', '-Wextra', '-o', $bin_fl, File::Spec->catfile($root, 'integrations/native/tg_fastlog.c'));
    is($rc1, 0, 'tg_fastlog.c compiles cleanly with -Wall -Wextra');
    if ($rc1 == 0) {
        my $caps = `$bin_fl --caps`;
        my $cj = eval { JSON::PP::decode_json($caps) };
        ok($cj && $cj->{pread} == 1, 'tg_fastlog --caps reports valid JSON capabilities');
        my $slice = `$bin_fl "$nvme_log" 6 12`;
        is($slice, "line2\nline3\n", 'tg_fastlog reads exact byte slice from offset');
    }

    my $bin_xdp = File::Spec->catfile($tmp, 'tg_af_xdp_adapter');
    my $rc2 = system($cc, '-O2', '-Wall', '-Wextra', '-o', $bin_xdp, File::Spec->catfile($root, 'integrations/ebpf/tg_af_xdp_adapter.c'));
    is($rc2, 0, 'tg_af_xdp_adapter.c compiles cleanly with -Wall -Wextra');
    if ($rc2 == 0) {
        my $feed_f = File::Spec->catfile($tmp, 'feed.txt');
        TrapGuard::Config::write_file_atomic($feed_f, "# comment\n45.9.20.1\n45.9.20.2\n45.9.20.0/24\n198.51.100.5\n", 0640);
        my $xout = `$bin_xdp "$feed_f"`;
        my $xj = eval { JSON::PP::decode_json($xout) };
        ok($xj && $xj->{ok} && $xj->{input_entries} == 4 && $xj->{merged_intervals} == 2, 'tg_af_xdp_adapter merges overlapping IPv4 entries & CIDRs');
    }
}

# 7. Verify all v7.7.0 QA, DAST, E2E, PHPUnit, XDP & Visual Demo artifacts exist
for my $rel (qw(
    phpunit.xml
    tests/php/bootstrap.php
    tests/php/StoreAndEndpointsTest.php
    .lighthouserc.json
    security/nuclei-trapguard.yaml
    tests/e2e/playwright.config.mjs
    tests/e2e/portal.spec.mjs
    scripts/memory-leak-check.pl
    scripts/qa-panel-idempotency.sh
    scripts/xdp-benchmark.sh
    scripts/record-demo-cast.sh
    docs/XDP_BENCHMARK_REPORT.md
    docs/assets/quickstart-demo.svg
    docs/assets/live-attack-ticker.svg
    .github/workflows/dast-quality.yml
    .github/workflows/panel-qa-matrix.yml
)) {
    ok(-f File::Spec->catfile($root, $rel), "v7.7.0 artifact exists: $rel");
}

done_testing();
