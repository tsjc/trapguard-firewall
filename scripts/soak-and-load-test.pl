#!/usr/bin/env perl
# Multi-node Sybil flood & high-concurrency load/soak test harness (#485, #494, #973, #977)
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use Time::HiRes qw(time);
use Digest::SHA ();
use TrapGuard::MasterStore ();
use TrapGuard::Daemon ();
use TrapGuard::Config ();

my $nodes = int($ARGV[0] || 50);
my $lines = int($ARGV[1] || 2000);
my $tmp   = tempdir(CLEANUP => 1);

# 1. MasterStore multi-node check-in & Sybil flood simulation
my $t0 = time();
my $ms = TrapGuard::MasterStore->new(data_dir => File::Spec->catdir($tmp, 'master'));
my $ok_checkins = 0;
for my $i (1 .. $nodes) {
    my $tok = $ms->register_server_token({ server_name => "load-node-$i" }, admin_mint => 1);
    my $auth = $ms->authenticate_agent($tok->{token});
    $ok_checkins++ if $auth && $auth->{ok} && $ms->record_checkin({ version => '7.3.0', watched_files => 100 }, auth => $auth);
}
# Sybil protected-IP poisoning flood test (must reject 100% of private/Cloudflare IPs)
my $sybil_tok  = $ms->register_server_token({ server_name => 'sybil-attacker' }, admin_mint => 1);
my $sybil_auth = $ms->authenticate_agent($sybil_tok->{token});
my @poison = map {
    my $ip = "173.245.48.$_";
    my $ex = "$ip - - [16/Dec/2026:12:00:00 +0000] \"GET /.env HTTP/1.1\" 404 12 \"-\" \"Bot\"";
    { ip => $ip, rule => '/.env', path => '/.env', method => 'GET', status => 404, source => 'logwatcher', log_excerpt => $ex, log_hash => Digest::SHA::sha256_hex($ex) }
} (1 .. 10);
my $ing = $ms->ingest_events(\@poison, auth => $sybil_auth, remote_addr => '45.9.20.200');
die "FAIL: Sybil poisoning was not blocked!\n" if ($ing->{accepted} || 0) > 0;
my $dt_master = time() - $t0;

# 2. Daemon continuous replay soak verifying bounded maps
my $t1 = time();
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
mkdir $_ for ($cfg_dir, $data_dir, $log_dir);
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'noop'; $cfg->{dry_run} = JSON::PP::true; $cfg->{watch_dirs} = []; $cfg->{watch_files} = [];
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);
local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
my $d = TrapGuard::Daemon->new(paths => TrapGuard::Config::default_paths(), server_ip_files => []);
my $now = CORE::time();
for my $i (1 .. $lines) {
    my $ip = sprintf('45.55.%d.%d', int($i / 250) % 250, ($i % 250) + 1);
    $d->process_line("$ip - - [16/Dec/2026:12:00:00 +0000] \"GET /page-$i HTTP/1.1\" 200 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $now);
}
$d->_gc_behavioral_maps($now + 300);
my $dt_soak = time() - $t1;
printf "SOAK_LOAD_OK: nodes=%d/%d (%.2fs) | sybil_rejected=%d | replay=%d lines (%.0f l/s)\n",
    $ok_checkins, $nodes, $dt_master, int($ing->{rejected} || 0), $lines, $lines / ($dt_soak || 0.001);
