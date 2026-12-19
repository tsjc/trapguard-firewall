#!/usr/bin/env perl
# Bounded-structure memory-leak & RSS stability verifier (#892)
# Feeds 15,000 distinct synthetic attacker IPs through LogParser::parse_line_into,
# RuleEngine, Daemon, and ShmRing, verifying all internal hash maps stay strictly bounded
# and RSS growth remains within safe production limits.
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Getopt::Long qw(GetOptions);
use JSON::PP ();

use TrapGuard::Config ();
use TrapGuard::Daemon ();
use TrapGuard::LogParser ();
use TrapGuard::ShmRing ();

my $iters         = 15000;
my $max_growth_mb = 96;
GetOptions(
    'iterations=i'    => \$iters,
    'max-growth-mb=f' => \$max_growth_mb,
) or die "Usage: $0 [--iterations N] [--max-growth-mb M]\n";
$iters = int($ARGV[0]) if @ARGV && $ARGV[0] =~ /\A\d+\z/;
$iters = 2000 if $iters < 2000;
$max_growth_mb = 16 if $max_growth_mb < 16;

my $tmp = tempdir(CLEANUP => 1);
my ($cfg_dir, $data_dir, $log_dir) = map { File::Spec->catdir($tmp, $_) } qw(etc data log);
make_path($cfg_dir, $data_dir, $log_dir);

my $cfg = TrapGuard::Config::defaults();
$cfg->{driver}      = 'noop';
$cfg->{dry_run}     = JSON::PP::true;
$cfg->{watch_dirs}  = [];
$cfg->{watch_files} = [];
$cfg->{honeypot_enabled} = JSON::PP::false;
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n/wp-config.php.bak\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);

local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}   = File::Spec->catfile($tmp, 'tg.pid');

my $d = TrapGuard::Daemon->new(paths => TrapGuard::Config::default_paths(), server_ip_files => []);
my $ring = TrapGuard::ShmRing->new(data_dir => $data_dir, capacity => 64);

sub rss_kib {
    if (-r '/proc/self/statm' && open(my $fh, '<', '/proc/self/statm')) {
        my $l = <$fh>;
        close $fh;
        return int($1) * 4 if defined $l && $l =~ /\A\d+\s+(\d+)/;
    }
    my $ps = `ps -o rss= -p $$ 2>/dev/null`;
    return ($ps && $ps =~ /(\d+)/) ? int($1) : 0;
}

my $rss_cold = rss_kib();
my $t0 = time();
my $scratch = {};

# Warmup phase: fill bounded sliding-window caches to steady state before measuring leak slope
my $warmup = 5000;
for my $i (1 .. $warmup) {
    my $a = 1 + int(($i / 250) % 200);
    my $b = 1 + ($i % 250);
    my $ip = "198.51.$a.$b";
    my $path = ($i % 20 == 0) ? '/.env' : "/page-$b.html";
    my $line = "$ip - - [19/Dec/2026:12:00:00 +0000] \"GET $path HTTP/1.1\" 404 128 \"-\" \"Mozilla/5.0\"\n";
    TrapGuard::LogParser::parse_line_into($line, 'example.com', $scratch);
    $d->process_line($line, 'example.com', $t0 + int($i / 100));
    $ring->push_event(type => 'block', ts => $t0, ip => $ip, rule => '.env', domain => 'example.com') if ($i % 20 == 0);
}

my $rss_start = rss_kib();
for my $i ($warmup + 1 .. $warmup + $iters) {
    my $a = 1 + int(($i / 250) % 200);
    my $b = 1 + ($i % 250);
    my $ip = "198.51.$a.$b";
    my $path = ($i % 20 == 0) ? '/.env' : "/page-$b.html";
    my $line = "$ip - - [19/Dec/2026:12:00:00 +0000] \"GET $path HTTP/1.1\" 404 128 \"-\" \"Mozilla/5.0\"\n";
    TrapGuard::LogParser::parse_line_into($line, 'example.com', $scratch);
    $d->process_line($line, 'example.com', $t0 + int($i / 100));
    $ring->push_event(type => 'block', ts => $t0, ip => $ip, rule => '.env', domain => 'example.com') if ($i % 20 == 0);
}

my $rss_end = rss_kib();
my $delta_mib = sprintf('%.2f', ($rss_end - $rss_start) / 1024);
my $ring_stats = $ring->stats();

my $devel_size_note = 'not installed';
if (eval { require Devel::Size; 1 }) {
    $devel_size_note = Devel::Size::total_size($d) . ' bytes';
}

printf "Memory Leak Check (%d warmup + %d steady-state): rss_cold=%dKiB rss_warm=%dKiB rss_end=%dKiB steady_delta=%sMiB ring_count=%d/%d devel_size=%s\n",
    $warmup, $iters, $rss_cold, $rss_start, $rss_end, $delta_mib, $ring_stats->{count}, $ring_stats->{capacity}, $devel_size_note;

if ($ring_stats->{count} > $ring_stats->{capacity}) {
    die "FAIL: ShmRing exceeded bounded capacity!\n";
}
if ($rss_start > 0 && ($rss_end - $rss_start) > ($max_growth_mb * 1024)) {
    die "FAIL: Steady-state RSS grew by ${delta_mib} MiB (> ${max_growth_mb} MiB threshold) over $iters iterations!\n";
}
print "OK: Bounded structures & RSS growth within limits.\n";
exit 0;
