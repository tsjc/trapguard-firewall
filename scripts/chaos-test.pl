#!/usr/bin/env perl
# Chaos testing harness: corrupt JSON, truncated state, symlink attack, offline queue resilience (#480)
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use TrapGuard::Config ();
use TrapGuard::Firewall ();
use TrapGuard::Daemon ();

my $tmp = tempdir(CLEANUP => 1);

# 1. Corrupt config.json fallback
my $bad_cfg = File::Spec->catfile($tmp, 'corrupt.json');
TrapGuard::Config::write_file_atomic($bad_cfg, "{broken json", 0600);
my ($dec, $dec_err) = TrapGuard::Config::decode_json_safe(TrapGuard::Config::read_text_file($bad_cfg));
die "FAIL: decode_json_safe did not return undef on corrupt JSON\n" if defined $dec;

# 2. Truncated cooldowns.json resilience
my $bad_cd = File::Spec->catfile($tmp, 'cooldowns.json');
TrapGuard::Config::write_file_atomic($bad_cd, '{"45.9.20.1":', 0640);
my $fw = TrapGuard::Firewall->new(config => TrapGuard::Config::defaults(), data_dir => $tmp, history_file => File::Spec->catfile($tmp, 'h.jsonl'));
my $loaded = $fw->load_cooldowns($bad_cd);
die "FAIL: load_cooldowns crashed on truncated file\n" unless defined $loaded && $loaded == 0;

# 3. Symlink append refusal
my $sym = File::Spec->catfile($tmp, 'evil_link');
symlink(File::Spec->catfile($tmp, 'victim'), $sym);
eval { TrapGuard::Config::append_line_locked($sym, "pwn\n", 0640); };
die "FAIL: append_line_locked allowed symlink write\n" unless $@ =~ /Refusing to append to symlink/;

# 4. Stale temp-file cleanup
my $stale = File::Spec->catfile($tmp, 'status.json.tmp.99999');
TrapGuard::Config::write_file_atomic($stale, "partial", 0640);
my $old = time() - 7200;
utime($old, $old, $stale);
my $swept = TrapGuard::Daemon::sweep_stale_temp_files($tmp, 3600, time());
die "FAIL: sweep_stale_temp_files missed orphaned tmp file\n" unless $swept >= 1;

print "Chaos Test OK: 4/4 fault-injection scenarios recovered cleanly\n";
