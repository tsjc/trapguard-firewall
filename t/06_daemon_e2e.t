#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Time::HiRes qw(sleep time);
use JSON::PP ();
use Test::More;

use TrapGuard::Config ();
use TrapGuard::CSF ();

my $tmp       = tempdir(CLEANUP => 1);
my $cfg_dir   = File::Spec->catdir($tmp, 'etc');
my $data_dir  = File::Spec->catdir($tmp, 'data');
my $log_dir   = File::Spec->catdir($tmp, 'log');
my $domlogs   = File::Spec->catdir($tmp, 'domlogs');
my $nginxdir  = File::Spec->catdir($tmp, 'nginx');
my $pid_file  = File::Spec->catfile($tmp, 'trapguard.pid');
my $mock_csf  = File::Spec->catfile($tmp, 'mock_csf');
my $csf_calls = File::Spec->catfile($tmp, 'csf_calls.log');

make_path($cfg_dir, $data_dir, $log_dir, $domlogs, $nginxdir);

# Mock CSF binary
open my $mfh, '>', $mock_csf or die $!;
print {$mfh} <<"SH";
#!/usr/bin/env bash
echo "\$*" >> "$csf_calls"
echo "Adding \$2 to csf.deny"
exit 0
SH
close $mfh;
chmod 0755, $mock_csf;

# Pre-create log files with historical line (must NOT trigger ban on startup)
my $apache_log = File::Spec->catfile($domlogs,  'example.com-ssl_log');
my $nginx_log  = File::Spec->catfile($nginxdir, 'shop.org');
_append($apache_log, qq{203.0.113.1 - - [01/Dec/2026:10:00:00 +0000] "GET /passwords.txt HTTP/1.1" 404 162 "-" "OldBot"\n});
_append($nginx_log,  qq{shop.org:443 203.0.113.2 - - [01/Dec/2026:10:00:00 +0000] "GET /backup.zip HTTP/1.1" 404 162 "-" "OldBot"\n});

# Write config, rules, allowlist, exclusions
my $cfg = TrapGuard::Config::defaults();
$cfg->{csf_bin}             = $mock_csf;
$cfg->{poll_interval_ms}    = 80;
$cfg->{rescan_interval_sec} = 1;
$cfg->{watch_dirs}          = [$domlogs, $nginxdir];
$cfg->{watch_files}         = [];
$cfg->{csf_list_files}      = [];
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));

_write(File::Spec->catfile($cfg_dir, 'rules.conf'),      "passwords.txt\nbackup.zip\n.env\nwp-config.php.bak\n");
_write(File::Spec->catfile($cfg_dir, 'allowlist.conf'),  "203.0.113.50 # trusted admin\n");
_write(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "/.well-known/acme-challenge/*\n");

# Launch real trapguardd daemon
my $daemon_bin = File::Spec->catfile($RealBin, '..', 'bin', 'trapguardd');
my $pid = fork();
die "fork failed: $!" unless defined $pid;

if ($pid == 0) {
    $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
    $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
    $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
    $ENV{TRAPGUARD_PID_FILE}   = $pid_file;
    exec($^X, $daemon_bin);
    exit 127;
}

# Wait until PID file and status.json appear
my $status_file = File::Spec->catfile($data_dir, 'status.json');
my $ready = _wait_for(sub { -f $pid_file && -f $status_file }, 5);
ok($ready, 'trapguardd started and wrote PID & status.json');

# Append live attack & benign lines
_append($apache_log, join('',
    qq{203.0.113.10 - - [01/Dec/2026:12:00:01 +0000] "GET /index.php HTTP/1.1" 200 1024 "-" "Browser"\n},
    qq{203.0.113.11 - - [01/Dec/2026:12:00:02 +0000] "GET /passwords.txt HTTP/1.1" 404 162 "-" "Scanner"\n},
    qq{203.0.113.12 - - [01/Dec/2026:12:00:03 +0000] "GET /old/%70asswords.txt?v=1 HTTP/1.1" 404 162 "-" "EvasionBot"\n},
    qq{203.0.113.50 - - [01/Dec/2026:12:00:04 +0000] "GET /passwords.txt HTTP/1.1" 404 162 "-" "TrustedAdmin"\n},
    qq{104.16.5.5 - - [01/Dec/2026:12:00:05 +0000] "GET /backup.zip HTTP/1.1" 404 162 "-" "CloudflareEdge"\n},
    qq{203.0.113.13 - - [01/Dec/2026:12:00:06 +0000] "GET /.well-known/acme-challenge/passwords.txt HTTP/1.1" 200 40 "-" "AutoSSL"\n},
    qq{2001:db8::77 - - [01/Dec/2026:12:00:07 +0000] "GET /blog/wp-config.php.bak HTTP/1.1" 404 162 "-" "IPv6Bot"\n},
));
_append($nginx_log, qq{shop.org:443 198.51.100.88 - - [01/Dec/2026:12:00:08 +0000] "GET /.env HTTP/2.0" 404 162 "-" "NginxBot"\n});

# Wait for 4 expected bans
my $banned_ok = _wait_for(sub {
    return 0 unless -f $csf_calls;
    my @lines = _read_lines($csf_calls);
    return scalar(@lines) >= 4;
}, 5);
ok($banned_ok, 'trapguardd immediately banned all 4 attackers via CSF');

my @calls = _read_lines($csf_calls);
my $joined = join("\n", @calls);

like($joined,   qr/-d 203\.0\.113\.11 TrapGuard: \/passwords\.txt on example\.com/, 'banned passwords.txt attacker');
like($joined,   qr/-d 203\.0\.113\.12 TrapGuard: \/old\/passwords\.txt on example\.com/, 'banned percent-encoded passwords.txt attacker');
like($joined,   qr/-d 2001:db8::77 TrapGuard: \/blog\/wp-config\.php\.bak on example\.com/, 'banned IPv6 attacker');
like($joined,   qr/-d 198\.51\.100\.88 TrapGuard: \/\.env on shop\.org/, 'banned ea-nginx vhost-prefixed attacker');

unlike($joined, qr/203\.0\.113\.1\b/,  'did NOT retroactively ban historical Apache line');
unlike($joined, qr/203\.0\.113\.2\b/,  'did NOT retroactively ban historical Nginx line');
unlike($joined, qr/203\.0\.113\.10\b/, 'did NOT ban benign /index.php visitor');
unlike($joined, qr/203\.0\.113\.50\b/, 'did NOT ban allowlisted admin IP');
unlike($joined, qr/104\.16\.5\.5\b/,   'did NOT ban Cloudflare edge IP');
unlike($joined, qr/203\.0\.113\.13\b/, 'did NOT ban AutoSSL exclusion path');

# Test SIGHUP hot-reload: add new custom trap rule and send SIGHUP
_write(File::Spec->catfile($cfg_dir, 'rules.conf'), "passwords.txt\nbackup.zip\n.env\nwp-config.php.bak\nmysecret.db\n");
kill('HUP', $pid);
sleep(0.35);

_append($apache_log, qq{203.0.113.99 - - [01/Dec/2026:12:01:00 +0000] "GET /mysecret.db HTTP/1.1" 404 162 "-" "AfterReload"\n});
my $reload_ok = _wait_for(sub {
    my @lines = _read_lines($csf_calls);
    return scalar(grep { /203\.0\.113\.99/ } @lines) >= 1;
}, 5);
ok($reload_ok, 'SIGHUP hot-reload activated new rule and banned attacker immediately');

# Graceful shutdown via SIGTERM
kill('TERM', $pid);
my $exited = _wait_for(sub { waitpid($pid, 1) > 0 }, 5);
ok($exited, 'trapguardd exited cleanly on SIGTERM');
ok(!-f $pid_file, 'PID file removed on clean shutdown');

# Verify history file recorded all 5 blocks
my $hist_file = File::Spec->catfile($data_dir, 'blocks.jsonl');
my $stats = TrapGuard::CSF::compute_stats($hist_file);
is($stats->{total_blocked}, 5, 'blocks.jsonl recorded exactly 5 blocks');

done_testing();

sub _write {
    my ($p, $c) = @_;
    open my $fh, '>', $p or die $!;
    print {$fh} $c;
    close $fh;
}

sub _append {
    my ($p, $c) = @_;
    open my $fh, '>>', $p or die $!;
    print {$fh} $c;
    close $fh;
}

sub _read_lines {
    my ($p) = @_;
    return () unless -f $p;
    open my $fh, '<', $p or return ();
    my @l = map { chomp; $_ } <$fh>;
    close $fh;
    return @l;
}

sub _wait_for {
    my ($cond, $timeout) = @_;
    my $deadline = time() + $timeout;
    while (time() < $deadline) {
        return 1 if $cond->();
        sleep(0.05);
    }
    return $cond->() ? 1 : 0;
}
