#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Time::HiRes qw(sleep time);
use Test::More;

use TrapGuard::Config ();

# End-to-end: decoy honeypot login ban, scanner UA ban, query-string exploit
# ban, and behavioral burst-scan ban, all through a real trapguardd process.

my $tmp        = tempdir(CLEANUP => 1);
my $cfg_dir    = File::Spec->catdir($tmp, 'etc');
my $data_dir   = File::Spec->catdir($tmp, 'data');
my $log_dir    = File::Spec->catdir($tmp, 'log');
my $domlogs    = File::Spec->catdir($tmp, 'domlogs');
my $pid_file   = File::Spec->catfile($tmp, 'trapguard.pid');
my $mock_csf   = File::Spec->catfile($tmp, 'mock_csf');
my $csf_calls  = File::Spec->catfile($tmp, 'csf_calls.log');

make_path($cfg_dir, $data_dir, $log_dir, $domlogs);

open my $mfh, '>', $mock_csf or die $!;
print {$mfh} <<"SH";
#!/usr/bin/env bash
echo "\$*" >> "$csf_calls"
echo "Adding \$2 to csf.deny"
exit 0
SH
close $mfh;
chmod 0755, $mock_csf;

my $log_file = File::Spec->catfile($domlogs, 'example.com-ssl_log');
_append($log_file, qq{203.0.113.1 - - [01/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "Warmup"\n});

my $cfg = TrapGuard::Config::defaults();
$cfg->{csf_bin}               = $mock_csf;
$cfg->{poll_interval_ms}      = 80;
$cfg->{rescan_interval_sec}   = 1;
$cfg->{watch_dirs}            = [$domlogs];
$cfg->{watch_files}           = [];
$cfg->{csf_list_files}        = [];
$cfg->{burst_scan_threshold}  = 6;
$cfg->{burst_scan_window_sec} = 30;
$cfg->{honeypot_enabled}      = 1;
$cfg->{honeypot_marker}       = 'tgdecoyunittest9';
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));

_write(File::Spec->catfile($cfg_dir, 'rules.conf'), join("\n",
    'ua:artex',
    'query:regex:(?:\\.\\./){2,}',
    'backup.zip',
));
_write(File::Spec->catfile($cfg_dir, 'allowlist.conf'),  '');
_write(File::Spec->catfile($cfg_dir, 'exclusions.conf'), '');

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

my $status_file = File::Spec->catfile($data_dir, 'status.json');
ok(_wait_for(sub { -f $pid_file && -f $status_file }, 5), 'daemon started');

# 1. HONEYPOT: bot views the decoy page then SUBMITS the login form
_append($log_file, join('',
    qq{198.51.100.7 - - [01/Dec/2026:12:00:01 +0000] "GET /admin/index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0 Bot"\n},
    qq{198.51.100.7 - - [01/Dec/2026:12:00:02 +0000] "GET /admin/tgdecoyunittest9?username=admin&password=hunter2 HTTP/1.1" 404 0 "http://example.com/admin/" "Mozilla/5.0 Bot"\n},
));
ok(_wait_for(sub { _calls_for('198.51.100.7') }, 5), 'honeypot form submission banned');

# 2. ARTEX default User-Agent ban (benign path, hostile agent)
_append($log_file, qq{198.51.100.8 - - [01/Dec/2026:12:00:10 +0000] "GET / HTTP/1.1" 200 512 "-" "artex-enrich/1.0"\n});
ok(_wait_for(sub { _calls_for('198.51.100.8') }, 5), 'ARTEX artex-enrich user agent banned');

# 3. Query-string traversal ban (normal page name, hostile payload)
_append($log_file, qq{198.51.100.9 - - [01/Dec/2026:12:00:20 +0000] "GET /download.php?file=..%2F..%2F..%2Fetc%2Fpasswd HTTP/1.1" 404 0 "-" "curl/8.0"\n});
ok(_wait_for(sub { _calls_for('198.51.100.9') }, 5), 'query-string traversal banned');

# 4. BURST SCAN: 7 distinct unremarkable 404s from one IP in seconds.
#    None of the paths match a static rule; only the behavioral detector fires.
my @burst = map {
    sprintf('%s - - [01/Dec/2026:12:01:%02d +0000] "GET /catalogue/item_%d_detail HTTP/1.1" 404 0 "-" "curl/8.0"' . "\n",
        '198.51.100.10', $_, 100 + $_)
} (1 .. 7);
_append($log_file, join('', @burst));
ok(_wait_for(sub {
    my @hits = _hits_for('198.51.100.10');
    return grep { /burst-scan/ } @hits;
}, 8), 'directory fuzzer banned by burst-scan detector');

# 5. A genuinely patient human browser (slow, 200s, normal UA) is never banned
my $pre_count = _call_count();
_append($log_file, join('', map {
    sprintf('%s - - [01/Dec/2026:12:05:%02d +0000] "GET /about/page_%d HTTP/1.1" 200 4096 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0"' . "\n",
        '198.51.100.200', $_ * 9, $_)
} (1 .. 5)));
sleep(1.0);
is(_call_count(), $pre_count, 'genuine human browsing was never banned');

kill('TERM', $pid);
_wait_for(sub { waitpid($pid, 1) > 0 }, 5);

done_testing();

sub _wait_for {
    my ($cond, $timeout) = @_;
    my $deadline = time() + $timeout;
    while (time() < $deadline) {
        return 1 if $cond->();
        sleep(0.05);
    }
    return $cond->() ? 1 : 0;
}

sub _all_calls {
    return () unless -f $csf_calls;
    open my $fh, '<', $csf_calls or return ();
    my @lines = map { chomp; $_ } <$fh>;
    close $fh;
    return @lines;
}

sub _calls_for {
    my ($ip) = @_;
    return scalar(_hits_for($ip)) ? 1 : 0;
}

sub _hits_for {
    my ($ip) = @_;
    my @calls = _all_calls();
    return grep { /(?:^|\s)(?:-d|-td|-dr|-tr) \Q$ip\E(?:\s|$)/ } @calls;
}

sub _call_count {
    my @calls = _all_calls();
    return scalar @calls;
}

sub _append {
    my ($p, $c) = @_;
    open my $fh, '>>', $p or die $!;
    print {$fh} $c;
    close $fh;
}

sub _write {
    my ($p, $c) = @_;
    open my $fh, '>', $p or die $!;
    print {$fh} $c;
    close $fh;
}
