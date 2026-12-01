#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Test::More;

use TrapGuard::Config ();
use TrapGuard::Honeypot ();
use TrapGuard::Daemon ();
use TrapGuard::LogWatcher ();
use TrapGuard::Firewall ();

my $tmp = tempdir(CLEANUP => 1);

# ---------------------------------------------------------------------------
# 1. Honeypot symlink-escape protection & explicit file permissions (0644)
# ---------------------------------------------------------------------------
my $secret_dir  = File::Spec->catdir($tmp, 'etc_secret');
my $secret_file = File::Spec->catfile($secret_dir, 'login.php');
my $evil_root   = File::Spec->catdir($tmp, 'home', 'evil', 'public_html');
my $good_root   = File::Spec->catdir($tmp, 'home', 'good', 'public_html');
make_path($secret_dir, $evil_root, $good_root);
_write($secret_file, "DO_NOT_OVERWRITE\n");

# Evil tenant creates symlink login.php -> /etc_secret/login.php to trick root deploy
symlink($secret_file, File::Spec->catfile($evil_root, 'login.php')) or die "symlink: $!";

my $hp_paths = {
    userdata_dir  => File::Spec->catdir($tmp, 'no_ud'),
    home_prefix   => File::Spec->catdir($tmp, 'home'),
    manifest_file => File::Spec->catfile($tmp, 'hp_manifest.json'),
};

my ($dep, $skip, $err) = TrapGuard::Honeypot::deploy(
    paths  => $hp_paths,
    config => { web_roots => [$evil_root, $good_root] },
    marker => 'tgdecoysafe123',
    force  => 1,    # Even with --force, symlinks MUST be refused!
);
ok(!$err, 'deploy completed cleanly');
is($dep, 1, 'deployed ONLY to non-symlinked good docroot');
is(TrapGuard::Config::read_text_file($secret_file), "DO_NOT_OVERWRITE\n", 'symlink target outside docroot was NEVER overwritten');
ok((grep { $_->{reason} =~ /symlink/i } @{$skip}), 'symlink target skipped with security reason');

my $good_file = File::Spec->catfile($good_root, 'login.php');
ok(-f $good_file && !-d File::Spec->catdir($good_root, 'admin'), 'decoy is a flat login.php file, no directories created');
is((stat($good_file))[2] & 0777, 0644, 'decoy login.php mode is 0644');

# ---------------------------------------------------------------------------
# 2. Daemon single-instance flock lock prevents dual-instance races
# ---------------------------------------------------------------------------
my $cfg_dir  = File::Spec->catdir($tmp, 'd_etc');
my $data_dir = File::Spec->catdir($tmp, 'd_data');
my $log_dir  = File::Spec->catdir($tmp, 'd_log');
make_path($cfg_dir, $data_dir, $log_dir);
my $d_paths = {
    config_dir      => $cfg_dir,
    data_dir        => $data_dir,
    log_dir         => $log_dir,
    pid_file        => File::Spec->catfile($tmp, 'trapguard.pid'),
    config_file     => File::Spec->catfile($cfg_dir, 'config.json'),
    rules_file      => File::Spec->catfile($cfg_dir, 'rules.conf'),
    allowlist_file  => File::Spec->catfile($cfg_dir, 'allowlist.conf'),
    exclusions_file => File::Spec->catfile($cfg_dir, 'exclusions.conf'),
    history_file    => File::Spec->catfile($data_dir, 'blocks.jsonl'),
    status_file     => File::Spec->catfile($data_dir, 'status.json'),
    secret_file     => File::Spec->catfile($data_dir, 'ui_secret'),
    cloudflare_file => File::Spec->catfile($data_dir, 'cloudflare_ips.conf'),
    log_file        => File::Spec->catfile($log_dir,  'trapguard.log'),
};
my $dcfg = TrapGuard::Config::defaults();
$dcfg->{watch_dirs}  = [];
$dcfg->{watch_files} = [];
$dcfg->{driver}      = 'noop';
TrapGuard::Config::save_config($dcfg, $d_paths->{config_file});
_write($d_paths->{rules_file},      "passwords.txt\n");
_write($d_paths->{allowlist_file},  "");
_write($d_paths->{exclusions_file}, "");

my $d1 = TrapGuard::Daemon->new(paths => $d_paths, server_ip_files => []);
my $d2 = TrapGuard::Daemon->new(paths => $d_paths, server_ip_files => []);
ok($d1->acquire_lock(), 'first daemon instance acquires exclusive lock');
eval { $d2->acquire_lock(); };
like($@, qr/already running/i, 'second daemon instance refuses to start while first holds lock');
$d1->release_lock();
ok($d2->acquire_lock(), 'second instance acquires lock cleanly after first releases');
$d2->release_lock();

# ---------------------------------------------------------------------------
# 3. LogWatcher prunes removed watch_dirs on reload
# ---------------------------------------------------------------------------
my $wdir1 = File::Spec->catdir($tmp, 'logs1');
my $wdir2 = File::Spec->catdir($tmp, 'logs2');
make_path($wdir1, $wdir2);
_write(File::Spec->catfile($wdir1, 'a.com'), "line1\n");
_write(File::Spec->catfile($wdir2, 'b.com'), "line2\n");

my $w = TrapGuard::LogWatcher->new(watch_dirs => [$wdir1, $wdir2]);
$w->discover(seek_eof => 1);
is($w->watched_count(), 2, 'watching both directories initially');
$w->{watch_dirs} = [$wdir1];
$w->discover(seek_eof => 0, prune => 1);
is($w->watched_count(), 1, 'pruned log file from removed watch directory');
$w->close_all();

# ---------------------------------------------------------------------------
# 4. Firewall: CSF lock-contention automatic retry + iptables -w 5 lock flag
# ---------------------------------------------------------------------------
my $mock_dir   = File::Spec->catdir($tmp, 'fw_bin');
my $flag_file  = File::Spec->catfile($tmp, 'csf_first_try');
my $ipt_calls  = File::Spec->catfile($tmp, 'ipt.calls');
make_path($mock_dir);

my $csf_flaky = File::Spec->catfile($mock_dir, 'csf');
_write($csf_flaky, <<"SH");
#!/usr/bin/env bash
if [[ ! -f "$flag_file" ]]; then
    touch "$flag_file"
    echo "Another instance of csf is running (csf.lock)"
    exit 1
fi
echo "Adding \$2 to csf.deny"
exit 0
SH
chmod 0755, $csf_flaky;

my $ipt_mock = File::Spec->catfile($mock_dir, 'iptables');
_write($ipt_mock, <<"SH");
#!/usr/bin/env bash
echo "\$*" >> "$ipt_calls"
if [[ "\$1" == "-C" ]]; then exit 1; fi
exit 0
SH
chmod 0755, $ipt_mock;

my $fw_csf = TrapGuard::Firewall->new(
    config => { %{TrapGuard::Config::defaults()}, driver => 'csf', csf_bin => $csf_flaky, cooldown_sec => 0 },
    data_dir => $tmp,
    history_file => File::Spec->catfile($tmp, 'h1.jsonl'),
);
my $r_retry = $fw_csf->ban_ip(ip => '203.0.113.77', domain => 'x.com', path => '/.env', rule => '.env');
ok($r_retry->{ok}, 'CSF ban succeeds automatically after transient lock contention retry');
is($r_retry->{status}, 'blocked', 'retry status is blocked');

local $ENV{PATH} = "$mock_dir:$ENV{PATH}";
my $fw_ipt = TrapGuard::Firewall->new(
    config => { %{TrapGuard::Config::defaults()}, driver => 'iptables', cooldown_sec => 0 },
    data_dir => $tmp,
    history_file => File::Spec->catfile($tmp, 'h2.jsonl'),
);
$fw_ipt->ban_ip(ip => '203.0.113.88', domain => 'x.com', path => '/.env', rule => '.env');
like(TrapGuard::Config::read_text_file($ipt_calls), qr/-w 5/, 'iptables commands pass -w 5 xtables lock wait');

# ---------------------------------------------------------------------------
# 5. WHM CGI renders graceful HTML error card on corrupted config.json (no blank crash)
# ---------------------------------------------------------------------------
my $bad_cfg_dir = File::Spec->catdir($tmp, 'bad_etc');
make_path($bad_cfg_dir);
_write(File::Spec->catfile($bad_cfg_dir, 'config.json'), "{ broken json ");
{
    local $ENV{TRAPGUARD_CONFIG_DIR}       = $bad_cfg_dir;
    local $ENV{TRAPGUARD_DATA_DIR}         = $data_dir;
    local $ENV{TRAPGUARD_ALLOW_STANDALONE} = 1;
    local $ENV{REQUEST_METHOD}             = 'GET';
    my $cgi = File::Spec->catfile($RealBin, '..', 'whm', 'cgi', 'trapguard', 'index.cgi');
    my $out = `$^X "$cgi" 2>&1`;
    like($out, qr/Status: 500/, 'CGI sets HTTP 500 on broken config');
    like($out, qr/TrapGuard Configuration or Runtime Error/, 'CGI displays friendly diagnostic card');
    like($out, qr/trapguard-ctl validate/, 'CGI gives recovery command');
}

# ---------------------------------------------------------------------------
# 6. trapguard-ctl doctor runs cleanly and validates config
# ---------------------------------------------------------------------------
{
    local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
    local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
    local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
    local $ENV{TRAPGUARD_PID_FILE}   = $d_paths->{pid_file};
    my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
    my $doc = `$^X "$ctl" doctor`;
    is($? >> 8, 0, 'trapguard-ctl doctor exits 0 when no fatal errors');
    like($doc, qr/TrapGuard Health Check/, 'doctor header printed');
    like($doc, qr/\[OK\s*\]\s+Configuration/, 'doctor verified config');
    like($doc, qr/\[OK\s*\]\s+Cloudflare Edges/, 'doctor verified Cloudflare protection');
}

# ---------------------------------------------------------------------------
# 7. install.sh regression check: no bash arithmetic ternary with strings
# ---------------------------------------------------------------------------
my $inst = TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'install.sh'));
unlike($inst, qr/\$\(\([^)]*"cpanel"/, 'install.sh does not use bash integer arithmetic on string literals');
like($inst,   qr/FRESH_CONFIG=0/,      'install.sh preserves existing config.json on upgrades');
like($inst,   qr/systemctl stop trapguard-web\.service/, 'install.sh stops own trapguard-web before port probe');
like($inst,   qr/\/etc\/logrotate\.d\/trapguard/,        'install.sh installs logrotate policy');

done_testing();

sub _write {
    my ($path, $content) = @_;
    open my $fh, '>', $path or die "Cannot write $path: $!";
    print {$fh} $content;
    close $fh;
}
