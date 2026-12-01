#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Socket qw(AF_UNIX SOCK_DGRAM sockaddr_un);
use Test::More;

use TrapGuard::Config ();
use TrapGuard::IP ();
use TrapGuard::Compat ();
use TrapGuard::Firewall ();
use TrapGuard::Honeypot ();
use TrapGuard::Daemon ();

my $tmp = tempdir(CLEANUP => 1);

# ---------------------------------------------------------------------------
# 1. Native Imunify360 firewall backend (permanent, temp --expiration, unban,
#    already-in, whitelist respect, Cloudflare veto, auto-selection order)
# ---------------------------------------------------------------------------
my $im_bin  = File::Spec->catdir($tmp, 'im_bin');
my $im_log  = File::Spec->catfile($tmp, 'imunify.calls');
make_path($im_bin);

my $im_agent = File::Spec->catfile($im_bin, 'imunify360-agent');
_write($im_agent, <<"SH");
#!/bin/bash
echo "\$*" >> "$im_log"
if [[ "\$*" == *"203.0.113.220"* ]]; then
    echo "IP 203.0.113.220 is already in drop list"
    exit 1
fi
if [[ "\$*" == *"203.0.113.221"* ]]; then
    echo "IP 203.0.113.221 is in white list"
    exit 1
fi
echo "OK"
exit 0
SH
chmod 0755, $im_agent;

{
    # Isolated PATH containing ONLY our mock imunify360-agent (no csf)
    local $ENV{PATH} = $im_bin;

    my $det = TrapGuard::Firewall::detect();
    is($det->{imunify360}{usable}, 1, 'Firewall::detect finds imunify360-agent');
    is(TrapGuard::Firewall::resolve_driver('auto', '/nonexistent/csf'), 'imunify360',
        'auto selects imunify360 when CSF is absent (before fail2ban/iptables)');

    my $cfg = TrapGuard::Config::defaults();
    $cfg->{driver}       = 'imunify360';
    $cfg->{ban_mode}     = 'permanent';
    $cfg->{cooldown_sec} = 0;

    my $fw = TrapGuard::Firewall->new(
        config       => $cfg,
        data_dir     => $tmp,
        history_file => File::Spec->catfile($tmp, 'im_hist.jsonl'),
    );
    is($fw->driver(), 'imunify360', 'driver resolved to imunify360');

    my $now = 1764600000;
    my $r1 = $fw->ban_ip(ip => '203.0.113.15', domain => 'site.com', path => '/.env', rule => '.env', now => $now);
    is($r1->{status}, 'blocked', 'Imunify360 permanent ban succeeded');

    # Temporary ban passes --expiration epoch
    $cfg->{ban_mode}     = 'temporary';
    $cfg->{temp_ban_ttl} = 3600;
    my $fw_t = TrapGuard::Firewall->new(config => $cfg, data_dir => $tmp, history_file => File::Spec->catfile($tmp, 'im_hist.jsonl'));
    my $r2 = $fw_t->ban_ip(ip => '203.0.113.16', domain => 'site.com', path => '/backup.zip', rule => 'backup.zip', now => $now);
    is($r2->{status}, 'blocked', 'Imunify360 temporary ban succeeded');

    # Already-blocked & whitelisted responses
    my $r3 = $fw->ban_ip(ip => '203.0.113.220', domain => 'a.com', path => '/x', rule => 'r', now => $now);
    is($r3->{status}, 'already_blocked', 'Imunify360 already-in-drop-list recognized');

    my $r4 = $fw->ban_ip(ip => '203.0.113.221', domain => 'a.com', path => '/x', rule => 'r', now => $now);
    is($r4->{status}, 'csf_allowed', 'Imunify360 white list response respected');

    # Cloudflare IP still vetoed at Firewall defense-in-depth layer
    my $r5 = $fw->ban_ip(ip => '104.16.20.30', domain => 'a.com', path => '/.env', rule => '.env', now => $now);
    is($r5->{status}, 'protected', 'Imunify360 backend still refuses Cloudflare edge IPs');

    # Unban calls ip-list local delete --purpose drop
    my $u = $fw->unban_ip('203.0.113.15');
    ok($u->{ok}, 'Imunify360 unban succeeded');

    my $calls = TrapGuard::Config::read_text_file($im_log);
    like($calls,   qr/ip-list local add --purpose drop 203\.0\.113\.15 --comment TrapGuard:/, 'permanent ban invokes ip-list local add --purpose drop');
    like($calls,   qr/ip-list local add --purpose drop 203\.0\.113\.16 --comment .* --expiration 1764603600/, 'temporary ban passes exact --expiration timestamp');
    like($calls,   qr/ip-list local delete --purpose drop 203\.0\.113\.15/, 'unban invokes ip-list local delete --purpose drop');
    unlike($calls, qr/104\.16\.20\.30/, 'Cloudflare IP never passed to imunify360-agent');

    # Compat: malware scanner ignore add & delete
    my $im_det = TrapGuard::Compat::detect_imunify();
    ok($im_det->{installed} && $im_det->{product} eq 'imunify360', 'Compat::detect_imunify detects Imunify360');
    my ($ig_ok) = TrapGuard::Compat::imunify_ignore_add('/usr/local/trapguard', '/etc/trapguard');
    ok($ig_ok, 'imunify_ignore_add succeeded');
    my ($ir_ok) = TrapGuard::Compat::imunify_ignore_remove('/usr/local/trapguard');
    ok($ir_ok, 'imunify_ignore_remove succeeded');
    $calls = TrapGuard::Config::read_text_file($im_log);
    like($calls, qr/malware ignore add \/usr\/local\/trapguard \/etc\/trapguard/, 'registered TrapGuard paths in Imunify malware ignore list');
    like($calls, qr/malware ignore delete \/usr\/local\/trapguard/, 'removed TrapGuard path from Imunify malware ignore list');
}

# ---------------------------------------------------------------------------
# 2. Imunify360 external whitelist (/etc/imunify360/whitelist/*.txt) protection
# ---------------------------------------------------------------------------
my $im_wl = File::Spec->catdir($tmp, 'imunify_wl');
make_path($im_wl);
_write(File::Spec->catfile($im_wl, 'office.txt'), "198.51.100.44 # Imunify whitelisted\n");

my $guard = TrapGuard::IP->new(
    imunify_whitelist_dir  => $im_wl,
    respect_csf_lists      => 0,
    ignore_private_ips     => 1,
    protect_cloudflare_ips => 1,
    server_ip_files        => [],
);
my ($prot, $reason) = $guard->is_protected('198.51.100.44');
ok($prot && $reason eq 'imunify_whitelist', 'IP in /etc/imunify360/whitelist/*.txt is protected');

# ---------------------------------------------------------------------------
# 3. Pure-Perl systemd sd_notify (READY=1 / WATCHDOG=1 / STOPPING=1) over real UNIX socket
# ---------------------------------------------------------------------------
my $sock_file = File::Spec->catfile($tmp, 'notify.sock');
socket(my $srv, AF_UNIX, SOCK_DGRAM, 0) or die "socket: $!";
bind($srv, sockaddr_un($sock_file)) or die "bind $sock_file: $!";

my $d_etc = File::Spec->catdir($tmp, 'd_etc');
my $d_dat = File::Spec->catdir($tmp, 'd_dat');
my $d_log = File::Spec->catdir($tmp, 'd_log');
make_path($d_etc, $d_dat, $d_log);
my $d_paths = {
    config_dir      => $d_etc,
    data_dir        => $d_dat,
    log_dir         => $d_log,
    pid_file        => File::Spec->catfile($tmp, 'tg.pid'),
    config_file     => File::Spec->catfile($d_etc, 'config.json'),
    rules_file      => File::Spec->catfile($d_etc, 'rules.conf'),
    allowlist_file  => File::Spec->catfile($d_etc, 'allowlist.conf'),
    exclusions_file => File::Spec->catfile($d_etc, 'exclusions.conf'),
    history_file    => File::Spec->catfile($d_dat, 'blocks.jsonl'),
    status_file     => File::Spec->catfile($d_dat, 'status.json'),
    secret_file     => File::Spec->catfile($d_dat, 'ui_secret'),
    cloudflare_file => File::Spec->catfile($d_dat, 'cloudflare_ips.conf'),
    log_file        => File::Spec->catfile($d_log, 'trapguard.log'),
};
my $dcfg = TrapGuard::Config::defaults();
$dcfg->{driver}      = 'noop';
$dcfg->{watch_dirs}  = [];
$dcfg->{watch_files} = [];
TrapGuard::Config::save_config($dcfg, $d_paths->{config_file});
_write($d_paths->{rules_file},      "passwords.txt\n");
_write($d_paths->{allowlist_file},  "");
_write($d_paths->{exclusions_file}, "");

{
    local $ENV{NOTIFY_SOCKET} = $sock_file;
    my $daemon = TrapGuard::Daemon->new(paths => $d_paths, server_ip_files => []);
    ok($daemon->sd_notify("READY=1\nWATCHDOG=1"), 'sd_notify sent datagram to NOTIFY_SOCKET');

    my $buf = '';
    recv($srv, $buf, 1024, 0);
    is($buf, "READY=1\nWATCHDOG=1", 'received exact systemd READY=1 / WATCHDOG=1 payload');
}
close $srv;

# ---------------------------------------------------------------------------
# 4. Startup Disaster Recovery: corrupted config.json boots from .bak (never goes dark!)
# ---------------------------------------------------------------------------
$dcfg->{cooldown_sec} = 777;
TrapGuard::Config::save_config($dcfg, $d_paths->{config_file});
$dcfg->{cooldown_sec} = 888;
TrapGuard::Config::save_config($dcfg, $d_paths->{config_file});    # now .bak has cooldown_sec=777
_write($d_paths->{config_file}, "{ CORRUPTED JSON BY ADMIN TYPO");

my $rec_daemon = TrapGuard::Daemon->new(paths => $d_paths, server_ip_files => []);
is($rec_daemon->{config}{cooldown_sec}, 777, 'booted cleanly from config.json.bak when primary config.json was corrupted');

# Even if BOTH config.json AND .bak are corrupted, boots with safe built-in defaults
unlink "$d_paths->{config_file}.bak";
my $def_daemon = TrapGuard::Daemon->new(paths => $d_paths, server_ip_files => []);
is($def_daemon->{config}{cooldown_sec}, 3600, 'booted cleanly with safe defaults when both config and backup corrupted');

# ---------------------------------------------------------------------------
# 5. Always-on systemd unit & CSF-grade installer assertions
# ---------------------------------------------------------------------------
my $unit = TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'systemd', 'trapguard.service'));
like($unit, qr/^Type=notify$/m,            'trapguard.service uses Type=notify');
like($unit, qr/^WatchdogSec=60$/m,         'trapguard.service enables 60s systemd watchdog');
like($unit, qr/^StartLimitIntervalSec=0$/m,'trapguard.service never permanently stops restarting');
like($unit, qr/^Restart=always$/m,         'trapguard.service uses Restart=always');
like($unit, qr/^OOMScoreAdjust=-500$/m,    'trapguard.service protected against OOM killer');
like($unit, qr/imunify360\.service/,       'trapguard.service orders cleanly with imunify360.service');

my $inst = TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'install.sh'));
like($inst, qr/export PATH=/,              'install.sh sanitizes PATH like CSF');
like($inst, qr/selinux_label_unit/,        'install.sh sets SELinux unit labels like CSF');
like($inst, qr/\/run\/systemd\/system/,    'install.sh verifies live systemd PID 1 (container-safe)');
like($inst, qr/\/etc\/chkserv\.d\/trapguard/, 'install.sh registers cPanel chkservd monitoring');
like($inst, qr/imunify360-agent/,          'install.sh detects & integrates with Imunify360');
like($inst, qr/trapguard-ctl.*doctor/,     'install.sh runs post-install doctor health check');

done_testing();

sub _write {
    my ($p, $c) = @_;
    open my $fh, '>', $p or die "Cannot write $p: $!";
    print {$fh} $c;
    close $fh;
}
