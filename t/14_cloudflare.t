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
use TrapGuard::IP ();
use TrapGuard::Firewall ();
use TrapGuard::Daemon ();
use TrapGuard::UI ();

# 1. Verify ALL 15 official Cloudflare IPv4 CIDRs (first, middle, last IPs)
my @cf_v4_samples = (
    # 173.245.48.0/20 (173.245.48.0 - 173.245.63.255)
    '173.245.48.1',   '173.245.55.100', '173.245.63.254',
    # 103.21.244.0/22 (103.21.244.0 - 103.21.247.255)
    '103.21.244.1',   '103.21.247.254',
    # 103.22.200.0/22
    '103.22.200.1',   '103.22.203.254',
    # 103.31.4.0/22
    '103.31.4.1',     '103.31.7.254',
    # 141.101.64.0/18 (141.101.64.0 - 141.101.127.255)
    '141.101.64.1',   '141.101.127.254',
    # 108.162.192.0/18 (108.162.192.0 - 108.162.255.255)
    '108.162.192.1',  '108.162.255.254',
    # 190.93.240.0/20
    '190.93.240.1',   '190.93.255.254',
    # 188.114.96.0/20
    '188.114.96.1',   '188.114.111.254',
    # 197.234.240.0/22
    '197.234.240.1',  '197.234.243.254',
    # 198.41.128.0/17 (198.41.128.0 - 198.41.255.255)
    '198.41.128.1',   '198.41.255.254',
    # 162.158.0.0/15 (162.158.0.0 - 162.159.255.255)
    '162.158.0.1',    '162.159.255.254',
    # 104.16.0.0/13 (104.16.0.0 - 104.23.255.255)
    '104.16.0.1',     '104.23.255.254',
    # 104.24.0.0/14 (104.24.0.0 - 104.27.255.255)
    '104.24.0.1',     '104.27.255.254',
    # 172.64.0.0/13 (172.64.0.0 - 172.71.255.255)
    '172.64.0.1',     '172.71.255.254',
    # 131.0.72.0/22 (131.0.72.0 - 131.0.75.255)
    '131.0.72.1',     '131.0.75.254',
);

# 2. Verify ALL 7 official Cloudflare IPv6 CIDRs + IPv4-mapped IPv6
my @cf_v6_samples = (
    '2400:cb00::1',
    '2400:cb00:ffff::ffff',
    '2606:4700::1111',
    '2606:4700:3030::ac43:1234',
    '2803:f800::1',
    '2405:b500::1',
    '2405:8100::1',
    '2a06:98c0::1',
    '2a06:98c7:ffff::1',
    '2c0f:f248::1',
    # IPv4-mapped IPv6 representations of Cloudflare edges
    '::ffff:104.16.12.34',
    '::ffff:162.158.78.90',
    '::ffff:173.245.48.5',
);

my $guard = TrapGuard::IP->new(
    protect_cloudflare_ips => 1,
    ignore_private_ips     => 1,
    respect_csf_lists      => 0,
    server_ip_files        => [],
);

for my $ip (@cf_v4_samples, @cf_v6_samples) {
    my ($prot, $reason) = $guard->is_protected($ip);
    ok($prot && $reason eq 'cloudflare', "Cloudflare IP protected: $ip");
    ok(TrapGuard::IP::is_cloudflare_ip($ip), "is_cloudflare_ip($ip) is true");
}

# 3. Verify adjacent non-Cloudflare IPs right outside CIDR edges are NOT blocked from banning
my @non_cf = (
    '104.15.255.255',
    '104.28.0.0',
    '172.63.255.255',
    '172.72.0.0',
    '131.0.71.255',
    '131.0.76.0',
    '162.157.255.255',
    '162.160.0.0',
    '2a06:98c8::1',
    '2606:4701::1',
    '203.0.113.55',
);
for my $ip (@non_cf) {
    ok(!TrapGuard::IP::is_cloudflare_ip($ip), "non-Cloudflare neighbor NOT flagged: $ip");
    my ($prot) = $guard->is_protected($ip);
    ok(!$prot, "non-Cloudflare public IP eligible for ban: $ip");
}

# 4. Defense-in-depth inside TrapGuard::Firewall across CSF, fail2ban, and iptables
my $tmp      = tempdir(CLEANUP => 1);
my $mock_bin = File::Spec->catdir($tmp, 'bin');
my $calls    = File::Spec->catfile($tmp, 'fw.calls');
make_path($mock_bin);

for my $tool (qw(csf fail2ban-client iptables ip6tables)) {
    my $p = File::Spec->catfile($mock_bin, $tool);
    open my $fh, '>', $p or die $!;
    print {$fh} "#!/usr/bin/env bash\necho \"$tool \$*\" >> \"$calls\"\nexit 0\n";
    close $fh;
    chmod 0755, $p;
}
local $ENV{PATH} = "$mock_bin:$ENV{PATH}";

for my $drv (qw(csf fail2ban iptables)) {
    my $cfg = TrapGuard::Config::defaults();
    $cfg->{driver}                 = $drv;
    $cfg->{csf_bin}                = File::Spec->catfile($mock_bin, 'csf');
    $cfg->{protect_cloudflare_ips} = 1;
    $cfg->{cooldown_sec}           = 0;

    my $fw = TrapGuard::Firewall->new(config => $cfg, data_dir => $tmp);
    my $r4 = $fw->ban_ip(ip => '104.24.10.20', domain => 'x.com', path => '/.env', rule => '.env');
    my $r6 = $fw->ban_ip(ip => '2606:4700::42', domain => 'x.com', path => '/.env', rule => '.env');
    is($r4->{status}, 'protected', "Firewall($drv) refuses Cloudflare IPv4");
    is($r6->{status}, 'protected', "Firewall($drv) refuses Cloudflare IPv6");
}
ok(!-e $calls, 'ZERO firewall binaries executed for Cloudflare IPs across all drivers');

# 5. Daemon protects Cloudflare IPs across ALL 5 detection lanes (static, query, UA, burst, honeypot)
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
make_path($cfg_dir, $data_dir, $log_dir);

my $paths = {
    config_dir      => $cfg_dir,
    data_dir        => $data_dir,
    log_dir         => $log_dir,
    pid_file        => File::Spec->catfile($tmp, 'tg.pid'),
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
$dcfg->{driver}                 = 'csf';
$dcfg->{csf_bin}                = File::Spec->catfile($mock_bin, 'csf');
$dcfg->{protect_cloudflare_ips} = 1;
$dcfg->{burst_scan_threshold}   = 5;
$dcfg->{honeypot_enabled}       = 1;
$dcfg->{honeypot_marker}        = 'tgdecoycfguard1';
$dcfg->{watch_dirs}             = [];
$dcfg->{watch_files}            = [];
$dcfg->{csf_list_files}         = [];
TrapGuard::Config::save_config($dcfg, $paths->{config_file});
TrapGuard::Config::write_file_atomic($paths->{rules_file},      "passwords.txt\nua:artex\nquery:regex:/etc/passwd\n", 0640);
TrapGuard::Config::write_file_atomic($paths->{allowlist_file},  "", 0640);
TrapGuard::Config::write_file_atomic($paths->{exclusions_file}, "", 0640);

my $daemon = TrapGuard::Daemon->new(paths => $paths, server_ip_files => []);
my $now = time();

my $res_static = $daemon->process_line(qq{172.68.10.5 - - [01/Dec/2026:12:00:00 +0000] "GET /passwords.txt HTTP/1.1" 404 0 "-" "Bot"}, '/tmp/a', $now);
is($res_static->{status}, 'protected', 'Daemon skips Cloudflare IP on static path rule');

my $res_ua = $daemon->process_line(qq{162.158.10.5 - - [01/Dec/2026:12:00:01 +0000] "GET / HTTP/1.1" 200 10 "-" "artex-enrich/1.0"}, '/tmp/a', $now);
is($res_ua->{status}, 'protected', 'Daemon skips Cloudflare IP on ARTEX User-Agent rule');

my $res_q = $daemon->process_line(qq{104.22.5.5 - - [01/Dec/2026:12:00:02 +0000] "GET /x?f=/etc/passwd HTTP/1.1" 404 0 "-" "curl/8.0"}, '/tmp/a', $now);
is($res_q->{status}, 'protected', 'Daemon skips Cloudflare IP on query-string exploit rule');

my $res_hp = $daemon->process_line(qq{2606:4700:10::5 - - [01/Dec/2026:12:00:03 +0000] "GET /admin/tgdecoycfguard1 HTTP/1.1" 404 0 "-" "Bot"}, '/tmp/a', $now);
is($res_hp->{status}, 'protected', 'Daemon skips Cloudflare IPv6 on decoy honeypot hit');

my $res_burst;
for my $i (1 .. 5) {
    $res_burst = $daemon->process_line(qq{173.245.49.5 - - [01/Dec/2026:12:00:04 +0000] "GET /fuzz_$i HTTP/1.1" 404 0 "-" "Bot"}, '/tmp/a', $now);
}
is($res_burst->{status}, 'protected', 'Daemon skips Cloudflare IP on burst-scan storm');
ok(!-e $calls, 'ZERO bans fired against Cloudflare IPs across all 5 daemon lanes');

# 6. UI manual ban also refuses Cloudflare IPs
my $tok = TrapGuard::UI::csrf_token($paths, 's1');
my $ui_res = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    body        => "action=manual_ban&tab=activity&csrf_token=$tok&ip=104.16.99.99",
    session_key => 's1',
);
is($ui_res->{alerts}[0]{type}, 'warning', 'UI manual_ban refuses Cloudflare IP');
like($ui_res->{alerts}[0]{text}, qr/cloudflare/i, 'UI explains refusal is due to Cloudflare protection');
my $call_log = -f $calls ? TrapGuard::Config::read_text_file($calls) : '';
unlike($call_log, qr/(?:-d|-td|banip|-I)\b/, 'UI manual_ban never invoked a firewall ban for Cloudflare IP');

# 7. Cloudflare CIDR live sync (mocked fetcher) + bad-response rejection
my $cf_cache = $paths->{cloudflare_file};
my @builtin  = @{ TrapGuard::IP::builtin_cloudflare_cidrs() };
my @v4_lines = (grep({ index($_, ':') < 0 } @builtin), '198.51.100.128/25');
my @v6_lines = (grep({ index($_, ':') >= 0 } @builtin), '2001:db8:cf::/48');

my ($ok_sync, $msg_sync, $cnt_sync) = TrapGuard::IP::sync_cloudflare_ips(
    cache_file => $cf_cache,
    fetcher    => sub {
        my ($url) = @_;
        return (1, join("\n", @v4_lines) . "\n", 'OK') if $url =~ /ips-v4/;
        return (1, join("\n", @v6_lines) . "\n", 'OK') if $url =~ /ips-v6/;
        return (0, '', '404');
    },
);
ok($ok_sync, 'sync_cloudflare_ips succeeded') or diag($msg_sync);
is($cnt_sync, scalar(@v4_lines) + scalar(@v6_lines), 'synced expected CIDR count');
ok(TrapGuard::IP::is_cloudflare_ip('198.51.100.200', $cf_cache), 'newly synced IPv4 range active immediately');
ok(TrapGuard::IP::is_cloudflare_ip('2001:db8:cf::9',  $cf_cache), 'newly synced IPv6 range active immediately');

# Reject corrupt HTML response without clobbering existing cache
my ($ok_bad, $msg_bad) = TrapGuard::IP::sync_cloudflare_ips(
    cache_file => $cf_cache,
    fetcher    => sub { return (1, '<html>502 Bad Gateway</html>', 'OK'); },
);
ok(!$ok_bad, 'rejects corrupt/HTML response from Cloudflare sync');
ok(TrapGuard::IP::is_cloudflare_ip('198.51.100.200', $cf_cache), 'existing synced cache preserved after failed sync');

done_testing();
