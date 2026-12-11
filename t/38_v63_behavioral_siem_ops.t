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

use TrapGuard::Config ();
use TrapGuard::IP ();
use TrapGuard::Daemon ();
use TrapGuard::Firewall ();
use TrapGuard::I18n ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
my $bin_dir  = File::Spec->catdir($tmp, 'bin');
make_path($cfg_dir, $data_dir, $log_dir, $bin_dir);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($bin_dir, 'pfctl'), "#!/bin/sh\nexit 0\n", 0755);

local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}   = File::Spec->catfile($tmp, 'tg.pid');
local $ENV{PATH}                 = "$bin_dir:$ENV{PATH}";

my $paths = TrapGuard::Config::default_paths();
my $cfg   = TrapGuard::Config::defaults();
$cfg->{driver} = 'pf';
$cfg->{dry_run} = JSON::PP::false;
$cfg->{watch_dirs} = [];
$cfg->{watch_files} = [];
$cfg->{log_format} = 'leef';
$cfg->{login_brute_threshold} = 50;
$cfg->{slow_login_threshold}  = 4;
$cfg->{api_429_threshold}     = 4;
$cfg->{crash_fuzz_threshold}  = 4;
TrapGuard::Config::save_config($cfg, $paths->{config_file});
TrapGuard::Config::write_file_atomic($paths->{rules_file}, "/.env\n", 0640);
TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, "", 0640);
TrapGuard::Config::write_file_atomic($paths->{exclusions_file}, "", 0640);

my $d = TrapGuard::Daemon->new(paths => $paths, server_ip_files => []);
my $t = 1765400000;

# 1. TLS JA3 vs Modern Browser UA Mismatch (#706)
my $r_ja3 = $d->process_line(
    '45.9.20.70 - - [11/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "Mozilla/5.0 Chrome/131.0.0.0" ja3=b32309a26951912be7dba376398abc3b',
    'ex.com', $t,
);
ok($r_ja3 && $r_ja3->{status} eq 'blocked' && $r_ja3->{record}{rule} eq 'ja3-ua-mismatch:python-requests', 'JA3 vs Chrome UA mismatch detector caught spoofed Python client');

# 2. Low-and-slow 30-minute credential stuffing (#1159)
my $r_sl;
for my $i (0 .. 3) {
    $r_sl = $d->process_line('45.9.20.71 - - [11/Dec/2026:12:00:00 +0000] "POST /wp-login.php HTTP/1.1" 200 100 "-" "Mozilla/5.0"', 'ex.com', $t + $i * 120);
}
ok($r_sl && $r_sl->{status} eq 'blocked' && $r_sl->{record}{rule} =~ /\Aslow-login-brute:/, '30-min low-and-slow login brute detector triggered ban');

# 3. Distributed /24 coordinated login-brute correlation (#1160)
my $r_sub;
for my $i (1 .. 5) {
    $r_sub = $d->process_line("198.51.100.$i - - [11/Dec/2026:12:00:00 +0000] \"POST /wp-login.php HTTP/1.1\" 200 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t + $i);
}
ok($r_sub && $r_sub->{status} eq 'blocked' && $r_sub->{record}{rule} =~ /\Asubnet-login-brute:/, 'distributed /24 login-brute correlation triggered ban');

# 4. PHP file-upload probe correlation (#1175)
$d->process_line('45.9.20.72 - - [11/Dec/2026:12:00:00 +0000] "POST /wp-admin/async-upload.php HTTP/1.1" 200 100 "-" "Mozilla/5.0"', 'ex.com', $t);
my $r_up = $d->process_line('45.9.20.72 - - [11/Dec/2026:12:00:05 +0000] "GET /wp-content/uploads/shell.php HTTP/1.1" 200 100 "-" "Mozilla/5.0"', 'ex.com', $t + 5);
ok($r_up && $r_up->{status} eq 'blocked' && $r_up->{record}{rule} eq 'upload-webshell-probe', 'POST upload -> GET /uploads/*.php webshell probe correlation triggered ban');

# 5. REST API 429 repeat-offender auto-escalation (#1178)
my $r_429;
for (1 .. 4) {
    $r_429 = $d->process_line('45.9.20.73 - - [11/Dec/2026:12:00:00 +0000] "GET /api/v1/items HTTP/1.1" 429 50 "-" "Mozilla/5.0"', 'ex.com', $t);
}
ok($r_429 && $r_429->{status} eq 'blocked' && $r_429->{record}{rule} =~ /\Aapi-429-abuse:/, 'API 429 repeat-offender escalated to firewall ban');

# 6. WebDAV verb abuse (#1180)
my $r_dav;
for (1 .. 5) {
    $r_dav = $d->process_line('45.9.20.74 - - [11/Dec/2026:12:00:00 +0000] "PROPFIND / HTTP/1.1" 405 50 "-" "Mozilla/5.0"', 'ex.com', $t);
}
ok($r_dav && $r_dav->{status} eq 'blocked' && $r_dav->{record}{rule} =~ /\Awebdav-verb-abuse:/, 'WebDAV PROPFIND verb abuse detector triggered ban');

# 7. Repeated 500/502/503 crash-inducing fuzzing (#1182)
my $r_500;
for my $i (1 .. 4) {
    $r_500 = $d->process_line("45.9.20.75 - - [11/Dec/2026:12:00:00 +0000] \"GET /fuzz-$i HTTP/1.1\" 500 50 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
ok($r_500 && $r_500->{status} eq 'blocked' && $r_500->{record}{rule} =~ /\Acrash-fuzz-burst:/, 'HTTP 500/502/503 crash-fuzzing detector triggered ban');

# 8. LEEF & AWS Security Hub ASFF formatters (#809, #813)
my $leef = TrapGuard::Daemon::format_leef(ip => '45.9.20.70', rule => '.env', path => '/.env', method => 'GET', action => 'blocked', mitre => 'T1552.001', score => 90);
like($leef, qr/\ALEEF:2\.0\|TrapGuard\|Firewall\|/, 'LEEF formatter emits valid IBM QRadar LEEF 2.0 event');
my $asff = TrapGuard::Daemon::format_asff(ip => '45.9.20.70', rule => '.env', score => 92);
is($asff->{SchemaVersion}, '2018-10-08', 'ASFF formatter emits valid AWS Security Hub schema');
is($asff->{Severity}{Label}, 'CRITICAL', 'ASFF formatter maps score >= 90 to CRITICAL');

# 9. Admin session IP auto-protection (#1064, #1208, #1209) & Synthetic monitor CIDRs (#1207)
my $cp_l = File::Spec->catfile($tmp, 'cpanel_login_log');
my $da_l = File::Spec->catfile($tmp, 'da_login.log');
TrapGuard::Config::write_file_atomic($cp_l, "2026-12-11 12:00:00 +0000 198.51.100.201 - root whostmgrd LOGIN OK\n", 0644);
TrapGuard::Config::write_file_atomic($da_l, "2026:12:11-12:00:00: 'admin' logged in from 198.51.100.202\n", 0644);
{
    local $ENV{TRAPGUARD_CPANEL_LOGIN_LOG} = $cp_l;
    local $ENV{TRAPGUARD_DA_LOGIN_LOG}     = $da_l;
    my $ipg = TrapGuard::IP->new(server_ip_files => [], protect_admin_sessions => 1);
    my ($p1, $r1) = $ipg->is_protected('198.51.100.201');
    my ($p2, $r2) = $ipg->is_protected('198.51.100.202');
    my ($p3)      = $ipg->is_protected('69.162.124.225');
    ok($p1 && $r1 eq 'admin_session', 'cPanel WHM root login IP auto-protected');
    ok($p2 && $r2 eq 'admin_session', 'DirectAdmin admin login IP auto-protected');
    ok($p3, 'UptimeRobot synthetic monitor IP auto-protected');
}

# 10. Firewall exporters (NGINX deny, Traefik YAML) & I18n catalog (#1263, #1266, #1481)
my $fw = TrapGuard::Firewall->new(config => $cfg, data_dir => $data_dir, history_file => $paths->{history_file});
my ($ntxt, $ncnt) = $fw->export_nginx_deny_file(File::Spec->catfile($tmp, 'nginx_deny.conf'));
cmp_ok($ncnt, '>=', 1, 'export_nginx_deny_file wrote active bans');
like($ntxt, qr/deny 45\.9\.20\./, 'NGINX deny file contains valid deny directives');
my ($ttxt, $tcnt) = $fw->export_traefik_deny_file(File::Spec->catfile($tmp, 'traefik.yml'));
like($ttxt, qr/trapguard-deny:/, 'export_traefik_deny_file emits valid Traefik middleware YAML');

is(TrapGuard::I18n::direction('ar'), 'rtl', 'I18n marks Arabic locale as RTL');
is(TrapGuard::I18n::t('es', 'unban'), 'Desbloquear', 'I18n translates Spanish strings');
cmp_ok(scalar(@{ TrapGuard::I18n::supported_locales() }), '>=', 7, 'I18n ships 7 locales (en, es, de, fr, pt, ar, ja)');

done_testing();
