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
use TrapGuard::LogParser ();
use TrapGuard::Daemon ();
use TrapGuard::MasterStore ();

my $tmp = tempdir(CLEANUP => 1);

# ---------------------------------------------------------------------------
# 1. New Log Parsers: Cloudflare Logpush, Docker JSON wrapper, AWS ALB,
#    ModSecurity correlation, SSH/Exim/Dovecot/FTP companion auth logs
# ---------------------------------------------------------------------------
my $cf_lp = TrapGuard::LogParser::parse_line(
    '{"ClientIP":"198.51.100.10","ClientRequestMethod":"GET","ClientRequestURI":"/.env","EdgeResponseStatus":404,"ClientRequestUserAgent":"nuclei","ClientRequestHost":"shop.example.com","EdgeStartTimestamp":"2026-12-08T12:00:00Z"}',
    'cf-logpush.ndjson',
);
ok($cf_lp && $cf_lp->{ip} eq '198.51.100.10' && $cf_lp->{target} eq '/.env' && $cf_lp->{domain} eq 'shop.example.com', 'Cloudflare Logpush NDJSON parsed natively');

my $docker_ln = TrapGuard::LogParser::parse_line(
    '{"log":"198.51.100.11 - - [08/Dec/2026:12:00:00 +0000] \"GET /.git/config HTTP/1.1\" 403 100 \"-\" \"curl/8.0\"\n","stream":"stdout","time":"2026-12-08T12:00:00Z"}',
    '/var/lib/docker/containers/abc/abc-json.log',
);
ok($docker_ln && $docker_ln->{ip} eq '198.51.100.11' && $docker_ln->{target} eq '/.git/config', 'Docker stdout JSON-file wrapper unwrapped & parsed');

my $alb_ln = TrapGuard::LogParser::parse_line(
    'https 2026-12-08T12:00:00.123456Z app/prod-alb/123456 198.51.100.12:51234 10.0.1.5:443 0.001 0.002 0.000 404 404 120 340 "GET https://api.example.com:443/.env HTTP/2.0" "Mozilla/5.0"',
    'alb.log',
);
ok($alb_ln && $alb_ln->{ip} eq '198.51.100.12' && $alb_ln->{target} eq '/.env' && $alb_ln->{domain} eq 'api.example.com', 'AWS ALB access log line parsed natively');

my $ms = TrapGuard::LogParser::parse_modsec_line(
    '[Tue Dec 08 12:00:00 2026] [error] [client 198.51.100.13] ModSecurity: Access denied with code 403 [id "942100"] [uri "/search?id=1"]',
    'modsec_audit.log',
);
ok($ms && $ms->{ip} eq '198.51.100.13' && $ms->{rule_id} eq '942100', 'ModSecurity audit/error log correlation parsed');

my $ssh_a = TrapGuard::LogParser::parse_auth_line('Dec  8 12:00:01 srv sshd[999]: Failed password for invalid user admin from 198.51.100.14 port 55123 ssh2');
ok($ssh_a && $ssh_a->{proto} eq 'ssh' && $ssh_a->{ip} eq '198.51.100.14', 'SSH sshd auth failure parsed');

my $exim_a = TrapGuard::LogParser::parse_auth_line('2026-12-08 12:00:02 dovecot_login authenticator failed for (ylmf-pc) [198.51.100.15]: 535 Incorrect authentication data');
ok($exim_a && $exim_a->{proto} eq 'exim' && $exim_a->{ip} eq '198.51.100.15', 'Exim SMTP authenticator failure parsed');

my $ftp_a = TrapGuard::LogParser::parse_auth_line('Dec  8 12:00:03 srv pure-ftpd: (?@198.51.100.16) [WARNING] Authentication failed for user [admin]');
ok($ftp_a && $ftp_a->{proto} eq 'ftp' && $ftp_a->{ip} eq '198.51.100.16', 'Pure-FTPd auth failure parsed');

# ---------------------------------------------------------------------------
# 2. IP.pm v6.2: FCrDNS verification & resolv.conf / cPanel DNS cluster protection
# ---------------------------------------------------------------------------
my $fcr_ok = TrapGuard::IP::verify_crawler_fcrdns(
    '66.249.66.1', ['googlebot.com'],
    ptr_lookup => sub { 'crawl-66-249-66-1.googlebot.com' },
    fwd_lookup => sub { ('66.249.66.1') },
);
ok($fcr_ok, 'FCrDNS verifies genuine forward-confirmed Googlebot PTR');
my $fcr_spoof = TrapGuard::IP::verify_crawler_fcrdns(
    '45.9.20.5', ['googlebot.com'],
    ptr_lookup => sub { 'crawl-66-249-66-1.googlebot.com' },
    fwd_lookup => sub { ('66.249.66.1') },
);
ok(!$fcr_spoof, 'FCrDNS rejects spoofed PTR whose forward A record does not match source IP');

my $resolv_f = File::Spec->catfile($tmp, 'resolv.conf');
my $cdir     = File::Spec->catdir($tmp, 'cpanel_cluster');
make_path($cdir);
TrapGuard::Config::write_file_atomic($resolv_f, "nameserver 9.9.9.11\n", 0644);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cdir, '198.51.100.250-dnsrole'), "synchronize\n", 0644);
{
    local $ENV{TRAPGUARD_RESOLV_CONF}        = $resolv_f;
    local $ENV{TRAPGUARD_CPANEL_CLUSTER_DIR} = $cdir;
    my $ipg = TrapGuard::IP->new(detect_local_ifaces => 1, server_ip_files => []);
    my ($p_dns) = $ipg->is_protected('9.9.9.11');
    my ($p_cl)  = $ipg->is_protected('198.51.100.250');
    my ($p_r53) = $ipg->is_protected('15.177.1.5');
    ok($p_dns, 'auto-protects /etc/resolv.conf upstream DNS resolver');
    ok($p_cl,  'auto-protects cPanel DNS cluster peer IP');
    ok($p_r53, 'built-in AWS Route53 health checker CIDR protected');
}

# ---------------------------------------------------------------------------
# 3. Daemon v6.2 Behavioral & AI Detectors
# ---------------------------------------------------------------------------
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
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'pf';
$cfg->{dry_run} = JSON::PP::false;
$cfg->{watch_dirs} = [];
$cfg->{watch_files} = [];
$cfg->{auth_log_enabled}        = JSON::PP::true;
$cfg->{auth_log_threshold}      = 3;
$cfg->{http400_burst_threshold} = 4;
$cfg->{checkout_abuse_threshold}= 4;
$cfg->{signup_flood_threshold}  = 4;
$cfg->{cache_bust_threshold}    = 5;
TrapGuard::Config::save_config($cfg, $paths->{config_file});
TrapGuard::Config::write_file_atomic($paths->{rules_file}, "/.env\n", 0640);
TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, "", 0640);
TrapGuard::Config::write_file_atomic($paths->{exclusions_file}, "", 0640);

my $d = TrapGuard::Daemon->new(paths => $paths, server_ip_files => []);
my $t = 1765200000;

# Fake GPTBot & Fake Applebot spoofing
my $r_fg = $d->process_line('45.9.20.60 - - [08/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "GPTBot/1.0 (+https://openai.com/gptbot)"', 'ex.com', $t);
ok($r_fg && $r_fg->{status} eq 'blocked' && $r_fg->{record}{rule} eq 'fake-crawler-spoof:GPTBot', 'fake GPTBot outside OpenAI CIDRs banned');

# Companion SSH auth-log brute force
my $r_ssh;
for (1 .. 3) {
    $r_ssh = $d->process_line('Dec  8 12:00:01 srv sshd[100]: Failed password for root from 45.9.20.61 port 40000 ssh2', '/var/log/auth.log', $t);
}
ok($r_ssh && $r_ssh->{status} eq 'blocked' && $r_ssh->{record}{rule} =~ /\Aauth-log-brute:ssh:/, 'companion SSH auth-log brute force triggered ban');

# HTTP/1.0 modern Chrome mismatch
my $r_h10;
for (1 .. 10) {
    $r_h10 = $d->process_line('45.9.20.62 - - [08/Dec/2026:12:00:01 +0000] "GET / HTTP/1.0" 200 100 "-" "Mozilla/5.0 Chrome/131.0.0.0"', 'ex.com', $t);
}
ok($r_h10 && $r_h10->{status} eq 'blocked' && $r_h10->{record}{rule} =~ /\Ahttp10-bot-mismatch:/, 'HTTP/1.0 Chrome/131 mismatch detector triggered ban');

# HTTP 400 burst
my $r_400;
for (1 .. 4) {
    $r_400 = $d->process_line('45.9.20.63 - - [08/Dec/2026:12:00:01 +0000] "GET /bad HTTP/1.1" 400 0 "-" "-"', 'ex.com', $t);
}
ok($r_400 && $r_400->{status} eq 'blocked' && $r_400->{record}{rule} =~ /\Ahttp-400-burst:/, 'HTTP 400 malformed framing burst detector triggered ban');

# WooCommerce checkout card-testing velocity
my $r_chk;
for (1 .. 4) {
    $r_chk = $d->process_line('45.9.20.64 - - [08/Dec/2026:12:00:01 +0000] "POST /?wc-ajax=checkout HTTP/1.1" 200 200 "-" "Mozilla/5.0"', 'ex.com', $t);
}
ok($r_chk && $r_chk->{status} eq 'blocked' && $r_chk->{record}{rule} =~ /\Acheckout-abuse:/, 'WooCommerce checkout card-testing velocity detector triggered ban');

# Registration flood
my $r_reg;
for (1 .. 4) {
    $r_reg = $d->process_line('45.9.20.65 - - [08/Dec/2026:12:00:01 +0000] "POST /register HTTP/1.1" 200 200 "-" "Mozilla/5.0"', 'ex.com', $t);
}
ok($r_reg && $r_reg->{status} eq 'blocked' && $r_reg->{record}{rule} =~ /\Asignup-flood:/, 'registration/signup POST flood detector triggered ban');

# Cache-busting query DoS
my $r_cb;
for my $i (1 .. 5) {
    $r_cb = $d->process_line("45.9.20.66 - - [08/Dec/2026:12:00:01 +0000] \"GET /home?cb=randval$i HTTP/1.1\" 200 200 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
ok($r_cb && $r_cb->{status} eq 'blocked' && $r_cb->{record}{rule} =~ /\Acache-bust-dos:/, 'cache-busting query DoS detector triggered ban');

# AI-agent recon sequence fingerprint
my $r_ai;
for my $p (qw(/robots.txt /sitemap.xml /openapi.json /graphql)) {
    $r_ai = $d->process_line("45.9.20.67 - - [08/Dec/2026:12:00:01 +0000] \"GET $p HTTP/1.1\" 200 200 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
ok($r_ai && $r_ai->{status} eq 'blocked' && $r_ai->{record}{rule} =~ /\Aai-agent-recon:/, 'behavioral AI-agent recon sequence fingerprint triggered ban');

# ---------------------------------------------------------------------------
# 4. MasterStore v6.2: PoW Hashcash, Time-Decayed Risk, query_cidr, Lockdown Mode
# ---------------------------------------------------------------------------
my $nonce = TrapGuard::MasterStore::solve_pow_challenge('test-node', 2);
ok(TrapGuard::MasterStore::verify_pow_challenge('test-node', $nonce, 2), 'Hashcash PoW challenge solved and verified (difficulty=2)');
ok(!TrapGuard::MasterStore::verify_pow_challenge('test-node', 'wrong-nonce-xyz', 4), 'invalid Hashcash PoW nonce rejected');

my $decayed = TrapGuard::MasterStore::compute_decayed_risk_score({ risk_score => 90, last_ts => time() - 70 * 86400 });
is($decayed, 65, 'time-decayed risk score reduces inactive 70-day-old IP score cleanly');

my $mdata = File::Spec->catdir($tmp, 'mdata');
make_path($mdata);
my $ms_store = TrapGuard::MasterStore->new(data_dir => $mdata);
$ms_store->ingest_events([{
    ip => '45.9.20.88', action => 'permanent', rule => '.env', path => '/.env',
    method => 'GET', status => 404, ts => time(), source => 'logwatcher',
    log_source_hash => ('b' x 64),
    log_excerpt => '45.9.20.88 - - [08/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"',
}], node => 'n1');
my $cidr_hits = $ms_store->query_cidr('45.9.20.0/24');
is(scalar(@{$cidr_hits}), 1, 'MasterStore::query_cidr returns active blocked IPs in /24');

my $sec = $ms_store->get_security_settings();
$sec->{lockdown_mode} = JSON::PP::true;
$ms_store->save_security_settings($sec);
my $ld_res = $ms_store->ingest_events([{ ip => '45.9.20.89', action => 'permanent', rule => '.env', path => '/.env' }], node => 'n1');
is($ld_res->{http_code}, 503, 'MasterStore lockdown_mode freezes ingest mutations with HTTP 503');

# ---------------------------------------------------------------------------
# 5. CLI digest & Shipped Ecosystem Integration Artifacts
# ---------------------------------------------------------------------------
my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
open my $dfh, '-|', $^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $ctl, 'digest', '--dry-run' or die $!;
local $/; my $dout = <$dfh>; close $dfh;
is($? >> 8, 0, 'trapguard-ctl digest --dry-run exits 0');
like($dout, qr/TrapGuard Firewall Executive Digest/, 'digest renders executive summary');

my $root = File::Spec->catdir($RealBin, '..');
for my $f (qw(
    integrations/kubernetes/helm/trapguard/Chart.yaml
    integrations/kubernetes/helm/trapguard/values.yaml
    integrations/kubernetes/helm/trapguard/templates/daemonset.yaml
    integrations/openresty/trapguard.lua
    integrations/elastic/filebeat-pipeline.json
    integrations/splunk/props.conf
    integrations/netdata/trapguard.chart.py
    integrations/homeassistant/trapguard-sensor.yaml
    integrations/sdk/python/trapguard_client.py
    integrations/sdk/node/trapguard.mjs
    integrations/wordpress/trapguard-edge-shield.php
)) {
    ok(-f File::Spec->catfile($root, $f), "v6.2 integration artifact exists: $f");
}

# ---------------------------------------------------------------------------
# 6. Defense-in-depth Server Own IP Veto (never ban the server's own IP!)
# ---------------------------------------------------------------------------
my $fake_mainip = File::Spec->catfile($tmp, 'mainip');
TrapGuard::Config::write_file_atomic($fake_mainip, "185.99.254.4\n", 0644);
{
    local $ENV{TRAPGUARD_SERVER_IP_FILES} = $fake_mainip;
    TrapGuard::IP::local_server_ips(refresh => 1);
    ok(TrapGuard::IP::is_local_server_ip('185.99.254.4', refresh => 1), 'is_local_server_ip detects server own IP from mainip');
    my $fw_self = TrapGuard::Firewall->new(config => $cfg, data_dir => $data_dir, history_file => $paths->{history_file});
    my $res_self = $fw_self->ban_ip(ip => '185.99.254.4', domain => 'ex.com', path => '/.env', rule => '.env');
    is($res_self->{status}, 'protected', 'Firewall::ban_ip hard-veto refuses to ban server own IP');
    is($res_self->{reason}, 'server_ip', 'Firewall::ban_ip reports reason=server_ip');
    my $res_lo = $fw_self->ban_ip(ip => '127.0.0.1', domain => 'ex.com', path => '/.env', rule => '.env');
    is($res_lo->{status}, 'protected', 'Firewall::ban_ip hard-veto refuses to ban loopback IP');
}

done_testing();
