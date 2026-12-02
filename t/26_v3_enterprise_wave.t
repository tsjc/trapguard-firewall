#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use JSON::PP ();
use Test::More;

use TrapGuard::Config ();
use TrapGuard::IP ();
use TrapGuard::Firewall ();
use TrapGuard::Daemon ();

my $tmp = tempdir(CLEANUP => 1);

# ---------------------------------------------------------------------------
# 1. Defense-in-depth Search Crawler Protection inside Firewall::ban_ip
#    (Googlebot IPv4/IPv6, Bingbot, Applebot can NEVER be passed to firewall!)
# ---------------------------------------------------------------------------
my $fw_guard = TrapGuard::Firewall->new(
    driver       => 'noop',
    config       => { driver => 'noop', dry_run => 0, protect_cloudflare_ips => 1, protect_search_crawlers => 1, cooldown_sec => 0 },
    data_dir     => $tmp,
    history_file => File::Spec->catfile($tmp, 'fw_guard.jsonl'),
);
for my $c (
    ['66.249.79.150',         'Googlebot IPv4'],
    ['2001:4860:4801:10::5',  'Googlebot IPv6'],
    ['40.77.188.42',          'Bingbot IPv4'],
    ['17.58.101.10',          'Applebot IPv4'],
) {
    my $r = $fw_guard->ban_ip(ip => $c->[0], domain => 'a.com', path => '/.env', rule => '.env');
    is($r->{status}, 'protected', "Firewall::ban_ip refused to ban $c->[1] ($c->[0])");
    is($r->{reason}, 'search_crawler', "protected reason is search_crawler for $c->[1]");
}

# ---------------------------------------------------------------------------
# 2. Native ufw & firewalld drivers (mock binaries)
# ---------------------------------------------------------------------------
my $mock_ufw = File::Spec->catfile($tmp, 'mock-ufw');
my $ufw_log  = File::Spec->catfile($tmp, 'ufw.calls');
_write($mock_ufw, "#!/bin/sh\necho \"\$*\" >> \"$ufw_log\"\nexit 0\n");
chmod 0755, $mock_ufw;

my $fw_ufw = TrapGuard::Firewall->new(
    driver       => 'ufw',
    config       => { driver => 'ufw', ban_mode => 'permanent', dry_run => 0, cooldown_sec => 0 },
    data_dir     => $tmp,
    history_file => File::Spec->catfile($tmp, 'ufw_h.jsonl'),
);
$fw_ufw->{ufw_bin} = $mock_ufw;
my $ub = $fw_ufw->ban_ip(ip => '185.220.101.90', domain => 'x.com', path => '/.env', rule => '.env');
ok($ub->{ok} && $ub->{status} eq 'blocked', 'ufw driver ban succeeded');
ok($fw_ufw->unban_ip('185.220.101.90')->{ok}, 'ufw driver unban succeeded');
my $ufw_calls = TrapGuard::Config::read_text_file($ufw_log);
like($ufw_calls, qr/insert 1 deny from 185\.220\.101\.90 to any comment TrapGuard:/, 'ufw inserted top-priority deny rule with comment');
like($ufw_calls, qr/delete deny from 185\.220\.101\.90 to any/, 'ufw unban removed deny rule');

my $mock_fwd = File::Spec->catfile($tmp, 'mock-firewall-cmd');
my $fwd_log  = File::Spec->catfile($tmp, 'fwd.calls');
_write($mock_fwd, "#!/bin/sh\necho \"\$*\" >> \"$fwd_log\"\nexit 0\n");
chmod 0755, $mock_fwd;

my $fw_fwd = TrapGuard::Firewall->new(
    driver       => 'firewalld',
    config       => { driver => 'firewalld', ban_mode => 'temporary', temp_ban_ttl => 1800, dry_run => 0, cooldown_sec => 0 },
    data_dir     => $tmp,
    history_file => File::Spec->catfile($tmp, 'fwd_h.jsonl'),
);
$fw_fwd->{firewalld_bin} = $mock_fwd;
my $fb = $fw_fwd->ban_ip(ip => '185.220.101.91', domain => 'x.com', path => '/.env', rule => '.env');
ok($fb->{ok} && $fb->{status} eq 'blocked', 'firewalld driver temporary ban succeeded');
ok($fw_fwd->unban_ip('185.220.101.91')->{ok}, 'firewalld driver unban succeeded');
my $fwd_calls = TrapGuard::Config::read_text_file($fwd_log);
like($fwd_calls, qr/--add-rich-rule=rule family="ipv4" source address="185\.220\.101\.91" drop --timeout=1800s/, 'firewalld issued timed rich-rule drop');
like($fwd_calls, qr/--remove-rich-rule=rule family="ipv4" source address="185\.220\.101\.91" drop/, 'firewalld unban removed rich rule');

# ---------------------------------------------------------------------------
# 3. Daemon v3.0: O(1) Cooldown Fast-Path, Method Anomaly, Distributed /24 Subnet Burst
# ---------------------------------------------------------------------------
my $etc  = File::Spec->catdir($tmp, 'd_etc');
my $data = File::Spec->catdir($tmp, 'd_data');
my $log  = File::Spec->catdir($tmp, 'd_log');
make_path($etc, $data, $log);

my $cfg = TrapGuard::Config::defaults();
$cfg->{driver}                  = 'ufw';
$cfg->{dry_run}                 = JSON::PP::false;
$cfg->{cooldown_sec}            = 3600;
$cfg->{subnet_burst_enabled}    = JSON::PP::true;
$cfg->{subnet_burst_threshold}  = 5;
$cfg->{subnet_burst_window_sec} = 60;
$cfg->{method_anomaly_enabled}  = JSON::PP::true;
$cfg->{master_api_key}          = 'tgs_supersecret_token_do_not_leak_1234567890';
$cfg->{master_signing_secret}   = 'supersecret_hmac_key_do_not_leak_1234567890';
$cfg->{honeypot_marker}         = 'tgdecoysecret999';
$cfg->{webhook_url}             = 'https://hooks.slack.com/services/SECRET/TOKEN';
$cfg->{watch_dirs}              = [];
$cfg->{watch_files}             = [];
TrapGuard::Config::save_config($cfg, File::Spec->catfile($etc, 'config.json'));
_write(File::Spec->catfile($etc, 'rules.conf'),      ".env\n");
_write(File::Spec->catfile($etc, 'allowlist.conf'),  "");
_write(File::Spec->catfile($etc, 'exclusions.conf'), "");

my $d = TrapGuard::Daemon->new(paths => {
    config_file       => File::Spec->catfile($etc,  'config.json'),
    rules_file        => File::Spec->catfile($etc,  'rules.conf'),
    allowlist_file    => File::Spec->catfile($etc,  'allowlist.conf'),
    exclusions_file   => File::Spec->catfile($etc,  'exclusions.conf'),
    data_dir          => $data,
    history_file      => File::Spec->catfile($data, 'blocks.jsonl'),
    status_file       => File::Spec->catfile($data, 'status.json'),
    pid_file          => File::Spec->catfile($data, 'tg.pid'),
    cloudflare_file   => File::Spec->catfile($data, 'cf.conf'),
    master_queue_file => File::Spec->catfile($data, 'q.jsonl'),
    master_rules_file => File::Spec->catfile($data, 'mr.conf'),
    master_meta_file  => File::Spec->catfile($data, 'mm.json'),
    log_file          => File::Spec->catfile($log,  'tg.log'),
});
$d->load_all();
$d->{fw}{ufw_bin} = $mock_ufw;

# 3a. Ban an IP, then hammer it 5 more times -> O(1) cooldown fast-path skips regex!
my $l1 = '185.220.101.95 - - [02/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 120 "-" "curl/8.0"';
my $r1 = $d->process_line($l1, 'shop.example.com');
is($r1->{status}, 'blocked', 'first hit banned attacker');
for (1 .. 5) {
    my $rc = $d->process_line($l1, 'shop.example.com');
    is($rc->{status}, 'cooldown', "repeat flood request #$_ hit O(1) cooldown fast-path");
}
is($d->{cooldown_skips}, 5, 'cooldown_skips telemetry counted all 5 fast-path skips');

# 3b. HTTP Method Anomaly (TRACE / CONNECT)
my $lt = '185.220.101.96 - - [02/Dec/2026:12:00:01 +0000] "TRACE / HTTP/1.1" 405 120 "-" "Mozilla/5.0"';
my $rt = $d->process_line($lt, 'shop.example.com');
is($rt->{status}, 'blocked', 'HTTP TRACE method anomaly caught and blocked immediately');
is($rt->{record}{rule}, 'method-anomaly:TRACE', 'rule recorded as method-anomaly:TRACE');

# 3c. Distributed /24 Subnet Burst (5 distinct IPs in 91.240.119.0/24 each send only 1 benign 404!)
my $last_sub_res;
for my $oct (1 .. 5) {
    my $ls = "91.240.119.$oct - - [02/Dec/2026:12:00:02 +0000] \"GET /random-probe-$oct HTTP/1.1\" 404 120 \"-\" \"Mozilla/5.0\"";
    $last_sub_res = $d->process_line($ls, 'shop.example.com');
}
is($last_sub_res->{status}, 'blocked', '5th distinct IP in coordinated /24 404 storm triggered subnet burst ban');
like($last_sub_res->{record}{rule}, qr/\Aburst-scan:subnet-5-ips\/60s\z/, 'recorded distributed subnet-burst rule');

# Verify status.json contains top_domains, cooldown_skips, subnet_bursts, uptime_sec
$d->write_status();
my $stj = JSON::PP->new->utf8->decode(TrapGuard::Config::read_text_file(File::Spec->catfile($data, 'status.json')));
ok($stj->{cooldown_skips} == 5 && $stj->{subnet_bursts} >= 1 && ref($stj->{top_domains}) eq 'ARRAY',
    'status.json exports cooldown_skips, subnet_bursts, and top_domains telemetry');

# ---------------------------------------------------------------------------
# 4. CLI `trapguard-ctl metrics` (Prometheus) & `trapguard-ctl bundle` (Redacted!)
# ---------------------------------------------------------------------------
{
    local $ENV{TRAPGUARD_CONFIG_DIR} = $etc;
    local $ENV{TRAPGUARD_DATA_DIR}   = $data;
    local $ENV{TRAPGUARD_LOG_DIR}    = $log;
    my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');

    my $met = `$^X "$ctl" metrics`;
    is($? >> 8, 0, 'trapguard-ctl metrics exited 0');
    like($met, qr/trapguard_blocked_total\s+[1-9]/, 'Prometheus metrics exports blocked_total');
    like($met, qr/trapguard_cooldown_skips_total\s+5/, 'Prometheus metrics exports cooldown_skips_total');

    my $bun = `$^X "$ctl" bundle`;
    is($? >> 8, 0, 'trapguard-ctl bundle exited 0');
    like($bun,   qr/"\[REDACTED\]"/,               'diagnostic bundle redacts secrets');
    unlike($bun, qr/supersecret|tgdecoysecret999|SECRET\/TOKEN/, 'diagnostic bundle NEVER leaks API keys, HMAC secrets, decoy markers, or webhook tokens');
}

# ---------------------------------------------------------------------------
# 5. Fake-Googlebot Spoofing Detector + Master Verification + Retroactive Promote
# ---------------------------------------------------------------------------
my $fake_gb = '185.220.101.99 - - [02/Dec/2026:12:00:05 +0000] "GET / HTTP/1.1" 200 120 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"';
my $rfg = $d->process_line($fake_gb, 'shop.example.com');
is($rfg->{status}, 'blocked', 'fake Googlebot from unauthorized IP banned immediately');
is($rfg->{record}{rule}, 'fake-crawler-spoof:Googlebot', 'rule recorded as fake-crawler-spoof:Googlebot');

my $real_gb = '66.249.79.150 - - [02/Dec/2026:12:00:06 +0000] "GET / HTTP/1.1" 200 120 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"';
my $rrg = $d->process_line($real_gb, 'shop.example.com');
ok(!defined $rrg, 'REAL Googlebot IP 66.249.79.150 is NOT falsely flagged as spoofed');

# MasterStore accepts all 3 v3 detections & retroactively publishes pending IPs when server promoted!
require TrapGuard::MasterStore;
require Digest::SHA;
my $ms  = TrapGuard::MasterStore->new(data_dir => File::Spec->catdir($tmp, 'ms_v3'));
my $reg = $ms->register_server_token({ node => 'srv-v3' }, remote_addr => '198.18.9.10');
my $au  = $ms->authenticate_agent($reg->{token}, remote_addr => '198.18.9.10');
my $sh  = Digest::SHA::sha256_hex('/var/log/nginx/access.log');

my $ing = $ms->ingest_events([
    { ip => '185.220.101.96', action => 'permanent', driver => 'ufw', path => '/', method => 'TRACE', status => 405, rule => 'method-anomaly:TRACE', source => 'logwatcher', log_source_hash => $sh, log_excerpt => '185.220.101.96 - - [02/Dec/2026:12:00:01 +0000] "TRACE / HTTP/1.1" 405 120 "-" "Mozilla/5.0"' },
    { ip => '91.240.119.5',   action => 'permanent', driver => 'ufw', path => '/probe-5', method => 'GET', status => 404, rule => 'burst-scan:subnet-5-ips/60s', source => 'logwatcher', log_source_hash => $sh, log_excerpt => '91.240.119.5 - - [02/Dec/2026:12:00:02 +0000] "GET /probe-5 HTTP/1.1" 404 120 "-" "Mozilla/5.0"' },
    { ip => '185.220.101.99', action => 'permanent', driver => 'ufw', path => '/', method => 'GET', status => 200, rule => 'fake-crawler-spoof:Googlebot', user_agent => 'Mozilla/5.0 (compatible; Googlebot/2.1)', source => 'logwatcher', log_source_hash => $sh, log_excerpt => '185.220.101.99 - - [02/Dec/2026:12:00:05 +0000] "GET / HTTP/1.1" 200 120 "-" "Mozilla/5.0 (compatible; Googlebot/2.1)"' },
], auth => $au, remote_addr => '198.18.9.10');
is($ing->{accepted}, 3, 'MasterStore verified & accepted method-anomaly, subnet-burst, and fake-crawler-spoof events!');
is($ing->{rejected}, 0, 'zero v3 detections falsely rejected by Master anti-fraud');

my ($pok, $pmsg) = $ms->update_token_state($reg->{token_id}, 'trust');
ok($pok, 'promoted server to trusted') or diag($pmsg);
like($pmsg, qr/published 3 pending IP/, 'promoting server retroactively published all 3 pending IPs');
is(scalar(@{$ms->export_active_ips()}), 3, 'all 3 IPs now immediately live in active public blocklist!');

# CLI why-allowed & history
{
    local $ENV{TRAPGUARD_CONFIG_DIR} = $etc;
    local $ENV{TRAPGUARD_DATA_DIR}   = $data;
    local $ENV{TRAPGUARD_LOG_DIR}    = $log;
    my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
    my $wa  = `$^X "$ctl" why-allowed 66.249.79.150`;
    like($wa, qr/PROTECTED:.*search_crawler_dns/, 'why-allowed explains Googlebot protection');
    my $hi  = `$^X "$ctl" history 185.220.101.95`;
    like($hi, qr/185\.220\.101\.95.*1 event/, 'trapguard-ctl history shows local IP history');
}

# ---------------------------------------------------------------------------
# 6. Verify ROADMAP_1000_IMPROVEMENTS.md contains exactly 1,000 numbered items
# ---------------------------------------------------------------------------
my $r1000 = TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'ROADMAP_1000_IMPROVEMENTS.md'));
my @items = ($r1000 =~ /^\d+\.\s+\[[ x]\]/mg);
is(scalar(@items), 1000, 'ROADMAP_1000_IMPROVEMENTS.md contains exactly 1,000 concrete numbered improvements');

done_testing();

sub _write {
    my ($p, $c) = @_;
    open my $fh, '>', $p or die "Cannot write $p: $!";
    print {$fh} $c;
    close $fh;
}
