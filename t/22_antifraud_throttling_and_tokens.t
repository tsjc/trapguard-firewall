#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Time::HiRes qw(sleep);
use IO::Socket::INET;
use HTTP::Tiny;
use Digest::SHA qw(sha256_hex hmac_sha256_hex);
use JSON::PP ();
use Test::More;

use TrapGuard::Config ();
use TrapGuard::Daemon ();
use TrapGuard::MasterStore ();
use TrapGuard::MasterClient ();

my $tmp         = tempdir(CLEANUP => 1);
my $master_data = File::Spec->catdir($tmp, 'master_data');
my $agent_etc   = File::Spec->catdir($tmp, 'agent_etc');
my $agent_data  = File::Spec->catdir($tmp, 'agent_data');
my $agent_log   = File::Spec->catdir($tmp, 'agent_log');
make_path($master_data, $agent_etc, $agent_data, $agent_log);

# ---------------------------------------------------------------------------
# 1. Start live Master Server
# ---------------------------------------------------------------------------
my $probe = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp');
my $port  = $probe->sockport;
close $probe;

my $master_bin = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-master');
system(qq{"$^X" "$master_bin" --host 127.0.0.1 --port $port --data-dir "$master_data" >/dev/null 2>&1 &});

my $http = HTTP::Tiny->new(timeout => 4);
my $base = "http://127.0.0.1:$port";
my $json = JSON::PP->new->utf8;
my $up = 0;
for (1 .. 50) {
    my $r = $http->get("$base/healthz");
    if ($r->{success}) { $up = 1; last; }
    sleep(0.1);
}
ok($up, 'trapguard-master started');

my $admin_tok = TrapGuard::Config::read_text_file(File::Spec->catfile($master_data, 'admin_token'));
my $agent_key = TrapGuard::Config::read_text_file(File::Spec->catfile($master_data, 'agent_key'));
$admin_tok =~ s/\s+//g;
$agent_key =~ s/\s+//g;

# ---------------------------------------------------------------------------
# 2. Unique per-install token registration (Probation vs Enrolled Trusted)
# ---------------------------------------------------------------------------
my $mc_prob = TrapGuard::MasterClient->new(
    config => { master_url => $base, master_node_name => 'prob-server-1', master_timeout_sec => 4 },
    queue_file => File::Spec->catfile($agent_data, 'q_prob.jsonl'),
    meta_file  => File::Spec->catfile($agent_data, 'm_prob.json'),
);
my ($rok1, $rmsg1, $reg1) = $mc_prob->register_server(driver => 'csf');
ok($rok1, 'open self-registration minted unique server token') or diag($rmsg1);
like($reg1->{token},          qr/\Atgs_[0-9a-f]{64}\z/, 'issued unique tgs_<64hex> token');
like($reg1->{signing_secret}, qr/\A[0-9a-f]{64}\z/,     'issued unique 64-hex HMAC signing secret');
is($reg1->{trust_tier}, 'probation', 'self-registered server starts in probation tier');

my $mc_trust = TrapGuard::MasterClient->new(
    config => { master_url => $base, master_node_name => 'trusted-server-1', master_timeout_sec => 4 },
    queue_file => File::Spec->catfile($agent_data, 'q_trust.jsonl'),
    meta_file  => File::Spec->catfile($agent_data, 'm_trust.json'),
);
my ($rok2, $rmsg2, $reg2) = $mc_trust->register_server(driver => 'imunify360', enrollment_key => $agent_key);
ok($rok2, 'enrolled registration minted unique trusted token') or diag($rmsg2);
is($reg2->{trust_tier}, 'trusted', 'enrollment_key grants immediate trusted tier');
isnt($reg1->{token}, $reg2->{token}, 'each installed server receives a distinct unique token');

# ---------------------------------------------------------------------------
# 3. Genuine LogWatcher -> Daemon -> Signed HMAC Batch -> Master Acceptance
# ---------------------------------------------------------------------------
my $fake_log = File::Spec->catfile($tmp, 'access_log');
open my $lf, '>', $fake_log or die $!; close $lf;

my $dcfg = TrapGuard::Config::defaults();
$dcfg->{dry_run}               = JSON::PP::true;
$dcfg->{driver}                = 'noop';
$dcfg->{watch_dirs}            = [];
$dcfg->{watch_files}           = [$fake_log];
$dcfg->{master_enabled}        = JSON::PP::true;
$dcfg->{master_url}            = $base;
$dcfg->{master_api_key}        = $reg2->{token};
$dcfg->{master_signing_secret} = $reg2->{signing_secret};
$dcfg->{master_token_id}       = $reg2->{token_id};
$dcfg->{master_trust_tier}     = 'trusted';
$dcfg->{master_node_name}      = $reg2->{node};
TrapGuard::Config::save_config($dcfg, File::Spec->catfile($agent_etc, 'config.json'));
_write(File::Spec->catfile($agent_etc, 'rules.conf'),      ".env.*\npasswords.txt\n");
_write(File::Spec->catfile($agent_etc, 'allowlist.conf'),  "");
_write(File::Spec->catfile($agent_etc, 'exclusions.conf'), "");

my $daemon = TrapGuard::Daemon->new(
    paths => {
        config_file       => File::Spec->catfile($agent_etc,  'config.json'),
        rules_file        => File::Spec->catfile($agent_etc,  'rules.conf'),
        allowlist_file    => File::Spec->catfile($agent_etc,  'allowlist.conf'),
        exclusions_file   => File::Spec->catfile($agent_etc,  'exclusions.conf'),
        data_dir          => $agent_data,
        history_file      => File::Spec->catfile($agent_data, 'blocks.jsonl'),
        status_file       => File::Spec->catfile($agent_data, 'status.json'),
        pid_file          => File::Spec->catfile($agent_data, 'tg.pid'),
        cloudflare_file   => File::Spec->catfile($agent_data, 'cf.conf'),
        master_queue_file => File::Spec->catfile($agent_data, 'daemon_q.jsonl'),
        master_rules_file => File::Spec->catfile($agent_data, 'master_rules.conf'),
        master_meta_file  => File::Spec->catfile($agent_data, 'master_meta.json'),
        log_file          => File::Spec->catfile($agent_log,  'tg.log'),
    },
);
$daemon->load_all();

my $real_line = '185.220.101.55 - - [01/Dec/2026:12:00:00 +0000] "GET /.env.production HTTP/1.1" 404 162 "-" "artex-enrich/1.0"';
my $pres = $daemon->process_line($real_line, $fake_log);
is($pres->{status}, 'dry_run', 'genuine daemon matched real log line');

# Wait for async flush child spawned by process_line(), then drain any remaining items
waitpid($daemon->{master}{_flush_pid}, 0) if defined $daemon->{master}{_flush_pid};
$daemon->{master}{_flush_pid} = undef;
my ($fok, $fsent, $fmsg) = $daemon->{master}->flush_sync();
ok($fok, 'HMAC-signed LogWatcher event delivered cleanly to Master') or diag($fmsg);

my $lu = $json->decode($http->get("$base/api/v1/lookup?ip=185.220.101.55", {
    headers => { Authorization => "Bearer $reg2->{token}" },
})->{content});
ok($lu->{found} && $lu->{history}[0]{log_verified}, 'Master recorded event with log_verified=true');

# ---------------------------------------------------------------------------
# 4. Reject Unsigned / Tampered / Replayed Requests (Must come from TrapGuard agent!)
# ---------------------------------------------------------------------------
my $raw_ev_body = $json->encode({
    node   => $reg1->{node},
    events => [{
        ip => '91.240.118.44', action => 'permanent', driver => 'csf',
        path => '/.env', method => 'GET', status => 404, rule => '.env',
        source => 'logwatcher', log_source_hash => sha256_hex('/var/log/nginx/access.log'),
        log_excerpt => '91.240.118.44 - - [01/Dec/2026:12:00:01 +0000] "GET /.env HTTP/1.1" 404 162 "-" "curl/8.0"',
    }],
});

# 4a. Missing HMAC signature -> 401!
my $r_nosig = $http->post("$base/api/v1/events", {
    headers => { 'Content-Type' => 'application/json', 'Authorization' => "Bearer $reg1->{token}" },
    content => $raw_ev_body,
});
is($r_nosig->{status}, 401, 'unsigned raw curl POST with tgs_ token is rejected (401)');

# 4b. Valid HMAC succeeds on first send, then REPLAYING exact same nonce is rejected (401)!
my $ts_now = time();
my $nonce  = 'abcdef0123456789abcdef01';
my $sig    = hmac_sha256_hex("$ts_now\n$nonce\n$raw_ev_body", $reg1->{signing_secret});
my $r_ok1  = $http->post("$base/api/v1/events", {
    headers => {
        'Content-Type'          => 'application/json',
        'Authorization'         => "Bearer $reg1->{token}",
        'X-TrapGuard-Timestamp' => "$ts_now",
        'X-TrapGuard-Nonce'     => $nonce,
        'X-TrapGuard-Signature' => $sig,
    },
    content => $raw_ev_body,
});
is($r_ok1->{status}, 200, 'valid HMAC + genuine LogWatcher excerpt succeeds');
my $j_ok1 = $json->decode($r_ok1->{content});
is($j_ok1->{accepted},       1, 'probation server submission accepted');
is($j_ok1->{pending_quorum}, 1, 'single probation server IP placed in pending_quorum (NOT immediately published!)');

my $r_replay = $http->post("$base/api/v1/events", {
    headers => {
        'Content-Type'          => 'application/json',
        'Authorization'         => "Bearer $reg1->{token}",
        'X-TrapGuard-Timestamp' => "$ts_now",
        'X-TrapGuard-Nonce'     => $nonce,
        'X-TrapGuard-Signature' => $sig,
    },
    content => $raw_ev_body,
});
is($r_replay->{status}, 401, 'replayed HMAC nonce is rejected (401)');

# Verify probation-only IP is NOT in public active blacklist yet!
my $bl_txt = $http->get("$base/api/v1/blacklist.txt", { headers => { Authorization => "Bearer $admin_tok" } })->{content};
unlike($bl_txt, qr/91\.240\.118\.44/, 'single probation report does NOT pollute active public blocklist');

# ---------------------------------------------------------------------------
# 5. Direct Store Anti-Fraud, Protected-IP Veto, Quorum, Throttling & Submitter Auto-Block!
# ---------------------------------------------------------------------------
my $store = TrapGuard::MasterStore->new(data_dir => File::Spec->catdir($tmp, 'unit_store'));
$store->save_security_settings({
    probation_per_min         => 3,
    probation_per_hour        => 5,
    probation_per_day         => 20,
    quorum_required           => 2,
    submitter_block_threshold => 8,
    auto_blacklist_flooders   => 1,
    dup_cooldown_sec          => 600,
    reg_per_ip_24h            => 2,
});
$store->save_master_allowlist("198.51.100.99 # VIP customer\n");

# Register 2 probation servers from DIFFERENT /24 subnets + 1 on the SAME /24 subnet
my $tA = $store->register_server_token({ node => 'srv-a' }, remote_addr => '198.18.1.10');
my $tB = $store->register_server_token({ node => 'srv-b' }, remote_addr => '198.18.1.11'); # same /24 as srv-a!
my $tC = $store->register_server_token({ node => 'srv-c' }, remote_addr => '198.18.2.20'); # DIFFERENT /24!
ok($tA->{ok} && $tB->{ok} && $tC->{ok}, 'registered 3 test servers across 2 subnets');

# Anti-Sybil registration rate limit: 3rd self-registration from same IP (198.18.1.10) -> 429!
$store->register_server_token({ node => 'srv-a2' }, remote_addr => '198.18.1.10');
my $t_over = $store->register_server_token({ node => 'srv-a3' }, remote_addr => '198.18.1.10');
ok(!$t_over->{ok} && $t_over->{http_code} == 429, 'anti-Sybil registration throttle blocks > reg_per_ip_24h with 429');

my $authA = $store->authenticate_agent($tA->{token}, remote_addr => '198.18.1.10');
my $authB = $store->authenticate_agent($tB->{token}, remote_addr => '198.18.1.11');
my $authC = $store->authenticate_agent($tC->{token}, remote_addr => '198.18.2.20');

my $mk_ev = sub {
    my ($ip, $path, $rule, $extra) = @_;
    $extra ||= {};
    return {
        ip              => $ip,
        action          => $extra->{action} // 'permanent',
        driver          => 'csf',
        path            => $path,
        method          => 'GET',
        status          => 404,
        rule            => $rule,
        source          => exists $extra->{source} ? $extra->{source} : 'logwatcher',
        log_source_hash => exists $extra->{log_source_hash} ? $extra->{log_source_hash} : sha256_hex('/var/log/apache2/access.log'),
        log_excerpt     => exists $extra->{log_excerpt}
            ? $extra->{log_excerpt}
            : "$ip - - [01/Dec/2026:12:00:05 +0000] \"GET $path HTTP/1.1\" 404 120 \"-\" \"Mozilla/5.0\"",
    };
};

# 5a. Multi-subnet Quorum: srv-a + srv-b (SAME /24) -> STILL pending! srv-c (DIFFERENT /24) -> BLOCKED!
my $q1 = $store->ingest_events([ $mk_ev->('194.26.135.10', '/.env', '.env') ], auth => $authA, remote_addr => '198.18.1.10');
is($q1->{accepted}, 1, 'srv-a accepted');
ok(!(grep { $_ eq '194.26.135.10' } @{$store->export_active_ips()}), '1 server -> still pending quorum');

my $q2 = $store->ingest_events([ $mk_ev->('194.26.135.10', '/.env', '.env') ], auth => $authB, remote_addr => '198.18.1.11');
is($q2->{accepted}, 1, 'srv-b (same /24) accepted');
ok(!(grep { $_ eq '194.26.135.10' } @{$store->export_active_ips()}), '2 servers on SAME /24 still do NOT satisfy anti-Sybil quorum');

my $q3 = $store->ingest_events([ $mk_ev->('194.26.135.10', '/.env', '.env') ], auth => $authC, remote_addr => '198.18.2.20');
is($q3->{accepted}, 1, 'srv-c (distinct /24) accepted');
ok((grep { $_ eq '194.26.135.10' } @{$store->export_active_ips()}), '2 distinct /24 subnets promoted IP to published live blocklist!');

# 5b. Duplicate IP cooldown + Per-server IP submission throttling (probation_per_min = 3)
my $dup = $store->ingest_events([ $mk_ev->('194.26.135.10', '/.env', '.env') ], auth => $authC, remote_addr => '198.18.2.20');
is($dup->{deduped}, 1, 'duplicate IP from same server within cooldown is deduped');

my $th1 = $store->ingest_events([
    $mk_ev->('194.26.135.20', '/passwords.txt', 'passwords.txt'),
    $mk_ev->('194.26.135.30', '/backup.zip',    'backup.zip'),
    $mk_ev->('194.26.135.40', '/wp-config.php.bak', 'wp-config.php.bak'),
], auth => $authC, remote_addr => '198.18.2.20');
is($th1->{accepted},  2, 'accepted up to per_min=3 limit (1 already used + 2 new = 3)');
is($th1->{throttled}, 1, 'excess IP in batch throttled cleanly');

my $th2 = $store->ingest_events([
    $mk_ev->('194.26.135.50', '/.env', '.env'),
], auth => $authC, remote_addr => '198.18.2.20');
is($th2->{http_code}, 429, 'further submissions over quota return HTTP 429 Too Many Requests');
ok($th2->{retry_after} >= 60, '429 includes Retry-After duration');

# 5c. Protected IP veto + Forged log proof + Fabricated evidence + Submitter IP Auto-Block!
my $tRogue = $store->register_server_token({ node => 'rogue-node' }, remote_addr => '195.201.44.99');
my $authR  = $store->authenticate_agent($tRogue->{token}, remote_addr => '195.201.44.99');

my $bad_res = $store->ingest_events([
    $mk_ev->('8.8.8.8',        '/.env',        '.env'),          # Google DNS -> protected_ip (+3)
    $mk_ev->('104.16.132.229', '/.env',        '.env'),          # Cloudflare edge -> protected_ip (+3)
    $mk_ev->('66.249.66.1',    '/.env',        '.env'),          # Googlebot -> protected_ip (+3)
    $mk_ev->('198.51.100.99',  '/.env',        '.env'),          # Master allowlist -> protected_ip (+3)
    $mk_ev->('91.240.118.90',  '/index.html',  '.env'),          # Fake benign path -> evidence_mismatch (+2)
    $mk_ev->('91.240.118.91',  '/.env',        '.env', { log_excerpt => '9.9.9.9 - - [01/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 120' }), # Forged log IP mismatch (+3)
    $mk_ev->('91.240.118.92',  '/.env',        '.env', { action => 'unban' }), # Forbidden global unban (+2)
], auth => $authR, remote_addr => '195.201.44.99');

is($bad_res->{accepted}, 0, 'ALL 7 fake/protected/forged submissions rejected');
is($bad_res->{rejected}, 7, 'rejected count equals 7');
is($bad_res->{http_code}, 403, 'flooding fake IPs triggered immediate 403 submitter_ip_blocked');
is($bad_res->{submitter_blocked}, 1, 'submitter_blocked flag set');

my ($sub_blk) = $store->is_submitter_blocked('195.201.44.99');
ok($sub_blk, 'abusive submitter IP 195.201.44.99 is now blocked in submitter_blocks.json');
ok((grep { $_ eq '195.201.44.99' } @{$store->export_active_ips()}), 'public flooding submitter IP itself auto-blacklisted!');

# Subsequent requests from blocked submitter IP are immediately rejected with 403!
my $auth_after = $store->authenticate_agent($tRogue->{token}, remote_addr => '195.201.44.99');
is($auth_after->{http_code}, 403, 'subsequent request from blocked submitter IP immediately gets 403');
is($auth_after->{error}, 'submitter_ip_blocked', 'returns submitter_ip_blocked error');

# 5d. Synthetic sequential IP flood detection (5 consecutive IPs in same /24)
my $tFlood = $store->register_server_token({ node => 'flood-node' }, remote_addr => '195.201.55.88');
my $authF  = $store->authenticate_agent($tFlood->{token}, remote_addr => '195.201.55.88');
my $seq_res = $store->ingest_events([
    map { $mk_ev->("45.10.20.$_", '/.env', '.env') } (1 .. 6)
], auth => $authF, remote_addr => '195.201.55.88');
is($seq_res->{http_code}, 403, 'synthetic sequential IP flood batch rejected with 403');
is($seq_res->{accepted},  0,   'zero synthetic sequential IPs accepted');

# 5e. Master Admin UI security & fleet tabs render cleanly
my $r_sec = $http->get("$base/?tab=security&token=$admin_tok");
is($r_sec->{status}, 200, 'Master Admin tab=security returns 200');
like($r_sec->{content}, qr/Blocked Submitter IPs/, 'security tab displays Blocked Submitter IPs section');
like($r_sec->{content}, qr/Master Protected Allowlist/, 'security tab displays Master Protected Allowlist editor');

my $r_flt = $http->get("$base/?tab=fleet&token=$admin_tok");
is($r_flt->{status}, 200, 'Master Admin tab=fleet returns 200');
like($r_flt->{content}, qr/Unique Per-Install Server Tokens/, 'fleet tab shows Unique Per-Install Server Tokens');
like($r_flt->{content}, qr/\Q$reg1->{token_id}\E/, 'fleet tab lists newly registered server token ID');

system("pkill -f 'trapguard-master --host 127.0.0.1 --port $port' >/dev/null 2>&1");

done_testing();

sub _write {
    my ($p, $c) = @_;
    open my $fh, '>', $p or die "Cannot write $p: $!";
    print {$fh} $c;
    close $fh;
}
