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
use Digest::SHA qw(sha256_hex);
use JSON::PP ();
use Test::More;

use TrapGuard::Config ();
use TrapGuard::RuleEngine ();
use TrapGuard::LogWatcher ();
use TrapGuard::Firewall ();
use TrapGuard::Daemon ();
use TrapGuard::MasterStore ();
use TrapGuard::MasterClient ();

my $tmp = tempdir(CLEANUP => 1);

# ---------------------------------------------------------------------------
# 1. Relative directory, multi-segment path, & relative path glob rules fire!
# ---------------------------------------------------------------------------
my $rel_eng = TrapGuard::RuleEngine->new(
    case_insensitive => 1,
    rules_text       => "__pycache__/\nCVS/\ncgi-bin/test-cgi\nuploads/up.php\n.docker/*\nwp-content/themes/*/cache/external_*.php\n",
);
ok(defined $rel_eng->match('/app/__pycache__/mod.pyc', 'a.com'),                     'relative dir __pycache__/ matches nested path');
ok(defined $rel_eng->match('/CVS/Entries',             'a.com'),                     'relative dir CVS/ matches root path');
ok(defined $rel_eng->match('/cgi-bin/test-cgi',        'a.com'),                     'relative multi-segment cgi-bin/test-cgi matches');
ok(defined $rel_eng->match('/site/uploads/up.php',     'a.com'),                     'relative multi-segment uploads/up.php matches nested');
ok(defined $rel_eng->match('/.docker/config.json',     'a.com'),                     'relative glob .docker/* matches root');
ok(defined $rel_eng->match('/blog/wp-content/themes/foo/cache/external_1.php', 'a'), 'relative glob wp-content/themes/... matches nested');

# ---------------------------------------------------------------------------
# 2. Upgraded audit_rules catches FP bombs, short UAs, & dead ? / // rules
# ---------------------------------------------------------------------------
my $bad = TrapGuard::RuleEngine::audit_rules(
    "ua:cobalt\nua:httpx\nua:wig\n*/status?json=\n*//public/x.php\n", 1
);
ok(scalar(@{$bad->{warnings}}) >= 5, 'audit_rules flags Cobalt TV FP, python-httpx FP, short UA, dead ? rule, and dead // rule');

my $shipped = TrapGuard::RuleEngine::audit_rules(
    TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'config', 'rules.conf')), 1
);
ok($shipped->{valid} && scalar(@{$shipped->{warnings}}) == 0,
    "hardened shipped rules.conf ($shipped->{rule_count} rules) has 0 errors and 0 FP/dead-rule warnings");

# ---------------------------------------------------------------------------
# 3. LogWatcher allows JSON access logs while skipping config JSON files
# ---------------------------------------------------------------------------
ok(!TrapGuard::LogWatcher::should_skip_filename('access.json'),       'LogWatcher watches access.json');
ok(!TrapGuard::LogWatcher::should_skip_filename('caddy-access.json'), 'LogWatcher watches caddy-access.json');
ok(!TrapGuard::LogWatcher::should_skip_filename('traefik.json'),      'LogWatcher watches traefik.json');
ok( TrapGuard::LogWatcher::should_skip_filename('package.json'),      'LogWatcher still skips package.json');
ok( TrapGuard::LogWatcher::should_skip_filename('config.json'),       'LogWatcher still skips config.json');

# ---------------------------------------------------------------------------
# 4. Self-healing nftables driver recovers if inet trapguard table was flushed
# ---------------------------------------------------------------------------
my $state_f  = File::Spec->catfile($tmp, 'nft_flushed.flag');
my $mock_nft = File::Spec->catfile($tmp, 'mock-nft-heal');
my $nft_log  = File::Spec->catfile($tmp, 'nft_heal.log');
_write($mock_nft, <<"SH");
#!/bin/sh
echo "\$*" >> "$nft_log"
if [ "\$1" = "add" ] && [ "\$2" = "element" ] && [ ! -f "$state_f" ]; then
    touch "$state_f"
    echo "Error: No such file or directory" >&2
    exit 1
fi
exit 0
SH
chmod 0755, $mock_nft;

my $fw_nft = TrapGuard::Firewall->new(
    driver       => 'nftables',
    config       => { driver => 'nftables', ban_mode => 'permanent', dry_run => 0, cooldown_sec => 0 },
    data_dir     => $tmp,
    history_file => File::Spec->catfile($tmp, 'nft_h.jsonl'),
);
$fw_nft->{nft_bin}    = $mock_nft;
$fw_nft->{_nft_ready} = 1;    # Simulate table already created earlier, then flushed externally!
my $heal_res = $fw_nft->ban_ip(ip => '193.32.162.77', domain => 'x.com', path => '/.env', rule => '.env');
ok($heal_res->{ok} && $heal_res->{status} eq 'blocked', 'nftables driver self-healed after external table flush');
like(TrapGuard::Config::read_text_file($nft_log), qr/list table inet trapguard/, 'nftables driver recreated table before retry');

# ---------------------------------------------------------------------------
# 5. End-to-End Daemon -> Master Verification of Tricky Real-World Attacks:
#    (a) SQLi with literal spaces + query-string rule
#    (b) Double-encoded + Tomcat semicolon bypass (/%252e%252e/.env;jsessionid=1)
#    (c) Single-file /login.php decoy submission (/tgdecoy...)
#    (d) NGINX JSON access log line
#    ZERO false log_path_mismatch or evidence_mismatch rejections!
# ---------------------------------------------------------------------------
my $mdata = File::Spec->catdir($tmp, 'master_data');
my $aetc  = File::Spec->catdir($tmp, 'agent_etc');
my $adata = File::Spec->catdir($tmp, 'agent_data');
my $alog  = File::Spec->catdir($tmp, 'agent_log');
make_path($mdata, $aetc, $adata, $alog);

my $probe = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp');
my $port  = $probe->sockport;
close $probe;

my $master_bin = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-master');
system(qq{"$^X" "$master_bin" --host 127.0.0.1 --port $port --data-dir "$mdata" >/dev/null 2>&1 &});

my $http = HTTP::Tiny->new(timeout => 4);
my $base = "http://127.0.0.1:$port";
my $json = JSON::PP->new->utf8;
my $up   = 0;
for (1 .. 50) {
    my $r = $http->get("$base/healthz");
    if ($r->{success}) { $up = 1; last; }
    sleep(0.1);
}
ok($up, 'live Master server started');

my $akey = TrapGuard::Config::read_text_file(File::Spec->catfile($mdata, 'agent_key'));
$akey =~ s/\s+//g;

# Register a unique per-install server token (Trusted via enrollment key)
my $mc = TrapGuard::MasterClient->new(
    config     => { master_url => $base, master_node_name => 'war-room-node', master_timeout_sec => 4 },
    queue_file => File::Spec->catfile($adata, 'q.jsonl'),
    meta_file  => File::Spec->catfile($adata, 'm.json'),
);
my ($rok, $rmsg, $reg) = $mc->register_server(driver => 'nftables', enrollment_key => $akey);
ok($rok, 'registered unique per-install server token') or diag($rmsg);

my $dcfg = TrapGuard::Config::defaults();
$dcfg->{dry_run}               = JSON::PP::true;
$dcfg->{driver}                = 'noop';
$dcfg->{cooldown_sec}          = 0;
$dcfg->{honeypot_enabled}      = JSON::PP::true;
$dcfg->{honeypot_marker}       = 'tgdecoywarroom99';
$dcfg->{watch_dirs}            = [];
$dcfg->{watch_files}           = [];
$dcfg->{master_enabled}        = JSON::PP::true;
$dcfg->{master_url}            = $base;
$dcfg->{master_api_key}        = $reg->{token};
$dcfg->{master_signing_secret} = $reg->{signing_secret};
$dcfg->{master_token_id}       = $reg->{token_id};
$dcfg->{master_trust_tier}     = 'trusted';
$dcfg->{master_node_name}      = $reg->{node};
TrapGuard::Config::save_config($dcfg, File::Spec->catfile($aetc, 'config.json'));
_write(File::Spec->catfile($aetc, 'rules.conf'), TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'config', 'rules.conf')));
_write(File::Spec->catfile($aetc, 'allowlist.conf'), "");
_write(File::Spec->catfile($aetc, 'exclusions.conf'), "");

my $d = TrapGuard::Daemon->new(paths => {
    config_file       => File::Spec->catfile($aetc,  'config.json'),
    rules_file        => File::Spec->catfile($aetc,  'rules.conf'),
    allowlist_file    => File::Spec->catfile($aetc,  'allowlist.conf'),
    exclusions_file   => File::Spec->catfile($aetc,  'exclusions.conf'),
    data_dir          => $adata,
    history_file      => File::Spec->catfile($adata, 'blocks.jsonl'),
    status_file       => File::Spec->catfile($adata, 'status.json'),
    pid_file          => File::Spec->catfile($adata, 'tg.pid'),
    cloudflare_file   => File::Spec->catfile($adata, 'cf.conf'),
    master_queue_file => File::Spec->catfile($adata, 'daemon_q.jsonl'),
    master_rules_file => File::Spec->catfile($adata, 'mr.conf'),
    master_meta_file  => File::Spec->catfile($adata, 'mm.json'),
    log_file          => File::Spec->catfile($alog,  'tg.log'),
});
$d->load_all();

my @tricky_lines = (
    ['185.220.101.61', '185.220.101.61 - - [01/Dec/2026:12:00:01 +0000] "GET /products?id=1 UNION SELECT 1,2,3 HTTP/1.1" 403 120 "-" "sqlmap/1.8"', 'SQLi with literal spaces'],
    ['185.220.101.62', '185.220.101.62 - - [01/Dec/2026:12:00:02 +0000] "GET /%252e%252e/.env;jsessionid=99 HTTP/1.1" 404 120 "-" "Mozilla/5.0"', 'double-encoded + Tomcat semicolon bypass'],
    ['185.220.101.63', '185.220.101.63 - - [01/Dec/2026:12:00:03 +0000] "GET /tgdecoywarroom99?username=admin&password=123 HTTP/1.1" 404 120 "-" "Mozilla/5.0"', 'single-file login.php decoy submission'],
    ['185.220.101.64', '{"remote_addr":"185.220.101.64","host":"shop.test","request":"GET /_ignition/execute-solution HTTP/1.1","status":404,"http_user_agent":"nuclei/3.3"}', 'NGINX JSON access log'],
);

for my $case (@tricky_lines) {
    my $pr = $d->process_line($case->[1], '/var/log/nginx/access.json');
    is($pr->{status}, 'dry_run', "daemon caught $case->[2]");
    waitpid($d->{master}{_flush_pid}, 0) if defined $d->{master}{_flush_pid};
    $d->{master}{_flush_pid} = undef;
}
my ($fok, $fsent, $fmsg) = $d->{master}->flush_sync();
ok($fok, 'final queue flush clean') or diag($fmsg);

for my $case (@tricky_lines) {
    my $r = $http->get("$base/api/v1/lookup?ip=$case->[0]", { headers => { Authorization => "Bearer $reg->{token}" } });
    my $lu = $json->decode($r->{content});
    ok($lu->{found} && $lu->{history}[0]{log_verified}, "Master verified & accepted $case->[2] with log_verified=true");
}

# Verify zero fraud strikes accumulated on our honest server!
my $st = TrapGuard::MasterStore->new(data_dir => $mdata);
my ($tok_rec) = grep { $_->{token_id} eq $reg->{token_id} } @{$st->list_tokens()};
is($tok_rec->{fraud_strikes}, 0, 'honest server accumulated 0 fraud strikes across SQLi, encoded bypass, decoy & JSON logs');

system("pkill -f 'trapguard-master --host 127.0.0.1 --port $port' >/dev/null 2>&1");

done_testing();

sub _write {
    my ($p, $c) = @_;
    open my $fh, '>', $p or die "Cannot write $p: $!";
    print {$fh} $c;
    close $fh;
}
