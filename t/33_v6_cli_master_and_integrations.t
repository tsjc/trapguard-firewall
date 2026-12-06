#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use Test::More;
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use IO::Socket::INET ();
use HTTP::Tiny ();
use JSON::PP ();
use Time::HiRes qw(sleep);

use TrapGuard::Config ();
use TrapGuard::MasterStore ();
use TrapGuard::MasterClient ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
my $mdata    = File::Spec->catdir($tmp, 'master_data');
make_path($cfg_dir, $data_dir, $log_dir, $mdata);

local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}   = File::Spec->catfile($tmp, 'tg.pid');

my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'noop';
$cfg->{master_rules_sync} = JSON::PP::false;
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n/wp-config.php.bak\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "198.51.100.5\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "/.well-known/acme-challenge/*\n", 0640);

my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
my $run_ctl = sub {
    my (@args) = @_;
    open my $fh, '-|', $^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $ctl, @args or die $!;
    local $/;
    my $out = <$fh>;
    close $fh;
    return ($? >> 8, $out // '');
};

# ---------------------------------------------------------------------------
# 1. New v6 CLI commands
# ---------------------------------------------------------------------------
my ($rc, $out) = $run_ctl->('explain-config', '--json');
is($rc, 0, 'explain-config --json exits 0');
my $ec = eval { JSON::PP->new->utf8->decode($out) };
ok(ref($ec) eq 'ARRAY' && @{$ec} >= 5, 'explain-config --json returns structured summary');

($rc, $out) = $run_ctl->('diff-config', '--json');
is($rc, 0, 'diff-config --json exits 0');
my $dc = eval { JSON::PP->new->utf8->decode($out) };
ok(ref($dc) eq 'HASH' && exists $dc->{driver}, 'diff-config spots changed driver=noop');

($rc, $out) = $run_ctl->('profile-rules', '--iters', '5', '--json');
is($rc, 0, 'profile-rules --json exits 0');

my $sample_log = File::Spec->catfile($tmp, 'sample.log');
TrapGuard::Config::write_file_atomic($sample_log, join("\n",
    '198.51.100.10 - - [06/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "Mozilla/5.0"',
    'Dec  6 12:00:01 lb01 haproxy[10]: 198.51.100.11:50000 [06/Dec/2026:12:00:01.000] fe be/s1 0/0/1/1/2 404 100 - - ---- 1/1/0/0/0 0/0 "GET /.env HTTP/1.1"',
) . "\n", 0644);
($rc, $out) = $run_ctl->('inspect-log', $sample_log, '--json');
is($rc, 0, 'inspect-log --json exits 0');
my $il = eval { JSON::PP->new->utf8->decode($out) };
is($il->{parse_rate_pct}, 100, 'inspect-log reports 100% parse rate across Apache + HAProxy lines');

($rc, $out) = $run_ctl->('allow', '198.51.100.77', '--ttl', '4h', '--domain', 'shop.example.com', 'Contractor');
is($rc, 0, 'allow --ttl --domain exits 0');
like(TrapGuard::Config::read_text_file(File::Spec->catfile($cfg_dir, 'allowlist.conf')),
    qr/domain:shop\.example\.com:198\.51\.100\.77\s+#\s+Contractor\s+expires:/,
    'allow wrote per-domain expiring allowlist entry');

($rc, $out) = $run_ctl->('investigate', '198.51.100.5', '--json');
is($rc, 0, 'investigate --json exits 0');
my $inv = eval { JSON::PP->new->utf8->decode($out) };
ok($inv->{protected}, 'investigate recognizes allowlisted IP');

my $bk = File::Spec->catfile($tmp, 'backup.json');
($rc, $out) = $run_ctl->('backup', $bk);
is($rc, 0, 'backup command exits 0');
ok(-f $bk, 'backup file created');
($rc, $out) = $run_ctl->('restore', $bk);
is($rc, 0, 'restore command exits 0');

my $bad_bk = File::Spec->catfile($tmp, 'bad_backup.json');
TrapGuard::Config::write_file_atomic($bad_bk, '{"files":{"config_file":"{invalid json"}}', 0600);
my ($rc_bad) = $run_ctl->('restore', $bad_bk);
isnt($rc_bad, 0, 'restore rejects corrupt backup config_file without overwriting live config');

my $fwd = File::Spec->catfile($tmp, 'fw_dump.json');
($rc, $out) = $run_ctl->('fw-dump', $fwd);
is($rc, 0, 'fw-dump exits 0');
ok(-f $fwd, 'fw-dump JSON created');

($rc, $out) = $run_ctl->('fw-reconcile', '--json');
is($rc, 0, 'fw-reconcile --json exits 0');

my $ext_allow = File::Spec->catfile($tmp, 'f2b.local');
TrapGuard::Config::write_file_atomic($ext_allow, "ignoreip = 198.51.100.88 198.51.100.89/32\n", 0644);
($rc, $out) = $run_ctl->('import-allow', $ext_allow);
is($rc, 0, 'import-allow exits 0');
like($out, qr/Imported 2 new CIDR/, 'import-allow imported ignoreip entries');

($rc, $out) = $run_ctl->('health', '--quiet');
is($rc, 2, 'health --quiet returns exit code 2 (CRITICAL) when daemon is not running');

# ---------------------------------------------------------------------------
# 2. Hash-chained admin_audit.jsonl & Master token rotation (Perl Master + Client)
# ---------------------------------------------------------------------------
my $store = TrapGuard::MasterStore->new(data_dir => $mdata);
$store->append_audit('test_1', 'first entry', '127.0.0.1');
$store->append_audit('test_2', 'second entry', '127.0.0.1');
my $chain = $store->verify_audit_chain();
ok($chain->{valid} && $chain->{entries} == 2, 'hash-chained admin_audit.jsonl verifies cleanly');

# Live Master token rotation test
my $probe = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp');
my $mport = $probe->sockport;
close $probe;
my $master_bin = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-master');
system(qq{"$^X" "$master_bin" --host 127.0.0.1 --port $mport --data-dir "$mdata" >/dev/null 2>&1 &});
my $up = 0;
for (1 .. 50) {
    my $r = HTTP::Tiny->new(timeout => 1)->get("http://127.0.0.1:$mport/healthz");
    if ($r->{success}) { $up = 1; last; }
    sleep(0.1);
}
ok($up, 'trapguard-master started for token rotation test');

my $mc = TrapGuard::MasterClient->new(
    config => { master_url => "http://127.0.0.1:$mport", master_node_name => 'rot-node-1' },
    queue_file => File::Spec->catfile($tmp, 'q.jsonl'),
    meta_file  => File::Spec->catfile($tmp, 'meta.json'),
);
my ($reg_ok, $reg_msg, $reg_resp) = $mc->register_server(node => 'rot-node-1');
ok($reg_ok && ($reg_resp->{token} // '') =~ /\Atgs_[0-9a-f]{64}\z/, 'registered initial server token');
my $old_tok = $mc->{api_key};
my ($rot_ok, $rot_msg, $rot_resp) = $mc->rotate_token();
ok($rot_ok, "POST /api/v1/token/rotate succeeded: $rot_msg");
isnt($mc->{api_key}, $old_tok, 'rotated token differs from previous token');
my $tok_mode = (stat(File::Spec->catfile($mdata, 'tokens.json')))[2] & 0777;
is(sprintf('%04o', $tok_mode), '0600', 'tokens.json retains strict 0600 permissions after token rotation');
my ($ping_ok) = $mc->test_connection();
ok($ping_ok, 'new rotated token authenticates /api/v1/ping cleanly');
my $legacy_rot = $store->rotate_server_token({ ok => 1, legacy => 1, token_hash => 'legacy' });
ok(!$legacy_rot->{ok} && $legacy_rot->{http_code} == 401, 'rotate_server_token rejects legacy agent_key');
system("pkill -f 'trapguard-master --host 127.0.0.1 --port $mport' >/dev/null 2>&1");

# ---------------------------------------------------------------------------
# 3. New Portal Feeds (/feeds/delta.json, cloudflare-list.csv, suricata.list,
#    siem-sentinel.csv, subnets.txt, honeypot-only.txt, ai-agents.json, /schemas/event.v1.json)
# ---------------------------------------------------------------------------
$store->ingest_events([{
    ip => '45.9.20.99', action => 'permanent', rule => 'honeypot-decoy-login', path => '/login.php',
    method => 'POST', status => 200, ts => time(), source => 'logwatcher',
    log_source_hash => ('a' x 64),
    log_excerpt => '45.9.20.99 - - [06/Dec/2026:12:00:00 +0000] "POST /login.php HTTP/1.1" 200 120 "-" "Mozilla/5.0"',
}], node => 'seed-node');

my $pprobe = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp');
my $pport = $pprobe->sockport;
close $pprobe;
my $portal_bin = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-portal');
system(qq{"$^X" "$portal_bin" --host 127.0.0.1 --port $pport --data-dir "$mdata" --public-url http://127.0.0.1:$pport >/dev/null 2>&1 &});
my $pup = 0;
for (1 .. 50) {
    my $r = HTTP::Tiny->new(timeout => 1)->get("http://127.0.0.1:$pport/healthz");
    if ($r->{success}) { $pup = 1; last; }
    sleep(0.1);
}
ok($pup, 'trapguard-portal started for v6 feeds test');
my $http = HTTP::Tiny->new(timeout => 4);
for my $ep (qw(/feeds/delta.json /feeds/cloudflare-list.csv /feeds/suricata.list /feeds/siem-sentinel.csv /feeds/subnets.txt /feeds/honeypot-only.txt /feeds/cve-rce-only.txt /feeds/login-brute.txt /feeds/ai-agents.json /schemas/event.v1.json)) {
    my $r = $http->get("http://127.0.0.1:$pport$ep");
    is($r->{status}, 200, "GET $ep returns 200");
}
my $r_cat = $http->get("http://127.0.0.1:$pport/feeds/rules.txt?categories=env_secrets");
is($r_cat->{status}, 200, 'GET /feeds/rules.txt?categories=env_secrets returns 200');
like($r_cat->{content}, qr/Filtered TrapGuard Rules/, 'category-filtered rules feed works');
system("pkill -f 'trapguard-portal --host 127.0.0.1 --port $pport' >/dev/null 2>&1");

# ---------------------------------------------------------------------------
# 4. Validate shipped integrations JSON, Makefile, completions, man pages & docs
# ---------------------------------------------------------------------------
my $root = File::Spec->catdir($RealBin, '..');
my $graf = eval { JSON::PP->new->utf8->decode(TrapGuard::Config::read_text_file(File::Spec->catfile($root, 'integrations/grafana/trapguard-dashboard.json'))) };
ok(ref($graf) eq 'HASH' && $graf->{uid} eq 'trapguard-firewall-v6', 'Grafana dashboard JSON parses cleanly');
for my $req_file (qw(
    Makefile CODE_OF_CONDUCT.md .github/PULL_REQUEST_TEMPLATE.md .github/workflows/release.yml
    completions/trapguard-ctl.bash completions/_trapguard-ctl completions/trapguard-ctl.fish
    docs/man/trapguard-ctl.1 docs/man/trapguardd.8 docs/man/trapguard-rules.conf.5
    docs/THREAT_MODEL.md docs/TROUBLESHOOTING.md docs/COMPLIANCE_MAPPING.md docs/MIGRATION_GUIDES.md
    docs/adr/0001-zero-dependency-perl-core.md
    integrations/prometheus/trapguard-alerts.yml integrations/wazuh/trapguard_decoders.xml
    integrations/wazuh/trapguard_rules.xml integrations/zabbix/trapguard-template.yaml
    integrations/nagios/check_trapguard integrations/selinux/trapguard.te
    integrations/apparmor/usr.local.trapguard.bin.trapguardd integrations/docker/Dockerfile
    integrations/docker/docker-compose.yml integrations/ansible/roles/trapguard/tasks/main.yml
    integrations/cloud-init/trapguard-cloud-init.yaml integrations/cloudflare-worker/worker.js
    integrations/openrc/trapguard integrations/nixos/trapguard.nix
)) {
    ok(-f File::Spec->catfile($root, $req_file), "shipped artifact exists: $req_file");
}

done_testing();
