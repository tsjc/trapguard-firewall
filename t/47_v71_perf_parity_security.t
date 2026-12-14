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
use Digest::SHA ();

use TrapGuard::Config ();
use TrapGuard::IP ();
use TrapGuard::LogDiscovery ();
use TrapGuard::LogParser ();
use TrapGuard::RuleEngine ();
use TrapGuard::Honeypot ();
use TrapGuard::Firewall ();
use TrapGuard::Daemon ();
use TrapGuard::MasterStore ();
use TrapGuard::UI ();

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

# 1. Config git-backed audit trail (#1143)
my ($git_ok, $git_note) = TrapGuard::Config::commit_config_audit($cfg_dir, 'test commit');
ok(defined $git_ok && defined $git_note, 'commit_config_audit executes cleanly (#1143)');

# 2. IP: ModSecurity whitelist parser (#1224) & Plesk/WHMCS billing-panel discovery (#1231)
my $modsec_file = File::Spec->catfile($tmp, 'modsec.conf');
TrapGuard::Config::write_file_atomic($modsec_file, "SecRule REMOTE_ADDR \"\@ipMatch 198.51.100.20,203.0.113.0/24\" \"id:1001,phase:1,nolog,allow\"\n", 0640);
my $modsec = TrapGuard::IP::parse_modsec_whitelist_ips(files => [$modsec_file]);
is(scalar(@{$modsec}), 2, 'parse_modsec_whitelist_ips extracts IP & CIDR (#1224)');
my $whmcs_cfg = File::Spec->catfile($tmp, 'billing_ips.conf');
TrapGuard::Config::write_file_atomic($whmcs_cfg, "whmcs = 198.51.100.77\n", 0640);
my $bill_ips = TrapGuard::IP::discover_billing_panel_ips(files => [$whmcs_cfg]);
ok((grep { $_ eq '198.51.100.77' } @{$bill_ips}), 'discover_billing_panel_ips finds billing panel IP (#1231)');

# 3. LogDiscovery: network/virtual FS mount guard (#1087)
my $mounts_file = File::Spec->catfile($tmp, 'mounts');
TrapGuard::Config::write_file_atomic($mounts_file, "nfs1:/logs /mnt/nfs nfs4 rw 0 0\n/dev/sda1 / ext4 rw 0 0\n", 0640);
ok(TrapGuard::LogDiscovery::is_network_or_virtual_fs('/mnt/nfs/access.log', $mounts_file), 'is_network_or_virtual_fs flags NFS path (#1087)');
ok(!TrapGuard::LogDiscovery::is_network_or_virtual_fs('/var/log/nginx/access.log', $mounts_file), 'is_network_or_virtual_fs allows local ext4 path');

# 4. LogParser: duration_sec extraction (#1176)
my $pl = TrapGuard::LogParser::parse_line('45.11.1.1 - - [14/Dec/2026:12:00:00 +0000] "GET /search?q=SLEEP(5) HTTP/1.1" 200 100 "-" "Mozilla/5.0" rt=5.214', 'ex.com');
ok(defined $pl->{duration_sec} && $pl->{duration_sec} > 5.0, 'LogParser extracts rt= request duration (#1176)');

# 5. RuleEngine: inline rate= tag (#1144) & safe-mode rule staging (#1232)
my $eng = TrapGuard::RuleEngine->new(rules_text => "/custom-probe  # rate=critical ttl=3600\n");
my $rm  = $eng->match('/custom-probe', 'ex.com', 'Bot');
is($rm->{rate}, 'critical', 'RuleEngine parses inline rate= tag (#1144)');
$eng->stage_rule('/shadow-test', 24, 1000);
my $active_staged = $eng->active_staged_rules(1500);
is(scalar(@{$active_staged}), 1, 'stage_rule/active_staged_rules tracks unexpired shadow rules (#1232)');

# 6. Honeypot: HTTP 200 verifier (#188), latency PHP decoy (#173), JS fingerprint snippet (#192)
my $hp_html = TrapGuard::Honeypot::render_latency_php_decoy('tg_m1', min_ms => 500, max_ms => 1500);
like($hp_html, qr/usleep\(random_int\(500 \* 1000, 1500 \* 1000\)\)/, 'render_latency_php_decoy emits randomized latency PHP (#173)');
like(TrapGuard::Honeypot::render_js_fingerprint_snippet('/decoy'), qr/navigator\.webdriver/, 'render_js_fingerprint_snippet checks webdriver flag (#192)');
my $v200 = TrapGuard::Honeypot::verify_decoy_http_200('http://127.0.0.1/decoy',
    marker  => 'tg_m1',
    fetcher => sub { return (200, '<!-- tg_m1 -->ok'); });
ok($v200->{ok}, 'verify_decoy_http_200 confirms HTTP 200 + marker (#188)');

# 7. Firewall: MikroTik RSC (#1289), HAProxy map (#1288), iptables-restore (#1266), CSF promote (#1275), legacy chains (#688)
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'pf';
$cfg->{dry_run} = JSON::PP::false;
$cfg->{watch_dirs} = [];
$cfg->{watch_files} = [];
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);

my $fw = TrapGuard::Firewall->new(config => $cfg, data_dir => $data_dir, history_file => File::Spec->catfile($data_dir, 'blocks.jsonl'));
$fw->ban_ip(ip => '45.11.2.10', domain => 'ex.com', path => '/.env', rule => '/.env');
my ($rsc, $rsc_n) = $fw->export_mikrotik_rsc();
like($rsc, qr/add list=trapguard_blocked address=45\.11\.2\.10/, 'export_mikrotik_rsc emits RouterOS script (#1289)');
my ($hmap, $hm_n) = $fw->export_haproxy_map();
like($hmap, qr/45\.11\.2\.10 blocked/, 'export_haproxy_map emits HAProxy ACL map (#1288)');
my $ipt_batch = TrapGuard::Firewall::export_iptables_restore_batch(['45.11.2.10', '45.11.2.11']);
like($ipt_batch, qr/\*filter.*-A TRAPGUARD -s 45\.11\.2\.10\/32 -j DROP.*COMMIT/s, 'export_iptables_restore_batch builds atomic restore payload (#1266)');
my $csf_prom = TrapGuard::Firewall::csf_temp_to_perm_commands('45.11.2.10', 'Repeated');
is(scalar(@{$csf_prom}), 2, 'csf_temp_to_perm_commands emits -tr then -d (#1275)');
my $stale = TrapGuard::Firewall::detect_legacy_iptables_chains(":f2b-sshd - [0:0]\n:INPUT ACCEPT [0:0]\n");
is($stale->[0], 'f2b-sshd', 'detect_legacy_iptables_chains detects stale fail2ban chains (#688)');

# 8. Daemon v7.1 behavioral detectors + helpers
my $d = TrapGuard::Daemon->new(paths => TrapGuard::Config::default_paths(), server_ip_files => []);
my $t = time();
my $r_sqli = $d->process_line('45.11.3.1 - - [14/Dec/2026:12:00:00 +0000] "GET /item?id=1+AND+SLEEP(5) HTTP/1.1" 200 100 "-" "Mozilla/5.0" rt=5.12', 'ex.com', $t);
is($r_sqli->{record}{rule}, 'sqli-timing-probe', 'sqli-timing-probe blocked (#1176)');

my $r_auth;
for (1 .. 15) {
    $r_auth = $d->process_line('45.11.4.1 - - [14/Dec/2026:12:00:00 +0000] "GET /admin/panel HTTP/1.1" 401 100 "-" "Mozilla/5.0"', 'ex.com', $t);
}
like($r_auth->{record}{rule}, qr/\Aauth-retry-lockout:/, 'auth-retry-lockout blocked (#1180)');

my $r_xml;
for (1 .. 6) {
    $r_xml = $d->process_line('45.11.5.1 - - [14/Dec/2026:12:00:00 +0000] "POST /wp-trackback.php HTTP/1.1" 200 100 "-" "Mozilla/5.0"', 'ex.com', $t);
}
like($r_xml->{record}{rule}, qr/\Axmlrpc-pingback-ddos:/, 'xmlrpc-pingback-ddos blocked (#1182)');

my $hdr_an = TrapGuard::Daemon::detect_headless_header_anomaly({ user_agent => 'Mozilla/5.0', accept_language => '', accept_encoding => '' });
ok($hdr_an->{suspicious} && $hdr_an->{score} >= 65, 'detect_headless_header_anomaly scores missing browser headers (#705, #708)');
ok(TrapGuard::Daemon::markov_risk_score(['recon', 'probe', 'exploit']) >= 80, 'markov_risk_score scores kill-chain transitions (#731)');
ok(TrapGuard::Daemon::is_out_of_hours_spike(3, 60, 10), 'is_out_of_hours_spike flags 03:00 UTC spike (#735)');
my $sig = Digest::SHA::hmac_sha256_hex('signed-rules', 'k123');
ok(TrapGuard::Daemon::verify_master_hmac_signature('signed-rules', $sig, 'k123'), 'verify_master_hmac_signature verifies HMAC (#880)');

# 9. MasterStore v7.1 security, privacy & fleet management
ok(TrapGuard::MasterStore::batch_contains_canary([{ ip => '203.0.113.50' }], ['203.0.113.50']), 'batch_contains_canary catches canary poisoning (#1437)');
ok(TrapGuard::MasterStore::should_escalate_cross_fleet_honeypot([{ source => 'honeypot', server => 'a' }, { source => 'honeypot', server => 'b' }]), 'should_escalate_cross_fleet_honeypot escalates >=2 nodes (#748)');
is(length(TrapGuard::MasterStore::hmac_pseudonymize_ip('45.11.6.1', 'secret')), 64, 'hmac_pseudonymize_ip emits 64-hex HMAC (#898)');
my $nodes = { old => { last_seen => 100, version => '6.2.0' }, cur => { last_seen => $t, version => $TrapGuard::Config::VERSION } };
my $arch = TrapGuard::MasterStore::archive_stale_servers($nodes, $t, 30);
is($arch->[0], 'old', 'archive_stale_servers archives >30d offline server (#789)');
my $inv = TrapGuard::MasterStore::fleet_version_inventory($nodes, $TrapGuard::Config::VERSION);
is($inv->{outdated_count}, 1, 'fleet_version_inventory flags outdated server (#753)');
my $csv = TrapGuard::MasterStore::parse_bulk_server_csv("hostname,tags,group\nsrv1.test,env:prod;region:us,strict\n");
is($csv->[0]{hostname}, 'srv1.test', 'parse_bulk_server_csv parses CSV server inventory (#767)');
ok(TrapGuard::MasterStore::verify_signed_payload('emergency-allow', Digest::SHA::hmac_sha256_hex('emergency-allow', 's1'), 's1'), 'verify_signed_payload verifies fleet signature (#550)');

# 10. UI: diff preview (#377), visual rule builder (#376), per-domain breakdown (#589)
like(TrapGuard::UI::render_rules_diff_html("/a\n", "/a\n/b\n"), qr/\+1 added/, 'render_rules_diff_html shows added rule (#377)');
is(TrapGuard::UI::build_visual_rule(kind => 'path', pattern => 'secret.bak', ttl => 3600, method => 'GET', rate => 'burst'), '/secret.bak  # ttl=3600 method=GET rate=burst', 'build_visual_rule constructs valid rules.conf line (#376)');
like(TrapGuard::UI::render_domain_breakdown_html([{ domain => 'site.test', rule => 'honeypot-decoy:1' }]), qr/site\.test.*1 decoy/s, 'render_domain_breakdown_html renders per-domain & decoy stats (#589, #186)');

# 11. CLI + scripts + integrations
my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
my $run_ctl = sub {
    open my $fh, '-|', $^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $ctl, @_ or die $!;
    local $/; my $o = <$fh>; close $fh;
    return ($? >> 8, $o // '');
};
my ($rc, $out) = $run_ctl->('export-mikrotik');
is($rc, 0, 'trapguard-ctl export-mikrotik exits 0');
($rc, $out) = $run_ctl->('export-haproxy');
is($rc, 0, 'trapguard-ctl export-haproxy exits 0');
($rc, $out) = $run_ctl->('stage-rule', '/temp-probe', '--hours', '12');
is($rc, 0, 'trapguard-ctl stage-rule exits 0');

my $root = File::Spec->catdir($RealBin, '..');
is(system($^X, File::Spec->catfile($root, 'scripts', 'verify-parity.pl')), 0, 'scripts/verify-parity.pl passes Perl/PHP parity (#1455)');
is(system('bash', File::Spec->catfile($root, 'scripts', 'check-licenses.sh')), 0, 'scripts/check-licenses.sh passes MIT/core-only audit (#1493)');

for my $f (qw(
    scripts/verify-parity.pl
    scripts/ha-wal-replicate.sh
    scripts/sign-release-gpg.sh
    scripts/check-licenses.sh
    integrations/tarpit/trapguard-tarpit.pl
    integrations/cloudflare/sync_magic_transit.sh
    integrations/panels/da-mss-sync.sh
    integrations/cpanel-hooks/whm-icontact-notify.sh
    docs/INCIDENT_RUNBOOK.md
)) {
    ok(-f File::Spec->catfile($root, $f), "v7.1 artifact exists: $f");
}

done_testing();
