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
use TrapGuard::RuleEngine ();
use TrapGuard::MasterClient ();
use TrapGuard::MasterStore ();
use TrapGuard::Daemon ();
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

# 1. IP: SSRF webhook guard (#864), PROXY protocol v2 (#869), binary CIDR cache (#1027), ACME check (#1245)
my ($ok_w, $err_w) = TrapGuard::IP::validate_webhook_url_ssrf('https://hooks.slack.com/services/T0/B0/XX');
ok($ok_w, 'SSRF guard allows valid public HTTPS webhook (#864)');
my ($bad_meta) = TrapGuard::IP::validate_webhook_url_ssrf('http://169.254.169.254/latest/meta-data/');
ok(!$bad_meta, 'SSRF guard blocks AWS/cloud metadata IP 169.254.169.254 (#864)');
my ($bad_loc) = TrapGuard::IP::validate_webhook_url_ssrf('http://127.0.0.1:8080/hook');
ok(!$bad_loc, 'SSRF guard blocks loopback 127.0.0.1 (#864)');

my $pp2_raw = "\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A"
            . pack('CCn', 0x21, 0x11, 12)
            . pack('C4C4nn', 203,0,113,5, 198,51,100,1, 54321, 443);
my $pp2 = TrapGuard::IP::parse_proxy_protocol_v2($pp2_raw);
ok($pp2 && $pp2->{proto} eq 'TCP4' && $pp2->{src_ip} eq '203.0.113.5' && $pp2->{dst_port} == 443,
   'parse_proxy_protocol_v2 decodes binary PROXY v2 TCP4 header (#869)');

my $cc_file = File::Spec->catfile($data_dir, 'ip_guard.cache');
is(TrapGuard::IP::save_cidr_cache($cc_file, ['173.245.48.0/20', '103.21.244.0/22']), 2, 'save_cidr_cache packs 2 IPv4 CIDRs (#1027)');
my $cc_loaded = TrapGuard::IP::load_cidr_cache($cc_file);
is_deeply($cc_loaded, ['173.245.48.0/20', '103.21.244.0/22'], 'load_cidr_cache restores packed CIDRs exactly (#1027)');

ok(TrapGuard::IP::verify_acme_validation_ip('18.196.102.1', "Let's Encrypt validation server", '/.well-known/acme-challenge/abc1234567890abcdef'),
   'verify_acme_validation_ip recognizes Let\'s Encrypt HTTP-01 renewal (#1245)');

# 2. RuleEngine compiled cache (#1021)
my $rc_file = File::Spec->catfile($data_dir, 'rules.cache.json');
ok(TrapGuard::RuleEngine::save_rule_cache($rc_file, 1700000000, "/.env\n/wp-config.php.bak\n"), 'save_rule_cache writes metadata (#1021)');
my $rc_hit = TrapGuard::RuleEngine::load_rule_cache($rc_file, 1700000000);
is($rc_hit->{lines}, 2, 'load_rule_cache hits when mtime matches (#1021)');
ok(!defined TrapGuard::RuleEngine::load_rule_cache($rc_file, 1700000001), 'load_rule_cache misses when mtime changes (#1021)');

# 3. MasterClient mTLS & NAT egress (#244, #541)
my $dummy_pem = File::Spec->catfile($tmp, 'client.pem');
TrapGuard::Config::write_file_atomic($dummy_pem, "CERT\n", 0600);
my $mtls = TrapGuard::MasterClient::build_mtls_ssl_options({ mtls_ca_file => $dummy_pem, mtls_cert_file => $dummy_pem, mtls_key_file => $dummy_pem });
is($mtls->{SSL_cert_file}, $dummy_pem, 'build_mtls_ssl_options wires client cert (#244)');
is(TrapGuard::MasterClient::extract_nat_egress_ip({ remote_ip => '185.99.254.4' }), '185.99.254.4', 'extract_nat_egress_ip extracts public NAT egress IP (#541)');
ok(!defined TrapGuard::MasterClient::extract_nat_egress_ip({ remote_ip => '10.0.0.5' }), 'extract_nat_egress_ip ignores RFC1918 private IPs');

# 4. MasterStore v7.3 analytics (#730, #768, #771, #793, #794, #800)
my $ms = TrapGuard::MasterStore->new(data_dir => File::Spec->catdir($tmp, 'master'));
my $t_now = time();
my $dw = TrapGuard::MasterStore::compute_attacker_dwell_score({ first_ts => $t_now - 86400 * 30, last_ts => $t_now, hits => 80 }, $t_now);
ok($dw->{dwell_days} >= 29 && $dw->{persistence_score} >= 50, 'compute_attacker_dwell_score computes dwell & persistence (#730)');
my $ft = TrapGuard::MasterStore::filter_servers_by_tag({ a => { name => 'a', tags => ['env:prod'] }, b => { name => 'b', tags => ['env:dev'] } }, 'env:prod');
is(scalar(@{$ft}), 1, 'filter_servers_by_tag filters nodes by tag (#768)');
my $hp_dup = TrapGuard::MasterStore::audit_honeypot_marker_uniqueness({ a => { honeypot_marker => 'm1' }, b => { honeypot_marker => 'm1' } });
ok(!$hp_dup->{ok} && scalar(@{$hp_dup->{duplicates}}) == 1, 'audit_honeypot_marker_uniqueness detects duplicate marker (#793)');
ok(TrapGuard::MasterStore::check_os_eol_advisory('CentOS 7.9')->{eol}, 'check_os_eol_advisory flags EOL CentOS 7 (#794)');
ok(!TrapGuard::MasterStore::check_os_eol_advisory('AlmaLinux 9.4')->{eol}, 'check_os_eol_advisory passes supported AlmaLinux 9 (#794)');
ok(TrapGuard::MasterStore::should_auto_rollback_rules(10, 65), 'should_auto_rollback_rules triggers on >500% spike (#771)');
ok(!TrapGuard::MasterStore::should_auto_rollback_rules(10, 20), 'should_auto_rollback_rules ignores normal traffic (#771)');
my $md = $ms->master_self_diagnostics();
ok(ref($md) eq 'HASH' && exists $md->{blacklist_bytes}, 'master_self_diagnostics reports healthy store (#800)');

# 5. Daemon v7.3 helpers & 2 new behavioral detectors (#684, #692, #714, #727, #738, #777, #1189, #1226, #1395)
ok(TrapGuard::Daemon::is_country_allowed('US', ['US', 'CA']), 'is_country_allowed permits configured domestic country (#1226)');
my $routed = TrapGuard::Daemon::route_webhook_targets(
    { severity => 'critical', category => 'webshells', tag => 'env:prod' },
    [{ severity => 'critical', url => 'https://pager.example/a' }, { severity => 'low', url => 'https://chat.example/b' }],
);
is_deeply($routed, ['https://pager.example/a'], 'route_webhook_targets routes by severity/category/tag (#777)');
is(TrapGuard::Daemon::format_opsgenie(ip => '45.9.20.1', severity => 'critical')->{priority}, 'P1', 'format_opsgenie emits P1 for critical (#1395)');
is(TrapGuard::Daemon::format_pushover(ip => '45.9.20.1', severity => 'critical')->{priority}, 1, 'format_pushover emits priority 1 (#1395)');
is(TrapGuard::Daemon::format_matrix(ip => '45.9.20.1')->{msgtype}, 'm.notice', 'format_matrix emits m.notice (#1395)');

my $fp1 = TrapGuard::Daemon::payload_similarity_fingerprint("/search?q=1'/*a*/UNION SELECT 123");
my $fp2 = TrapGuard::Daemon::payload_similarity_fingerprint("/search?q=9'/*b*/union%20select%20999");
is($fp1, $fp2, 'payload_similarity_fingerprint clusters obfuscated SQLi variants (#738)');

my $dm = TrapGuard::Daemon::check_dmesg_conntrack_drops("kernel: nf_conntrack: table full, dropping packet\nkernel: Out of memory: Killed process 99");
ok(!$dm->{healthy} && $dm->{conntrack_drops} == 1 && $dm->{oom_events} == 1, 'check_dmesg_conntrack_drops flags conntrack & OOM drops (#692)');

my $ds = TrapGuard::Daemon::correlate_dual_stack_attacker([
    { ip => '45.9.20.1', ja4 => 't13d01', asn => 'AS9009' },
    { ip => '2001:db8::1', ja4 => 't13d01', asn => 'AS9009' },
]);
is(scalar(@{$ds}), 1, 'correlate_dual_stack_attacker links IPv4 & IPv6 sharing JA4+ASN (#684)');

my $c2 = TrapGuard::Daemon::detect_outbound_c2_beacons(
    'tcp ESTAB 0 0 185.99.254.4:44122 45.9.20.99:4444 users:(("lsphp",pid=123,fd=4))',
    ['45.9.20.99'],
);
is(scalar(@{$c2}), 1, 'detect_outbound_c2_beacons detects web-worker socket to blocked C2 IP (#727)');

# Behavioral detectors in live Daemon::process_line
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'pf'; $cfg->{dry_run} = JSON::PP::false; $cfg->{watch_dirs} = []; $cfg->{watch_files} = [];
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);

my $d = TrapGuard::Daemon->new(paths => TrapGuard::Config::default_paths(), server_ip_files => []);
my $t = time();
my $r_ssr = $d->process_line('45.60.1.1 - - [16/Dec/2026:12:00:00 +0000] "GET /_next/image?url=http://169.254.169.254/latest HTTP/1.1" 400 10 "-" "Mozilla/5.0"', 'ex.com', $t);
is($r_ssr->{record}{rule}, 'ssr-middleware-bypass', 'ssr-middleware-bypass detector blocks Next.js SSRF smuggling (#1189)');

my $r_ai;
for my $i (1 .. 6) {
    $r_ai = $d->process_line("45.60.2.1 - - [16/Dec/2026:12:00:00 +0000] \"GET /api/probe-$i HTTP/1.1\" 404 10 \"-\" \"LangChain/0.3\"", 'ex.com', $t);
}
like($r_ai->{record}{rule} // '', qr/\Aai-agent-retry-loop:/, 'ai-agent-retry-loop blocks rapid LLM offensive tool probing (#714)');

# 6. UI helpers (#391, #646, #1478)
like(TrapGuard::UI::render_rule_linter_script(), qr/Rule Linter/, 'render_rule_linter_script emits live textarea linter (#1478)');
like(TrapGuard::UI::render_firewall_comparison_html('nftables'), qr/nftables.*Active/s, 'render_firewall_comparison_html highlights active driver (#391)');
like(TrapGuard::UI::render_favicon_badge_js(3), qr/toDataURL/, 'render_favicon_badge_js emits critical badge JS (#646)');

# 7. CLI safety-digest & c2-audit + soak harness
my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
my $run_ctl = sub {
    open my $fh, '-|', $^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $ctl, @_ or die $!;
    local $/; my $o = <$fh>; close $fh;
    return ($? >> 8, $o // '');
};
my ($rc, $out) = $run_ctl->('safety-digest', '--json');
is($rc, 0, 'trapguard-ctl safety-digest --json exits 0 (#1250)');
like($out, qr/"safety_shield_pct"/, 'safety-digest JSON includes safety_shield_pct');
($rc, $out) = $run_ctl->('c2-audit', '--json');
is($rc, 0, 'trapguard-ctl c2-audit --json exits 0 (#727)');

my $soak_out = `$^X "$RealBin/../scripts/soak-and-load-test.pl" 15 300 2>&1`;
is($? >> 8, 0, 'soak-and-load-test.pl passes multi-node + Sybil + replay soak (#485, #494, #973)');
like($soak_out, qr/SOAK_LOAD_OK:/, 'soak harness reports SOAK_LOAD_OK');

# 8. v7.3 artifacts exist
my $root = File::Spec->catdir($RealBin, '..');
for my $f (qw(
    .github/workflows/ci-extended.yml
    integrations/panels/ispconfig-enhance-runcloud.sh
    integrations/traefik/sync-traefik-blocklist.sh
    integrations/hardware/tc-flower-offload.sh
    integrations/nginx/trapguard-honeypot-inject.conf
    docs/ENTERPRISE_SLA_AND_PARTNERS.md
    scripts/soak-and-load-test.pl
)) {
    ok(-f File::Spec->catfile($root, $f), "v7.3 artifact exists: $f");
}

done_testing();
