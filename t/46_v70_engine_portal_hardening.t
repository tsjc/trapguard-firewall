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
use TrapGuard::RuleEngine ();
use TrapGuard::MasterClient ();
use TrapGuard::Firewall ();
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

# 1. IP: Cloud LB probes (#1216), WireGuard peer discovery (#690), backup allowlist (#1230), 3rd-party whitelist import (#1223)
ok(TrapGuard::IP::is_cloud_lb_probe_ip('169.254.169.254'), 'is_cloud_lb_probe_ip protects cloud metadata/LB probe');
ok(TrapGuard::IP::is_cloud_lb_probe_ip('168.63.129.16'),   'is_cloud_lb_probe_ip protects Azure Wireserver probe');
ok(!TrapGuard::IP::is_cloud_lb_probe_ip('45.11.1.1'),      'is_cloud_lb_probe_ip allows public attacker IP');

my $wg_dir = File::Spec->catdir($tmp, 'wg');
make_path($wg_dir);
my $wg_conf = File::Spec->catfile($wg_dir, 'wg0.conf');
TrapGuard::Config::write_file_atomic($wg_conf, "[Peer]\nEndpoint = 198.51.100.44:51820\n", 0600);
my $wg_peers = TrapGuard::IP::discover_wireguard_peers(config_files => [$wg_conf]);
is_deeply($wg_peers, ['198.51.100.44'], 'discover_wireguard_peers extracts WireGuard peer IP (#690)');

my $bk_f = File::Spec->catfile($tmp, 'jetbackup.conf');
TrapGuard::Config::write_file_atomic($bk_f, "backup_host = 203.0.113.88\n", 0640);
is_deeply(TrapGuard::IP::load_backup_allowlist_ips(files => [$bk_f]), ['203.0.113.88'], 'load_backup_allowlist_ips extracts backup server IP (#1230)');

my $tp_f = File::Spec->catfile($tmp, 'imunify.txt');
TrapGuard::Config::write_file_atomic($tp_f, "198.51.100.99\n", 0640);
my $tp_res = TrapGuard::IP::import_third_party_whitelists(files => [$tp_f]);
is_deeply($tp_res, ['198.51.100.99'], 'import_third_party_whitelists imports 3rd-party allowlist (#1223)');

# 2. LogParser DNS abuse (#745) & RuleEngine hot-rules (#1034) + OWASP/MITRE coverage matrix (#1150)
my $dns = TrapGuard::LogParser::parse_dns_abuse_line('14-Dec-2026 12:00:00 client @0x1 45.11.2.1#54321 (isc.org): query (cache) \'isc.org/ANY/IN\' denied');
ok($dns && $dns->{ip} eq '45.11.2.1' && $dns->{event} eq 'dns_amplification_probe', 'parse_dns_abuse_line parses BIND ANY amplification abuse (#745)');

my $eng = TrapGuard::RuleEngine->new(rules_file => File::Spec->catfile($RealBin, '..', 'config', 'rules.conf'));
$eng->record_rule_hit('/.env');
$eng->record_rule_hit('/.env');
$eng->record_rule_hit('/wp-login.php');
my $hot = $eng->top_hot_rules(2);
is($hot->[0]{rule}, '/.env', 'top_hot_rules ranks most-hit rule first (#1034)');
my $cov = $eng->coverage_matrix();
ok($cov->{total_rules} > 700 && $cov->{owasp}{'A05:Security Misconfiguration'} > 0 && $cov->{mitre}{'T1190:Exploit Public-Facing App'} > 0,
   'coverage_matrix maps active rules across OWASP Top 10 & MITRE ATT&CK (#1150)');

# 3. MasterClient strict TLS + optional SHA-256 pin (#861, #862)
my $mc = TrapGuard::MasterClient->new(config => TrapGuard::Config::defaults(), data_dir => $data_dir);
my $ua = $mc->build_http_client(timeout => 5);
ok(ref($ua) && $ua->{verify_SSL}, 'build_http_client enables verify_SSL by default (#861)');

# 4. Firewall v7.0 helpers (#660, #1273, #683, #1293, #1271, #691)
my $nft_cat = TrapGuard::Firewall::nftables_concat_commands('45.11.3.1', 443, 3600);
my $nft_cat_str = join("\n", map { join(' ', @$_) } @{$nft_cat});
ok($nft_cat_str =~ /45\.11\.3\.1 \. 443/, 'nftables_concat_commands builds IP+port concat element (#660)');
my $nft_tp = TrapGuard::Firewall::nftables_tarpit_commands('45.11.3.1', '3/minute');
my $nft_tp_str = join("\n", map { join(' ', @$_) } @{$nft_tp});
ok($nft_tp_str =~ /limit rate over 3\/minute/, 'nftables_tarpit_commands emits rate-limit throttle rule (#1273)');
my $c1 = TrapGuard::Firewall::verify_firewall_table_checksum("rule A\n");
my $c2 = TrapGuard::Firewall::verify_firewall_table_checksum("rule B\n", $c1->{sha256});
ok($c1->{intact} && !$c2->{intact}, 'verify_firewall_table_checksum detects external rule tampering (#683)');
my $par = TrapGuard::Firewall::verify_dual_stack_parity('table ip trapguard', 'table ip6 trapguard');
ok($par->{ipv4_active} == 1 && $par->{ipv6_active} == 1 && $par->{parity_ok} == 1, 'verify_dual_stack_parity confirms v4+v6 coverage (#1271)');
ok(ref(TrapGuard::Firewall::sysctl_hardening_advice()) eq 'ARRAY', 'sysctl_hardening_advice returns advisory list (#691)');

# 5. Daemon v7.0 detectors & guards (#698, #1181, #1331, #1199, #718, #1318, #723, #722, #1196, #1194)
ok(TrapGuard::Daemon::is_xff_injection("127.0.0.1' OR 1=1--"), 'is_xff_injection detects SQLi XFF payload (#1181)');
ok(TrapGuard::Daemon::is_dangling_cname_probe('orphan.example', 'subzy/1.1'), 'is_dangling_cname_probe detects takeover scanner (#1331)');

my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'pf';
$cfg->{dry_run} = JSON::PP::false;
$cfg->{watch_dirs} = [];
$cfg->{watch_files} = [];
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);

my $d = TrapGuard::Daemon->new(paths => TrapGuard::Config::default_paths(), server_ip_files => []);
my $t = time();

my $esc_sub;
for my $oct (1 .. 8) {
    $esc_sub = $d->check_subnet_escalation("45.11.99.$oct", $t);
}
is(ref($esc_sub) eq 'HASH' ? $esc_sub->{cidr} : '', '45.11.99.0/24', 'check_subnet_escalation escalates /32s to temp /24 at threshold (#1199)');

# Host-header poison (#723)
my $r_hh = $d->process_line('45.11.10.1 - - [14/Dec/2026:12:00:00 +0000] "GET /login HTTP/1.1" 400 100 "-" "Mozilla/5.0"', 'evil.com@victim.com', $t);
is($r_hh->{record}{rule}, 'host-header-poison', 'host-header-poison blocked (#723)');

# HTTP smuggling / desync (#722)
my $r_smg = $d->process_line('45.11.11.1 - - [14/Dec/2026:12:00:00 +0000] "POST /%0d%0aTransfer-Encoding:chunked HTTP/1.1" 400 100 "-" "Mozilla/5.0"', 'ex.com', $t);
is($r_smg->{record}{rule}, 'http-smuggling-desync', 'http-smuggling-desync blocked (#722)');

# Cloud bucket scan (#718)
my $r_cb;
for my $p (qw(/.s3cfg /s3/bucket1 /.aws/config)) {
    $r_cb = $d->process_line("45.11.12.1 - - [14/Dec/2026:12:00:00 +0000] \"GET $p HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
like($r_cb->{record}{rule} // '', qr/\Acloud-bucket-scan:/, 'cloud-bucket-scan burst blocked (#718)');

# gRPC reflection/enum (#1196)
my $r_grpc;
for my $i (1 .. 5) {
    $r_grpc = $d->process_line("45.11.13.1 - - [14/Dec/2026:12:00:00 +0000] \"POST /grpc.reflection.v1alpha.ServerReflection/Info$i HTTP/2\" 404 100 \"-\" \"grpc-go/1.60\"", 'ex.com', $t);
}
like($r_grpc->{record}{rule} // '', qr/\Agrpc-enum-probe:/, 'grpc-enum-probe blocked (#1196)');

# Huge POST flood (#1194)
my $r_hp;
for (1 .. 5) {
    $r_hp = $d->process_line('45.11.14.1 - - [14/Dec/2026:12:00:00 +0000] "POST /api/search HTTP/1.1" 413 25000000 "-" "Mozilla/5.0"', 'ex.com', $t);
}
like($r_hp->{record}{rule} // '', qr/\Ahuge-post-flood:/, 'huge-post-flood blocked (#1194)');

# AI proxy swarm (#1318)
my $r_ai;
for my $s (1 .. 10) {
    $r_ai = $d->process_line("45.12.$s.1 - - [14/Dec/2026:12:00:00 +0000] \"GET /articles/deep-guide-2026 HTTP/1.1\" 200 1000 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
like($r_ai->{record}{rule} // '', qr/\Aai-proxy-swarm:/, 'ai-proxy-swarm blocked (#1318)');

# 6. UI compliance HTML report (#387)
my $rep_html = TrapGuard::UI::render_compliance_html({ config => $cfg, stats => { total_blocks => 42, unique_ips => 12, last_24h => 7 }, eff_driver => 'csf' });
like($rep_html, qr/Security Compliance Report.*42/s, 'UI::render_compliance_html renders exportable compliance report (#387)');

# 7. CLI commands (migrate-config, coverage --json, import-whitelists, .gz replay) + install.sh --dry-run-install
my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
my $run_ctl = sub {
    open my $fh, '-|', $^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $ctl, @_ or die $!;
    local $/; my $o = <$fh>; close $fh;
    return ($? >> 8, $o // '');
};
my ($rc, $out) = $run_ctl->('migrate-config', '--dry-run');
is($rc, 0, 'trapguard-ctl migrate-config --dry-run exits 0 (#1490)');
($rc, $out) = $run_ctl->('coverage', '--json');
is($rc, 0, 'trapguard-ctl coverage --json exits 0 (#1150)');
like($out, qr/"owasp"/, 'trapguard-ctl coverage --json emits OWASP & MITRE map');
($rc, $out) = $run_ctl->('import-whitelists');
is($rc, 0, 'trapguard-ctl import-whitelists exits 0 (#1223)');

# Gzipped log replay (#1454)
my $gz_log = File::Spec->catfile($tmp, 'sample.log.gz');
if (eval { require IO::Compress::Gzip; 1 }) {
    my $gz_body = "45.11.20.1 - - [14/Dec/2026:12:00:00 +0000] \"GET /.env HTTP/1.1\" 404 128 \"-\" \"curl/8.5\"\n";
    IO::Compress::Gzip::gzip(\$gz_body => $gz_log) or die "gzip failed";
    ($rc, $out) = $run_ctl->('replay', $gz_log);
    is($rc, 0, 'trapguard-ctl replay reads .gz archived logs natively (#1454)');
} else {
    pass('IO::Compress::Gzip unavailable; skipped .gz replay subtest');
}

my $root = File::Spec->catdir($RealBin, '..');
my $dry_inst = `bash "$root/install.sh" --dry-run-install 2>&1`;
is($? >> 8, 0, 'install.sh --dry-run-install exits 0 without root (#1485)');
like($dry_inst, qr/DRY-RUN INSTALL/, 'install.sh --dry-run-install outputs installation preview');

# 8. Live execution of benchmark, chaos-test, and benign-corpus scripts (#479, #480, #490)
for my $sc (
    ['scripts/benchmark.pl', '2000'],
    ['scripts/chaos-test.pl'],
    ['scripts/verify-benign-corpus.pl'],
) {
    my $o = `$^X "$root/$sc->[0]" @{[@{$sc}[1..$#{$sc}]]} 2>&1`;
    is($? >> 8, 0, "v7.0 verification script passes: $sc->[0]");
}

# 9. v7.0 artifacts exist
for my $f (qw(
    scripts/ping-indexnow.sh
    scripts/weekly-digest.pl
    integrations/kubernetes/ingress-nginx-sidecar.yaml
    integrations/envoy/ext_authz_bridge.py
    integrations/panels/blesta-module.php
    integrations/cpanel-hooks/imunify360-graylist-bridge.sh
    integrations/cpanel-hooks/whm-backup-include.sh
)) {
    ok(-f File::Spec->catfile($root, $f), "v7.0 artifact exists: $f");
}

done_testing();
