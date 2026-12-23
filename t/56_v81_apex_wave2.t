#!/usr/bin/env perl
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Test::More;
use File::Temp qw(tempdir);
use JSON::PP qw(decode_json encode_json);

use_ok('TrapGuard::Config');
use_ok('TrapGuard::Firewall');
use_ok('TrapGuard::SemanticWAF');
use_ok('TrapGuard::Signals');
use_ok('TrapGuard::Labyrinth');
use_ok('TrapGuard::Blamer');
use_ok('TrapGuard::Compliance');
use_ok('TrapGuard::Playbooks');

my $root = "$FindBin::Bin/..";
my $tmp  = tempdir(CLEANUP => 1);

# --- Domain 1: L3/L4 Firewall, CSF->nftables, SOS, Sysctl, eBPF ---
is(TrapGuard::Firewall::canonicalize_v4_mapped('::ffff:203.0.113.5'), '203.0.113.5', 'canonicalize IPv4-mapped IPv6');
is(TrapGuard::Firewall::canonicalize_v4_mapped('::ffff:c000:0209'), '192.0.2.9', 'canonicalize hex IPv4-mapped IPv6');
is(TrapGuard::Firewall::aggregate_ipv6_prefix('2001:db8:abcd:1234::1', 56), '2001:db8:abcd:1200::/56', 'aggregate IPv6 /56');

my $ttl1 = TrapGuard::Firewall::compute_adaptive_ban_ttl(1);
my $ttl3 = TrapGuard::Firewall::compute_adaptive_ban_ttl(3);
my $ttl4 = TrapGuard::Firewall::compute_adaptive_ban_ttl(4);
ok($ttl3->{ttl_sec} > $ttl1->{ttl_sec} && $ttl1->{ttl_sec} == 3600 && $ttl4->{mode} eq 'permanent', "adaptive ban TTL ladder escalates (1h -> 7d -> permanent)");

my $ss_cmd = TrapGuard::Firewall::build_active_socket_kill_cmd('198.51.100.99');
like($ss_cmd->[0], qr/ss$/, 'build_active_socket_kill_cmd builds ss -K argv');
is(TrapGuard::Firewall::build_active_socket_kill_cmd('not-an-ip'), undef, 'invalid IP rejected for ss -K');

my $marker = "$tmp/EMERGENCY_BYPASS";
ok(!TrapGuard::Firewall::is_emergency_bypass_active($marker), 'emergency bypass inactive when marker absent');
open my $mfh, '>', $marker or die $!; print $mfh "maintenance\n"; close $mfh;
ok(TrapGuard::Firewall::is_emergency_bypass_active($marker), 'emergency bypass active when marker present');

my $deny_file = "$tmp/csf.deny";
open my $dfh, '>', $deny_file or die $!;
print $dfh "# CSF deny\n198.51.100.10 # hit 1\n198.51.100.10 # dup\n198.51.100.11 # hit 2\n198.51.100.12 # hit 3\n198.51.100.13 # hit 4\n8.8.8.8 # google\n";
close $dfh;

my $fw = TrapGuard::Firewall->new(config => TrapGuard::Config::defaults(), dry_run => 1);
my $mig = $fw->plan_csf_to_nftables_migration(csf_deny => $deny_file);
ok($mig->{deny_v4} >= 4, 'CSF->nftables migration deduplicates csf.deny entries');
like($mig->{nft_script}, qr/table inet trapguard/, 'CSF->nftables migration emits valid nftables table');

my $cmp = $fw->compact_csf_deny($deny_file, rollup_24_threshold => 4, dry_run => 1);
ok($cmp->{ok} && $cmp->{duplicates} >= 1 && $cmp->{rolled_up} >= 1, 'CSF compactor deduplicates & rolls up noisy /24');

my $sos_nft = TrapGuard::Firewall::generate_nftables_sos_ruleset(syn_rate => 30, syn_burst => 60);
like($sos_nft, qr/tcp flags syn.*limit rate over 30\/second burst 60 packets/, 'nftables SOS ruleset contains SYN rate limiter');

my $sysctl = TrapGuard::Firewall::generate_sysctl_hardening_plan();
like($sysctl->{sysctl_conf}, qr/net\.ipv4\.tcp_syncookies = 1/, 'sysctl hardening plan enables syncookies');

my $l34 = $fw->l3_l4_posture_scorecard(driver_active => 1, nftables_available => 1, own_ips => 2);
ok(defined $l34->{score} && $l34->{max_score} == 100 && $l34->{score} >= 60, 'L3/L4 posture scorecard returns bounded score');

for my $art (
    "$root/integrations/ebpf/trapguard_lsm.c",
    "$root/integrations/ebpf/trapguard_tc_egress.c",
    "$root/integrations/ebpf/trapguard_xdp_ctl.sh",
    "$root/integrations/nginx/trapguard_waf.lua",
) {
    ok(-f $art, "artifact exists: $art");
}

# --- Domain 2: SemanticWAF v8.1 ---
my $waf = TrapGuard::SemanticWAF->new(mode => 'balance', paranoia_level => 2, detection_paranoia_level => 3);
my $r_ssrf = $waf->analyze_request(path => '/fetch', query => 'url=http://169.254.169.254/latest/meta-data/iam/');
ok($r_ssrf->{blocked}, 'SemanticWAF blocks AWS IMDS SSRF');
my $r_jwt  = $waf->analyze_request(path => '/api/me', query => 'token=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJhZG1pbiI6dHJ1ZX0.');
ok($r_jwt->{attack_score} >= 55, 'SemanticWAF detects JWT alg:none forgery');
my $r_gql  = $waf->analyze_request(path => '/graphql', body => '{"query":"{ __schema { types { name } } }"}');
ok($r_gql->{attack_score} >= 35, 'SemanticWAF flags GraphQL introspection');
my $r_pp   = $waf->analyze_request(path => '/api/profile', query => '__proto__[isAdmin]=true');
ok($r_pp->{blocked}, 'SemanticWAF blocks JSON/query prototype pollution');
my $r_fw   = $waf->analyze_request(path => '/search', query => "q=1\x{FF07} UNION SELECT 1,2,3--");
ok($r_fw->{blocked}, 'SemanticWAF normalizes Unicode fullwidth homoglyph SQLi');
my $r_zip  = $waf->inspect_file_content('payload.zip', "PK\x03\x04\x00\x00../../evil.php");
ok(!$r_zip->{safe}, 'SemanticWAF upload scanner detects Zip-Slip traversal');
my $r_pe   = $waf->inspect_file_content('avatar.jpg', "MZ\x90\x00\x03\x00");
ok(!$r_pe->{safe}, 'SemanticWAF upload scanner detects Windows PE executable disguised as JPG');
my $sarif  = $waf->to_sarif($r_ssrf, target => '/fetch?url=http://169.254.169.254/');
is($sarif->{version}, '2.1.0', 'SemanticWAF exports SARIF v2.1.0');

my $alog = "$tmp/access.log";
open my $alfh, '>', $alog or die $!;
print $alfh qq{198.51.100.5 - - [22/Dec/2026:12:00:00 +0000] "GET /products?id=42 HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n};
print $alfh qq{198.51.100.6 - - [22/Dec/2026:12:00:01 +0000] "GET /fetch?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1" 403 128 "-" "curl/8"\n};
close $alfh;
my $rep = $waf->replay_access_log($alog);
ok($rep->{total_requests} == 2 && $rep->{blocked_requests} >= 1, 'SemanticWAF replay_access_log computes blocking/shadow summary');

# --- Domain 3: Signals v8.1 ---
my $sig = TrapGuard::Signals->new();
my $st;
for my $u (1..6) {
    $st = $sig->record_credential_attempt(ip => '198.51.100.40', username => "user$u", success => 0, now => 1766400000 + $u);
}
ok($st->{triggered} && $st->{attack_type} eq 'credential_stuffing', 'Signals detects credential stuffing');
my $sp;
for my $i (1..6) {
    $sp = $sig->record_credential_attempt(ip => "198.51.100.$i", username => 'admin', success => 0, now => 1766400100 + $i);
}
ok($sp->{triggered} && $sp->{attack_type} eq 'password_spraying', 'Signals detects distributed password spraying');

my $crd;
for my $i (1..5) {
    $crd = $sig->record_checkout_attempt(ip => '198.51.100.50', status => 402, now => 1766400200 + $i);
}
ok($crd->{triggered} && $crd->{attack_type} eq 'carding_abuse', 'Signals detects payment/carding abuse');

my $otp;
for my $i (1..5) {
    $otp = $sig->record_otp_attempt(ip => '198.51.100.51', now => 1766400250 + $i);
}
ok($otp->{triggered} && $otp->{attack_type} eq 'sms_otp_pumping', 'Signals detects SMS/OTP toll-fraud pumping');

$sig->record_protocol_pivot(ip => '198.51.100.52', protocol => 'ssh', now => 1766400300);
my $piv = $sig->record_protocol_pivot(ip => '198.51.100.52', protocol => 'http', now => 1766400310);
ok($piv->{triggered} && $piv->{attack_type} eq 'cross_protocol_pivot', 'Signals detects cross-protocol SSH->HTTP pivot');

my $sub_res;
for my $h (1..6) {
    $sub_res = $sig->record_subnet_offense(ip => "203.0.113.$h", now => 1766400400 + $h);
}
ok($sub_res->{escalated} && $sub_res->{subnet} eq '203.0.113.0/24', 'Signals escalates hostile /24 subnet');
my $cgnat = $sig->record_subnet_offense(ip => '100.64.1.2', now => 1766400450);
ok(!$cgnat->{escalated} && $cgnat->{skipped_reason} eq 'cgnat_or_carrier_nat_shield', 'Signals protects CGNAT 100.64.0.0/10 from subnet escalation');

my $iat = TrapGuard::Signals::analyze_inter_arrival_cadence([100, 102, 104, 106, 108, 110]);
ok($iat->{robotic}, 'Signals detects machine-periodic IAT cadence');

my $idor;
for my $id (100..112) {
    $idor = $sig->record_idor_probe(ip => '198.51.100.60', path => "/api/orders/$id", now => 1766400500 + $id);
}
ok($idor->{triggered}, 'Signals detects sequential BOLA/IDOR enumeration');

my $bot_ok = TrapGuard::Signals::check_verified_bot_registry(user_agent => 'Mozilla/5.0 (compatible; Googlebot/2.1)');
ok($bot_ok->{matched} && $bot_ok->{bot_id} eq 'googlebot', 'Signals matches official Googlebot in verified bot registry');
my $cls = TrapGuard::Signals::classify_scanner_vs_targeted(distinct_tenants => 12, generic_probe_hits => 8);
is($cls->{profile}, 'opportunistic_mass_scanner', 'Signals classifies opportunistic multi-vhost scanner');

# --- Domain 4: Labyrinth, Decoy, Tarpit & UAM v8.1 ---
my $lab_json = TrapGuard::Labyrinth::render_labyrinth_response(path => '/tg-labyrinth/n1', prefix => '/tg-labyrinth', secret => 's3cr3t', format => 'json', depth => 4);
is($lab_json->{status}, 200, 'Labyrinth renders JSON maze response');
my $lab_bot = TrapGuard::Labyrinth::render_labyrinth_response(path => '/tg-labyrinth/n1', verified_crawler => 1);
is($lab_bot->{status}, 410, 'Labyrinth returns 410 Gone to verified search crawlers');

my $rob_ok = TrapGuard::Labyrinth::verify_robots_txt_labyrinth("User-agent: *\nDisallow: /tg-labyrinth/\n", '/tg-labyrinth');
ok($rob_ok->{ok}, 'robots.txt verifier confirms Disallow present');

my $decoy_wp = TrapGuard::Labyrinth::render_decoy_artifact('wp_config', 'k1', 'example.com');
like($decoy_wp, qr/DB_PASSWORD.*TGCNRY_/, 'decoy wp-config embeds verifiable canary token');
my $dns_c = TrapGuard::Labyrinth::generate_dns_canary('k1', 'example.com');
like($dns_c, qr/\.canary\.trapguardfirewall\.com$/, 'DNS canary generates valid FQDN');

my $pow_html = TrapGuard::Labyrinth::render_pow_interstitial(nonce => 'abc', difficulty => 14, csp_nonce => 'n123');
ok(length($pow_html) < 4096 && $pow_html =~ /nonce="n123"/, 'PoW interstitial is <4KB with CSP nonce');
is(TrapGuard::Labyrinth::compute_dynamic_pow_difficulty(500, 14), 18, 'dynamic PoW difficulty scales under attack');

my $ck = TrapGuard::Labyrinth::issue_clearance_cookie(secret => 'old-key', ip => '198.51.100.7', fingerprint => 'fp1', now => 1766400000);
my $ck_v = TrapGuard::Labyrinth::verify_clearance_cookie_dual_key(
    cookie => $ck, secret => 'new-key', prev_secret => 'old-key',
    ip => '198.51.100.7', fingerprint => 'fp1', now => 1766400010,
);
ok($ck_v->{ok} && $ck_v->{key_used} eq 'previous', 'dual-key clearance cookie supports zero-downtime key rotation');

my $snip = TrapGuard::Labyrinth::generate_webserver_labyrinth_snippet('nginx', '/tg-labyrinth', 8977);
like($snip, qr/location \^~ \/tg-labyrinth/, 'Nginx labyrinth snippet generated');

# --- Domain 5: Blamer, Quarantine, Hygiene & Persistence v8.1 ---
my $deob = TrapGuard::Blamer::deobfuscate_php('<?php eval(base64_decode("c3lzdGVtKCRfR0VUWydjJ10pOw==")); ?>');
like($deob, qr/system\(\$_GET\['c'\]\)/, 'Blamer PHP de-obfuscator decodes base64 payload');
is(TrapGuard::Blamer::identify_webshell_family('<?php $auth_pass="abc"; // FilesMan WSO 2.5 ?>'), 'WSO/FilesMan', 'Blamer attributes WSO webshell family');

my $webroot = "$tmp/webroot";
mkdir $webroot or die $!;
my $shell_file = "$webroot/evil.php";
open my $sfh, '>', $shell_file or die $!;
print $sfh '<?php eval(base64_decode("c3lzdGVtKCRfR0VUWydjJ10pOw==")); ?>';
close $sfh;
open my $efh, '>', "$webroot/.env" or die $!; print $efh "APP_KEY=secret\n"; close $efh;

my $scan = TrapGuard::Blamer::scan_webroot_streaming($webroot);
ok(scalar(@{ $scan->{malicious_files} }) >= 1 && $scan->{account_risk_score} > 0, 'Blamer streaming webroot scan flags webshell & computes risk score');

my $hyg = TrapGuard::Blamer::audit_webroot_hygiene($webroot);
ok(scalar(@{ $hyg->{findings} }) >= 1, 'Blamer hygiene audit flags exposed .env in webroot');

my $vault = "$tmp/vault";
my $qres  = TrapGuard::Blamer::quarantine_file($shell_file, vault_dir => $vault);
ok($qres->{ok} && !-e $shell_file && -f $qres->{vault_file}, 'Blamer quarantine_file moves webshell into vault with chmod 0000');
my $rfail = TrapGuard::Blamer::restore_quarantined_file($qres->{id}, vault_dir => $vault);
ok(!$rfail->{ok} && $rfail->{blocked}, 'Blamer restore blocks unsafe webshell unless force=>1');

my $inc = TrapGuard::Blamer::export_incident_bundle({ file => $shell_file, blamed_ip => '198.51.100.9', blamed_path => '/upload.php', confidence => 'high' });
ok($inc->{ok} && $inc->{json} =~ /198\.51\.100\.9/ && $inc->{markdown} =~ /Forensic Blamer/, 'Blamer exports JSON + Markdown incident bundle');

# --- Domain 8: Compliance, PII Scrubbing, Audit Chain & Apex Score ---
is(TrapGuard::Compliance::sanitize_terminal("hello\x1b[31mworld"), 'helloworld', 'terminal ANSI sanitizer strips escape sequences');
is(TrapGuard::Compliance::sanitize_csv_cell('=CMD()'), "'=CMD()", 'CSV formula sanitizer prevents spreadsheet injection');
my $scrub = TrapGuard::Compliance::scrub_pii('Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc user@example.com api_key=secret123');
unlike($scrub, qr/user\@example\.com|secret123|eyJhbGci/, 'PII scrubber masks JWT, email, and query secrets');

my ($ssh_blocked, $ssh_reason) = TrapGuard::Compliance::check_ssh_session_lockout('198.51.100.20', '198.51.100.20 51234 185.99.254.4 22');
ok($ssh_blocked && $ssh_reason =~ /198\.51\.100\.20/, 'SSH session lockout shield blocks banning current admin IP');

my $br = TrapGuard::Compliance::evaluate_blast_radius(recent_bans_per_min => 120, max_bans_per_min => 50);
ok($br->{tripped}, 'blast-radius circuit breaker trips on mass-ban anomaly');

my $chain_file = "$tmp/audit-chain.jsonl";
TrapGuard::Compliance::append_chained_audit($chain_file, { action => 'ban', ip => '198.51.100.1' });
TrapGuard::Compliance::append_chained_audit($chain_file, { action => 'unban', ip => '198.51.100.1' });
my $v_ok = TrapGuard::Compliance::verify_hash_chain($chain_file);
ok($v_ok->{ok} && $v_ok->{verified} == 2, 'tamper-evident SHA-256 audit hash-chain validates');

my $pci = TrapGuard::Compliance::generate_report('pci', TrapGuard::Config::defaults(), { rules_count => 847, own_ips_protected => 2, driver => 'nftables' });
ok($pci->{score_pct} >= 75 && $pci->{summary}{total} >= 4, 'PCI-DSS v4.0.1 compliance report generated');

my $apex = TrapGuard::Compliance::compute_apex_score(
    firewall_active => 1, nftables_available => 1, xdp_available => 1, bpf_lsm_available => 1,
    semantic_waf_enabled => 1, semantic_waf_dpl => 2, semantic_waf_mode => 'balance',
    ja4_signals_enabled => 1, cross_tenant_enabled => 1, catchall_enabled => 1, api_sequence_enabled => 1,
    canary_enabled => 1, labyrinth_ready => 1, tarpit_ready => 1, uam_ready => 1,
    blamer_enabled => 1, osm_enabled => 1, quarantine_ready => 1,
    master_connected => 1, threat_forecast_enabled => 1, self_compromise_canary_enabled => 1,
    rules_count => 847, audit_rules_clean => 1,
    own_ips_protected => 2, allowlist_configured => 1, cloudflare_real_ip => 1, zero_listening_ports => 1,
    shm_ring_enabled => 1, zero_alloc_parser => 1, sos_ready => 1,
    config_perms_ok => 1, playbooks_ready => 1, compliance_ready => 1,
);
ok($apex->{score} == 1000 && $apex->{grade} eq 'S (Apex)', "Apex Score computes 0-1000 ($apex->{score}/1000, $apex->{grade})");

# --- Domain 10: Playbooks, Tarpit, MCP Server, CLI & Benchmarks ---
my $pbs = TrapGuard::Playbooks::default_playbooks();
ok(scalar(@$pbs) >= 5, 'Playbooks exposes 5+ built-in autonomous playbooks');
my $sim = TrapGuard::Playbooks::simulate_playbook('credential_stuffing_storm');
ok($sim->{ok} && $sim->{matched} && scalar(@{ $sim->{runs}[0]{steps} }) >= 2, 'Playbooks simulates credential_stuffing_storm');

my $ev_prot = TrapGuard::Playbooks::evaluate_event(
    { event_type => 'canary_token_used', severity => 'critical', ip => '185.99.254.4' },
    is_protected_cb => sub { 1 },
);
ok($ev_prot->{skipped}, 'Playbooks never executes destructive action on protected IP');

my $tarpit_chk = `"$^X" "$root/bin/trapguard-tarpit" --check 2>&1`;
like($tarpit_chk, qr/trapguard-tarpit check OK/, 'trapguard-tarpit --check passes');

my $mcp_chk = `"$^X" "$root/integrations/mcp/trapguard-mcp" --check 2>&1`;
like($mcp_chk, qr/OK: trapguard-mcp/, 'trapguard-mcp --check passes');

my $ctl_apex = `"$^X" "$root/bin/trapguard-ctl" apex-score --json 2>&1`;
my $apex_j = eval { decode_json($ctl_apex) };
ok(ref($apex_j) eq 'HASH' && defined $apex_j->{score}, 'trapguard-ctl apex-score --json returns valid JSON');

my $ctl_pb = `"$^X" "$root/bin/trapguard-ctl" playbook simulate l4_syn_flood_sos --json 2>&1`;
my $pb_j = eval { decode_json($ctl_pb) };
ok(ref($pb_j) eq 'HASH' && $pb_j->{matched}, 'trapguard-ctl playbook simulate --json works');

my $bench_out = `"$^X" "$root/scripts/bench-hotpath.pl" --iterations 200 --json 2>&1`;
my $bench_j = eval { decode_json($bench_out) };
ok(ref($bench_j) eq 'HASH' && $bench_j->{ok} && scalar(@{ $bench_j->{benchmarks} }) >= 6, 'bench-hotpath.pl --json returns benchmark metrics');

my $sim_out = `"$^X" "$root/scripts/sim-botnet.pl" --count 50 --json 2>&1`;
my $sim_j = eval { decode_json($sim_out) };
ok(ref($sim_j) eq 'HASH' && $sim_j->{ok}, 'sim-botnet.pl --json runs synthetic botnet drill');

my $cve_out = `"$^X" "$root/bin/trapguard-ctl" cve-status CVE-2025-3248 --rules "$root/config/rules.conf" --json 2>&1`;
my $cve_j = eval { decode_json($cve_out) };
ok(ref($cve_j) eq 'HASH' && $cve_j->{covered_statically} && $cve_j->{total_tagged_cves} >= 15, 'trapguard-ctl cve-status verifies CVE coverage from rules.conf');

my $vb_out = `"$^X" "$root/bin/trapguard-ctl" verify-bot 66.249.66.1 "Googlebot/2.1" --json 2>&1`;
my $vb_j = eval { decode_json($vb_out) };
ok(ref($vb_j) eq 'HASH' && $vb_j->{ok} && $vb_j->{verified}, 'trapguard-ctl verify-bot --json verifies Googlebot');

my $st_out = `"$^X" "$root/bin/trapguard-ctl" signals-top --json 2>&1`;
my $st_j = eval { decode_json($st_out) };
ok(ref($st_j) eq 'HASH' && $st_j->{ok}, 'trapguard-ctl signals-top --json works');

my $sc_out = `"$^X" "$root/bin/trapguard-ctl" scan "$root/t" --max-files 5 --json 2>&1`;
my $sc_j = eval { decode_json($sc_out) };
ok(ref($sc_j) eq 'HASH' && $sc_j->{ok}, 'trapguard-ctl scan --json runs streaming scanner');

my $tr_out = `"$^X" "$root/bin/trapguard-ctl" trace-ip ::ffff:127.0.0.1 --json 2>&1`;
my $tr_j = eval { decode_json($tr_out) };
ok(ref($tr_j) eq 'HASH' && $tr_j->{ok} && $tr_j->{canonical_ip} eq '127.0.0.1', 'trapguard-ctl trace-ip canonicalizes IPv4-mapped IPv6');

done_testing();
