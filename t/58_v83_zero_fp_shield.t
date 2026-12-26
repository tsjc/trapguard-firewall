#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec;
use JSON::PP ();

use TrapGuard::FalsePositiveShield ();
use TrapGuard::SemanticWAF ();
use TrapGuard::Daemon ();
use TrapGuard::Config ();

my $tmp = tempdir(CLEANUP => 1);

# ---------------------------------------------------------------------------
# 1. Rule Hit-Rate Anomaly Auto-Mute (#29)
# ---------------------------------------------------------------------------
my $shield = TrapGuard::FalsePositiveShield->new(
    auto_mute_window_sec => 300,
    auto_mute_unique_ips => 5,
    auto_mute_ratio      => 0.20,
    auto_mute_ttl_sec    => 600,
    known_good_threshold => 8.0,
    ledger_file          => File::Spec->catfile($tmp, 'fp-ledger.json'),
    maintenance_file     => File::Spec->catfile($tmp, 'maintenance.json'),
);

my $t0 = 1_750_000_000;
for my $i (1..10) {
    $shield->observe_visitor('shop.example.com', "198.51.100.$i", $t0);
}
my $last_rh;
for my $i (1..5) {
    $last_rh = $shield->record_rule_hit('bad-new-rule', "198.51.100.$i", 'shop.example.com', $t0 + $i);
}
ok($last_rh->{muted} && $last_rh->{just_muted}, 'Rule hit-rate anomaly auto-mutes noisy rule when threshold crossed');
ok($shield->is_rule_muted('bad-new-rule', $t0 + 10), 'is_rule_muted reports active mute');
my $muted_list = $shield->list_muted_rules($t0 + 10);
is(scalar(@$muted_list), 1, 'list_muted_rules returns auto-muted rule');
ok(!$shield->is_rule_muted('bad-new-rule', $t0 + 700), 'Auto-mute automatically expires after TTL');

$shield->record_rule_hit('manual-unmute-rule', "203.0.113.$_", 'a.example.com', $t0) for 1..5;
ok($shield->is_rule_muted('manual-unmute-rule', $t0 + 1), 'Second noisy rule auto-muted');
ok($shield->unmute_rule('manual-unmute-rule'), 'Manual unmute_rule clears mute');
ok(!$shield->is_rule_muted('manual-unmute-rule', $t0 + 1), 'Rule unmuted cleanly');

# ---------------------------------------------------------------------------
# 2. Known-Good Visitor Positive Reputation & Trusted-Visitor Guard (#88, #89)
# ---------------------------------------------------------------------------
my $vip_ip = '198.51.100.77';
$shield->record_clean_hit($vip_ip, status => 200, path => '/',              now => $t0);
$shield->record_clean_hit($vip_ip, status => 200, path => '/app.css',       now => $t0 + 1);
$shield->record_clean_hit($vip_ip, status => 200, path => '/bundle.js',     now => $t0 + 2);
$shield->record_clean_hit($vip_ip, status => 200, path => '/products',      now => $t0 + 3);
$shield->record_clean_hit($vip_ip, status => 200, path => '/cart',          now => $t0 + 4, authenticated => 1);
$shield->record_clean_hit($vip_ip, status => 200, path => '/checkout',      now => $t0 + 5, authenticated => 1);
my $kg = $shield->get_known_good_score($vip_ip, $t0 + 6);
ok($kg >= 8.0 && $shield->is_known_good($vip_ip, $t0 + 6), "Known-Good visitor builds positive reputation (score=$kg)");
my $kg_decayed = $shield->get_known_good_score($vip_ip, $t0 + 3606);
ok($kg_decayed < $kg, "Known-Good reputation decays smoothly over time ($kg -> $kg_decayed)");

my $soft_gate = $shield->evaluate_block_safety(
    ip => $vip_ip, rule => 'error-ratio:90pct', type => 'error_ratio',
    domain => 'shop.example.com', attack_score => 65, now => $t0 + 6,
);
ok(!$soft_gate->{allow_block} && $soft_gate->{action} eq 'shadow_trusted_visitor' && $soft_gate->{trusted_visitor_alert},
   'Known-Good visitor shielded from non-critical trigger and emits Trusted-Visitor alert');

my $crit_gate = $shield->evaluate_block_safety(
    ip => $vip_ip, rule => 'canary-token-exfil:aws', type => 'canary_exfil',
    domain => 'shop.example.com', attack_score => 99, now => $t0 + 6,
);
ok($crit_gate->{allow_block} && $crit_gate->{trusted_visitor_alert},
   'Critical zero-ambiguity attack STILL blocks Known-Good IP while raising Trusted-Visitor alert');

# ---------------------------------------------------------------------------
# 3. Same-Origin Referer Broken-Link 404 Filter (#48)
# ---------------------------------------------------------------------------
my $so_ok = $shield->is_benign_same_origin_404(
    status => 404, domain => 'example.com',
    referer => 'https://www.example.com/blog/post-1', path => '/images/old-banner.png',
);
ok($so_ok->{suppress_404_score}, 'Same-origin Referer broken-link 404 suppressed from scanner scoring');

my $so_cross = $shield->is_benign_same_origin_404(
    status => 404, domain => 'example.com',
    referer => 'https://evil-scanner.invalid/', path => '/missing-page',
);
ok(!$so_cross->{suppress_404_score}, 'Cross-origin Referer 404 is NOT suppressed');

my $so_env = $shield->is_benign_same_origin_404(
    status => 404, domain => 'example.com',
    referer => 'https://example.com/', path => '/.env',
);
ok(!$so_env->{suppress_404_score}, 'Sensitive /.env probe NEVER exempted even with forged same-origin Referer');

# ---------------------------------------------------------------------------
# 4. Safe Context Auto-Detector (#14, #15, #16, #19, #63, #65, #69, #70)
# ---------------------------------------------------------------------------
is(TrapGuard::FalsePositiveShield::detect_safe_context(path => '/.well-known/acme-challenge/abc')->{context},
   'well_known_fail_open', 'ACME challenge fails open');
is(TrapGuard::FalsePositiveShield::detect_safe_context(path => '/webhooks/stripe', headers => { 'Stripe-Signature' => 't=123,v1=abc' })->{context},
   'signed_saas_webhook', 'Signed Stripe webhook detected as safe context');
is(TrapGuard::FalsePositiveShield::detect_safe_context(path => '/roundcube/index.php')->{context},
   'panel_webmail', 'Webmail/Roundcube detected as scoped safe context');
is(TrapGuard::FalsePositiveShield::detect_safe_context(method => 'PROPFIND', path => '/remote.php/dav/files/alice/')->{context},
   'webdav_caldav', 'WebDAV PROPFIND detected as safe context');
is(TrapGuard::FalsePositiveShield::detect_safe_context(domain => 'staging.example.com', path => '/api/test')->{context},
   'staging_dev', 'Staging vhost automatically routed to audit_only');
is(TrapGuard::FalsePositiveShield::detect_safe_context(user_agent => 'UptimeRobot/2.0', path => '/')->{context},
   'uptime_monitor', 'UptimeRobot detected as synthetic monitor');

my $stg_gate = $shield->evaluate_block_safety(
    ip => '203.0.113.55', rule => 'semantic-sqli', type => 'semantic_waf',
    domain => 'staging.client-site.com', path => '/test', now => $t0 + 10,
);
ok(!$stg_gate->{allow_block} && $stg_gate->{action} eq 'staging_audit', 'Staging domain auto-audits non-critical blocks');

# ---------------------------------------------------------------------------
# 5. Office NAT Burst Disambiguator (#50)
# ---------------------------------------------------------------------------
my @nat_events = (
    { status => 200, user_agent => 'Chrome/130 Win',   username => 'alice' },
    { status => 200, user_agent => 'Safari/18 Mac',    username => 'bob' },
    { status => 401, user_agent => 'Firefox/132 Lin',  username => 'carol' },
    { status => 302, user_agent => 'Edge/130 Win',     username => 'dave' },
    { status => 401, user_agent => 'Safari/18 iOS',    username => 'erin' },
    { status => 200, user_agent => 'Chrome/130 Mac',   username => 'frank' },
);
my $nat_res = TrapGuard::FalsePositiveShield::is_office_nat_burst(\@nat_events);
ok($nat_res->{office_nat}, 'Shared-office NAT multi-UA login mix is disambiguated as benign');

my @stuff_events = map { { status => 401, user_agent => 'python-requests/2.31', username => "user$_" } } (1..8);
my $stuff_res = TrapGuard::FalsePositiveShield::is_office_nat_burst(\@stuff_events);
ok(!$stuff_res->{office_nat}, 'Single-UA 100%-401 credential stuffing burst is NOT exempted as Office NAT');

# ---------------------------------------------------------------------------
# 6. FP Telemetry Ledger, Scoped Exclusion, Maintenance Window & FP SLO
# ---------------------------------------------------------------------------
$shield->record_ban('noisy-rule-x', $t0) for 1..10;
$shield->record_unban_fp('noisy-rule-x', now => $t0 + 5) for 1..3;
my $noisy = $shield->noisy_rules_report(limit => 5);
ok(@$noisy >= 1 && $noisy->[0]{rule} eq 'noisy-rule-x' && $noisy->[0]{recommend_action} eq 'demote_to_shadow',
   'Noisy rules telemetry flags rule with 30% FP rate for shadow demotion');

my $ex_ok = TrapGuard::FalsePositiveShield::build_scoped_exclusion(
    ip => '198.51.100.9', domain => 'app.example.com', path => '/wp-json/custom/v1/save?id=42', rule => 'noisy-rule-x'
);
ok($ex_ok->{ok} && $ex_ok->{entry} eq 'app.example.com:/wp-json/custom/v1/save', 'Scoped exclusion strips volatile query and binds domain:path');

my $ex_bad = TrapGuard::FalsePositiveShield::build_scoped_exclusion(path => '/');
ok(!$ex_bad->{ok}, 'Scoped exclusion refuses overly broad root path /');

my $m_on = $shield->set_maintenance_window(15, reason => 'wp_plugin_deploy', now => $t0);
ok($m_on->{ok} && $m_on->{active}, 'Maintenance audit-only window activated');
my $m_gate = $shield->evaluate_block_safety(ip => '203.0.113.99', rule => 'any-rule', type => 'static', now => $t0 + 60);
ok(!$m_gate->{allow_block} && $m_gate->{action} eq 'maintenance_audit', 'Maintenance window demotes blocks to audit-only');
$shield->set_maintenance_window(0);
ok(!$shield->is_maintenance_active($t0 + 65)->{active}, 'Maintenance window cleanly deactivated');

my $slo_good = TrapGuard::FalsePositiveShield::compute_fp_slo(total_requests => 1_000_000, verified_fps => 5);
ok($slo_good->{slo_met} && $slo_good->{grade} eq 'A+', 'FP SLO grades 5 FPs/1M reqs as A+ and met');
my $slo_bad = TrapGuard::FalsePositiveShield::compute_fp_slo(total_requests => 10_000, verified_fps => 15);
ok(!$slo_bad->{slo_met}, 'FP SLO flags breach when FP rate > 0.01%');

# ---------------------------------------------------------------------------
# 7. SemanticWAF Wave 4 Zero-FP Precision + Benign Real-World Corpus
# ---------------------------------------------------------------------------
my $waf = TrapGuard::SemanticWAF->new(
    mode                     => 'balance',
    paranoia_level           => 2,
    detection_paranoia_level => 3,
    param_exclusions         => ['post_content'],
);

# Valid 3-part JWT must NOT false-positive, while malicious alg:none JWT STILL blocks!
my $valid_jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Ik9SZWlsbHkgVW5pb24gU2VsZWN0In0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
my $r_jwt_ok = $waf->analyze_request(target => "/api/v1/me?token=$valid_jwt");
ok(!$r_jwt_ok->{blocked}, 'Valid 3-part JWT masked from lexical SQL/XSS false positives');

my $alg_none_jwt = 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.';
my $r_jwt_bad = $waf->analyze_request(target => "/api/v1/me?token=$alg_none_jwt");
ok($r_jwt_bad->{blocked}, 'Malicious JWT alg:none attack is STILL blocked');

# Scoped param exclusion exempts ONLY post_content while still catching SQLi in sibling param!
my $r_p_ok = $waf->analyze_request(
    target => '/blog/save?post_content=<script>alert(1)</script>&title=Hello',
);
ok(!$r_p_ok->{blocked}, 'Scoped param_exclusions exempts post_content rich HTML');

my $r_p_bad = $waf->analyze_request(
    target => "/blog/save?post_content=hello&id=1' UNION SELECT username,password FROM users--",
);
ok($r_p_bad->{blocked}, 'Scoped param_exclusions STILL blocks SQLi in non-exempt sibling parameter');

# CMS exclusion profiles
my $r_el = $waf->analyze_request(
    target      => '/wp-admin/admin-ajax.php?action=elementor_ajax&html=<div onclick="void(0)">hi</div>',
    cms_profile => 'elementor',
);
ok(!$r_el->{blocked}, 'Elementor CMS profile allows legitimate admin-ajax HTML markup');

# Benign Real-World Regression Corpus (must achieve 0% false positives!)
my @benign_corpus = (
    '/search?q=Please+select+your+preferred+item+from+the+union+catalog',
    "/customers?surname=O'Reilly&city=Coeur+d'Alene",
    '/oauth/callback?code=aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9&state=Z9y8X7w6V5u4T3s2R1q0P9o8N7m6',
    '/articles/%D9%85%D8%B1%D8%AD%D8%A8%D8%A7-%D8%A8%D8%A7%D9%84%D8%B9%D8%A7%D9%84%D9%85', # Arabic UTF-8
    '/products/%E6%9D%B1%E4%BA%AC-%E3%82%B7%E3%83%A7%E3%83%83%E3%83%97?page=2',             # Japanese UTF-8
    '/shop/items?utm_source=newsletter&utm_medium=email&fbclid=IwAR3xK9pQ2vL7mN8bV4cX1zA6sD5fG8hJ2kL9',
    '/api/v2/health?format=json&version=1.4.2',
    '/.well-known/acme-challenge/Token_1234567890-abcdef',
);
my $corpus_fps = 0;
for my $u (@benign_corpus) {
    my $r = $waf->analyze_request(target => $u);
    $corpus_fps++ if $r->{blocked};
}
is($corpus_fps, 0, 'Benign Real-World Regression Corpus (English prose, apostrophes, OAuth, Arabic/CJK UTF-8, UTM) achieves 0 false positives');

# Differential SemanticWAF upgrade replay (#93)
my $diff = TrapGuard::FalsePositiveShield::diff_waf_replay([
    { target => '/shop?q=hello', method => 'GET', domain => 'example.com' },
    { target => '/search?q=javascript:alert(1)', method => 'GET', domain => 'example.com' },
], old_pl => 1, new_pl => 2);
is($diff->{parsed_lines}, 2, 'diff_waf_replay parses request corpus');
is($diff->{newly_blocked}, 1, 'diff_waf_replay identifies newly blocked PL2 delta');

# ---------------------------------------------------------------------------
# 8. Daemon End-to-End Integration (Same-Origin 404 + Known-Good Shield)
# ---------------------------------------------------------------------------
my $d_dir = tempdir(CLEANUP => 1);
my $cfg_f = File::Spec->catfile($d_dir, 'config.json');
my $cfg   = TrapGuard::Config::defaults();
$cfg->{dry_run}                     = JSON::PP::true;
$cfg->{driver}                      = 'noop';
$cfg->{error_ratio_enabled}         = JSON::PP::true;
$cfg->{error_ratio_min_paths}       = 5;
$cfg->{error_ratio_threshold}       = 80;
$cfg->{fp_shield_enabled}           = JSON::PP::true;
$cfg->{fp_same_origin_404_exempt}   = JSON::PP::true;
$cfg->{fp_known_good_enabled}       = JSON::PP::true;
$cfg->{fp_known_good_threshold}     = 5.0;
TrapGuard::Config::save_config($cfg, $cfg_f);

my $paths = {
    config_file     => $cfg_f,
    rules_file      => "$RealBin/../config/rules.conf",
    exclusions_file => "$RealBin/../config/exclusions.conf",
    allowlist_file  => File::Spec->catfile($d_dir, 'allowlist.conf'),
    data_dir        => $d_dir,
    history_file    => File::Spec->catfile($d_dir, 'history.jsonl'),
    status_file     => File::Spec->catfile($d_dir, 'status.json'),
    log_file        => File::Spec->catfile($d_dir, 'trapguard.log'),
    pid_file        => File::Spec->catfile($d_dir, 'trapguard.pid'),
};
my $daemon = TrapGuard::Daemon->new(paths => $paths);
ok($daemon->{fp_shield}, 'Daemon initializes TrapGuard::FalsePositiveShield');

# 6 same-origin broken-link 404s on example.com must NOT trigger error_ratio ban!
my $res_404;
for my $n (1..6) {
    my $line = qq{198.51.100.44 - - [26/Dec/2026:12:00:0$n +0000] "GET /broken-img-$n.html HTTP/1.1" 404 162 "https://example.com/gallery" "Mozilla/5.0"};
    $res_404 = $daemon->process_line($line, '/var/log/example.com');
}
ok(!$res_404, 'Daemon suppresses same-origin Referer broken-link 404s from triggering error_ratio ban');

# ---------------------------------------------------------------------------
# 9. CLI Smoke Tests for Wave 4 Zero-FP Commands
# ---------------------------------------------------------------------------
my $ctl = "$RealBin/../bin/trapguard-ctl";
local $ENV{TRAPGUARD_CONFIG}  = $cfg_f;
local $ENV{TRAPGUARD_DATA_DIR} = $d_dir;

my $slo_out = `"$^X" "$ctl" fp-slo --json 2>&1`;
is($?, 0, 'CLI fp-slo --json exits 0');
like($slo_out, qr/"slo_met"\s*:\s*1/, 'CLI fp-slo JSON returns slo_met=1');

my $m_start = `"$^X" "$ctl" audit-window start 10 --reason deploy --json 2>&1`;
is($?, 0, 'CLI audit-window start exits 0');
like($m_start, qr/"active"\s*:\s*1/, 'CLI audit-window start activates window');

my $m_stop = `"$^X" "$ctl" audit-window stop --json 2>&1`;
is($?, 0, 'CLI audit-window stop exits 0');
like($m_stop, qr/"active"\s*:\s*0/, 'CLI audit-window stop clears window');

my $unban_out = `"$^X" "$ctl" unban-fp 198.51.100.88 --rule demo-noisy --domain app.example.com --path /custom/save --json 2>&1`;
is($?, 0, 'CLI unban-fp exits 0');
like($unban_out, qr/"fp_reports"\s*:\s*1/, 'CLI unban-fp records FP telemetry in ledger');

my $rules_out = `"$^X" "$ctl" fp-rules --json 2>&1`;
is($?, 0, 'CLI fp-rules exits 0');
like($rules_out, qr/"demo-noisy"/, 'CLI fp-rules reports recorded noisy rule');

my $muted_out = `"$^X" "$ctl" fp-muted --json 2>&1`;
is($?, 0, 'CLI fp-muted exits 0');
like($muted_out, qr/"muted_rules"/, 'CLI fp-muted returns JSON list');

my $diff_log = File::Spec->catfile($tmp, 'diff.log');
open my $dfh, '>', $diff_log or die $!;
print $dfh qq{198.51.100.10 - - [26/Dec/2026:12:00:01 +0000] "GET /home HTTP/1.1" 200 500 "-" "Mozilla/5.0"\n};
print $dfh qq{198.51.100.11 - - [26/Dec/2026:12:00:02 +0000] "GET /go?u=javascript:alert(1) HTTP/1.1" 200 500 "-" "Mozilla/5.0"\n};
close $dfh;
my $diff_out = `"$^X" "$ctl" waf-diff "$diff_log" --old-pl 1 --new-pl 2 --json 2>&1`;
is($?, 0, 'CLI waf-diff exits 0');
like($diff_out, qr/"newly_blocked"\s*:\s*1/, 'CLI waf-diff reports PL1->PL2 newly blocked count');

done_testing();
