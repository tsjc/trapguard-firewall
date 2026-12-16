#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use Test::More;
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);

use TrapGuard::Config ();
use TrapGuard::IP ();
use TrapGuard::LogParser ();
use TrapGuard::CloudflareRealIP ();
use TrapGuard::Honeypot ();
use TrapGuard::Firewall ();
use TrapGuard::Daemon ();
use TrapGuard::MasterStore ();
use TrapGuard::Compat ();
use TrapGuard::UI ();

my $tmp = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
make_path($cfg_dir, $data_dir, $log_dir);
local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;

# 1. Config: systemd credentials (#866), encrypt/decrypt at rest (#865), RESOLVE_BENEATH (#894)
my $cred_dir = File::Spec->catdir($tmp, 'creds');
make_path($cred_dir);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cred_dir, 'tg_secret'), "super-secret-value\n", 0600);
local $ENV{CREDENTIALS_DIRECTORY} = $cred_dir;
is(TrapGuard::Config::resolve_secret_value('cred:tg_secret'), 'super-secret-value', 'resolve_secret_value loads systemd LoadCredential (#866)');
local $ENV{TG_TEST_ENV_SECRET} = 'env-secret-42';
is(TrapGuard::Config::resolve_secret_value('env:TG_TEST_ENV_SECRET'), 'env-secret-42', 'resolve_secret_value loads env: secret (#866)');

my $blob = TrapGuard::Config::encrypt_at_rest('top-secret-token', 'master-passphrase');
like($blob, qr/\ATGENC1:/, 'encrypt_at_rest emits authenticated TGENC1 envelope (#865)');
is(TrapGuard::Config::decrypt_at_rest($blob, 'master-passphrase'), 'top-secret-token', 'decrypt_at_rest round-trips cleanly (#865)');
ok(!defined TrapGuard::Config::decrypt_at_rest($blob, 'wrong-key'), 'decrypt_at_rest rejects wrong key (#865)');

my $jail = File::Spec->catdir($tmp, 'docroot');
make_path(File::Spec->catdir($jail, 'sub'));
my ($ok_safe, $safe_p) = TrapGuard::Config::resolve_safe_beneath($jail, 'sub/login.php');
ok($ok_safe && defined $safe_p, 'resolve_safe_beneath allows clean relative path (#894)');
my ($ok_trav) = TrapGuard::Config::resolve_safe_beneath($jail, '../etc/passwd');
ok(!$ok_trav, 'resolve_safe_beneath blocks .. traversal (#894)');
my $sym = File::Spec->catfile($jail, 'escape');
symlink('/etc', $sym);
my ($ok_sym) = TrapGuard::Config::resolve_safe_beneath($jail, 'escape/passwd');
ok(!$ok_sym, 'resolve_safe_beneath blocks symlink escape (#894)');

# 2. IP: bulletproof ASN (#144) & country map (#143)
ok(TrapGuard::IP::is_bulletproof_asn('AS49505'), 'is_bulletproof_asn flags known hostile ASN (#144)');
ok(!TrapGuard::IP::is_bulletproof_asn('AS13335'), 'is_bulletproof_asn does not flag Cloudflare');
is(TrapGuard::IP::lookup_country_from_map('45.9.20.44', { '45.9.20.0/24' => 'NL' }), 'NL', 'lookup_country_from_map resolves country code (#143)');

# 3. LogParser: cpsrvd (#598) & probe_log_format (#90)
my $cp = TrapGuard::LogParser::parse_cpsrvd_line('[2026-12-16 00:00:00 +0000] info [cpsrvd] 45.9.20.44 - root FAILED LOGIN cpaneld: invalid');
ok(defined $cp && $cp->{ip} eq '45.9.20.44' && $cp->{proto} eq 'cpsrvd', 'parse_cpsrvd_line parses cPanel login_log (#598)');
my $pr = TrapGuard::LogParser::probe_log_format([
    '45.9.20.44 - - [16/Dec/2026:00:00:00 +0000] "GET /.env HTTP/1.1" 404 12 "-" "curl/8.0"',
]);
is($pr->{detected_format}, 'combined_access', 'probe_log_format identifies combined access logs (#90)');

# 4. CloudflareRealIP & Honeypot cPanel/LiteSpeed checks (#594, #584, #593)
my $ng_conf = File::Spec->catfile($tmp, 'ea-nginx.conf');
TrapGuard::Config::write_file_atomic($ng_conf, "set_real_ip_from 127.0.0.1;\nreal_ip_header X-Real-IP;\n", 0644);
my $cng = TrapGuard::CloudflareRealIP::detect_cpanel_nginx_realip(config_paths => [$ng_conf]);
ok($cng->{detected} && $cng->{realip_configured}, 'detect_cpanel_nginx_realip detects cpanel-nginx Real-IP (#594)');

my $ls_conf = File::Spec->catfile($tmp, 'httpd_config.xml');
TrapGuard::Config::write_file_atomic($ls_conf, "<httpServerConfig><useIpInProxyHeader>1</useIpInProxyHeader></httpServerConfig>\n", 0644);
my $lsc = TrapGuard::CloudflareRealIP::check_litespeed_realip(config_paths => [$ls_conf]);
ok($lsc->{detected} && $lsc->{use_ip_in_proxy_header}, 'check_litespeed_realip validates useIpInProxyHeader (#584)');

my $php_conf = File::Spec->catfile($tmp, 'php.conf');
TrapGuard::Config::write_file_atomic($php_conf, "default: ea-php83\nea-php83: lsapi\n", 0644);
my $ph = TrapGuard::Honeypot::detect_cpanel_php_handler(php_conf => $php_conf);
ok($ph->{mod_lsapi} && $ph->{decoy_static_safe}, 'detect_cpanel_php_handler identifies mod_lsapi (#593)');

# 5. Firewall: jitter timeout (#1091), iface rule (#678), netns (#689), sqlite schema (#834)
my $jit = TrapGuard::Firewall::driver_timeout_with_jitter(10);
ok($jit >= 8 && $jit <= 12, 'driver_timeout_with_jitter stays within +-20% band (#1091)');
my $ifr = TrapGuard::Firewall::format_iface_firewall_rule('nftables', 'eth0', '45.9.20.44');
ok(ref($ifr) eq 'ARRAY' && (grep { /eth0/ } @{$ifr}), 'format_iface_firewall_rule binds WAN interface (#678)');
my $nsc = TrapGuard::Firewall::wrap_netns_command('vrf-cust1', 'nft', 'list', 'tables');
is_deeply($nsc, ['ip', 'netns', 'exec', 'vrf-cust1', 'nft', 'list', 'tables'], 'wrap_netns_command wraps ip netns exec (#689)');
like(TrapGuard::Firewall::sqlite_history_schema(), qr/journal_mode=WAL/, 'sqlite_history_schema enables WAL mode (#834)');

# 6. Daemon: decoy spike (#193), buffered flush (#1030), telemetry ring (#1041), auto-shadow (#1062), vhost slug (#1192), shrink (#1032)
my $now = time();
my $sp = TrapGuard::Daemon::check_decoy_spike([map { $now - $_ } (1..25)], $now, 300, 25);
ok($sp->{spiked}, 'check_decoy_spike triggers when >= threshold in window (#193)');
my $buf_file = File::Spec->catfile($data_dir, 'buf_blocks.jsonl');
my @buf = ("{\"ip\":\"45.9.20.44\"}\n", "{\"ip\":\"45.9.20.45\"}\n");
ok(TrapGuard::Daemon::flush_block_buffer($buf_file, \@buf) > 0 && @buf == 0, 'flush_block_buffer drains buffer atomically (#1030)');
my @ring;
TrapGuard::Daemon::record_telemetry_sample(\@ring, { ts => $now, rss_kb => 90000, eps => 150 }, 3);
TrapGuard::Daemon::record_telemetry_sample(\@ring, { ts => $now+1, rss_kb => 90100, eps => 160 }, 3);
TrapGuard::Daemon::record_telemetry_sample(\@ring, { ts => $now+2, rss_kb => 90200, eps => 170 }, 3);
TrapGuard::Daemon::record_telemetry_sample(\@ring, { ts => $now+3, rss_kb => 90300, eps => 180 }, 3);
is(scalar(@ring), 3, 'record_telemetry_sample enforces ring buffer capacity (#1041)');
ok(TrapGuard::Daemon::is_auto_shadow_active({ auto_shadow_until => $now + 3600 }, $now), 'is_auto_shadow_active detects active 24h shadow (#1062)');
my $s1 = TrapGuard::Daemon::vhost_decoy_slug('alpha.example', 'secret1', 100);
my $s2 = TrapGuard::Daemon::vhost_decoy_slug('beta.example', 'secret1', 100);
ok($s1 ne $s2 && $s1 =~ m{\A/portal-auth-[0-9a-f]{10}\.html\z}, 'vhost_decoy_slug produces unique per-vhost slugs (#1192)');

# 7. MasterStore: intel boost (#250), WAL (#300), allowlist inheritance (#532/#775), shadow (#538), FP correction (#732), tenant (#757), drift (#769), canary (#770), group mute (#774), compliance (#776), forensic (#796), new admin IP (#886)
is(TrapGuard::MasterStore::compute_external_intel_boost(50, spamhaus_drop => 1, abuseipdb_confidence => 90), 95, 'compute_external_intel_boost sums Spamhaus + AbuseIPDB (#250)');
like(TrapGuard::MasterStore::sqlite_wal_schema(), qr/CREATE TABLE IF NOT EXISTS master_blacklist/, 'sqlite_wal_schema emits Master WAL schema (#300)');
my $eff = TrapGuard::MasterStore::resolve_effective_allowlist(['10.0.0.1'], ['198.51.100.1'], ['203.0.113.5']);
is(scalar(@{$eff}), 3, 'resolve_effective_allowlist merges global + corp NAT + tenant (#532/#775)');
ok(TrapGuard::MasterStore::is_in_allowlist_removal_shadow($now - 600, $now, 86400), 'is_in_allowlist_removal_shadow detects active shadow window (#538)');
is(TrapGuard::MasterStore::apply_appeal_rule_weight_correction(1.0, 2, 20), 0.25, 'apply_appeal_rule_weight_correction downgrades noisy rule (#732)');
my $tw = TrapGuard::MasterStore::resolve_tenant_workspace({ acme => { brand_name => 'Acme Shield', custom_domain => 'waf.acme.test' } }, 'acme');
is($tw->{brand_name}, 'Acme Shield', 'resolve_tenant_workspace returns MSP branding (#757/#758)');
my $dr = TrapGuard::MasterStore::detect_fleet_config_drift({ ban_mode => 'temporary' }, [{ server => 's1', config => { ban_mode => 'permanent' } }]);
is(scalar(@{$dr}), 1, 'detect_fleet_config_drift identifies drifted server (#769)');
ok(TrapGuard::MasterStore::promote_canary_rule_ring({ nodes => 3, hits => 200, appeals => 0 })->{promote}, 'promote_canary_rule_ring approves clean canary ring (#770)');
ok(TrapGuard::MasterStore::is_group_in_maintenance({ prod => { start_ts => $now - 60, end_ts => $now + 600 } }, 'prod', $now), 'is_group_in_maintenance detects active group mute (#774)');
my $ms = TrapGuard::MasterStore->new(data_dir => File::Spec->catdir($tmp, 'ms_data'));
my $comp = $ms->export_compliance_evidence('SOC2');
is($comp->{framework}, 'SOC2', 'export_compliance_evidence generates SOC2 control bundle (#776)');
my $fq = TrapGuard::MasterStore::parse_forensic_query('country:DE asn:AS1234 rule:.env status:blocked');
is($fq->{include}{country}, 'DE', 'parse_forensic_query parses structured search tokens (#796)');
ok(TrapGuard::MasterStore::detect_new_admin_login_ip(['198.51.100.1'], '203.0.113.9'), 'detect_new_admin_login_ip flags unseen admin IP (#886)');

# 8. UI, Compat, CLI & v7.4 artifacts
like(TrapGuard::UI::render_live_log_viewer_html('/api/stream'), qr/tg-live-tail/, 'render_live_log_viewer_html emits live tail viewer (#375)');
like(TrapGuard::UI::render_alert_rules_card_html({ burst_ban_alert_threshold => 50 }), qr/Automated Alerting Rules/, 'render_alert_rules_card_html renders threshold widget (#397)');
like(TrapGuard::UI::render_fleet_overview_html([{ name => 'n1', status => 'online', version => '7.4.0' }]), qr/n1/, 'render_fleet_overview_html renders fleet table (#380)');
like(TrapGuard::UI::export_account_compliance_csv('acme', ['acme.test'], [{ iso_time => '2026-12-16T00:00:00Z', domain => 'acme.test', ip => '45.9.20.44', rule => '/.env', action => 'blocked', path => '/.env' }]), qr/acme\.test/, 'export_account_compliance_csv exports CSV (#597)');
ok(defined &TrapGuard::Compat::create_listener, 'Compat::create_listener defined for IPv6/TLS (#339/#340)');

my $root = File::Spec->catdir($RealBin, '..');
for my $f (qw(
    integrations/marketplace/cpanel-marketplace-bundle.json
    integrations/marketplace/da-plugin-manifest.conf
    integrations/marketplace/packer-aws-do.pkr.hcl
    integrations/sso/oidc-saml-config.example.json
    integrations/social/post-wave-alert.sh
    scripts/send-weekly-digest-email.pl
    scripts/release-artifacts-verify.sh
    docs/QUICKSTART_AND_MIGRATION.md
)) {
    ok(-f File::Spec->catfile($root, $f), "v7.4 artifact exists: $f");
}

done_testing();
