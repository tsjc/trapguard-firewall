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
use TrapGuard::Privacy ();
use TrapGuard::IP ();
use TrapGuard::RuleEngine ();
use TrapGuard::Firewall ();
use TrapGuard::Daemon ();
use TrapGuard::Honeypot ();
use TrapGuard::CloudflareRealIP ();
use TrapGuard::MasterClient ();
use TrapGuard::MasterStore ();
use TrapGuard::LogParser ();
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

# =====================================================================
# PART 1: Regression Tests for Live Production Bugs
# =====================================================================

# Bug 1a: Privacy::sanitize_log_excerpt preserves closing quote & HTTP status on very long URLs
my $long_q = join('&', map { "param$_=aaaaaaaaaaaaaaaaaaaa" } 1..25);
my $long_line = qq{45.9.20.44 - - [12/Dec/2026:12:00:00 +0000] "GET /wp-login.php?$long_q HTTP/1.1" 404 512 "https://victim.example/ref" "Mozilla/5.0"};
my $san_long = TrapGuard::Privacy::sanitize_log_excerpt($long_line, 'victim.example');
my $parsed_long = TrapGuard::LogParser::parse_line($san_long, 'victim.example');
ok(defined $parsed_long && $parsed_long->{ip} eq '45.9.20.44' && $parsed_long->{status} == 404,
   'Bug #1a: long Apache/NGINX access log excerpt stays valid and parseable by Master');

# Bug 1b: Privacy::sanitize_log_excerpt never chops mid-JSON object
my $long_json = JSON::PP->new->encode({
    remote_addr    => '45.9.20.44',
    request_method => 'GET',
    request_uri    => "/.env?$long_q",
    status         => 404,
    http_user_agent=> ('Bot/' . ('X' x 200)),
    extra_blob     => ('Y' x 400),
});
my $san_json = TrapGuard::Privacy::sanitize_log_excerpt($long_json, 'victim.example');
my $dec_json = eval { JSON::PP->new->decode($san_json) };
ok(ref($dec_json) eq 'HASH' && $dec_json->{remote_addr} eq '45.9.20.44',
   'Bug #1b: oversized JSON log excerpt stays valid JSON (never truncated mid-object)');

# Bug 2: MasterStore::verify_event_evidence accepts v5.x–v6.7 behavioral rules with valid log_excerpt
my $ms = TrapGuard::MasterStore->new(data_dir => File::Spec->catdir($tmp, 'master_data'));
my $tok = $ms->register_server_token({ server_id => 'prod-node-1', hostname => 'prod1.example' }, admin_mint => 1);
my $raw_tok = $tok->{token};
my $auth = $ms->authenticate_agent($raw_tok);
my $settings = $ms->get_security_settings();
require Digest::SHA;

my @behav_cases = (
    ['error-ratio:95pct-30/60s',   'GET',     '/probe-missing-99', 404, '45.9.20.11 - - [12/Dec/2026:12:00:00 +0000] "GET /probe-missing-99 HTTP/1.1" 404 12 "-" "Bot"'],
    ['http-400-burst:10/60s',      'GET',     '/bad-req',          400, '45.9.20.12 - - [12/Dec/2026:12:00:00 +0000] "GET /bad-req HTTP/1.1" 400 12 "-" "Bot"'],
    ['open-proxy-relay',           'GET',     'http://evil.test/', 403, '45.9.20.13 - - [12/Dec/2026:12:00:00 +0000] "GET http://evil.test/ HTTP/1.1" 403 12 "-" "Bot"'],
    ['verb-fuzzer:4-methods/15s',  'OPTIONS', '/api/probe',        404, '45.9.20.14 - - [12/Dec/2026:12:00:00 +0000] "OPTIONS /api/probe HTTP/1.1" 404 12 "-" "Bot"'],
    ['swagger-harvest:3/60s',      'GET',     '/v2/api-docs',      404, '45.9.20.15 - - [12/Dec/2026:12:00:00 +0000] "GET /v2/api-docs HTTP/1.1" 404 12 "-" "Bot"'],
    ['session-fixation-query',     'GET',     '/login?PHPSESSID=abcdef123456', 200, '45.9.20.16 - - [12/Dec/2026:12:00:00 +0000] "GET /login?PHPSESSID=abcdef123456 HTTP/1.1" 200 12 "-" "Bot"'],
);
for my $c (@behav_cases) {
    my ($rule, $meth, $path, $st, $ex) = @{$c};
    my ($ip) = $ex =~ /\A(\S+)/;
    my ($ok, $err) = $ms->verify_event_evidence({
        ip => $ip, rule => $rule, method => $meth, path => $path, status => $st,
        user_agent => 'Bot', source => 'logwatcher', log_excerpt => $ex,
        log_source_hash => Digest::SHA::sha256_hex($ex),
    }, $auth, $settings);
    ok($ok, "Bug #2: Master verifies v6 behavioral rule '$rule' (err=" . ($err // '') . ")");
}

# Bug 3: Dynamic protected_range:* does NOT penalize/suspend trusted server, while still rejecting the IP
TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($tmp, 'master_data', 'official_whitelists.json'),
    JSON::PP->new->encode({ updated_at => '2026-12-12T00:00:00Z', cidrs => ['20.169.77.0/25'] }),
    0640,
);
my $ing = $ms->ingest_events([{
    ip => '20.169.77.10', rule => '/.env', path => '/.env', method => 'GET', status => 404,
    source => 'logwatcher', log_excerpt => '20.169.77.10 - - [12/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 12 "-" "Bot"',
    log_source_hash => Digest::SHA::sha256_hex('x'),
}], auth => $auth, remote_addr => '45.9.20.200');
is($ing->{rejected}, 1, 'Bug #3: dynamic protected_range IP is still strictly rejected from blacklist');
is($ing->{reject_reasons}{protected_range_skipped}, 1, 'Bug #3: dynamic protected_range reports protected_range_skipped');
my $auth_after = $ms->authenticate_agent($raw_tok);
is($auth_after->{abuse_points} || 0, 0, 'Bug #3: dynamic protected_range does NOT add abuse points or suspend server');

# Bug 4 & 5: Daemon _verb_fuzz static-asset skip + _gc_behavioral_maps + _subnet_burst static-asset skip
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
$d->process_line('45.9.20.99 - - [12/Dec/2026:12:00:00 +0000] "GET /assets/logo.jpg HTTP/1.1" 200 100 "-" "Mozilla/5.0"', 'ex.com', $t);
is(scalar(keys %{$d->{_verb_fuzz} || {}}), 0, 'Bug #4: _verb_fuzz ignores static assets to prevent RSS leak');
$d->{_verb_fuzz}{"45.9.20.99\0/old"} = { verbs => { GET => 1 }, last_ts => $t - 120 };
$d->_gc_behavioral_maps($t);
is(scalar(keys %{$d->{_verb_fuzz} || {}}), 0, 'Bug #4: _gc_behavioral_maps prunes stale _verb_fuzz entries');

# Bug 5: 6 IPs in same /24 hitting a missing .jpg must NOT trigger subnet burst ban
my $sub_res;
for my $oct (1 .. 7) {
    $sub_res = $d->process_line("45.9.21.$oct - - [12/Dec/2026:12:00:00 +0000] \"GET /wp-content/uploads/IMG_$oct.jpg HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
ok(!defined $sub_res, 'Bug #5: _subnet_burst skips benign missing static assets (.jpg)');

# =====================================================================
# PART 2: v6.8.0 Features (Crossing 1,000+ / 1,500 Roadmap Milestone)
# =====================================================================

# IP: Shopify/Woo/Mailchimp CIDRs (#519), Tor exit tag (#530), Protected ASN (#536)
my $al = TrapGuard::IP->new(protect_cdn_webhooks => 1);
my ($p_sh, $r_sh) = $al->is_protected('23.227.38.32');
my ($p_wc, $r_wc) = $al->is_protected('192.0.78.10');
my ($p_mc, $r_mc) = $al->is_protected('198.2.130.5');
ok($p_sh && $r_sh eq 'cdn_webhook', 'Shopify webhook CIDR protected (#519)');
ok($p_wc && $r_wc eq 'cdn_webhook', 'WooCommerce/Automattic webhook CIDR protected (#519)');
ok($p_mc && $r_mc eq 'cdn_webhook', 'Mailchimp webhook CIDR protected (#519)');
my $tor_file = File::Spec->catfile($tmp, 'tor_exits.txt');
TrapGuard::Config::write_file_atomic($tor_file, "185.220.101.1\n", 0640);
ok(TrapGuard::IP::is_tor_exit_ip('185.220.101.1', $tor_file), 'is_tor_exit_ip tags Tor exit IP (#530)');
ok(TrapGuard::IP::is_protected_asn('AS13335', ['13335', 'AS15169']), 'is_protected_asn matches normalized ASN (#536)');

# RuleEngine: WordPress Jetpack / ManageWP management immunity (#533)
my $eng = TrapGuard::RuleEngine->new(rules_text => "/xmlrpc.php\n");
my $jp = $eng->explain('/xmlrpc.php', 'ex.com', 'Jetpack by WordPress.com');
ok($jp->{excluded} && $jp->{excluded_by} eq 'builtin:wp-management-immunity', 'Jetpack xmlrpc management immune (#533)');

# CloudflareRealIP: cloudflared tunnel detection (#534)
my $cf_yml = File::Spec->catfile($tmp, 'cloudflared.yml');
TrapGuard::Config::write_file_atomic($cf_yml, "tunnel: abc-123\ningress:\n  - service: http://localhost:80\n", 0640);
my $cft = TrapGuard::CloudflareRealIP::detect_cloudflared_tunnel(config_paths => [$cf_yml]);
ok($cft->{detected}, 'detect_cloudflared_tunnel detects local tunnel config (#534)');

# MasterClient backoff (#346) & MasterStore ASN quorum (#243) + canary trap (#246)
my $b1 = TrapGuard::MasterClient::backoff_delay_sec(1, base_sec => 10, jitter_frac => 0);
my $b3 = TrapGuard::MasterClient::backoff_delay_sec(3, base_sec => 10, jitter_frac => 0);
is($b1, 10, 'backoff_delay_sec attempt 1 = 10s (#346)');
is($b3, 40, 'backoff_delay_sec attempt 3 = 40s exponential (#346)');
ok(TrapGuard::MasterStore::has_asn_diversity_quorum([{ asn => 'AS1' }, { asn => 'AS2' }], 2), 'has_asn_diversity_quorum passes >= 2 distinct ASNs (#243)');
ok(!TrapGuard::MasterStore::has_asn_diversity_quorum([{ asn => 'AS1' }, { asn => 'AS1' }], 2), 'has_asn_diversity_quorum rejects single ASN (#243)');
ok(TrapGuard::MasterStore::is_canary_ip('203.0.113.250', ['203.0.113.250']), 'is_canary_ip identifies synthetic canary IP (#246)');

# Daemon: maintenance window (#399), origin bypass (#526), tarpit tier (#150), savings (#392), crash ring (#343)
$d->{config}{maintenance_until} = $t + 600;
my $m_res = $d->process_line('45.9.20.150 - - [12/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', 'ex.com', $t);
is($m_res->{status}, 'dry_run', 'maintenance_until forces dry-run enforcement during maintenance window (#399)');
$d->{config}{maintenance_until} = 0;

ok(TrapGuard::Daemon::is_cloudflare_origin_bypass('45.9.20.44', ['proxied.example'], 'proxied.example'), 'is_cloudflare_origin_bypass detects direct non-CF hit (#526)');
ok(!TrapGuard::Daemon::is_cloudflare_origin_bypass('173.245.48.1', ['proxied.example'], 'proxied.example'), 'is_cloudflare_origin_bypass allows genuine CF edge IP');
is(TrapGuard::Daemon::evaluate_tarpit_tier(2, 2, 5), 'tarpit', 'evaluate_tarpit_tier triggers tarpit before hard ban (#150)');
is(TrapGuard::Daemon::evaluate_tarpit_tier(5, 2, 5), 'ban', 'evaluate_tarpit_tier triggers ban at threshold (#150)');
my $sav = TrapGuard::Daemon::estimate_resource_savings(100);
is($sav->{estimated_requests_dropped}, 18000, 'estimate_resource_savings computes dropped requests (#392)');
my $ring_file = File::Spec->catfile($data_dir, 'crash_ring.json');
is(TrapGuard::Daemon::record_crash_ring($ring_file, 'test error 1', $t), 1, 'record_crash_ring writes crash_ring.json (#343)');

# Honeypot expansion (#166, #167, #171, #174, #175, #177, #178, #185, #187, #189, #190, #199)
my $hp_doc = File::Spec->catdir($tmp, 'site1');
make_path($hp_doc);
my $opt_p = TrapGuard::Honeypot::optional_decoy_paths($hp_doc);
ok((grep { $_ eq '/phpmyadmin/index.html' } @{$opt_p}) && (grep { $_ eq '/administrator/index.html' } @{$opt_p}), 'optional_decoy_paths suggests pma & joomla decoys (#166, #167)');
my $themed = TrapGuard::Honeypot::render_themed_decoy('tgdecoy_1', theme => 'corporate_sso', lang => 'ar');
like($themed, qr/dir="rtl"/, 'render_themed_decoy supports Arabic RTL theme (#171, #199)');
like(TrapGuard::Honeypot::robots_trap_snippet('/secret-trap/'), qr/Disallow: \/secret-trap\//, 'robots_trap_snippet generates opt-in robots.txt entry (#174)');
my $cred_f = File::Spec->catfile($data_dir, 'decoy_creds.json');
ok(TrapGuard::Honeypot::record_decoy_creds($cred_f, 'admin', 'hunter2'), 'record_decoy_creds stores hashed analytics (#175)');
unlike(TrapGuard::Config::read_text_file($cred_f), qr/hunter2/, 'record_decoy_creds never writes plaintext passwords (#175)');
like(TrapGuard::Honeypot::render_api_debug_decoy('m1'), qr/token_required/, 'render_api_debug_decoy returns JSON (#177)');
like(TrapGuard::Honeypot::render_graphql_debug_decoy('m1'), qr/Introspection disabled/, 'render_graphql_debug_decoy returns GraphQL JSON (#178)');
ok(TrapGuard::Honeypot::is_reserved_well_known('/.well-known/acme-challenge/xyz'), 'is_reserved_well_known protects ACME (#187)');
is(scalar(@{TrapGuard::Honeypot::dedupe_vhosts([{docroot=>'/a/'},{docroot=>'/a'}])}), 1, 'dedupe_vhosts deduplicates wildcard docroots (#189)');
ok(TrapGuard::Honeypot::has_sufficient_disk_space($tmp, 1), 'has_sufficient_disk_space passes on healthy volume (#190)');
my $plan = TrapGuard::Honeypot::plan_deployment(paths => { manifest_file => File::Spec->catfile($data_dir, 'm.json') }, config => $cfg, vhosts => [{ user => 'u', domain => 'd.test', docroot => $hp_doc }]);
ok($plan->{dry_run} && $plan->{deploy_count} == 1, 'plan_deployment returns dry-run preview (#185)');

# CLI maintenance command (#399) + validate master_rules reporting
my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
my $run_ctl = sub {
    open my $fh, '-|', $^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $ctl, @_ or die $!;
    local $/; my $o = <$fh>; close $fh;
    return ($? >> 8, $o // '');
};
my ($rc, $out) = $run_ctl->('maintenance', '10');
is($rc, 0, 'trapguard-ctl maintenance 10 exits 0 (#399)');
($rc, $out) = $run_ctl->('maintenance', 'off');
is($rc, 0, 'trapguard-ctl maintenance off exits 0 (#399)');

# v6.8 artifacts (#335, #348, #436, #437, #481)
my $root = File::Spec->catdir($RealBin, '..');
for my $f (qw(
    scripts/trapguard-cron-watchdog.sh
    scripts/backup-master.sh
    integrations/opencti/trapguard_connector.py
    integrations/abuseipdb/sync_abuseipdb.sh
    docs/PENTEST_PLAYBOOK.md
)) {
    ok(-f File::Spec->catfile($root, $f), "v6.8 artifact exists: $f");
}

done_testing();
