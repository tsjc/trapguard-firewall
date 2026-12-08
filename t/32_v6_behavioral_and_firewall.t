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
use TrapGuard::Daemon ();
use TrapGuard::Firewall ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
my $hooks_d  = File::Spec->catdir($cfg_dir, 'hooks.d');
my $bin_dir  = File::Spec->catdir($tmp, 'bin');
make_path($cfg_dir, $data_dir, $log_dir, $hooks_d, $bin_dir);

my $paths = {
    config_dir        => $cfg_dir,
    data_dir          => $data_dir,
    log_dir           => $log_dir,
    pid_file          => File::Spec->catfile($tmp, 'tg.pid'),
    config_file       => File::Spec->catfile($cfg_dir, 'config.json'),
    rules_file        => File::Spec->catfile($cfg_dir, 'rules.conf'),
    rules_dir         => File::Spec->catdir($cfg_dir, 'rules.d'),
    allowlist_file    => File::Spec->catfile($cfg_dir, 'allowlist.conf'),
    allowlist_dir     => File::Spec->catdir($cfg_dir, 'allowlist.d'),
    exclusions_file   => File::Spec->catfile($cfg_dir, 'exclusions.conf'),
    exclusions_dir    => File::Spec->catdir($cfg_dir, 'exclusions.d'),
    hooks_dir         => $hooks_d,
    history_file      => File::Spec->catfile($data_dir, 'blocks.jsonl'),
    status_file       => File::Spec->catfile($data_dir, 'status.json'),
    offsets_file      => File::Spec->catfile($data_dir, 'offsets.json'),
    cloudflare_file   => File::Spec->catfile($data_dir, 'cloudflare_ips.conf'),
    master_queue_file => File::Spec->catfile($data_dir, 'master_queue.jsonl'),
    master_rules_file => File::Spec->catfile($data_dir, 'master_rules.conf'),
    master_meta_file  => File::Spec->catfile($data_dir, 'master_sync.json'),
    log_file          => File::Spec->catfile($log_dir, 'trapguard.log'),
};

# Mock firewall binaries (ipset, iptables, pfctl, nft) logging invocations
my $fw_log = File::Spec->catfile($tmp, 'fw_calls.log');
for my $tool (qw(ipset iptables ip6tables pfctl nft)) {
    my $p = File::Spec->catfile($bin_dir, $tool);
    TrapGuard::Config::write_file_atomic($p, "#!/bin/sh\necho \"$tool \$*\" >> \"$fw_log\"\nexit 0\n", 0755);
}

# 1. Test ipset & pf drivers + ban_action=reject + ttl_override + unban_cidr + dump/restore
{
    local $ENV{PATH} = "$bin_dir:$ENV{PATH}";
    my $cfg_ips = TrapGuard::Config::defaults();
    $cfg_ips->{driver} = 'ipset';
    $cfg_ips->{ban_mode} = 'temporary';
    $cfg_ips->{ban_action} = 'reject';
    my $fw_ips = TrapGuard::Firewall->new(config => $cfg_ips, data_dir => $data_dir, history_file => $paths->{history_file});
    is($fw_ips->driver(), 'ipset', 'ipset driver selected cleanly');
    my $b1 = $fw_ips->ban_ip(ip => '185.220.101.10', domain => 'ex.com', path => '/.env', rule => '.env', ttl_override => 1800);
    ok($b1->{ok} && $b1->{status} eq 'blocked', 'ipset driver banned IPv4 cleanly');
    is($b1->{record}{ttl}, 1800, 'per-rule ttl_override applied to ipset ban');
    my $calls = TrapGuard::Config::read_text_file($fw_log);
    like($calls, qr/ipset create trapguard_v4 hash:ip/, 'ipset schema auto-created');
    like($calls, qr/ipset add trapguard_v4 185\.220\.101\.10 -exist timeout 1800/, 'ipset add invoked with custom TTL');
    like($calls, qr/iptables .* -j REJECT/, 'ban_action=reject honored in iptables/ipset rule');

    # Unban CIDR
    $fw_ips->ban_ip(ip => '185.220.101.11', domain => 'ex.com', path => '/.env', rule => '.env');
    my $uc = $fw_ips->unban_cidr('185.220.101.0/24');
    ok($uc->{ok} && $uc->{unbanned} == 2, 'unban_cidr unbanned both active IPs in /24');

    # BSD pf driver
    my $cfg_pf = TrapGuard::Config::defaults();
    $cfg_pf->{driver} = 'pf';
    my $fw_pf = TrapGuard::Firewall->new(config => $cfg_pf, data_dir => $data_dir, history_file => $paths->{history_file});
    my $bpf = $fw_pf->ban_ip(ip => '185.220.101.55', domain => 'bsd.org', path => '/.env', rule => '.env');
    ok($bpf->{ok} && $bpf->{status} eq 'blocked', 'BSD pf driver banned IP cleanly');
    $calls = TrapGuard::Config::read_text_file($fw_log);
    like($calls, qr/pfctl -t trapguard -T add 185\.220\.101\.55/, 'pfctl -t trapguard -T add invoked');

    # Dump & restore state + reconcile audit
    my $dump = $fw_pf->dump_state();
    cmp_ok($dump->{count}, '>=', 1, 'dump_state exported active bans');
    my $rec = $fw_ips->reconcile_audit();
    ok(defined $rec->{expected} && $rec->{driver} eq 'ipset', 'reconcile_audit returned structured report');

    # nftables batch loader
    my $cfg_nft = TrapGuard::Config::defaults();
    $cfg_nft->{driver} = 'nftables';
    my $fw_nft = TrapGuard::Firewall->new(config => $cfg_nft, data_dir => $data_dir, history_file => $paths->{history_file});
    my $br = $fw_nft->ban_ips_batch(['45.9.20.1', '45.9.20.2', '104.16.1.1']);
    ok($br->{ok} && $br->{added} == 2 && $br->{skipped} == 1, 'nftables atomic batch loader added 2 attacker IPs and skipped Cloudflare IP');

    # iptables with ban_action=reject uses -j REJECT on check, insert, and delete
    my $cfg_rej = TrapGuard::Config::defaults();
    $cfg_rej->{driver} = 'iptables';
    $cfg_rej->{ban_action} = 'reject';
    my $fw_rej = TrapGuard::Firewall->new(config => $cfg_rej, data_dir => $data_dir, history_file => $paths->{history_file});
    $fw_rej->unban_ip('45.9.20.77');
    $calls = TrapGuard::Config::read_text_file($fw_log);
    like($calls, qr/iptables -D INPUT -s 45\.9\.20\.77 -j REJECT/, 'iptables unban matches -j REJECT when ban_action=reject');
}

# 2. Test v6 Daemon behavioral detectors, JSONL/CEF logging, threat score, MITRE & hooks.d
my $hook_out = File::Spec->catfile($tmp, 'hook_fired.txt');
TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($hooks_d, 'on-ban'),
    "#!/bin/sh\necho \"\$TG_IP|\$TG_RULE|\$TG_MITRE|\$TG_SCORE\" >> \"$hook_out\"\n",
    0755,
);

my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'pf';
$cfg->{dry_run} = JSON::PP::false;
$cfg->{watch_dirs} = [];
$cfg->{watch_files} = [];
$cfg->{log_format} = 'json';
$cfg->{burst_scan_threshold} = 100;     # keep high so we test specific new detectors cleanly
$cfg->{error_ratio_min_paths} = 8;
$cfg->{entropy_fuzz_threshold} = 5;
$cfg->{graphql_abuse_threshold} = 3;
$cfg->{slowloris_408_threshold} = 4;
$cfg->{nginx_499_threshold} = 4;
$cfg->{wp_comment_threshold} = 4;
$cfg->{wp_plugin_enum_threshold} = 4;
$cfg->{idor_enum_threshold} = 6;
$cfg->{subnet_burst_threshold} = 4;
$cfg->{shadow_categories} = ['shadow_cat'];

TrapGuard::Config::save_config($cfg, $paths->{config_file});
TrapGuard::Config::write_file_atomic($paths->{rules_file}, "# \@section shadow_cat | Shadow | on | Test\n/shadow-only.txt\n# \@end-section\n/.env\n", 0640);
TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, "", 0640);
TrapGuard::Config::write_file_atomic($paths->{exclusions_file}, "", 0640);

local $ENV{PATH} = "$bin_dir:$ENV{PATH}";
my $d = TrapGuard::Daemon->new(paths => $paths, server_ip_files => []);
my $t = 1765000000;

# Shadow category logs without banning
my $r_sh = $d->process_line('45.9.20.10 - - [06/Dec/2026:12:00:00 +0000] "GET /shadow-only.txt HTTP/1.1" 404 100 "-" "Mozilla/5.0"', 'ex.com', $t);
is($r_sh->{status}, 'shadow', 'shadow category logs match without banning');

# Static rule triggers ban + on-ban hook + MITRE + score + JSONL log
my $r_env = $d->process_line('45.9.20.11 - - [06/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', 'ex.com', $t);
is($r_env->{status}, 'blocked', 'static rule bans cleanly');
is($r_env->{mitre}, 'T1552.001', 'MITRE ATT&CK technique mapped for .env secret harvest');
cmp_ok($r_env->{threat_score}, '>=', 85, 'deterministic threat score computed');
waitpid($_, 0) for keys %{$d->{_webhook_pids} || {}};
$d->{_webhook_pids} = {};
ok(-f $hook_out && TrapGuard::Config::read_text_file($hook_out) =~ m{45\.9\.20\.11\|/?\.env\|T1552\.001}, 'hooks.d/on-ban executed with sanitized TG_* env vars');

# GraphQL introspection abuse detector
my $r_gql;
for my $i (1 .. 3) {
    $r_gql = $d->process_line("45.9.20.20 - - [06/Dec/2026:12:00:0$i +0000] \"GET /graphql?query={__schema{types{name}}} HTTP/1.1\" 200 500 \"-\" \"Mozilla/5.0\"", 'ex.com', $t + $i);
}
ok($r_gql && $r_gql->{status} eq 'blocked' && $r_gql->{record}{rule} =~ /\Agraphql-abuse:/, 'GraphQL introspection abuse detector triggered ban');

# Slowloris HTTP 408 detector
my $r_408;
for my $i (1 .. 4) {
    $r_408 = $d->process_line("45.9.20.21 - - [06/Dec/2026:12:00:0$i +0000] \"GET / HTTP/1.1\" 408 0 \"-\" \"-\"", 'ex.com', $t + $i);
}
ok($r_408 && $r_408->{status} eq 'blocked' && $r_408->{record}{rule} =~ /\Aslowloris-408:/, 'Slowloris HTTP 408 flood detector triggered ban');

# NGINX HTTP 499 detector
my $r_499;
for my $i (1 .. 4) {
    $r_499 = $d->process_line("45.9.20.22 - - [06/Dec/2026:12:00:0$i +0000] \"GET /p$i HTTP/1.1\" 499 0 \"-\" \"-\"", 'ex.com', $t + $i);
}
ok($r_499 && $r_499->{status} eq 'blocked' && $r_499->{record}{rule} =~ /\Anginx-499-burst:/, 'NGINX HTTP 499 scanner burst detector triggered ban');

# WordPress comment-spam flood detector
my $r_wpc;
for my $i (1 .. 4) {
    $r_wpc = $d->process_line("45.9.20.23 - - [06/Dec/2026:12:00:0$i +0000] \"POST /wp-comments-post.php HTTP/1.1\" 200 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t + $i);
}
ok($r_wpc && $r_wpc->{status} eq 'blocked' && $r_wpc->{record}{rule} =~ /\Awp-comment-flood:/, 'WP comment-spam POST flood detector triggered ban');

# WordPress plugin-slug enumeration detector
my $r_wpp;
for my $slug (qw(akismet woocommerce elementor contact-form-7)) {
    $r_wpp = $d->process_line("45.9.20.24 - - [06/Dec/2026:12:00:01 +0000] \"GET /wp-content/plugins/$slug/readme.txt HTTP/1.1\" 200 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t + 1);
}
ok($r_wpp && $r_wpp->{status} eq 'blocked' && $r_wpp->{record}{rule} =~ /\Awp-plugin-enum:/, 'WP plugin-slug enumeration detector triggered ban');

# Sequential numeric ID / IDOR enumeration detector
my $r_idor;
for my $id (1001 .. 1006) {
    $r_idor = $d->process_line("45.9.20.25 - - [06/Dec/2026:12:00:01 +0000] \"GET /api/users/$id HTTP/1.1\" 200 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t + 1);
}
ok($r_idor && $r_idor->{status} eq 'blocked' && $r_idor->{record}{rule} =~ /\Aidor-enum:/, 'sequential numeric IDOR scraping detector triggered ban');

# URL path Shannon entropy fuzzing detector
my $r_ent;
my @rand_paths = ('/a9f3k2m8p1q7x4z0.php', '/b7c4d8e2f6g1h9j3.php', '/k5m2n8p4q1r7s3t9.php', '/u6v2w8x4y1z7a3b9.php', '/c8d2e6f1g9h4j7k3.php');
for my $p (@rand_paths) {
    $r_ent = $d->process_line("45.9.20.26 - - [06/Dec/2026:12:00:01 +0000] \"GET $p HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t + 1);
}
ok($r_ent && $r_ent->{status} eq 'blocked' && $r_ent->{record}{rule} =~ /\Aentropy-fuzz:/, 'URL path Shannon entropy fuzzing detector triggered ban');

# 4xx-to-2xx Error Ratio anomaly detector
my $r_er;
for my $i (1 .. 8) {
    $r_er = $d->process_line("45.9.20.27 - - [06/Dec/2026:12:00:01 +0000] \"GET /missing-$i HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t + 1);
}
ok($r_er && $r_er->{status} eq 'blocked' && $r_er->{record}{rule} =~ /\Aerror-ratio:/, '4xx error-ratio anomaly detector triggered ban');

# IPv6 /64 coordinated prefix burst detector
my $r_v6;
for my $i (1 .. 4) {
    $r_v6 = $d->process_line("2001:db8:cafe:1::$i - - [06/Dec/2026:12:00:01 +0000] \"GET /miss HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t + 1);
}
ok($r_v6 && $r_v6->{status} eq 'blocked' && $r_v6->{record}{rule} =~ /\Aburst-scan:ipv6-64-/, 'IPv6 /64 prefix coordinated burst detector triggered ban');

# Static asset 404s (missing hashed JS/images) must NOT trigger entropy-fuzz or error-ratio FP
my $r_asset_fp;
for my $i (1 .. 10) {
    $r_asset_fp = $d->process_line("45.9.20.30 - - [06/Dec/2026:12:00:01 +0000] \"GET /assets/chunk${i}a9f3k2m8p1q7x4z0.js HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t + 1);
}
ok(!defined $r_asset_fp, 'missing static hashed .js assets do not trigger entropy-fuzz or error-ratio false positive');

# Normal blog pagination (/page/10..18) must NOT trigger IDOR enumeration FP
my $r_page_fp;
for my $p (10 .. 18) {
    $r_page_fp = $d->process_line("45.9.20.31 - - [06/Dec/2026:12:00:01 +0000] \"GET /page/$p HTTP/1.1\" 200 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t + 1);
}
ok(!defined $r_page_fp, 'normal /page/N pagination does not trigger idor-enum false positive');

# Structured JSONL log & CEF formatter verification
my $log_txt = TrapGuard::Config::read_text_file($paths->{log_file});
my @log_lines = split /\n/, $log_txt;
my $parsed_log = eval { JSON::PP->new->utf8->decode($log_lines[-1]) };
ok(ref($parsed_log) eq 'HASH' && defined $parsed_log->{'@timestamp'} && $parsed_log->{service} eq 'trapguardd', 'log_format=json emits valid ECS-style JSONL lines');
my $cef = TrapGuard::Daemon::format_cef(ip => '45.9.20.11', rule => '.env', path => '/.env', method => 'GET', action => 'blocked', mitre => 'T1552.001', score => 90);
like($cef, qr/\ACEF:0\|TrapGuard\|Firewall\|\d+\.\d+\.\d+\|\.env\|.*src=45\.9\.20\.11.*cs2=T1552\.001/, 'CEF syslog formatter emits valid ArcSight/QRadar/Sentinel CEF string');

done_testing();
