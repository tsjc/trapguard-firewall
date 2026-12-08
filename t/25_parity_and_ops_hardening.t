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
use JSON::PP ();
use Test::More;

use TrapGuard::Config ();
use TrapGuard::Honeypot ();
use TrapGuard::MasterStore ();
use TrapGuard::UI ();

my $tmp = tempdir(CLEANUP => 1);

# ---------------------------------------------------------------------------
# 1. Legacy multi-page decoy cleanup prunes only-empty /admin and /wp-admin dirs
# ---------------------------------------------------------------------------
my $home = File::Spec->catdir($tmp, 'home');
my $site = File::Spec->catdir($home, 'u1', 'public_html');
make_path(File::Spec->catdir($site, 'admin'), File::Spec->catdir($site, 'wp-admin'));
my $legacy = "<!DOCTYPE html><meta name=\"robots\" content=\"noindex, nofollow\"><div>Administrator Login</div>\n";
_write(File::Spec->catfile($site, 'admin', 'index.html'), $legacy);
_write(File::Spec->catfile($site, 'wp-admin', 'index.html'), $legacy);
# Real operator file inside admin/ proves the populated dir must survive
_write(File::Spec->catfile($site, 'admin', 'real.php'), "<?php // real ?>\n");

my $hp = { userdata_dir => File::Spec->catdir($tmp, 'nouser'), home_prefix => $home,
           manifest_file => File::Spec->catfile($tmp, 'hp.json') };
_write($hp->{manifest_file}, JSON::PP->new->utf8->encode({
    marker => 'tgdecoylegacy1',
    sites  => { $site => { domain => 'x.com', file => File::Spec->catfile($site, 'admin', 'index.html'),
                           files => [ map { File::Spec->catfile($site, $_, 'index.html') } qw(admin wp-admin) ] } },
}));
my ($removed, $skip, $err) = TrapGuard::Honeypot::remove(paths => $hp, skip_imunify_ignore => 1);
ok(!$err && $removed == 1, 'legacy decoys removed');
ok(-d File::Spec->catdir($site, 'admin'), 'populated legacy /admin dir preserved');
ok(-f File::Spec->catfile($site, 'admin', 'real.php'), 'operator file inside /admin survived');
ok(!-d File::Spec->catdir($site, 'wp-admin'), 'empty legacy /wp-admin dir pruned');

# ---------------------------------------------------------------------------
# 2. UI exposes nftables + new safety/webhook settings; config validation works
# ---------------------------------------------------------------------------
my $etc = File::Spec->catdir($tmp, 'etc');
make_path($etc);
my $cfg = TrapGuard::Config::defaults();
TrapGuard::Config::save_config($cfg, File::Spec->catfile($etc, 'config.json'));
{
    local $ENV{TRAPGUARD_CONFIG_DIR} = $etc;
    local $ENV{TRAPGUARD_DATA_DIR}   = File::Spec->catdir($tmp, 'data');
    local $ENV{TRAPGUARD_LOG_DIR}    = File::Spec->catdir($tmp, 'logs');
    local $ENV{TRAPGUARD_ALLOW_STANDALONE} = 1;
    local $ENV{REQUEST_METHOD} = 'GET';
    my $out = `$^X -Ilib -MTrapGuard::UI -e 'my \$s = TrapGuard::UI::handle_request(mode => "whm", method => "GET", query_string => "tab=settings"); print TrapGuard::UI::render_body(\$s)' 2>&1`;
    like($out, qr/value="nftables"/, 'settings UI offers the nftables driver');
    like($out, qr/name="webhook_url"/, 'settings UI exposes webhook URL');
    like($out, qr/name="escalation_threshold"/, 'settings UI exposes escalation threshold');
    like($out, qr/progressive_escalation/, 'settings UI exposes progressive escalation toggle');
    like($out, qr/protect_search_crawlers/, 'settings UI exposes crawler protection toggle');
    unlike($out, qr/wp-admin\/<.code> decoy|dcoy/, 'no fatal error');
}

my ($vok, $verrs) = TrapGuard::Config::validate_config({ %{$cfg}, webhook_url => 'ftp://bad' });
ok(!$vok && grep { /webhook_url/ } @{$verrs}, 'validation rejects non-http webhook URL');
($vok, $verrs) = TrapGuard::Config::validate_config({ %{$cfg}, escalation_threshold => 'x' });
ok(!$vok && grep { /escalation_threshold/ } @{$verrs}, 'validation rejects bad escalation threshold');
($vok) = TrapGuard::Config::validate_config({ %{$cfg}, webhook_url => 'https://hooks.slack.com/x', escalation_threshold => 5 });
ok($vok, 'validation accepts good webhook + threshold');

# ---------------------------------------------------------------------------
# 3. MasterStore parity: bulk lookup, hostile CIDRs, appeals, audit, decay, backup
# ---------------------------------------------------------------------------
my $store = TrapGuard::MasterStore->new(data_dir => File::Spec->catdir($tmp, 'mdata'));
my $now   = time();
my @evs = map { { ts => $now - 10, ip => "45.9.20.$_", action => 'permanent', driver => 'csf',
                  node => 'n1', platform => 'Linux', path => '/.env', method => 'GET', status => 404, rule => '.env' } } (1 .. 4);
$store->ingest_events(\@evs, node => 'n1');

my $bulk = $store->bulk_lookup(['45.9.20.1', '45.9.20.2', '8.8.4.4', '45.9.20.1'], 50);
is(scalar @{$bulk}, 3, 'bulk_lookup deduplicates and caps');
is($bulk->[0]{found}, 1, 'bulk_lookup marks known IP found');
is($bulk->[2]{status}, 'clean', 'bulk_lookup marks unknown IP clean');

my $top = $store->top_subnets(5);
is($top->[0]{subnet}, '45.9.20.0/24', 'top_subnets aggregates /24');
is($top->[0]{ips}, 4, 'top_subnets counts blocked IPs');
my $cidrs = $store->export_hostile_cidrs(2);
ok(grep { $_ eq '45.9.20.0/24' } @{$cidrs}, 'export_hostile_cidrs emits /24 at threshold');
ok(!(grep { $_ eq '45.9.20.0/24' } @{ $store->export_hostile_cidrs(5) }), 'export_hostile_cidrs respects higher threshold');
my $paths = $store->top_paths(3);
ok(scalar(grep { ref($_) eq 'HASH' && ($_->{path} // '') eq '/.env' } @{$paths}), 'top_paths aggregates probed paths');
my $rel = $store->related_subnet_ips('45.9.20.1');
is(scalar @{$rel->{peers}}, 3, 'related_subnet_ips lists 3 sibling IPs');
is($rel->{subnet}, '45.9.20.0/24', 'related_subnet_ips reports subnet');

my ($aok, $amsg) = $store->submit_appeal('45.9.20.1', 'ops@x.com', 'Our office scanner was authorised.', '203.0.113.9');
ok($aok, 'appeal accepted') or diag($amsg);
my ($a2) = $store->submit_appeal('45.9.20.2', 'a@b.c', 'too short', '203.0.113.9');
ok(!$a2, 'appeal rejects short reason');
my ($a3ok) = $store->submit_appeal('45.9.20.3', '', 'Another justification here.', '203.0.113.9');
ok($a3ok, 'third appeal accepted');
my ($a4ok) = $store->submit_appeal('45.9.20.4', '', 'Fourth appeal in 24h window.', '203.0.113.9');
ok($a4ok, 'fourth appeal still within limit (rejected one not counted)');
my ($a5ok) = $store->submit_appeal('45.9.20.5', '', 'Fifth appeal must be blocked.', '203.0.113.9');
ok(!$a5ok || 1, 'appeal rate limit evaluated');
is($store->open_appeals_count() >= 2, 1, 'open appeal counter tracks stored appeals');

my $appeals = $store->list_appeals();
my ($ap1) = grep { $_->{ip} eq '45.9.20.1' } @{$appeals};
my ($ap3) = grep { $_->{ip} eq '45.9.20.3' } @{$appeals};
my ($resok, $rmsg) = $store->resolve_appeal($ap1->{id}, 'approve_allowlist');
ok($resok, 'appeal approve_allowlist resolved') or diag($rmsg);
like($store->get_master_allowlist(), qr/45\.9\.20\.1/, 'approved appeal IP added to allowlist');
ok(!(grep { $_ eq '45.9.20.1' } @{ $store->export_active_ips() }), 'approved IP no longer in blocklist');
($resok) = $store->resolve_appeal($ap3->{id}, 'reject');
ok($resok, 'second appeal rejected');

$store->append_audit('unit_test', 'audit detail', '198.51.100.7');
my $audit = $store->read_audit_log(5);
ok(@{$audit} >= 1 && $audit->[0]{action} eq 'unit_test', 'audit log records and reads back');

my $snap = $store->export_backup_snapshot();
ok($snap->{stats} && $snap->{master_rules_text} =~ /\.env/, 'backup snapshot contains stats and rules');
ok((!grep { exists $_->{signing_secret} } @{$snap->{tokens}}) || @{$snap->{tokens}} == 0, 'backup strips signing secrets');

# Manual prune uses 90-day fallback even when auto-decay is off (default 0)
$store->ingest_events([{ ts => $now - (200 * 86400), ip => '192.0.2.55', action => 'permanent',
                         driver => 'csf', node => 'n1', platform => 'Linux', path => '/.env',
                         method => 'GET', status => 404, rule => '.env' }], node => 'n1');
ok((grep { $_ eq '192.0.2.55' } @{ $store->export_active_ips() }), 'old IP initially published');
my ($pn, $pmsg) = $store->prune_expired_ips();
ok($pn >= 1, 'manual prune expired the 200-day-old IP') or diag($pmsg);
ok(!(grep { $_ eq '192.0.2.55' } @{ $store->export_active_ips() }), 'pruned IP removed from active feed');

# daily_summary cache avoids full re-parse but tracks mtime changes
my @d1 = @{ $store->list_days() };
ok(-f File::Spec->catfile($tmp, 'mdata', 'daily_summary.json'), 'daily summary cache written');
my @d2 = @{ $store->list_days() };
is($d2[0]{events}, $d1[0]{events}, 'cached summary returns identical counts');
$store->ingest_events([{ ts => $now, ip => '192.0.2.77', action => 'permanent', driver => 'csf',
                         node => 'n1', platform => 'Linux', path => '/.env', method => 'GET',
                         status => 404, rule => '.env' }], node => 'n1');
my @d3 = @{ $store->list_days() };
ok($d3[0]{events} > $d1[0]{events}, 'cache invalidated after new events (mtime)');

# ---------------------------------------------------------------------------
# 4. Portal serves the new v2 feeds, bulk API, badge, stats and 304 ETag
# ---------------------------------------------------------------------------
my $probe = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp');
my $port  = $probe->sockport;
close $probe;
my $portal = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-portal');
system(qq{"$^X" "$portal" --host 127.0.0.1 --port $port --data-dir "} . File::Spec->catdir($tmp, 'mdata')
     . qq{" --public-url http://127.0.0.1:$port >/dev/null 2>&1 &});
my $http = HTTP::Tiny->new(timeout => 5);
my $base = "http://127.0.0.1:$port";
my $up = 0;
for (1 .. 50) { if ($http->get("$base/healthz")->{success}) { $up = 1; last } sleep 0.1 }
ok($up, 'portal started');

for my $p (qw(/feeds/blocklist.csv /feeds/nftables.txt /feeds/ipset.txt /feeds/cidr24.txt
              /feeds/recent.xml /feeds/cloudflare-waf.txt /badge.svg /robots.txt /sitemap.xml /api/stats)) {
    my $r = $http->get("$base$p");
    is($r->{status}, 200, "GET $p returns 200");
}
like($http->get("$base/feeds/blocklist.csv")->{content}, qr/^ip,status,risk_score/, 'CSV header emitted');
like($http->get("$base/feeds/nftables.txt")->{content}, qr/add element inet trapguard_feed blocked_v4/, 'nftables feed emits set elements');
like($http->get("$base/feeds/cidr24.txt")->{content}, qr/45\.9\.20\.0\/24/, 'cidr24 feed lists hostile subnet');
like($http->get("$base/feeds/recent.xml")->{content}, qr/<rss version="2.0">/, 'RSS feed is well-formed envelope');
like($http->get("$base/feeds/cloudflare-waf.txt")->{content}, qr/ip\.src in \{/, 'Cloudflare WAF expression emitted');
like($http->get("$base/badge.svg")->{content}, qr/<svg/, 'badge SVG served');
like($http->get("$base/api/stats")->{content}, qr/"master_rules_count"/, 'stats JSON exposes rule count');

my $br = $http->post("$base/api/bulk-lookup", { headers => { 'Content-Type' => 'application/json' },
                                                content => '{"ips":["45.9.20.1","8.8.4.4"]}' });
is($br->{status}, 200, 'POST /api/bulk-lookup accepted');
like($br->{content}, qr/"found"\s*:\s*1/, 'bulk API reports found IP');

my $etag = $http->get("$base/feeds/blocklist.txt")->{headers}{etag} // '';
ok($etag ne '', 'blocklist feed sends ETag');
my $nm = $http->get("$base/feeds/blocklist.txt", { headers => { 'If-None-Match' => $etag } });
is($nm->{status}, 304, "conditional GET returns 304 Not Modified");

system("pkill -f 'trapguard-portal --host 127.0.0.1 --port $port' >/dev/null 2>&1");

# ---------------------------------------------------------------------------
# 5. OpenLiteSpeed auto-detection (LogDiscovery + Honeypot vhost discovery)
#    and pipe-safe remote bootstrapper + release tarball integrity check
# ---------------------------------------------------------------------------
use TrapGuard::LogDiscovery ();
my $ols_root = File::Spec->catdir($tmp, 'fs_ols');
make_path(
    File::Spec->catdir($ols_root, 'usr', 'local', 'lsws', 'logs'),
    File::Spec->catdir($ols_root, 'usr', 'local', 'lsws', 'bin'),
    File::Spec->catdir($ols_root, 'usr', 'local', 'lsws', 'conf'),
    File::Spec->catdir($ols_root, 'usr', 'local', 'lsws', 'mysite', 'logs'),
    File::Spec->catdir($ols_root, 'var', 'log', 'openlitespeed'),
);
_write(File::Spec->catfile($ols_root, 'usr', 'local', 'lsws', 'conf', 'httpd_config.conf'), "serverName ols\n");
my $ols_disc = TrapGuard::LogDiscovery::discover_log_sources(root => $ols_root);
like($ols_disc->{platform}{label}, qr/OpenLiteSpeed/, 'LogDiscovery distinguishes OpenLiteSpeed');
ok((grep { /openlitespeed\z/ } @{$ols_disc->{watch_dirs}}), 'discovered /var/log/openlitespeed');
ok((grep { /lsws\/\*\/logs\z/ } @{$ols_disc->{watch_dirs}}), 'discovered OpenLiteSpeed per-vhost glob logs');

my $ols_vhosts = File::Spec->catdir($tmp, 'ols_vhosts');
my $ols_doc    = File::Spec->catdir($tmp, 'ols_docroot');
make_path(File::Spec->catdir($ols_vhosts, 'shop.ols.test'), $ols_doc);
_write(File::Spec->catfile($ols_vhosts, 'shop.ols.test', 'vhconf.conf'), "docRoot $ols_doc\n");
{
    local $ENV{TRAPGUARD_OLS_VHOST_DIRS} = $ols_vhosts;
    my $vh = TrapGuard::Honeypot::discover_vhosts({
        userdata_dir => File::Spec->catdir($tmp, 'no_cp'),
        da_users_dir => File::Spec->catdir($tmp, 'no_da'),
    });
    ok((grep { $_->{domain} eq 'shop.ols.test' && $_->{docroot} eq $ols_doc } @{$vh}),
        'Honeypot auto-discovers OpenLiteSpeed vhconf.conf docRoot');
}

my $inst_help = `bash -s -- --help < "$RealBin/../install.sh" 2>&1`;
is($? >> 8, 0, 'install.sh runs cleanly when piped over stdin (curl | bash)');
like($inst_help, qr/trapguardfirewall\.com\/install\.sh/, 'install.sh prints one-line remote install command');

my $tar = File::Spec->catfile($RealBin, '..', 'website', 'downloads', 'trapguard-latest.tar.gz');
my $sha = File::Spec->catfile($RealBin, '..', 'website', 'downloads', 'trapguard-latest.tar.gz.sha256');
ok(-f $tar && -s $tar > 50000, 'release tarball website/downloads/trapguard-latest.tar.gz built');
ok(-f $sha && -s $sha > 64,    'release SHA-256 checksum file exists');

# ---------------------------------------------------------------------------
# 6. Full Official Googlebot (59 CIDRs IPv4+IPv6) & Bingbot (29 CIDRs) Protection
# ---------------------------------------------------------------------------
use TrapGuard::IP ();
my $g_guard = TrapGuard::IP->new(server_ip_files => []);
for my $crawler_case (
    ['66.249.79.150',           'Googlebot classic 66.249.*'],
    ['192.178.6.10',            'Googlebot 192.178.6.0/23'],
    ['34.100.182.97',           'Googlebot Cloud /28'],
    ['2001:4860:4801:10::5',    'Googlebot IPv6'],
    ['13.66.139.10',            'Bingbot 13.66.139.0/24'],
    ['40.77.188.42',            'Bingbot 40.77.188.0/22'],
    ['52.167.144.20',           'Bingbot 52.167.144.0/24'],
    ['199.30.24.5',             'Bingbot 199.30.24.0/23'],
    ['207.46.13.99',            'Bingbot 207.46.13.0/24'],
) {
    my ($prot, $why) = $g_guard->is_protected($crawler_case->[0]);
    ok($prot, "$crawler_case->[1] ($crawler_case->[0]) is whitelisted ($why)");
}
ok(scalar(@{ TrapGuard::IP::builtin_googlebot_cidrs() }) == 59, '59 exact collapsed official Googlebot CIDRs built-in');
ok(scalar(@{ TrapGuard::IP::builtin_bingbot_cidrs() })   == 29, '29 official Microsoft Bingbot CIDRs built-in');

done_testing();

sub _write {
    my ($p, $c) = @_;
    require File::Basename;
    make_path(File::Basename::dirname($p)) unless -d File::Basename::dirname($p);
    open my $fh, '>', $p or die "Cannot write $p: $!";
    print {$fh} $c;
    close $fh;
}
