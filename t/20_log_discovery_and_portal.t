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

use TrapGuard::LogDiscovery ();
use TrapGuard::LogWatcher ();
use TrapGuard::MasterStore ();

my $tmp = tempdir(CLEANUP => 1);

# ---------------------------------------------------------------------------
# 1. Exhaustive LogDiscovery across cPanel, Plesk, DirectAdmin, CyberPanel, Standalone
# ---------------------------------------------------------------------------
# 1a. cPanel/WHM
my $cp_root = File::Spec->catdir($tmp, 'fs_cpanel');
make_path(
    File::Spec->catdir($cp_root, 'var', 'cpanel'),
    File::Spec->catdir($cp_root, 'usr', 'local', 'cpanel'),
    File::Spec->catdir($cp_root, 'etc', 'apache2', 'logs', 'domlogs'),
    File::Spec->catdir($cp_root, 'var', 'log', 'nginx', 'domains'),
);
_write(File::Spec->catfile($cp_root, 'usr', 'local', 'cpanel', 'version'), "120.0.12\n");
_write(File::Spec->catfile($cp_root, 'etc', 'apache2', 'logs', 'access_log'), "");

my $d_cp = TrapGuard::LogDiscovery::discover_log_sources(root => $cp_root);
is($d_cp->{platform}{panel}, 'cPanel/WHM', 'detected cPanel/WHM');
ok((grep { /domlogs\z/ } @{$d_cp->{watch_dirs}}), 'discovered cPanel domlogs');
ok((grep { /nginx\/domains\z/ } @{$d_cp->{watch_dirs}}), 'discovered cPanel ea-nginx domains');
ok((grep { /access_log\z/ } @{$d_cp->{watch_files}}), 'discovered cPanel main access_log');

# 1b. Plesk (glob /var/www/vhosts/system/*/logs)
my $pl_root = File::Spec->catdir($tmp, 'fs_plesk');
make_path(
    File::Spec->catdir($pl_root, 'usr', 'local', 'psa'),
    File::Spec->catdir($pl_root, 'var', 'www', 'vhosts', 'system', 'alpha.com', 'logs'),
    File::Spec->catdir($pl_root, 'var', 'www', 'vhosts', 'system', 'beta.org',  'logs'),
);
_write(File::Spec->catfile($pl_root, 'usr', 'local', 'psa', 'version'), "18.0.64\n");

my $d_pl = TrapGuard::LogDiscovery::discover_log_sources(root => $pl_root);
is($d_pl->{platform}{panel}, 'Plesk', 'detected Plesk');
ok((grep { /vhosts\/system\/\*\/logs\z/ } @{$d_pl->{watch_dirs}}), 'discovered Plesk per-domain glob dir');

# 1c. DirectAdmin + CyberPanel + Virtualmin + aaPanel
my $da_root = File::Spec->catdir($tmp, 'fs_da');
make_path(
    File::Spec->catdir($da_root, 'usr', 'local', 'directadmin'),
    File::Spec->catdir($da_root, 'var', 'log', 'httpd', 'domains'),
    File::Spec->catdir($da_root, 'var', 'log', 'litespeed', 'domains'),
);
my $d_da = TrapGuard::LogDiscovery::discover_log_sources(root => $da_root);
is($d_da->{platform}{panel}, 'DirectAdmin', 'detected DirectAdmin');
ok((grep { /httpd\/domains\z/ } @{$d_da->{watch_dirs}}), 'discovered DirectAdmin httpd domains');
ok((grep { /litespeed\/domains\z/ } @{$d_da->{watch_dirs}}), 'discovered DirectAdmin LiteSpeed domains');

# ---------------------------------------------------------------------------
# 2. LogWatcher glob expansion + improved non-HTTP error log skipping
# ---------------------------------------------------------------------------
ok( TrapGuard::LogWatcher::should_skip_filename('example.com.error.log'), 'skips DirectAdmin/NGINX .error.log');
ok( TrapGuard::LogWatcher::should_skip_filename('stderr.log'),            'skips OpenLiteSpeed stderr.log');
ok( TrapGuard::LogWatcher::should_skip_filename('lsrestart.log'),         'skips LiteSpeed lsrestart.log');
ok( TrapGuard::LogWatcher::should_skip_filename('example.com.bytes'),     'skips DirectAdmin .bytes');
ok( TrapGuard::LogWatcher::should_skip_filename('php-fpm.log'),           'skips php-fpm.log');
ok(!TrapGuard::LogWatcher::should_skip_filename('access_ssl_log'),        'keeps Plesk access_ssl_log');
ok(!TrapGuard::LogWatcher::should_skip_filename('proxy_access_log'),      'keeps Plesk proxy_access_log');
ok(!TrapGuard::LogWatcher::should_skip_filename('example.com_access_log'),'keeps Virtualmin access log');

my $pl_log1 = File::Spec->catfile($pl_root, 'var', 'www', 'vhosts', 'system', 'alpha.com', 'logs', 'proxy_access_ssl_log');
my $pl_err1 = File::Spec->catfile($pl_root, 'var', 'www', 'vhosts', 'system', 'alpha.com', 'logs', 'error_log');
_write($pl_log1, "old\n");
_write($pl_err1, "error\n");

my $w = TrapGuard::LogWatcher->new(watch_dirs => [ File::Spec->catdir($pl_root, 'var', 'www', 'vhosts', 'system', '*', 'logs') ]);
$w->discover(seek_eof => 1);
is($w->watched_count(), 1, 'glob watch_dir picked up Plesk proxy_access_ssl_log and skipped error_log');

# New Plesk site created dynamically later
my $new_site_dir = File::Spec->catdir($pl_root, 'var', 'www', 'vhosts', 'system', 'gamma.net', 'logs');
make_path($new_site_dir);
_write(File::Spec->catfile($new_site_dir, 'access_ssl_log'), "new line\n");
$w->discover(seek_eof => 0);
is($w->watched_count(), 2, 'glob watch_dir automatically discovered brand-new Plesk site');
$w->close_all();

# ---------------------------------------------------------------------------
# 3. Public Threat-Intel & Blocklist Website (bin/trapguard-portal)
# ---------------------------------------------------------------------------
my $mdata = File::Spec->catdir($tmp, 'master_data');
my $store = TrapGuard::MasterStore->new(data_dir => $mdata);

$store->ingest_events([
    {
        ts => 1764598800, ip => '185.220.101.44', node => 'cpanel-us-1',
        platform => 'cPanel/WHM (Apache EA4 / LiteSpeed)', driver => 'csf',
        action => 'permanent', domain => 'private-client-site.com',
        path => '/.env.production', method => 'GET', status => 404,
        rule => '.env.*', user_agent => 'artex-enrich/1.0',
    },
    {
        ts => 1764602400, ip => '185.220.101.44', node => 'nginx-eu-2',
        platform => 'Standalone Linux (NGINX)', driver => 'imunify360',
        action => 'permanent', domain => 'secret-shop.org',
        path => '/admin/tgdecoysecret99?username=admin', method => 'GET', status => 404,
        rule => 'honeypot-decoy-login', user_agent => 'Mozilla/5.0',
    },
    {
        ts => 1764606000, ip => '193.32.162.81', node => 'ols-ap-1',
        platform => 'CyberPanel (LiteSpeed / OLS)', driver => 'iptables',
        action => 'permanent', domain => 'hidden-tenant.net',
        path => '/backup.zip?<script>alert(1)</script>', method => 'GET', status => 404,
        rule => 'backup.zip', user_agent => 'ffuf/2.1.0',
    },
]);

my $probe = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp');
my $port  = $probe->sockport;
close $probe;

my $portal_bin = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-portal');
system(qq{"$^X" "$portal_bin" --host 127.0.0.1 --port $port --data-dir "$mdata" --public-url http://127.0.0.1:$port >/dev/null 2>&1 &});

my $http = HTTP::Tiny->new(timeout => 4);
my $base = "http://127.0.0.1:$port";
my $up = 0;
for (1 .. 50) {
    my $r = $http->get("$base/healthz");
    if ($r->{success}) { $up = 1; last; }
    sleep(0.1);
}
ok($up, 'trapguard-portal started cleanly');

# Home page
my $r_home = $http->get("$base/");
is($r_home->{status}, 200, 'portal home returns 200');
like($r_home->{content},   qr/Live Exploit Blocklist/,       'renders portal hero');
like($r_home->{content},   qr/185\.220\.101\.44/,            'lists blocked IP 185.220.101.44');
like($r_home->{content},   qr/cPanel\/WHM/,                  'shows cross-platform chips');
like($r_home->{content},   qr/\[decoy-login-trap\]/,         'redacts secret honeypot marker on public page');
unlike($r_home->{content}, qr/tgdecoysecret99/,              'NEVER leaks live secret honeypot marker publicly');
unlike($r_home->{content}, qr/private-client-site\.com/,     'hides private customer domain names by default');
unlike($r_home->{content}, qr/<script>alert\(1\)<\/script>/, 'escapes XSS payloads on public portal');

# Individual IP Intelligence Dossier (/ip/<IP>)
my $r_ip = $http->get("$base/ip/185.220.101.44");
is($r_ip->{status}, 200, 'individual IP dossier returns 200');
like($r_ip->{content},   qr/ACTIVE BLACKLIST/,            'shows active blacklist verdict');
like($r_ip->{content},   qr/cPanel\/WHM.*Standalone Linux|Standalone Linux.*cPanel\/WHM/s, 'shows attacks across multiple platforms');
like($r_ip->{content},   qr/Decoy Admin Login Trap/,      'shows human-readable attack intent');
like($r_ip->{content},   qr/Secret &amp; \.env Harvesting/,'shows secret harvesting category');
unlike($r_ip->{content}, qr/tgdecoysecret99/,             'IP dossier never leaks secret decoy marker');

# Clean IP lookup
my $r_clean = $http->get("$base/lookup?ip=203.0.113.1");
is($r_clean->{status}, 200, 'clean IP lookup returns 200');
like($r_clean->{content}, qr/NOT LISTED/, 'clean IP clearly marked NOT LISTED');

# Daily Archive & Feeds pages
my $r_day = $http->get("$base/daily/2025-12-01");
is($r_day->{status}, 200, 'daily archive page returns 200');
like($r_day->{content}, qr/185\.220\.101\.44/, 'daily archive lists IPs from that day');

my $r_feeds = $http->get("$base/feeds");
is($r_feeds->{status}, 200, 'feeds hub returns 200');
like($r_feeds->{content}, qr/csf\.blocklists/, 'shows CSF blocklist integration');

# Machine-readable public feeds
my $f_txt = $http->get("$base/feeds/blocklist.txt");
is($f_txt->{status}, 200, '/feeds/blocklist.txt returns 200');
like($f_txt->{content}, qr/^185\.220\.101\.44$/m, 'plaintext feed contains blocked IP');

my $f_ng = $http->get("$base/feeds/nginx.conf");
like($f_ng->{content}, qr/^deny 185\.220\.101\.44;$/m, 'NGINX feed contains valid deny directive');

my $f_ap = $http->get("$base/feeds/apache.conf");
like($f_ap->{content}, qr/Require not ip 185\.220\.101\.44/, 'Apache feed contains valid Require not ip directive');

my $f_json = $http->get("$base/api/lookup?ip=185.220.101.44");
is($f_json->{status}, 200, '/api/lookup returns 200');
my $lu = JSON::PP->new->utf8->decode($f_json->{content});
ok($lu->{found}, 'JSON API finds IP');
is(scalar(@{$lu->{history}}), 2, 'JSON API returns both cross-platform events');
unlike($f_json->{content}, qr/tgdecoysecret99/, 'JSON API also redacts secret decoy marker');

# Strictly read-only: POST refused with 405
my $r_post = $http->post("$base/", { content => 'x=1' });
is($r_post->{status}, 405, 'public portal refuses POST with 405 Method Not Allowed');

system("pkill -f 'trapguard-portal --host 127.0.0.1 --port $port' >/dev/null 2>&1");
ok(1, 'stopped portal test server');

done_testing();

sub _write {
    my ($p, $c) = @_;
    open my $fh, '>', $p or die "Cannot write $p: $!";
    print {$fh} $c;
    close $fh;
}
