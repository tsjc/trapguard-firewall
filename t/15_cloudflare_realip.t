#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Test::More;

use TrapGuard::Config ();
use TrapGuard::CloudflareRealIP ();
use TrapGuard::UI ();

# ---------------------------------------------------------------------------
# 1. Generated config validity (Apache, NGINX, LiteSpeed trusted list)
# ---------------------------------------------------------------------------
my $ap_conf = TrapGuard::CloudflareRealIP::generate_apache_conf();
like($ap_conf, qr/RemoteIPHeader CF-Connecting-IP/,     'Apache conf sets CF-Connecting-IP');
like($ap_conf, qr/<IfModule mod_remoteip\.c>/,          'Apache conf safely wrapped in IfModule');
like($ap_conf, qr/RemoteIPTrustedProxy 173\.245\.48\.0\/20/, 'Apache conf includes Cloudflare IPv4');
like($ap_conf, qr/RemoteIPTrustedProxy 2606:4700::\/32/,'Apache conf includes Cloudflare IPv6');

my $ng_conf = TrapGuard::CloudflareRealIP::generate_nginx_conf();
like($ng_conf, qr/set_real_ip_from 104\.16\.0\.0\/13;/, 'NGINX conf includes Cloudflare IPv4');
like($ng_conf, qr/set_real_ip_from 2a06:98c0::\/29;/,   'NGINX conf includes Cloudflare IPv6');
like($ng_conf, qr/real_ip_header CF-Connecting-IP;/,    'NGINX conf sets real_ip_header');

my $ls_list = TrapGuard::CloudflareRealIP::generate_litespeed_trusted_list();
like($ls_list, qr/\AALL, .*173\.245\.48\.0\/20T.*2606:4700::\/32T/, 'LiteSpeed trusted list has T-suffixed CIDRs');

# ---------------------------------------------------------------------------
# 2. cPanel EasyApache 4: detect missing -> install -> detect configured -> rollback on fail -> remove
# ---------------------------------------------------------------------------
my $tmp = tempdir(CLEANUP => 1);
my $cp_confd = File::Spec->catdir($tmp, 'cpanel', 'apache2', 'conf.d');
my $cp_mods  = File::Spec->catdir($tmp, 'cpanel', 'apache2', 'modules');
make_path($cp_confd, $cp_mods);
_write(File::Spec->catfile($cp_mods, 'mod_remoteip.so'), 'ELF');

my %cp_env = (
    is_cpanel              => 1,
    cpanel_apache_conf_dir => $cp_confd,
    cpanel_apache_mod_dirs => [$cp_mods],
    deb_apache_dir         => File::Spec->catdir($tmp, 'none1'),
    rpm_httpd_dir          => File::Spec->catdir($tmp, 'none2'),
    nginx_dir              => File::Spec->catdir($tmp, 'none3'),
    lsws_dir               => File::Spec->catdir($tmp, 'none4'),
);

my $det1 = TrapGuard::CloudflareRealIP::detect(%cp_env);
is(scalar(@{$det1->{servers}}), 1, 'detected cPanel Apache');
is($det1->{servers}[0]{configured}, 0, 'initially NOT configured');
is($det1->{any_installable}, 1, 'offered as installable');

# Rollback test: httpd -t fails -> drop-in file MUST be deleted
my @ran_fail;
my ($ok_f, $msg_f) = TrapGuard::CloudflareRealIP::install(
    %cp_env,
    runner => sub {
        push @ran_fail, join(' ', @_);
        return (1, 'Syntax error on line 4') if grep { $_ eq '-t' } @_;
        return (0, 'ok');
    },
);
ok(!$ok_f, 'install fails cleanly when httpd -t fails');
like($msg_f, qr/rolled back/i, 'reports automatic rollback');
ok(!-f File::Spec->catfile($cp_confd, $TrapGuard::CloudflareRealIP::MANAGED_FILENAME),
    'drop-in file removed after failed configtest');

# Happy path install: httpd -t passes + graceful reload runs
my @ran_ok;
my ($ok_i, $msg_i) = TrapGuard::CloudflareRealIP::install(
    %cp_env,
    runner => sub { push @ran_ok, join(' ', @_); return (0, 'Syntax OK'); },
);
ok($ok_i, 'cPanel Apache Cloudflare Real-IP install succeeds') or diag($msg_i);
my $cp_file = File::Spec->catfile($cp_confd, $TrapGuard::CloudflareRealIP::MANAGED_FILENAME);
ok(-f $cp_file, 'wrote cPanel Apache drop-in');
ok((grep { /-t\b/ } @ran_ok), 'ran configtest before reload');

my $det2 = TrapGuard::CloudflareRealIP::detect(%cp_env);
is($det2->{servers}[0]{configured}, 1, 'now detected as CONFIGURED');
is($det2->{servers}[0]{managed},    1, 'marked as TrapGuard-managed');
is($det2->{any_installable},        0, 'no longer prompts for install');

# Clean removal
my ($ok_rm, $msg_rm) = TrapGuard::CloudflareRealIP::remove(
    %cp_env,
    runner => sub { return (0, 'ok'); },
);
ok($ok_rm, 'remove succeeded');
ok(!-f $cp_file, 'managed drop-in deleted on remove');

# ---------------------------------------------------------------------------
# 3. NGINX: duplicate real_ip_header protection + clean install + rollback
# ---------------------------------------------------------------------------
my $ng_dir   = File::Spec->catdir($tmp, 'nginx');
my $ng_confd = File::Spec->catdir($ng_dir, 'conf.d');
make_path($ng_confd);
_write(File::Spec->catfile($ng_dir, 'nginx.conf'), "http { include conf.d/*.conf; }\n");

my %ng_env = (
    is_cpanel              => 0,
    cpanel_apache_conf_dir => File::Spec->catdir($tmp, 'none0'),
    deb_apache_dir         => File::Spec->catdir($tmp, 'none1'),
    rpm_httpd_dir          => File::Spec->catdir($tmp, 'none2'),
    nginx_dir              => $ng_dir,
    lsws_dir               => File::Spec->catdir($tmp, 'none4'),
);

my $nd1 = TrapGuard::CloudflareRealIP::detect(%ng_env);
is($nd1->{servers}[0]{id},         'nginx', 'detected NGINX');
is($nd1->{servers}[0]{configured}, 0,       'NGINX initially unconfigured');
is($nd1->{servers}[0]{can_install},1,       'NGINX installable');

my ($nok, $nmsg) = TrapGuard::CloudflareRealIP::install(
    %ng_env,
    runner => sub { return (0, 'nginx: configuration file ok'); },
);
ok($nok, 'NGINX install succeeded') or diag($nmsg);
my $ng_file = File::Spec->catfile($ng_confd, $TrapGuard::CloudflareRealIP::MANAGED_FILENAME);
ok(-f $ng_file, 'NGINX drop-in written');

my $nd2 = TrapGuard::CloudflareRealIP::detect(%ng_env);
is($nd2->{servers}[0]{configured}, 1, 'NGINX now configured');
is($nd2->{servers}[0]{managed},    1, 'NGINX marked managed');

# Remove ours, simulate existing custom real_ip_header (without CF CIDRs) -> must NOT duplicate real_ip_header!
TrapGuard::CloudflareRealIP::remove(%ng_env, runner => sub { return (0, 'ok'); });
_write(File::Spec->catfile($ng_confd, 'custom_proxy.conf'), "real_ip_header X-Forwarded-For;\nset_real_ip_from 10.0.0.1;\n");
my $nd_dup = TrapGuard::CloudflareRealIP::detect(%ng_env);
is($nd_dup->{servers}[0]{configured},  0, 'custom non-CF real_ip_header is not marked CF-configured');
is($nd_dup->{servers}[0]{can_install}, 0, 'refuses auto-install when another file already sets real_ip_header (prevents nginx duplicate directive crash)');

# ---------------------------------------------------------------------------
# 4. Debian/Ubuntu Apache2: a2enmod + conf-available/conf-enabled symlink
# ---------------------------------------------------------------------------
my $deb_dir = File::Spec->catdir($tmp, 'deb_apache2');
make_path(
    File::Spec->catdir($deb_dir, 'conf-available'),
    File::Spec->catdir($deb_dir, 'conf-enabled'),
    File::Spec->catdir($deb_dir, 'mods-available'),
    File::Spec->catdir($deb_dir, 'mods-enabled'),
);
_write(File::Spec->catfile($deb_dir, 'mods-available', 'remoteip.load'), "LoadModule remoteip_module /usr/lib/apache2/modules/mod_remoteip.so\n");

my %deb_env = (
    is_cpanel              => 0,
    cpanel_apache_conf_dir => File::Spec->catdir($tmp, 'none0'),
    deb_apache_dir         => $deb_dir,
    rpm_httpd_dir          => File::Spec->catdir($tmp, 'none2'),
    nginx_dir              => File::Spec->catdir($tmp, 'none3'),
    lsws_dir               => File::Spec->catdir($tmp, 'none4'),
);

my @deb_cmds;
my ($dok, $dmsg) = TrapGuard::CloudflareRealIP::install(
    %deb_env,
    runner => sub {
        push @deb_cmds, join(' ', @_);
        if (grep { $_ eq 'remoteip' } @_) {
            _write(File::Spec->catfile($deb_dir, 'mods-enabled', 'remoteip.load'), "LoadModule remoteip_module\n");
        }
        return (0, 'Syntax OK');
    },
);
ok($dok, 'Debian Apache2 install succeeded') or diag($dmsg);
ok((grep { /a2enmod remoteip/ } @deb_cmds), 'ran a2enmod remoteip when module was disabled');
ok(-l File::Spec->catfile($deb_dir, 'conf-enabled', $TrapGuard::CloudflareRealIP::MANAGED_FILENAME), 'enabled symlink in conf-enabled');

my $dd2 = TrapGuard::CloudflareRealIP::detect(%deb_env);
is($dd2->{servers}[0]{configured}, 1, 'Debian Apache2 detected as configured');

# ---------------------------------------------------------------------------
# 5. OpenLiteSpeed detection (missing vs configured)
# ---------------------------------------------------------------------------
my $ols_dir  = File::Spec->catdir($tmp, 'lsws');
my $ols_conf = File::Spec->catdir($ols_dir, 'conf');
make_path($ols_conf);
_write(File::Spec->catfile($ols_conf, 'httpd_config.conf'), "useIpInProxyHeader 0\n");

my %ols_env = (
    is_cpanel              => 0,
    cpanel_apache_conf_dir => File::Spec->catdir($tmp, 'none0'),
    deb_apache_dir         => File::Spec->catdir($tmp, 'none1'),
    rpm_httpd_dir          => File::Spec->catdir($tmp, 'none2'),
    nginx_dir              => File::Spec->catdir($tmp, 'none3'),
    lsws_dir               => $ols_dir,
);
my $od1 = TrapGuard::CloudflareRealIP::detect(%ols_env);
is($od1->{servers}[0]{id},         'openlitespeed', 'detected OpenLiteSpeed');
is($od1->{servers}[0]{configured}, 0,               'OLS unconfigured when useIpInProxyHeader is 0');

_write(File::Spec->catfile($ols_conf, 'httpd_config.conf'),
    "useIpInProxyHeader 2\naccessControl {\n  allow ALL, 173.245.48.0/20T, 104.16.0.0/13T\n}\n");
my $od2 = TrapGuard::CloudflareRealIP::detect(%ols_env);
is($od2->{servers}[0]{configured}, 1, 'OLS detected as configured when useIpInProxyHeader=2 + T-suffixed CF CIDRs');

# ---------------------------------------------------------------------------
# 6. UI renders offer banner when web server lacks Cloudflare Real-IP
# ---------------------------------------------------------------------------
local $ENV{TRAPGUARD_TEST_IS_CPANEL}     = 1;
local $ENV{TRAPGUARD_CPANEL_APACHE_CONFD}= $cp_confd;
local $ENV{TRAPGUARD_NGINX_DIR}          = File::Spec->catdir($tmp, 'none_ng');
local $ENV{TRAPGUARD_LSWS_DIR}           = File::Spec->catdir($tmp, 'none_ls');

my $ui_cfg = File::Spec->catdir($tmp, 'ui_etc');
my $ui_dat = File::Spec->catdir($tmp, 'ui_dat');
my $ui_log = File::Spec->catdir($tmp, 'ui_log');
make_path($ui_cfg, $ui_dat, $ui_log);
local $ENV{TRAPGUARD_CONFIG_DIR} = $ui_cfg;
local $ENV{TRAPGUARD_DATA_DIR}   = $ui_dat;
local $ENV{TRAPGUARD_LOG_DIR}    = $ui_log;

my $u_paths = TrapGuard::Config::default_paths();
TrapGuard::Config::save_config(TrapGuard::Config::defaults(), $u_paths->{config_file});
my $st = TrapGuard::UI::handle_request(paths => $u_paths, method => 'GET', query_string => 'tab=allowlist');
my $html = TrapGuard::UI::render_body($st);
like($html, qr/Install Cloudflare Real-IP Now/, 'Admin Panel offers one-click Cloudflare Real-IP install when missing');

done_testing();

sub _write {
    my ($path, $content) = @_;
    open my $fh, '>', $path or die "Cannot write $path: $!";
    print {$fh} $content;
    close $fh;
}
