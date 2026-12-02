#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Test::More;

# Standalone (non-cPanel) docroot discovery: web_roots config + nginx +
# Apache vhost config parsing. cPanel userdata discovery is covered in t/08.

use TrapGuard::Honeypot ();

my $tmp = tempdir(CLEANUP => 1);
my $confroot = File::Spec->catdir($tmp, 'etc');

# --- nginx -------------------------------------------------------------
my $nginx_enabled = File::Spec->catdir($confroot, 'nginx', 'sites-enabled');
my $site_a_root   = File::Spec->catdir($tmp, 'www', 'alpha');
my $site_b_root   = File::Spec->catdir($tmp, 'www', 'beta');
make_path($_) for ($nginx_enabled, $site_a_root, $site_b_root);

_write(File::Spec->catfile($nginx_enabled, 'alpha.conf'), <<"CONF");
server {
    listen 80;
    server_name alpha.example.com _;
    root $site_a_root;
    index index.html;
}
CONF
_write(File::Spec->catfile($nginx_enabled, 'beta.conf'), <<"CONF");
server {
    server_name beta.example.com;
    root "$site_b_root";
}
CONF

# Site C: declared purely via web_roots config entry (e.g. OpenLiteSpeed)
my $site_c_root = File::Spec->catdir($tmp, 'www', 'gamma');
make_path($site_c_root);

my $hp_paths = {
    userdata_dir  => File::Spec->catdir($confroot, 'cpanel', 'userdata'),  # nonexistent
    home_prefix   => $tmp,
    manifest_file => File::Spec->catfile($tmp, 'manifest.json'),
};
# Point Honeypot at our nginx dir via the module's path table (isolated from host dirs)
local $ENV{TRAPGUARD_USERDATA_DIR}    = $hp_paths->{userdata_dir};
local $ENV{TRAPGUARD_DA_USERS_DIR}    = File::Spec->catdir($confroot, 'directadmin', 'users');
local $ENV{TRAPGUARD_NGINX_CONF_DIRS} = $nginx_enabled;
local $ENV{TRAPGUARD_APACHE_CONF_DIRS} = '';
local $ENV{TRAPGUARD_OLS_VHOST_DIRS}   = '';

# ---- web_roots merge semantics -------------------------------------------
# nginx discovery (via env) yields alpha + beta; web_roots then ADDS gamma
# and OVERRIDES alpha's domain. Final docroot set: alpha, beta, gamma.
my $merged = TrapGuard::Honeypot::discover_vhosts($hp_paths, web_roots => [
    $site_c_root,
    { docroot => $site_a_root, domain => 'override.example.com' },
]);
is(scalar @{$merged}, 3, 'merged docroot set: 2 from nginx conf + 1 new from web_roots');
my %map = map { $_->{docroot} => $_ } @{$merged};
is($map{$site_c_root}{domain}, 'gamma', 'string web_root derives domain from dir name');
is($map{$site_a_root}{domain}, 'override.example.com', 'web_roots object overrides auto-detected domain');
is($map{$site_b_root}{domain}, 'beta.example.com', 'untouched vhost keeps parsed domain');

# Nonexistent web_roots entries are silently skipped
my $mixed = TrapGuard::Honeypot::discover_vhosts($hp_paths, web_roots => [
    '/nonexistent/path/xyz', $site_c_root,
]);
my %mixed_map = map { $_->{docroot} => $_ } @{$mixed};
is(scalar @{$mixed}, 3, 'nonexistent web_roots entry skipped');
is($mixed_map{$site_a_root}{domain}, 'alpha.example.com', 'no override when web_roots omits docroot');

done_testing();

sub _write {
    my ($path, $content) = @_;
    require File::Basename;
    my $dir = File::Basename::dirname($path);
    make_path($dir) unless -d $dir;
    open my $fh, '>', $path or die "Cannot write $path: $!";
    print {$fh} $content;
    close $fh;
}
