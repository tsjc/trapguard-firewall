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
use TrapGuard::Honeypot ();

# ---------------------------------------------------------------------------
# Fake cPanel tree:
#   tmp/var/cpanel/userdata/alice/example.com (documentroot: tmp/home/alice/public_html)
#   tmp/var/cpanel/userdata/bob/shop.example.net (documentroot: tmp/home/bob/site)
# ---------------------------------------------------------------------------
my $tmp         = tempdir(CLEANUP => 1);
my $userdata    = File::Spec->catdir($tmp, 'var', 'cpanel', 'userdata');
my $home_prefix = File::Spec->catdir($tmp, 'home');
my $manifest    = File::Spec->catfile($tmp, 'var', 'lib', 'trapguard', 'honeypot_manifest.json');

_make_userdata('alice', 'example.com',      File::Spec->catdir($home_prefix, 'alice', 'public_html'));
make_path(File::Spec->catdir($home_prefix, 'bob', 'site'));
_write(File::Spec->catdir($userdata, 'bob', 'shop.example.net'),
    "documentroot: " . File::Spec->catdir($home_prefix, 'bob', 'site') . "\n");
# bob ALSO has a server alias with the same docroot -> must be deduplicated
_write(File::Spec->catdir($userdata, 'bob', 'www.shop.example.net'),
    "documentroot: " . File::Spec->catdir($home_prefix, 'bob', 'site') . "\nserveralias: www.shop.example.net\n");

# bob already runs a REAL /admin app: deploy must skip it
make_path(File::Spec->catdir($home_prefix, 'bob', 'site', 'admin'));
_write(File::Spec->catdir($home_prefix, 'bob', 'site', 'admin', 'index.php'), "<?php // real admin app ?>\n");

# carol runs WordPress: docroot has wp-login.php -> decoy skipped, real app untouched
my $carol_root = File::Spec->catdir($home_prefix, 'carol', 'public_html');
make_path($carol_root);
_write(File::Spec->catfile($carol_root, 'wp-login.php'), "<?php // wp login ?>\n");
_write(File::Spec->catdir($userdata, 'carol', 'carol.example.org'), "documentroot: $carol_root\n");

# dave has his own bespoke real login.php already: decoy must not overwrite it
my $dave_root = File::Spec->catdir($home_prefix, 'dave', 'public_html');
make_path($dave_root);
_write(File::Spec->catfile($dave_root, 'login.php'), "<?php // dave's REAL custom login ?>\n");
_write(File::Spec->catdir($userdata, 'dave', 'dave.example.io'), "documentroot: $dave_root\n");

my $hp_paths = {
    userdata_dir  => $userdata,
    home_prefix   => $home_prefix,
    manifest_file => $manifest,
};

# 1. Vhost discovery
my $vhosts = TrapGuard::Honeypot::discover_vhosts($hp_paths);
is(scalar @{$vhosts}, 4, 'discovered 4 unique docroots (alias deduplicated)');
my %by_user = map { $_->{user} => $_ } @{$vhosts};
ok($by_user{alice}, 'alice vhost found');
ok($by_user{bob},   'bob vhost found');
ok($by_user{carol}, 'carol vhost found');
ok($by_user{dave},  'dave vhost found');

# 2. Deploy: alice gets the single login.php decoy; bob/carol skipped (real
#    admin/login surfaces); dave skipped (his own real login.php exists).
my ($deployed, $skipped, $err) = TrapGuard::Honeypot::deploy(
    paths  => $hp_paths,
    config => { honeypot_enabled => 1 },
    marker => 'tgdecoykitten42',
);
ok(!$err, 'deploy without fatal error') or diag($err);
is($deployed, 1, 'exactly 1 decoy login.php deployed (real admin/login sites skipped)');
is((grep { $_->{domain} eq 'carol.example.org' } @{$skipped})[0]{reason},
   'real login/admin surface detected in docroot', 'WordPress domain skipped with clear reason');
is((grep { $_->{domain} eq 'dave.example.io' } @{$skipped})[0]{reason},
   'login.php already exists in docroot', 'existing real login.php respected, never overwritten');

my $decoy_file = File::Spec->catfile($home_prefix, 'alice', 'public_html', 'login.php');
ok(-f $decoy_file, 'decoy written as flat file /login.php (no directory)');
ok(!-d File::Spec->catdir($home_prefix, 'alice', 'public_html', 'admin'),    'no /admin directory created');
ok(!-d File::Spec->catdir($home_prefix, 'alice', 'public_html', 'wp-admin'), 'no /wp-admin directory created');

my $decoy_src = TrapGuard::Config::read_text_file($decoy_file);
like($decoy_src, qr/name="robots" content="noindex, nofollow/, 'decoy is noindex/nofollow');
like($decoy_src, qr/action="\/tgdecoykitten42"/, 'form submits to root-relative secret marker endpoint');
like($decoy_src, qr/type="password"/, 'renders a password field');
like($decoy_src, qr/Staff Login/, 'generic Staff Login title, no server branding');
unlike($decoy_src, qr/example\.com/, 'decoy page does NOT mention the victim domain');

# bob & carol real surfaces untouched
ok(-f File::Spec->catfile($home_prefix, 'bob', 'site', 'admin', 'index.php'), 'real /admin app left untouched');
ok(!-f File::Spec->catfile($home_prefix, 'bob', 'site', 'login.php'), 'no decoy dropped beside real admin app');
ok(-f File::Spec->catfile($carol_root, 'wp-login.php'), 'real WordPress wp-login.php untouched');
ok(!-f File::Spec->catfile($carol_root, 'login.php'), 'no decoy on WordPress docroot');
is(TrapGuard::Config::read_text_file(File::Spec->catfile($dave_root, 'login.php')),
   "<?php // dave's REAL custom login ?>\n", "dave's real login.php byte-for-byte intact");

# 3. Manifest persisted
ok(-f $manifest, 'manifest written');
my $m = TrapGuard::Honeypot::load_manifest($manifest);
is(scalar(keys %{$m->{sites}}), 1, 'manifest tracks 1 deployed site');
is($m->{sites}{ File::Spec->catdir($home_prefix, 'alice', 'public_html') }{domain}, 'example.com', 'manifest domain correct');
is($m->{sites}{ File::Spec->catdir($home_prefix, 'alice', 'public_html') }{file}, $decoy_file, 'manifest tracks login.php path');

# 4. Marker matching (the daemon's detection primitive)
ok(TrapGuard::Honeypot::is_marker_hit('tgdecoykitten42', '/login.php/tgdecoykitten42'), 'marker path hit');
ok(TrapGuard::Honeypot::is_marker_hit('tgdecoykitten42', '/login.php/tgdecoykitten42?username=x&password=y'), 'query variant normalizes to hit');
ok(!TrapGuard::Honeypot::is_marker_hit('tgdecoykitten42', '/wp-admin/index.php'), 'no false positive on real wp-admin');
ok(!TrapGuard::Honeypot::is_marker_hit('tgdecoykitten42', '/wp-login.php'), 'no false positive on real wp-login.php');
ok(!TrapGuard::Honeypot::is_marker_hit('tgdecoykitten42', '/administrator/'), 'no false positive on joomla admin');
ok(!TrapGuard::Honeypot::is_marker_hit('tgdecoykitten42', '/login.php'), 'plain login.php request alone is NOT a marker hit');
ok(!TrapGuard::Honeypot::is_marker_hit('', '/whatever'), 'empty marker never matches');

# 5. Force redeploy overwrites (including sites with real admin surfaces)
my ($dep2, $skip2, $err2) = TrapGuard::Honeypot::deploy(
    paths => $hp_paths, config => {}, marker => 'tgdecoykitten42', force => 1,
);
is($dep2, 4, '--force deploys onto all 4 domains') or diag($err2);
# restore bob + carol + dave originals
unlink File::Spec->catfile($home_prefix, 'bob', 'site', 'login.php');
_write(File::Spec->catfile($home_prefix, 'bob', 'site', 'admin', 'index.php'), "<?php // restored ?>\n");
unlink File::Spec->catfile($carol_root, 'login.php');
_write(File::Spec->catfile($carol_root, 'wp-login.php'), "<?php // wp restored ?>\n");
unlink File::Spec->catfile($dave_root, 'login.php');
_write(File::Spec->catfile($dave_root, 'login.php'), "<?php // dave's REAL custom login ?>\n");

# 6. Remove cleans up remaining decoys only
my ($removed, $rskip, $rerr) = TrapGuard::Honeypot::remove(paths => $hp_paths);
ok(!$rerr, 'remove without fatal error') or diag($rerr);
is($removed, 1, 'removed the remaining decoy site (alice login.php cleaned up)');
ok(!-f $decoy_file, 'alice /login.php decoy gone');
ok(!-d File::Spec->catdir($home_prefix, 'alice', 'public_html', 'admin'), 'no leftover /admin directory');
ok(!-d File::Spec->catdir($home_prefix, 'alice', 'public_html', 'wp-admin'), 'no leftover /wp-admin directory');
is(TrapGuard::Config::read_text_file(File::Spec->catfile($dave_root, 'login.php')),
   "<?php // dave's REAL custom login ?>\n", 'dave real login.php survived removal');

# 7. Marker generation format
my $mk = TrapGuard::Honeypot::generate_marker();
like($mk, qr/\Atgdecoy[a-z2-9]{12}\z/, 'generated marker has expected format');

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

sub _make_userdata {
    my ($user, $domain, $docroot) = @_;
    make_path($docroot);
    _write(File::Spec->catdir($userdata, $user, $domain),
        "domain: $domain\ndocumentroot: $docroot\n");
}
