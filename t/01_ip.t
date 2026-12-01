#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use Test::More;

use_ok('TrapGuard::IP');

# 1. Normalization & Validation
is(TrapGuard::IP::normalize_ip('203.0.113.42'),         '203.0.113.42', 'valid IPv4');
is(TrapGuard::IP::normalize_ip('  198.51.100.7  '),     '198.51.100.7', 'trims whitespace');
is(TrapGuard::IP::normalize_ip('2001:0db8:0000::0001'), '2001:db8::1',  'canonical IPv6');
is(TrapGuard::IP::normalize_ip('[2001:db8::5]'),        '2001:db8::5',  'strips IPv6 brackets');
is(TrapGuard::IP::normalize_ip('::ffff:203.0.113.9'),   '203.0.113.9',  'unwraps IPv4-mapped IPv6');
is(TrapGuard::IP::normalize_ip('999.1.2.3'),            undef,          'rejects octet > 255');
is(TrapGuard::IP::normalize_ip('127.1'),                undef,          'rejects shorthand IPv4');
is(TrapGuard::IP::normalize_ip('-d 1.2.3.4'),           undef,          'rejects CLI flag injection');
is(TrapGuard::IP::normalize_ip('1.2.3.4;id'),           undef,          'rejects shell metacharacters');
is(TrapGuard::IP::normalize_ip(''),                     undef,          'rejects empty string');

# 2. CIDR Matching (IPv4 & IPv6)
ok( TrapGuard::IP::ip_in_cidr('198.51.100.42', '198.51.100.0/24'), 'IPv4 inside /24');
ok(!TrapGuard::IP::ip_in_cidr('198.51.101.42', '198.51.100.0/24'), 'IPv4 outside /24');
ok( TrapGuard::IP::ip_in_cidr('2001:db8:abcd::1', '2001:db8::/32'), 'IPv6 inside /32');
ok(!TrapGuard::IP::ip_in_cidr('2001:db9::1',      '2001:db8::/32'), 'IPv6 outside /32');
ok(!TrapGuard::IP::ip_in_cidr('203.0.113.1',      '2001:db8::/32'), 'family mismatch returns false');

# 3. Protection Engine: server IPs, allowlist, CSF files (with Include + advanced syntax), Cloudflare
my $tmp = tempdir(CLEANUP => 1);
my $mainip   = File::Spec->catfile($tmp, 'mainip');
my $etc_ips  = File::Spec->catfile($tmp, 'ips');
my $allow    = File::Spec->catfile($tmp, 'allowlist.conf');
my $csf_alw  = File::Spec->catfile($tmp, 'csf.allow');
my $csf_inc  = File::Spec->catfile($tmp, 'csf.extra');

_write($mainip,  "198.51.100.5\n");
_write($etc_ips, "198.51.100.6:255.255.255.0:198.51.100.255\n");
_write($allow,   "# office\n203.0.113.10 # static\n2001:db8:cafe::/48\n");
_write($csf_inc, "198.51.100.77 # included\n");
_write($csf_alw, "tcp|in|d=80|s=198.51.100.88\nInclude $csf_inc\n");

my $guard = TrapGuard::IP->new(
    ignore_private_ips     => 1,
    respect_csf_lists      => 1,
    protect_cloudflare_ips => 1,
    allowlist_file         => $allow,
    csf_list_files         => [$csf_alw],
    server_ip_files        => [$mainip, $etc_ips],
);

my ($p, $r);
($p, $r) = $guard->is_protected('127.0.0.1');          ok($p, 'loopback protected'); is($r, 'reserved/loopback', 'reason loopback');
($p, $r) = $guard->is_protected('::1');                ok($p, 'IPv6 loopback protected');
($p, $r) = $guard->is_protected('192.168.1.50');       ok($p, 'private IP protected'); is($r, 'private_network', 'reason private');
($p, $r) = $guard->is_protected('198.51.100.5');       ok($p, 'mainip protected'); is($r, 'server_ip', 'reason server_ip');
($p, $r) = $guard->is_protected('198.51.100.6');       ok($p, '/etc/ips protected'); is($r, 'server_ip', 'reason server_ip');
($p, $r) = $guard->is_protected('203.0.113.10');       ok($p, 'allowlist IP protected'); is($r, 'allowlist', 'reason allowlist');
($p, $r) = $guard->is_protected('2001:db8:cafe::99');  ok($p, 'allowlist IPv6 CIDR protected'); is($r, 'allowlist', 'reason allowlist');
($p, $r) = $guard->is_protected('198.51.100.88');      ok($p, 'CSF advanced rule s= protected'); is($r, 'csf_allow_ignore', 'reason csf');
($p, $r) = $guard->is_protected('198.51.100.77');      ok($p, 'CSF Include file protected'); is($r, 'csf_allow_ignore', 'reason csf');
($p, $r) = $guard->is_protected('104.16.12.34');       ok($p, 'Cloudflare edge IP protected'); is($r, 'cloudflare', 'reason cloudflare');
($p, $r) = $guard->is_protected('203.0.113.200');      ok(!$p, 'normal public attacker IP is NOT protected');

# Test disabling Cloudflare protection
my $guard_nocf = TrapGuard::IP->new(
    ignore_private_ips     => 0,
    respect_csf_lists      => 0,
    protect_cloudflare_ips => 0,
    server_ip_files        => [],
);
($p, $r) = $guard_nocf->is_protected('104.16.12.34');  ok(!$p, 'Cloudflare IP unblocked when toggle off');
($p, $r) = $guard_nocf->is_protected('10.0.0.5');      ok(!$p, 'Private IP unblocked when toggle off');
($p, $r) = $guard_nocf->is_protected('127.0.0.1');     ok($p,  'Loopback STILL protected even when toggles off');

# Allowlist text validation
my ($ok, $errs, $cnt) = TrapGuard::IP::validate_allowlist_text("203.0.113.5\n198.51.100.0/24 # vpn\n");
ok($ok, 'valid allowlist text passes');
is($cnt, 2, 'counts 2 entries');

($ok, $errs, $cnt) = TrapGuard::IP::validate_allowlist_text("203.0.113.5\nnot-an-ip\n");
ok(!$ok, 'invalid allowlist text fails');
like($errs->[0], qr/Line 2/, 'reports bad line number');

done_testing();

sub _write {
    my ($path, $content) = @_;
    open my $fh, '>', $path or die "Cannot write $path: $!";
    print {$fh} $content;
    close $fh;
}
