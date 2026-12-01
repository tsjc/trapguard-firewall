#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use IO::Socket::INET;
use Test::More;

# Compatibility guarantees:
#  - csf.pignore: idempotent managed block; user entries preserved; clean removal
#  - Dashboard port: never collides with an occupied port (other panels/plugins)
#  - AppConfig namespace: our name can't shadow ConfigServer's addon_* family

use TrapGuard::Compat ();

my $tmp = tempdir(CLEANUP => 1);
my $pignore = File::Spec->catfile($tmp, 'csf.pignore');
local $ENV{TRAPGUARD_CSF_PIGNORE} = $pignore;

# --- 1. Fresh add -----------------------------------------------------------
my ($n, $path) = TrapGuard::Compat::csf_pignore_update(add => 1);
is($n, 2, 'two pignore entries written');
is($path, $pignore, 'returns the path it wrote');
my $txt = TrapGuard::Config::read_text_file($pignore);
like($txt, qr/pcmd:\.\*trapguardd\.\*/,  'trapguardd entry present');
like($txt, qr/pcmd:\.\*trapguard-web\.\*/,'trapguard-web entry present');
is(() = $txt =~ /=== TrapGuard managed entries \(begin\) ===/g, 1, 'exactly one begin marker');
is(() = $txt =~ /=== TrapGuard managed entries \(end\) ===/g,   1, 'exactly one end marker');

# --- 2. Idempotent re-add ----------------------------------------------------
TrapGuard::Compat::csf_pignore_update(add => 1);
$txt = TrapGuard::Config::read_text_file($pignore);
is(() = $txt =~ /=== TrapGuard managed entries \(begin\) ===/g, 1, 're-add stays idempotent');
is(() = $txt =~ /pcmd:/g, 2, 'still exactly two pcmd entries');

# --- 3. Foreign user entries survive add cycles ------------------------------
open my $fh, '>>', $pignore or die $!;
print {$fh} "# my precious manual entry\npcmd:.*important-service.*\n";
close $fh;
TrapGuard::Compat::csf_pignore_update(add => 1);
$txt = TrapGuard::Config::read_text_file($pignore);
like($txt, qr/my precious manual entry/, 'user comment preserved');
like($txt, qr/pcmd:\.\*important-service\.\*/,  'user rule preserved');

# --- 4. Removal strips ONLY our block ----------------------------------------
TrapGuard::Compat::csf_pignore_update(remove => 1);
$txt = TrapGuard::Config::read_text_file($pignore);
unlike($txt, qr/TrapGuard managed entries/, 'markers removed');
unlike($txt, qr/trapguardd/,                'our entries removed');
like($txt, qr/my precious manual entry/,    'user comment still intact');
like($txt, qr/pcmd:\.\*important-service\.\*/,    'user rule still intact');

# --- 5. Add after remove works again (reinstall scenario) ---------------------
($n) = TrapGuard::Compat::csf_pignore_update(add => 1);
is($n, 2, 'reinstall path re-adds entries');
$txt = TrapGuard::Config::read_text_file($pignore);
like($txt, qr/my precious manual entry/, 'and user lines still preserved through the cycle');

# --- 6. Port collision avoidance ---------------------------------------------
my $probe = IO::Socket::INET->new(
    Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp',
) or plan skip_all => 'cannot bind test socket';
my $busy = $probe->sockport;

ok(TrapGuard::Compat::port_in_use('127.0.0.1', $busy), 'occupied port detected as in use');
my $picked = TrapGuard::Compat::pick_free_port(host => '127.0.0.1', start => $busy, tries => 40);
ok(defined $picked, 'a free port is found next to an occupied one');
isnt($picked, $busy, 'picked port differs from the busy one');
ok(!TrapGuard::Compat::port_in_use('127.0.0.1', $picked), 'picked port really is free');
cmp_ok($picked, '>=', 1024, 'picked port is sane (>1024)');
close $probe;

my $def = TrapGuard::Compat::pick_free_port(host => '127.0.0.1', start => 48000, tries => 5);
ok(defined $def && $def >= 48000 && $def <= 48005, 'default scan honors start/tries bounds');

# --- 7. AppConfig namespace hygiene ------------------------------------------
my @owned = TrapGuard::Compat::owned_appconfig_names();
is_deeply([@owned], ['trapguard'], 'we own only the trapguard AppConfig name');
ok(!grep { /^addon_/ } @owned, 'name does not collide with ConfigServer addon_* family');
my $conf_src = TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'whm', 'trapguard.conf'));
like($conf_src, qr/^name=trapguard$/m, 'shipped appconfig declares the namespaced name');
like($conf_src, qr/^acls=all$/m,       'shipped appconfig stays root-only (all) - no shared ACL borrowing');
unlike($conf_src, qr/^name=addon_/mi,  'appconfig never registers under addon_*');

done_testing();
