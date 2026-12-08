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
use TrapGuard::Honeypot ();
use TrapGuard::UI ();

my $tmp       = tempdir(CLEANUP => 1);
my $cfg_dir   = File::Spec->catdir($tmp, 'etc');
my $data_dir  = File::Spec->catdir($tmp, 'data');
my $log_dir   = File::Spec->catdir($tmp, 'log');
my $ud_dir    = File::Spec->catdir($tmp, 'cpanel_userdata');
my $da_dir    = File::Spec->catdir($tmp, 'da_users');
my $home_dir  = File::Spec->catdir($tmp, 'home');
my $bin_dir   = File::Spec->catdir($tmp, 'bin');
my $udoms_f   = File::Spec->catfile($tmp, 'userdomains');
my $uowners_f = File::Spec->catfile($tmp, 'trueuserowners');
make_path($cfg_dir, $data_dir, $log_dir, $ud_dir, $da_dir, $home_dir, $bin_dir);

# Simulated cPanel accounts & docroots (including reseller opticflux!)
my $doc_c1_a = File::Spec->catdir($home_dir, 'clientacct', 'public_html');
my $doc_c1_b = File::Spec->catdir($home_dir, 'clientacct', 'addon.example.org');
my $doc_c2   = File::Spec->catdir($home_dir, 'otheracct',  'public_html');
my $doc_self = File::Spec->catdir($home_dir, 'selfacct',   'public_html');
my $doc_res1 = File::Spec->catdir($home_dir, 'ofclient1',  'public_html');
make_path($doc_c1_a, $doc_c1_b, $doc_c2, $doc_self, $doc_res1);
make_path(File::Spec->catdir($ud_dir, 'clientacct'), File::Spec->catdir($ud_dir, 'otheracct'), File::Spec->catdir($ud_dir, 'selfacct'), File::Spec->catdir($ud_dir, 'ofclient1'));

TrapGuard::Config::write_file_atomic($udoms_f, join("\n",
    "client-main.com: clientacct",
    "addon.example.org: clientacct",
    "protected-site.com: otheracct",
    "self-service.com: selfacct",
    "of-customer.com: ofclient1",
    "*: nobody",
) . "\n", 0644);

TrapGuard::Config::write_file_atomic($uowners_f, join("\n",
    "clientacct: root",
    "otheracct: root",
    "selfacct: root",
    "opticflux: opticflux",
    "ofclient1: opticflux",
) . "\n", 0644);

TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($ud_dir, 'ofclient1', 'of-customer.com'),
    "domain: of-customer.com\ndocumentroot: $doc_res1\n", 0644,
);

TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($ud_dir, 'clientacct', 'client-main.com'),
    "domain: client-main.com\ndocumentroot: $doc_c1_a\n", 0644,
);
TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($ud_dir, 'clientacct', 'addon.example.org'),
    "domain: addon.example.org\ndocumentroot: $doc_c1_b\n", 0644,
);
TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($ud_dir, 'otheracct', 'protected-site.com'),
    "domain: protected-site.com\ndocumentroot: $doc_c2\n", 0644,
);
TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($ud_dir, 'selfacct', 'self-service.com'),
    "domain: self-service.com\ndocumentroot: $doc_self\n", 0644,
);

# Simulated DirectAdmin user
make_path(File::Spec->catdir($da_dir, 'dauser'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($da_dir, 'dauser', 'domains.list'), "da-site.net\n", 0644);

local $ENV{TRAPGUARD_CONFIG_DIR}       = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}         = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}          = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}         = File::Spec->catfile($tmp, 'tg.pid');
local $ENV{TRAPGUARD_USERDOMAINS_FILE} = $udoms_f;
local $ENV{TRAPGUARD_USEROWNERS_FILE}  = $uowners_f;
local $ENV{TRAPGUARD_USERDATA_DIR}     = $ud_dir;
local $ENV{TRAPGUARD_DA_USERS_DIR}     = $da_dir;
local $ENV{TRAPGUARD_HOME_PREFIX}      = $home_dir;
local $ENV{TRAPGUARD_MANIFEST_FILE}    = File::Spec->catfile($data_dir, 'honeypot_manifest.json');

my $paths = TrapGuard::Config::default_paths();

# Mock firewall tool
TrapGuard::Config::write_file_atomic(File::Spec->catfile($bin_dir, 'pfctl'), "#!/bin/sh\nexit 0\n", 0755);
local $ENV{PATH} = "$bin_dir:$ENV{PATH}";

# 1. Verify cPanel + DirectAdmin account/domain discovery
my $pa = TrapGuard::Config::discover_panel_user_domains();
is_deeply($pa->{by_user}{clientacct}, ['addon.example.org', 'client-main.com'], 'discovered all cPanel domains for clientacct');
is($pa->{by_domain}{'da-site.net'}, 'dauser', 'discovered DirectAdmin domain owner');

# 2. Verify Daemon completely bypasses disabled_domains (exact, www., wildcard) and disabled_users (cPanel + DA + log path)
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver}            = 'pf';
$cfg->{dry_run}           = JSON::PP::false;
$cfg->{watch_dirs}        = [];
$cfg->{watch_files}       = [];
$cfg->{honeypot_marker}   = 'tgdecoytest999';
$cfg->{disabled_domains}  = ['optout-only.com', '*.staging.agency.com'];
$cfg->{disabled_users}    = ['clientacct', 'dauser'];
$cfg->{disabled_resellers} = ['opticflux'];
TrapGuard::Config::save_config($cfg, $paths->{config_file});
TrapGuard::Config::write_file_atomic($paths->{rules_file}, "/.env\n", 0640);
TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, "", 0640);
TrapGuard::Config::write_file_atomic($paths->{exclusions_file}, "", 0640);

my $d = TrapGuard::Daemon->new(paths => $paths, server_ip_files => []);
my $now = 1765001000;

# Exact disabled domain & www. variant bypass static rules, method anomaly, fake-crawler & honeypot
my $r1 = $d->process_line('45.9.20.10 - - [06/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', '/etc/apache2/logs/domlogs/optout-only.com', $now);
is($r1->{status}, 'disabled_site', 'exact disabled domain bypasses static /.env rule');
my $r2 = $d->process_line('45.9.20.11 - - [06/Dec/2026:12:00:00 +0000] "TRACE /tgdecoytest999 HTTP/1.1" 404 100 "-" "Googlebot/2.1"', '/etc/apache2/logs/domlogs/www.optout-only.com', $now);
is($r2->{status}, 'disabled_site', 'www. variant of disabled domain bypasses TRACE, fake-Googlebot & honeypot');

# Wildcard disabled domain (*.staging.agency.com)
my $r3 = $d->process_line('45.9.20.12 - - [06/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', '/etc/apache2/logs/domlogs/app1.staging.agency.com', $now);
is($r3->{status}, 'disabled_site', 'wildcard *.staging.agency.com bypasses subdomain app1.staging.agency.com');
my $r4 = $d->process_line('45.9.20.13 - - [06/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', '/etc/apache2/logs/domlogs/agency.com', $now);
is($r4->{status}, 'blocked', 'parent domain agency.com stays protected when only *.staging.agency.com is disabled');

# Disabled cPanel user bypasses ALL owned domains (primary + addon + log path username)
my $r5 = $d->process_line('45.9.20.14 - - [06/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', '/etc/apache2/logs/domlogs/client-main.com', $now);
is($r5->{status}, 'disabled_site', 'disabled cPanel user bypasses primary domain client-main.com');
my $r6 = $d->process_line('45.9.20.15 - - [06/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', '/etc/apache2/logs/domlogs/addon.example.org', $now);
is($r6->{status}, 'disabled_site', 'disabled cPanel user bypasses addon domain addon.example.org');
my $r7 = $d->process_line('45.9.20.16 - - [06/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', '/etc/apache2/logs/domlogs/clientacct/brandnew-sub.com', $now);
is($r7->{status}, 'disabled_site', 'disabled cPanel user also matched directly from domlogs/<user>/ path');

# Disabled DirectAdmin user bypasses owned domain
my $r8 = $d->process_line('45.9.20.17 - - [06/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', '/var/log/httpd/domains/da-site.net.log', $now);
is($r8->{status}, 'disabled_site', 'disabled DirectAdmin user bypasses da-site.net');

# Disabled WHM reseller (opticflux) bypasses ALL reseller-owned cPanel accounts & domains!
my $r_res = $d->process_line('45.9.20.41 - - [06/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', '/etc/apache2/logs/domlogs/of-customer.com', $now);
is($r_res->{status}, 'disabled_site', 'disabled WHM reseller opticflux bypasses customer account domain of-customer.com');
ok(!-f File::Spec->catfile($doc_res1, 'login.php'), 'decoy not planted in disabled reseller customer docroot');

# Other cPanel user remains fully protected!
my $r9 = $d->process_line('45.9.20.18 - - [06/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', '/etc/apache2/logs/domlogs/protected-site.com', $now);
is($r9->{status}, 'blocked', 'non-disabled cPanel user (otheracct / protected-site.com) stays 100% protected');

# 3. Optional cPanel user self-service .trapguard-disable marker file (OFF by default, ON when admin enables)
TrapGuard::Config::write_file_atomic(File::Spec->catfile($home_dir, 'selfacct', '.trapguard-disable'), "", 0644);
my $r_self_off = $d->process_line('45.9.20.19 - - [06/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', '/etc/apache2/logs/domlogs/self-service.com', $now);
is($r_self_off->{status}, 'blocked', '.trapguard-disable marker ignored when allow_user_optout_file=false');

$cfg->{allow_user_optout_file} = JSON::PP::true;
TrapGuard::Config::save_config($cfg, $paths->{config_file});
$d->load_all();
my $r_self_on = $d->process_line('45.9.20.20 - - [06/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', '/etc/apache2/logs/domlogs/self-service.com', $now);
is($r_self_on->{status}, 'disabled_site', '.trapguard-disable marker honored when allow_user_optout_file=true');

# 4. Honeypot respects disabled_users / disabled_domains and cleans up newly disabled accounts
my ($dep, $skip, $herr) = TrapGuard::Honeypot::deploy(
    config => $cfg,
    paths  => TrapGuard::Honeypot::default_paths(),
    marker => 'tgdecoytest999',
    skip_imunify_ignore => 1,
);
ok(!defined $herr, 'honeypot deploy succeeded');
is($dep, 1, 'honeypot deployed ONLY to active otheracct (skipped disabled clientacct & opted-out selfacct)');
ok(-f File::Spec->catfile($doc_c2, 'login.php'), 'decoy planted in active otheracct docroot');
ok(!-f File::Spec->catfile($doc_c1_a, 'login.php'), 'decoy NOT planted in disabled clientacct docroot');
ok(!-f File::Spec->catfile($doc_self, 'login.php'), 'decoy NOT planted in self-service opted-out docroot');

# Now disable otheracct -> remove_for_disabled() automatically cleans up its decoy!
$cfg->{disabled_users} = ['clientacct', 'dauser', 'otheracct'];
my $hp_rm = TrapGuard::Honeypot::remove_for_disabled(
    config => $cfg,
    paths  => TrapGuard::Honeypot::default_paths(),
    skip_imunify_ignore => 1,
);
is($hp_rm, 1, 'remove_for_disabled cleaned up decoy when otheracct was disabled');
ok(!-f File::Spec->catfile($doc_c2, 'login.php'), 'decoy login.php removed cleanly from disabled otheracct docroot');

# 5. CLI commands: disable-domain, enable-domain, disable-user, enable-user, disabled --json
my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
my $run_ctl = sub {
    open my $fh, '-|', $^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $ctl, @_ or die $!;
    local $/; my $o = <$fh>; close $fh;
    return ($? >> 8, $o // '');
};

my ($rc, $out) = $run_ctl->('disable-domain', 'new-optout.example.com');
is($rc, 0, 'CLI disable-domain exits 0');
($rc, $out) = $run_ctl->('disable-user', 'otheracct');
is($rc, 0, 'CLI disable-user exits 0');
($rc, $out) = $run_ctl->('disabled', '--json');
is($rc, 0, 'CLI disabled --json exits 0');
my $dj = eval { JSON::PP->new->utf8->decode($out) };
ok((grep { $_ eq 'new-optout.example.com' } @{$dj->{disabled_domains}}), 'CLI disabled --json includes disabled domain');
ok((grep { $_ eq 'otheracct' } @{$dj->{disabled_users}}), 'CLI disabled --json includes disabled cPanel user');
($rc, $out) = $run_ctl->('enable-domain', 'new-optout.example.com');
is($rc, 0, 'CLI enable-domain exits 0');
($rc, $out) = $run_ctl->('enable-user', 'otheracct');
is($rc, 0, 'CLI enable-user exits 0');

# 6. WHM / DirectAdmin / Standalone Admin UI POST actions & HTML rendering
my $csrf = TrapGuard::UI::csrf_token($paths, 'cpsess_optout');
my $st_dis = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    body        => "csrf_token=$csrf&tab=allowlist&action=disable_user&username=otheracct",
    session_key => 'cpsess_optout',
);
my $html_dis = TrapGuard::UI::render_body($st_dis);
like($html_dis, qr/TrapGuard disabled for account &#39;otheracct&#39;/, 'Admin UI disable_user POST action succeeds with CSRF');
like($html_dis, qr/Disable TrapGuard for Specific Domains, cPanel Users or Resellers/, 'Admin UI renders Disabled Domains, cPanel Users & Resellers card');

my $st_en = TrapGuard::UI::handle_request(
    paths       => $paths,
    method      => 'POST',
    body        => "csrf_token=$csrf&tab=allowlist&action=enable_user&username=otheracct",
    session_key => 'cpsess_optout',
);
my $html_en = TrapGuard::UI::render_body($st_en);
like($html_en, qr/TrapGuard re-enabled for account &#39;otheracct&#39;/, 'Admin UI enable_user POST action succeeds');

done_testing();
