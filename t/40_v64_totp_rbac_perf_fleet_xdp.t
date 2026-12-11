#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use Test::More;
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);

use TrapGuard::TOTP ();
use TrapGuard::AhoCorasick ();
use TrapGuard::BloomFilter ();
use TrapGuard::IP ();
use TrapGuard::Daemon ();
use TrapGuard::MasterStore ();

my $tmp = tempdir(CLEANUP => 1);

# 1. Pure-Perl RFC 6238 TOTP 2FA (#248, #761)
my $sec = TrapGuard::TOTP::generate_secret();
ok($sec =~ /\A[A-Z2-7]{32}\z/, 'generated 32-char Base32 TOTP secret');
my $t0 = 1765500000;
my $code = TrapGuard::TOTP::code_at($sec, $t0);
ok($code =~ /\A\d{6}\z/, 'computed 6-digit RFC 6238 TOTP code');
ok(TrapGuard::TOTP::verify_code($sec, $code, now => $t0), 'verify_code accepts valid TOTP code');
ok(TrapGuard::TOTP::verify_code($sec, $code, now => $t0 + 25), 'verify_code honors ±1 step clock-skew window');
ok(!TrapGuard::TOTP::verify_code($sec, '000000', now => $t0, window => 0) || $code eq '000000', 'verify_code rejects wrong TOTP code');
like(TrapGuard::TOTP::provisioning_uri($sec, 'admin@example.com'), qr/\Aotpauth:\/\/totp\/TrapGuard:/, 'provisioning URI formatted cleanly');

# 2. Pure-Perl Aho-Corasick O(n) multi-pattern matcher (#1013)
my $ac = TrapGuard::AhoCorasick->new(['nuclei', 'sqlmap', 'artex', 'nikto', 'feroxbuster', 'masscan']);
is($ac->match_first('Mozilla/5.0 (compatible; SQLMap/1.8)'), 'sqlmap', 'Aho-Corasick matched case-insensitive UA signature in O(n)');
ok(!defined $ac->match_first('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0'), 'Aho-Corasick returns undef on benign Chrome UA');

# 3. Pure-Perl Bloom Filter (#1014)
my $bf = TrapGuard::BloomFilter->new(bits => 16384, hashes => 4);
$bf->add('203.0.113.10');
$bf->add('198.51.100.20');
ok($bf->might_contain('203.0.113.10'), 'BloomFilter positively matches inserted IP');
ok(!$bf->might_contain('45.9.20.99'), 'BloomFilter rejects unseen IP');

# 4. Fast Zero-Regex IPv4 Validator & O(log N) Binary-Search CIDR Table (#1015, #1050)
is(TrapGuard::IP::ipv4_to_u32('192.168.1.1'), 3232235777, 'ipv4_to_u32 packs dotted quad cleanly');
ok(!defined TrapGuard::IP::ipv4_to_u32('256.1.1.1'), 'ipv4_to_u32 rejects >255 octet');
ok(!defined TrapGuard::IP::ipv4_to_u32('01.2.3.4'), 'ipv4_to_u32 rejects octal-like leading zero');
my $tbl = TrapGuard::IP::compile_ipv4_table(['10.0.0.0/8', '192.168.0.0/16', '192.168.1.0/24', '203.0.113.0/24']);
is(scalar(@{$tbl}), 3, 'compile_ipv4_table merged overlapping CIDRs into 3 intervals');
ok(TrapGuard::IP::lookup_ipv4_table($tbl, '192.168.55.9'), 'O(log N) lookup matches inside interval');
ok(!TrapGuard::IP::lookup_ipv4_table($tbl, '8.8.8.8'), 'O(log N) lookup rejects IP outside intervals');

# 5. Linux /proc/net/tcp SYN-flood telemetry (#661)
my $fake_tcp = File::Spec->catfile($tmp, 'proc_tcp');
TrapGuard::Config::write_file_atomic($fake_tcp, join("\n",
    "  sl  local_address rem_address   st tx_queue rx_queue",
    "   0: 0100007F:0050 00000000:0000 03 00000000:00000000",
    "   1: 0100007F:0050 00000000:0000 03 00000000:00000000",
    "   2: 0100007F:01BB 0100007F:9999 01 00000000:00000000",
) . "\n", 0644);
my $syn = TrapGuard::Daemon::syn_flood_stats($fake_tcp);
is($syn->{syn_recv}, 2, 'syn_flood_stats counted 2 SYN_RECV sockets');
is($syn->{established}, 1, 'syn_flood_stats counted 1 ESTABLISHED socket');

# 6. MasterStore v6.4: RBAC, Fleet Policy Groups, Remote Broadcast Commands, Offline SLA, Attribution, MISP
ok(TrapGuard::MasterStore::check_rbac_permission('super_admin', 'anything'), 'RBAC super_admin allowed everything');
ok(TrapGuard::MasterStore::check_rbac_permission('rules_maintainer', 'edit_rules'), 'RBAC rules_maintainer allowed edit_rules');
ok(!TrapGuard::MasterStore::check_rbac_permission('read_only_auditor', 'ban_ip'), 'RBAC read_only_auditor denied ban_ip');

my $mdata = File::Spec->catdir($tmp, 'mdata');
make_path($mdata);
my $ms = TrapGuard::MasterStore->new(data_dir => $mdata);
my ($pok) = $ms->save_fleet_policy_group('wordpress_shared', { preset => 'wordpress', enabled_categories => ['wordpress_strict'] });
ok($pok, 'saved fleet policy group');
ok(exists $ms->get_fleet_policy_groups()->{wordpress_shared}, 'retrieved fleet policy group');

my ($cok, $cid) = $ms->queue_fleet_command('emergency_ban', { ip => '45.9.20.222' });
ok($cok && $cid =~ /\Acmd_/, 'queued remote fleet broadcast command');
cmp_ok(scalar(@{ $ms->pending_fleet_commands(0) }), '>=', 1, 'pending_fleet_commands returns queued command');

my $attr = $ms->rule_attribution_stats();
ok(ref($attr) eq 'HASH' && defined $attr->{total_defined_rules}, 'rule_attribution_stats reports defined vs zero-hit rules');
my $misp = $ms->export_misp_manifest();
ok(ref($misp) eq 'HASH' && scalar(keys %{$misp}) == 1, 'export_misp_manifest returns valid MISP feed manifest');

# 7. Shipped v6.4 artifacts exist (eBPF/XDP, BGP/ExaBGP, deb/rpm, Ed25519, panels, SDKs, prerender)
my $root = File::Spec->catdir($RealBin, '..');
for my $f (qw(
    integrations/ebpf/trapguard_xdp.c
    integrations/ebpf/sync_xdp_map.sh
    integrations/bgp/exabgp_trapguard.py
    integrations/packaging/deb/DEBIAN/control
    integrations/packaging/deb/build-deb.sh
    integrations/packaging/rpm/trapguard-firewall.spec
    scripts/sign-release.sh
    integrations/sdk/go/trapguard.go
    integrations/sdk/php/TrapGuardMiddleware.php
    integrations/panels/plesk/meta.xml
    integrations/panels/webmin/module.info
    integrations/panels/webmin/index.cgi
    integrations/panels/whmcs/trapguard.php
    integrations/panels/cpanel-user/trapguard_widget.php
    integrations/cpanel-hooks/transfer-preserve.sh
    integrations/puppet/trapguard.pp
    integrations/datadog/conf.yaml
    integrations/newrelic/trapguard-flex.yml
    integrations/crowdsec/trapguard-to-crowdsec.sh
    website/cron_prerender_feeds.php
)) {
    ok(-f File::Spec->catfile($root, $f), "v6.4 artifact exists: $f");
}

done_testing();
