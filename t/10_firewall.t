#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use Test::More;

use TrapGuard::Config ();
use TrapGuard::Firewall ();

my $tmp      = tempdir(CLEANUP => 1);
my $mock_dir = File::Spec->catdir($tmp, 'bin');
mkdir $mock_dir;

sub mock_bin {
    my ($name, $code) = @_;
    my $path = File::Spec->catfile($mock_dir, $name);
    open my $fh, '>', $path or die $!;
    print {$fh} "#!/usr/bin/env bash\n$code\n";
    close $fh;
    chmod 0755, $path;
    return $path;
}

my $iptables_log = File::Spec->catfile($tmp, 'iptables.calls');
my $ip6_log      = File::Spec->catfile($tmp, 'ip6tables.calls');
my $f2b_log      = File::Spec->catfile($tmp, 'fail2ban-client.calls');

my $ip6_path = mock_bin 'ip6tables', qq{echo "\$*" >> "$ip6_log"; exit 0;};
my $ipt_path = mock_bin 'iptables', qq{
echo "\$*" >> "$iptables_log"
# emulate "-C ... check": fail (rc 1) when checking so inserts proceed
if [[ "\$1" == "-C" ]]; then exit 1; fi
exit 0;
};
my $f2b_path = mock_bin 'fail2ban-client', qq{
echo "\$*" >> "$f2b_log"
if [[ "\$1" == "ping" ]]; then echo "Server reply: pong"; exit 0; fi
if [[ "\$2" == "missingjail" ]]; then echo "Jail 'missingjail' is not valid"; exit 2; fi
if [[ "\$3" == "banip" && "\$4" == "203.0.113.200" ]]; then echo "Sorry but the IP 203.0.113.200 is already banned"; exit 1; fi
echo "OK"; exit 0;
};

$ENV{PATH} = "$mock_dir:$ENV{PATH}";

# ---------------------------------------------------------------------------
# 1. Driver resolution
# ---------------------------------------------------------------------------
ok(
    (grep { $_ eq TrapGuard::Firewall::resolve_driver('auto') } @{TrapGuard::Firewall::available_drivers()}),
    'auto resolves to an available backend',
);
is(TrapGuard::Firewall::resolve_driver('iptables'), 'iptables',  'explicit driver honored');
is(TrapGuard::Firewall::resolve_driver(''),        'noop',       'empty falls to noop');
ok(-x TrapGuard::Firewall::find_binary('ip6tables'), 'find_binary locates ip6tables');

# ---------------------------------------------------------------------------
# 2. iptables driver: insert v4+v6, dedupe-check, expiry sweep
# ---------------------------------------------------------------------------
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver}       = 'iptables';
$cfg->{ban_mode}     = 'temporary';
$cfg->{temp_ban_ttl} = 60;
$cfg->{cooldown_sec} = 0;

my $fw = TrapGuard::Firewall->new(config => $cfg, data_dir => $tmp);
is($fw->driver, 'iptables', 'driver resolved');

my $now = time();
my $r1 = $fw->ban_ip(ip => '203.0.113.5', domain => 'a.com', path => '/.env', rule => '.env', now => $now);
is($r1->{status}, 'blocked', 'iptables v4 ban ok');
my @calls = _slurp($iptables_log);
ok((grep { /\A-I INPUT 1 -s 203\.0\.113\.5 -j DROP/ } @calls), 'insert rule invoked');

# IPv6 ban via ip6tables
my $r2 = $fw->ban_ip(ip => '2001:db8::99', domain => 'a.com', path => '/x', rule => 'r', now => $now);
ok((grep { /2001:db8::99/ } _slurp($ip6_log)), 'ip6tables used for IPv6');

# Pending expiry tracking + sweep
is($fw->iptables_pending >= 2, 1, 'expiry bookkeeping tracks temporary bans');
my $swept = $fw->sweep_expired($now + 3600);
is($swept >= 2, 1, 'sweep removed expired temporary bans');
ok((grep { /\A-D INPUT -s 203\.0\.113\.5 -j DROP/ } _slurp($iptables_log)), 'expiry sweep deletes rules');
is($fw->iptables_pending, 0, 'state cleared after sweep');

# Permanent mode: no expiry tracked
$cfg->{ban_mode} = 'permanent';
$cfg->{cooldown_sec} = 0;
my $fw2 = TrapGuard::Firewall->new(config => $cfg, data_dir => $tmp);
$fw2->ban_ip(ip => '198.51.100.7', domain => 'a', path => '/', rule => 'r', now => $now);
is($fw2->iptables_pending, 0, 'permanent bans not expiry-tracked');

# ---------------------------------------------------------------------------
# 3. fail2ban driver: happy path, already-banned parse, bad-jail error
# ---------------------------------------------------------------------------
$cfg = TrapGuard::Config::defaults();
$cfg->{driver}       = 'fail2ban';
$cfg->{f2b_jail}     = 'trapguard';
$cfg->{cooldown_sec} = 0;
my $fw3 = TrapGuard::Firewall->new(config => $cfg, data_dir => $tmp);

my $f1 = $fw3->ban_ip(ip => '203.0.113.10', domain => 'a', path => '/', rule => 'r', now => $now);
is($f1->{status}, 'blocked', 'fail2ban ban ok');
ok((grep { /\Aset trapguard banip 203\.0\.113\.10\z/ } _slurp($f2b_log)), 'fail2ban-client set jail banip invoked');

my $f2 = $fw3->ban_ip(ip => '203.0.113.200', domain => 'a', path => '/', rule => 'r', now => $now + 4000);
is($f2->{status}, 'already_blocked', '"already banned" recognized');

my $fw3b = TrapGuard::Firewall->new(config => { %{$cfg}, f2b_jail => 'missingjail' }, data_dir => $tmp);
$fw3b->{_cooldown} = {};
my $f3 = $fw3b->ban_ip(ip => '203.0.113.11', domain => 'a', path => '/', rule => 'r', now => $now + 5000);
is($f3->{status}, 'csf_error', 'missing jail surfaces error');
like($f3->{message}, qr/jail/i, 'error message mentions jail');

# Unban via fail2ban
my $u = $fw3->unban_ip('203.0.113.10');
ok($u->{ok}, 'fail2ban unban ok');
ok((grep { /\Aset trapguard unbanip 203\.0\.113\.10\z/ } _slurp($f2b_log)), 'unbanip invoked');

# ---------------------------------------------------------------------------
# 4. noop driver: never executes, records history
# ---------------------------------------------------------------------------
unlink $iptables_log;
$cfg = TrapGuard::Config::defaults();
$cfg->{driver}       = 'noop';
$cfg->{cooldown_sec} = 0;
my $fw4 = TrapGuard::Firewall->new(config => $cfg, data_dir => $tmp,
    history_file => File::Spec->catfile($tmp, 'blocks.jsonl'));

my $n1 = $fw4->ban_ip(ip => '203.0.113.44', domain => 'a', path => '/x', rule => 'r', now => $now);
is($n1->{status}, 'dry_run', 'noop driver yields dry-run status');
ok(!-e $iptables_log, 'noop never touched iptables');

my $hist = TrapGuard::CSF::read_history($fw4->{history_file}, search => '203.0.113.44');
is(scalar @{$hist}, 1, 'noop still records history event');
is($hist->[0]{driver}, 'noop', 'event tagged with driver');

# ---------------------------------------------------------------------------
# 5. Shared history schema parity (event fields from all drivers)
# ---------------------------------------------------------------------------
for my $evt (@{$hist}) {
    for my $key (qw(ts iso_time ip domain path method status rule action driver ban_mode ttl csf_ok message user_agent)) {
        ok(exists $evt->{$key}, "history event has '$key'");
    }
}

done_testing();

sub _slurp {
    my ($p) = @_;
    return () unless defined $p && -f $p;
    open my $fh, '<', $p or return ();
    my @l = map { chomp; $_ } <$fh>;
    close $fh;
    return @l;
}
