#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use Test::More;

use_ok('TrapGuard::CSF');

my $tmp      = tempdir(CLEANUP => 1);
my $mock_csf = File::Spec->catfile($tmp, 'mock_csf');
my $call_log = File::Spec->catfile($tmp, 'csf_calls.log');
my $hist     = File::Spec->catfile($tmp, 'blocks.jsonl');
my $pwn_file = File::Spec->catfile($tmp, 'pwned');

# Create executable mock CSF script
open my $mfh, '>', $mock_csf or die $!;
print {$mfh} <<"SH";
#!/usr/bin/env bash
echo "\$*" >> "$call_log"
if [[ "\$2" == "203.0.113.250" ]]; then
    echo "deny failed: 203.0.113.250 is already in csf.deny"
    exit 0
fi
if [[ "\$2" == "203.0.113.251" ]]; then
    echo "deny failed: 203.0.113.251 is in csf.allow"
    exit 0
fi
echo "Adding \$2 to csf.deny and iptables DROP..."
exit 0
SH
close $mfh;
chmod 0755, $mock_csf;

# 1. Permanent Ban (-d)
my $csf = TrapGuard::CSF->new(
    csf_bin      => $mock_csf,
    ban_mode     => 'permanent',
    dry_run      => 0,
    cooldown_sec => 300,
    history_file => $hist,
);

my $r1 = $csf->ban_ip(
    ip     => '203.0.113.10',
    domain => 'example.com',
    path   => '/passwords.txt',
    rule   => 'passwords.txt',
    method => 'GET',
    status => 404,
);
ok($r1->{ok}, 'permanent ban succeeded');
is($r1->{status}, 'blocked', 'status is blocked');

# 2. Cooldown deduplication (second hit does NOT invoke csf again)
my $r2 = $csf->ban_ip(
    ip     => '203.0.113.10',
    domain => 'example.com',
    path   => '/backup.zip',
    rule   => 'backup.zip',
);
is($r2->{status}, 'cooldown', 'second hit suppressed by cooldown');

# 3. Shell-injection safety in path/domain/rule
my $r3 = $csf->ban_ip(
    ip     => '203.0.113.11',
    domain => 'evil.com;touch ' . $pwn_file,
    path   => '/passwords.txt`touch ' . $pwn_file . '`$(touch ' . $pwn_file . ')',
    rule   => 'passwords.txt',
);
ok($r3->{ok}, 'banned IP even with malicious metacharacters in path/domain');
ok(!-e $pwn_file, 'NO shell command injection occurred');

# 4. Already blocked & csf.allow responses handled gracefully
my $r4 = $csf->ban_ip(ip => '203.0.113.250', domain => 'a.com', path => '/backup.zip', rule => 'backup.zip');
is($r4->{status}, 'already_blocked', 'recognizes already in csf.deny');

my $r5 = $csf->ban_ip(ip => '203.0.113.251', domain => 'a.com', path => '/backup.zip', rule => 'backup.zip');
is($r5->{status}, 'csf_allowed', 'recognizes is in csf.allow');

# 5. Temporary Ban (-td)
my $csf_temp = TrapGuard::CSF->new(
    csf_bin      => $mock_csf,
    ban_mode     => 'temporary',
    temp_ban_ttl => 3600,
    dry_run      => 0,
    history_file => $hist,
);
my $r6 = $csf_temp->ban_ip(ip => '198.51.100.33', domain => 'shop.com', path => '/.env', rule => '.env');
ok($r6->{ok}, 'temporary ban succeeded');
is($r6->{action}, 'temporary', 'action recorded as temporary');

# 6. Dry-Run Mode (never invokes mock_csf)
my $csf_dry = TrapGuard::CSF->new(
    csf_bin      => $mock_csf,
    ban_mode     => 'permanent',
    dry_run      => 1,
    history_file => $hist,
);
my $r7 = $csf_dry->ban_ip(ip => '198.51.100.99', domain => 'dry.com', path => '/passwords.txt', rule => 'passwords.txt');
is($r7->{status}, 'dry_run', 'dry run returns dry_run status');

# 7. Unban (-dr and -tr)
my $u1 = $csf->unban_ip('203.0.113.10');
ok($u1->{ok}, 'unban succeeded');
ok(!$csf->in_cooldown('203.0.113.10'), 'unban clears cooldown cache');

# Verify exact mock CSF invocations
open my $lfh, '<', $call_log or die $!;
my @calls = map { chomp; $_ } <$lfh>;
close $lfh;

like($calls[0], qr/\A-d 203\.0\.113\.10 TrapGuard: \/passwords\.txt on example\.com/, 'first call is csf -d');
like($calls[4], qr/\A-td 198\.51\.100\.33 3600 TrapGuard: \/.env on shop\.com/,       'temp ban calls csf -td with TTL');
is($calls[5], '-dr 203.0.113.10', 'unban runs csf -dr');
is($calls[6], '-tr 203.0.113.10', 'unban runs csf -tr');
ok(!grep({ /198\.51\.100\.99/ } @calls), 'dry-run IP was never sent to CSF');

# 8. History & Stats
my $events = TrapGuard::CSF::read_history($hist, limit => 50);
ok(scalar(@{$events}) >= 6, 'history recorded events');

my $filtered = TrapGuard::CSF::read_history($hist, search => 'shop.com');
is(scalar(@{$filtered}), 1, 'search filter works');
is($filtered->[0]{ip}, '198.51.100.33', 'filtered IP matches');

my $stats = TrapGuard::CSF::compute_stats($hist);
is($stats->{dry_run_matches}, 1, 'counts dry-run matches');
is($stats->{unbans},          1, 'counts unbans');
ok($stats->{total_blocked} >= 4, 'counts total blocked');

done_testing();
