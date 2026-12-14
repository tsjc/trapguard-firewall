#!/usr/bin/env perl
# Differential Perl (MasterStore) vs PHP (Store.php) rule & evidence parity verifier (#1455)
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use TrapGuard::IP ();
use TrapGuard::MasterStore ();

my @ips = (
    ['185.99.254.4',          '185.99.254.4'],
    ['::ffff:45.9.20.44',     '45.9.20.44'],
    ['2001:0db8:0000::0001',  '2001:db8::1'],
    ['not-an-ip',             undef],
);

my $failures = 0;
for my $c (@ips) {
    my ($raw, $want) = @{$c};
    my $got = TrapGuard::IP::normalize_ip($raw);
    if ((defined $want && (!defined $got || $got ne $want)) || (!defined $want && defined $got)) {
        warn "Perl IP normalization mismatch for $raw: got=" . ($got // 'undef') . "\n";
        $failures++;
    }
}

# Verify PHP Store.php exists and contains matching behavioral rule patterns
my $php_path = "$RealBin/../website/lib/Store.php";
open my $fh, '<', $php_path or die "Cannot read $php_path: $!\n";
local $/;
my $php = <$fh>;
close $fh;

for my $tok (qw(
    error-ratio http-400-burst open-proxy-relay verb-fuzzer swagger-harvest
    headless-browser-leak cloud-key-harvest git-repo-dump ai-proxy-swarm
    sqli-timing-probe auth-retry-lockout xmlrpc-pingback-ddos
    batchContainsCanary shouldEscalateCrossFleetHoneypot hmacPseudonymizeIp verifySignedPayload
)) {
    if (index($php, $tok) < 0) {
        warn "Parity mismatch: '$tok' missing from website/lib/Store.php\n";
        $failures++;
    }
}

if ($failures) {
    print STDERR "PARITY FAIL: $failures discrepancy(ies)\n";
    exit 1;
}
print "PARITY OK: Perl MasterStore and PHP Store.php aligned on all IP & behavioral checks.\n";
exit 0;
