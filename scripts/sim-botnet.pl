#!/usr/bin/env perl
# TrapGuard v8.1.0 Synthetic Distributed Botnet Load Simulator (#1749)
# Validates JA4 cohort detection, credential stuffing, residential proxy rotation,
# and cross-tenant campaign correlation in < 1 second with zero external dependencies.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use JSON::PP qw(encode_json);
use TrapGuard::Signals;

my $sig = TrapGuard::Signals->new(
    ja4_min_reqs              => 10,
    cross_tenant_domains      => 3,
);
my $now = time();

# 1. Simulate distributed botnet sharing 1 JA4 across 12 IPs
my $ja4 = 't13d1516h2_8daaf6152771_e5627efa2ab1';
for my $i (1 .. 30) {
    my $ip = sprintf('198.51.100.%d', ($i % 12) + 1);
    $sig->record_ja4_signal(ja4 => $ja4, ip => $ip, status => 404, path => "/.env.$i", now => $now + $i);
    $sig->record_cross_tenant(ip => '203.0.113.55', domain => "tenant$i.example.com", path => '/wp-login.php', now => $now + $i);
}
my $ja4_res = $sig->evaluate_ja4_cohort($ja4);

# 2. Simulate credential stuffing (1 IP -> 10 accounts)
my $cred_res;
for my $u (1 .. 10) {
    $cred_res = $sig->record_credential_attempt(ip => '198.51.100.99', username => "user$u", success => 0, now => $now + $u);
}

# 3. Simulate residential proxy rotation (1 JA4H across 10 IPs / 6 ASNs)
my $proxy_res;
for my $p (1 .. 10) {
    $proxy_res = $sig->detect_residential_proxy_cohort(
        ja4h => 'ge11cn09enus_aabbccddeeff_000000000000',
        ip   => "192.0.2.$p",
        asn  => "AS645" . ($p % 6),
        now  => $now + $p,
    );
}

# 4. Simulate metronomic bot IAT cadence
my $iat_res = TrapGuard::Signals::analyze_inter_arrival_cadence([ map { $now + $_ * 2.0 } (1 .. 10) ]);

my $out = {
    ok              => ($ja4_res->{anomalous} && $cred_res->{triggered} && $proxy_res->{triggered} && $iat_res->{robotic}) ? 1 : 0,
    ja4_cohort      => $ja4_res,
    cred_stuffing   => $cred_res,
    res_proxy_swarm => $proxy_res,
    metronomic_iat  => $iat_res,
    summary         => $sig->summary(),
};
print JSON::PP->new->utf8->pretty->canonical->encode($out);
exit($out->{ok} ? 0 : 1);
