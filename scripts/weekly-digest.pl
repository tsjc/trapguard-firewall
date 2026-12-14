#!/usr/bin/env perl
# Weekly HTML executive security digest generator from blocks.jsonl (#379, #642)
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use POSIX qw(strftime);
use TrapGuard::Config ();
use TrapGuard::CSF ();

my $paths = TrapGuard::Config::default_paths();
my $hist  = $ARGV[0] || $paths->{history_file};
my $stats = TrapGuard::CSF::compute_stats($hist);
my $date  = strftime('%Y-%m-%d', gmtime());

print "<!DOCTYPE html><html><head><meta charset='utf-8'><title>TrapGuard Weekly Digest — $date</title></head>"
    . "<body style='font-family:system-ui,sans-serif;max-width:640px;margin:20px auto;color:#0f172a'>"
    . "<h2>TrapGuard Firewall — Weekly Security Digest ($date)</h2>"
    . "<p>Total Blocked Attacks: <strong>" . int($stats->{total_blocks} || 0) . "</strong> | "
    . "Unique Attacker IPs: <strong>" . int($stats->{unique_ips} || 0) . "</strong> | "
    . "Last 24h: <strong>" . int($stats->{last_24h} || 0) . "</strong></p>"
    . "</body></html>\n";
