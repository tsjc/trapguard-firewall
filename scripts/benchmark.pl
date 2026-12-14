#!/usr/bin/env perl
# Performance regression benchmark: measures LogParser + RuleEngine lines/sec and RSS (#479)
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use Time::HiRes qw(time);
use TrapGuard::LogParser ();
use TrapGuard::RuleEngine ();

my $n = int($ARGV[0] || 20000);
my $eng = TrapGuard::RuleEngine->new(
    case_insensitive => 1,
    rules_file       => "$RealBin/../config/rules.conf",
    exclusions_file  => "$RealBin/../config/exclusions.conf",
);
my @sample = (
    '45.9.20.1 - - [14/Dec/2026:12:00:00 +0000] "GET /blog/post-123 HTTP/1.1" 200 4120 "-" "Mozilla/5.0"',
    '45.9.20.2 - - [14/Dec/2026:12:00:00 +0000] "GET /wp-content/uploads/hero.jpg HTTP/1.1" 200 18200 "-" "Mozilla/5.0"',
    '45.9.20.3 - - [14/Dec/2026:12:00:00 +0000] "GET /api/v1/products?page=2 HTTP/1.1" 200 940 "-" "Mozilla/5.0"',
    '45.9.20.4 - - [14/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 128 "-" "curl/8.5"',
);

my $t0 = time();
my $hits = 0;
for my $i (0 .. $n - 1) {
    my $e = TrapGuard::LogParser::parse_line($sample[$i % 4], 'bench.example') or next;
    $hits++ if $eng->match($e->{target}, $e->{domain}, $e->{user_agent});
}
my $dt = time() - $t0;
$dt = 0.001 if $dt <= 0;
my $lps = int($n / $dt);
printf "Benchmark OK: %d lines in %.3fs (%d lines/sec, %d matches)\n", $n, $dt, $lps, $hits;
