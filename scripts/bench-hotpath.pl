#!/usr/bin/env perl
# TrapGuard v8.1.0 Hot-Path Performance Micro-Benchmark Harness (#2301-#2395)
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Time::HiRes qw(time);
use JSON::PP qw(encode_json);

use TrapGuard::LogParser;
use TrapGuard::RuleEngine;
use TrapGuard::SemanticWAF;
use TrapGuard::Signals;
use TrapGuard::Labyrinth;

my $iters = 5000;
my $json_out = 0;
while (@ARGV) {
    my $a = shift @ARGV;
    if ($a eq '--iterations' && @ARGV) { $iters = int(shift @ARGV); }
    elsif ($a eq '--json')             { $json_out = 1; }
}
$iters = 100 if $iters < 100;

sub _bench {
    my ($name, $n, $cb) = @_;
    my @samples;
    my $sample_every = $n >= 500 ? int($n / 200) : 1;
    my $t0 = time();
    for my $i (1 .. $n) {
        if ($i % $sample_every == 0) {
            my $s0 = time();
            $cb->($i);
            push @samples, (time() - $s0) * 1_000_000; # microseconds
        } else {
            $cb->($i);
        }
    }
    my $dt = time() - $t0;
    $dt = 0.000001 if $dt <= 0;
    @samples = sort { $a <=> $b } @samples;
    my $p50 = @samples ? $samples[int($#samples * 0.50)] : 0;
    my $p95 = @samples ? $samples[int($#samples * 0.95)] : 0;
    my $p99 = @samples ? $samples[int($#samples * 0.99)] : 0;
    return {
        name       => $name,
        iterations => $n,
        elapsed_ms => sprintf('%.2f', $dt * 1000) + 0,
        ops_per_s  => int($n / $dt),
        p50_us     => sprintf('%.2f', $p50) + 0,
        p95_us     => sprintf('%.2f', $p95) + 0,
        p99_us     => sprintf('%.2f', $p99) + 0,
    };
}

my $sample_line = '198.51.100.42 - - [22/Dec/2026:12:00:00 +0000] "GET /wp-content/themes/app/style.css?v=1 HTTP/1.1" 200 1234 "-" "Mozilla/5.0"';
my %scratch;
my $re  = TrapGuard::RuleEngine->new(rules_file => "$FindBin::Bin/../config/rules.conf");
my $waf = TrapGuard::SemanticWAF->new(mode => 'balance', paranoia_level => 2, detection_paranoia_level => 3);
my $sig = TrapGuard::Signals->new();

my @results = (
    _bench('LogParser::parse_line_into', $iters, sub {
        TrapGuard::LogParser::parse_line_into($sample_line, '/var/log/apache2/domlogs/example.com', \%scratch);
    }),
    _bench('RuleEngine::match (benign)', $iters, sub {
        $re->match('/blog/2026/trapguard-launch', 'page=1', 'Mozilla/5.0', 'GET');
    }),
    _bench('RuleEngine::match (exploit)', $iters, sub {
        $re->match('/.env', '', 'curl/8.4.0', 'GET');
    }),
    _bench('SemanticWAF::analyze_request (benign)', int($iters / 2), sub {
        $waf->analyze_request(path => '/products/widget-42', query => 'sort=price&page=2', method => 'GET', user_agent => 'Mozilla/5.0');
    }),
    _bench('SemanticWAF::analyze_request (sqli)', int($iters / 2), sub {
        $waf->analyze_request(path => '/search', query => "q=1' UNION SELECT username,password FROM users--", method => 'GET');
    }),
    _bench('Signals::add_risk_signal', $iters, sub {
        my ($i) = @_;
        $sig->add_risk_signal('198.51.100.' . (($i % 200) + 1), 10, 'probe', 1766400000 + $i);
    }),
    _bench('Labyrinth::render_labyrinth_response', int($iters / 5), sub {
        my ($i) = @_;
        TrapGuard::Labyrinth::render_labyrinth_response(
            path   => "/tg-labyrinth/n$i",
            prefix => '/tg-labyrinth',
            secret => 'bench-secret',
            format => 'html',
            depth  => ($i % 5) + 1,
        );
    }),
);

if ($json_out) {
    print encode_json({ ok => JSON::PP::true, benchmarks => \@results }) . "\n";
} else {
    printf "TrapGuard v8.1.0 Hot-Path Micro-Benchmarks (iterations=%d)\n", $iters;
    printf "%-40s %10s %9s %9s %9s\n", 'Benchmark', 'ops/sec', 'p50(us)', 'p95(us)', 'p99(us)';
    for my $r (@results) {
        printf "%-40s %10d %9.2f %9.2f %9.2f\n",
            $r->{name}, $r->{ops_per_s}, $r->{p50_us}, $r->{p95_us}, $r->{p99_us};
    }
}
exit 0;
