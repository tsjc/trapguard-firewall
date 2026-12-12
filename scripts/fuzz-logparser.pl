#!/usr/bin/env perl
# Fuzzing harness for TrapGuard::LogParser & TrapGuard::RuleEngine (#1456)
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use TrapGuard::LogParser ();
use TrapGuard::RuleEngine ();

my $iters = int($ARGV[0] || 2000);
my $eng   = TrapGuard::RuleEngine->new(rules_text => "/.env\n/wp-login.php\nregex:(?i)union\\s+select\nua:sqlmap\n");
srand(20261212);

my @chars = ('a'..'z', 'A'..'Z', '0'..'9', '/', '.', '?', '&', '=', '%', '"', "'", ' ', "\t", "\x00", "\xff", '[', ']', '{', '}', '\\');
for my $i (1 .. $iters) {
    my $len  = int(rand(320)) + 1;
    my $line = join('', map { $chars[int(rand(@chars))] } 1 .. $len);
    my $parsed = eval { TrapGuard::LogParser::parse_line($line, 'fuzz.test') };
    die "LogParser crashed on iter $i: $@" if $@;
    if (defined $parsed) {
        eval { $eng->match_request($parsed->{target} // '/', 'fuzz.test', $parsed->{user_agent} // '', method => $parsed->{method}, status => $parsed->{status}) };
        die "RuleEngine crashed on iter $i: $@" if $@;
    }
}
print "Fuzz OK: $iters randomized lines parsed with 0 crashes\n";
exit 0;
