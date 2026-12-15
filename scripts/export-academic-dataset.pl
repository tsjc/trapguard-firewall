#!/usr/bin/env perl
# Anonymized academic security dataset exporter (#930, #1450)
use strict;
use warnings;
use Digest::SHA qw(sha256_hex);
use JSON::PP ();

my ($in_jsonl, $salt) = @ARGV;
die "Usage: $0 <blocks.jsonl> [hmac-salt]\n" unless defined $in_jsonl && -f $in_jsonl;
$salt //= 'trapguard-academic-dataset-v1';

my $json = JSON::PP->new->utf8->canonical(1);
open my $fh, '<', $in_jsonl or die $!;
my @out;
while (my $line = <$fh>) {
    next unless $line =~ /\S/;
    my $rec = eval { $json->decode($line) };
    next unless ref($rec) eq 'HASH' && defined $rec->{ip};
    push @out, {
        anon_ip_hash => substr(sha256_hex("$salt:" . $rec->{ip}), 0, 16),
        iso_time     => ($rec->{iso_time} // ''),
        rule         => ($rec->{rule} // ''),
        path         => ($rec->{path} // ''),
        status       => int($rec->{status} || 0),
        threat_score => int($rec->{threat_score} || 0),
    };
}
close $fh;
print $json->pretty(1)->encode({ schema => 'trapguard-academic-v1', count => scalar(@out), records => \@out });
