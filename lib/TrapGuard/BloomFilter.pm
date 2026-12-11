package TrapGuard::BloomFilter;

use strict;
use warnings;
use Digest::SHA qw(sha256);

# Zero-dependency pure-Perl Bloom filter using double-hashing (Kirsch-Mitzenmacher)
# Provides O(1) memory-compact pre-screening in front of large allowlists/blocklists.

sub new {
    my ($class, %opts) = @_;
    my $bits = int($opts{bits} || 65536);
    $bits = 1024 if $bits < 1024;
    my $k = int($opts{hashes} || 4);
    $k = 2 if $k < 2;
    $k = 10 if $k > 10;
    my $vec = '';
    vec($vec, $bits - 1, 1) = 0;
    return bless {
        bits   => $bits,
        hashes => $k,
        vec    => $vec,
        count  => 0,
    }, $class;
}

sub _indices {
    my ($self, $item) = @_;
    my $digest = sha256($item);
    my ($h1, $h2) = unpack('NN', $digest);
    $h2 ||= 1;
    my $m = $self->{bits};
    my @idx;
    for my $i (0 .. $self->{hashes} - 1) {
        push @idx, (($h1 + ($i * $h2)) % $m);
    }
    return @idx;
}

sub add {
    my ($self, $item) = @_;
    return 0 unless defined $item && $item ne '';
    for my $bit ($self->_indices($item)) {
        vec($self->{vec}, $bit, 1) = 1;
    }
    $self->{count}++;
    return 1;
}

sub might_contain {
    my ($self, $item) = @_;
    return 0 unless defined $item && $item ne '' && $self->{count} > 0;
    for my $bit ($self->_indices($item)) {
        return 0 unless vec($self->{vec}, $bit, 1);
    }
    return 1;
}

sub count { return $_[0]->{count}; }

1;
