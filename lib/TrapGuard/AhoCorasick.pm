package TrapGuard::AhoCorasick;

use strict;
use warnings;

# Zero-dependency pure-Perl Aho-Corasick multi-pattern string matcher
# Evaluates 1,000+ literal User-Agent or substring signatures in strict O(n) time.

sub new {
    my ($class, $patterns, %opts) = @_;
    my $ci = defined $opts{case_insensitive} ? $opts{case_insensitive} : 1;
    my $self = bless {
        ci    => $ci ? 1 : 0,
        goto  => [ {} ],
        fail  => [ 0 ],
        out   => [ [] ],
        count => 0,
    }, $class;

    if (ref($patterns) eq 'ARRAY') {
        $self->add_pattern($_) for @{$patterns};
        $self->compile();
    }
    return $self;
}

sub add_pattern {
    my ($self, $raw) = @_;
    return 0 unless defined $raw && $raw ne '';
    my $pat = $self->{ci} ? lc($raw) : $raw;
    my $state = 0;
    for my $ch (split //, $pat) {
        if (!exists $self->{goto}[$state]{$ch}) {
            my $next = scalar(@{$self->{goto}});
            $self->{goto}[$state]{$ch} = $next;
            push @{$self->{goto}}, {};
            push @{$self->{fail}}, 0;
            push @{$self->{out}},  [];
        }
        $state = $self->{goto}[$state]{$ch};
    }
    push @{$self->{out}[$state]}, $raw;
    $self->{count}++;
    return 1;
}

sub compile {
    my ($self) = @_;
    my @queue;
    for my $ch (keys %{$self->{goto}[0]}) {
        my $s = $self->{goto}[0]{$ch};
        $self->{fail}[$s] = 0;
        push @queue, $s;
    }
    while (@queue) {
        my $r = shift @queue;
        for my $ch (keys %{$self->{goto}[$r]}) {
            my $s = $self->{goto}[$r]{$ch};
            push @queue, $s;
            my $st = $self->{fail}[$r];
            while ($st != 0 && !exists $self->{goto}[$st]{$ch}) {
                $st = $self->{fail}[$st];
            }
            $self->{fail}[$s] = exists $self->{goto}[$st]{$ch} ? $self->{goto}[$st]{$ch} : 0;
            my $fout = $self->{out}[$self->{fail}[$s]];
            push @{$self->{out}[$s]}, @{$fout} if @{$fout};
        }
    }
    return 1;
}

sub match_first {
    my ($self, $text) = @_;
    return undef unless defined $text && $text ne '' && $self->{count} > 0;
    my $s = $self->{ci} ? lc($text) : $text;
    my $state = 0;
    my $goto  = $self->{goto};
    my $fail  = $self->{fail};
    my $out   = $self->{out};
    my $len   = length($s);
    for (my $i = 0; $i < $len; $i++) {
        my $ch = substr($s, $i, 1);
        while ($state != 0 && !exists $goto->[$state]{$ch}) {
            $state = $fail->[$state];
        }
        $state = exists $goto->[$state]{$ch} ? $goto->[$state]{$ch} : 0;
        return $out->[$state][0] if @{$out->[$state]};
    }
    return undef;
}

1;
