package TrapGuard::ShmRing;

use strict;
use warnings;
use Fcntl qw(:DEFAULT :flock SEEK_SET);
use File::Spec ();

# Fixed-slot binary shared-memory IPC ring buffer between trapguardd and trapguard-web (#694).
# Uses /dev/shm when writable on Linux (RAM-backed tmpfs, zero disk I/O), falling back
# transparently to $data_dir/ipc.ring on macOS/BSD or restricted containers.
#
# Binary layout:
#   Header (64 bytes):
#     0..7   magic    "TGRING01" (8 bytes)
#     8..11  version  uint32 network order (1)
#    12..15  capacity uint32 network order (default 256 slots)
#    16..19  slot_sz  uint32 network order (256 bytes)
#    20..27  seq      uint64-split (hi32, lo32) monotonic total writes
#    28..31  head     uint32 next write slot index (0 .. capacity-1)
#    32..35  count    uint32 valid slots populated (0 .. capacity)
#    36..63  reserved zero padding
#   Slot (256 bytes each):
#     0..7   seq      hi32, lo32
#     8..11  ts       uint32 epoch seconds
#    12..27  ev_type  16-byte NUL-padded ASCII (e.g. "block", "heartbeat")
#    28..75  ip       48-byte NUL-padded IPv4/IPv6
#    76..155 rule     80-byte NUL-padded rule id
#   156..255 domain  100-byte NUL-padded domain / summary

use constant {
    MAGIC        => 'TGRING01',
    FORMAT_VER   => 1,
    HEADER_SIZE  => 64,
    SLOT_SIZE    => 256,
    DEFAULT_CAP  => 256,
};

sub default_path {
    my ($data_dir) = @_;
    if ($^O eq 'linux' && -d '/dev/shm' && -w '/dev/shm' && (!defined $data_dir || $data_dir eq '/var/lib/trapguard')) {
        return '/dev/shm/trapguard-ipc.ring';
    }
    my $dir = defined $data_dir && $data_dir ne '' ? $data_dir : '/var/lib/trapguard';
    return File::Spec->catfile($dir, 'ipc.ring');
}

sub new {
    my ($class, %args) = @_;
    my $cap  = int($args{capacity} || DEFAULT_CAP);
    $cap = 16   if $cap < 16;
    $cap = 4096 if $cap > 4096;
    my $path = defined $args{path} && $args{path} ne ''
        ? $args{path}
        : default_path($args{data_dir});
    my $self = bless {
        path     => $path,
        capacity => $cap,
        slot_sz  => SLOT_SIZE,
    }, $class;
    return $self;
}

sub path     { return $_[0]->{path}; }
sub capacity { return $_[0]->{capacity}; }

sub _pack_header {
    my ($cap, $seq, $head, $count) = @_;
    my $hi = int($seq / 4294967296);
    my $lo = int($seq - $hi * 4294967296);
    my $hdr = pack('a8NNNNNNN', MAGIC, FORMAT_VER, $cap, SLOT_SIZE, $hi, $lo, $head, $count);
    return $hdr . ("\0" x (HEADER_SIZE - length($hdr)));
}

sub _unpack_header {
    my ($buf) = @_;
    return undef unless defined $buf && length($buf) >= HEADER_SIZE;
    my ($magic, $ver, $cap, $slot_sz, $hi, $lo, $head, $count) = unpack('a8NNNNNNN', $buf);
    return undef unless defined $magic && $magic eq MAGIC && $ver == FORMAT_VER;
    return undef unless $cap >= 16 && $cap <= 4096 && $slot_sz == SLOT_SIZE;
    return {
        version  => $ver,
        capacity => $cap,
        slot_sz  => $slot_sz,
        seq      => ($hi * 4294967296) + $lo,
        head     => $head % $cap,
        count    => ($count > $cap ? $cap : $count),
    };
}

sub _pack_slot {
    my ($seq, $ts, $ev_type, $ip, $rule, $domain) = @_;
    my $hi = int($seq / 4294967296);
    my $lo = int($seq - $hi * 4294967296);
    my $t  = defined $ev_type ? substr($ev_type, 0, 15) : 'event';
    my $i  = defined $ip      ? substr($ip, 0, 47)      : '';
    my $r  = defined $rule    ? substr($rule, 0, 79)    : '';
    my $d  = defined $domain  ? substr($domain, 0, 99)  : '';
    return pack('NNNa16a48a80a100', $hi, $lo, int($ts || CORE::time()), $t, $i, $r, $d);
}

sub _unpack_slot {
    my ($buf) = @_;
    return undef unless defined $buf && length($buf) >= SLOT_SIZE;
    my ($hi, $lo, $ts, $t, $i, $r, $d) = unpack('NNN Z16 Z48 Z80 Z100', $buf);
    return {
        seq    => ($hi * 4294967296) + $lo,
        ts     => $ts,
        type   => $t,
        ip     => $i,
        rule   => $r,
        domain => $d,
    };
}

sub _init_fh {
    my ($self, $fh) = @_;
    my $cap = $self->{capacity};
    truncate($fh, 0);
    sysseek($fh, 0, SEEK_SET);
    my $hdr = _pack_header($cap, 0, 0, 0);
    syswrite($fh, $hdr);
    my $zero_block = "\0" x (SLOT_SIZE * 16);
    my $rem = $cap;
    while ($rem > 0) {
        my $n = $rem >= 16 ? 16 : $rem;
        syswrite($fh, $n == 16 ? $zero_block : ("\0" x (SLOT_SIZE * $n)));
        $rem -= $n;
    }
    return { version => FORMAT_VER, capacity => $cap, slot_sz => SLOT_SIZE, seq => 0, head => 0, count => 0 };
}

sub push_event {
    my ($self, %ev) = @_;
    my $path = $self->{path};
    return 0 unless defined $path && $path ne '';
    return 0 if -l $path; # refuse symlink traversal

    my $fh;
    sysopen($fh, $path, O_RDWR | O_CREAT, 0640) or return 0;
    binmode($fh);
    flock($fh, LOCK_EX) or do { close $fh; return 0; };

    my $hbuf = '';
    sysseek($fh, 0, SEEK_SET);
    my $nr = sysread($fh, $hbuf, HEADER_SIZE);
    my $hdr = ($nr && $nr == HEADER_SIZE) ? _unpack_header($hbuf) : undef;
    $hdr = $self->_init_fh($fh) unless defined $hdr;

    my $cap   = $hdr->{capacity};
    my $seq   = $hdr->{seq} + 1;
    my $slot  = $hdr->{head} % $cap;
    my $head  = ($slot + 1) % $cap;
    my $count = $hdr->{count} < $cap ? ($hdr->{count} + 1) : $cap;

    my $slot_off = HEADER_SIZE + ($slot * SLOT_SIZE);
    my $sbuf = _pack_slot(
        $seq,
        $ev{ts}     // CORE::time(),
        $ev{type}   // 'block',
        $ev{ip}     // '',
        $ev{rule}   // '',
        $ev{domain} // '',
    );
    sysseek($fh, $slot_off, SEEK_SET);
    syswrite($fh, $sbuf);

    sysseek($fh, 0, SEEK_SET);
    syswrite($fh, _pack_header($cap, $seq, $head, $count));

    flock($fh, LOCK_UN);
    close $fh;
    return $seq;
}

sub read_latest {
    my ($self, $limit) = @_;
    my $path = $self->{path};
    return [] unless defined $path && -f $path && !-l $path;

    my $fh;
    sysopen($fh, $path, O_RDONLY) or return [];
    binmode($fh);
    flock($fh, LOCK_SH) or do { close $fh; return []; };

    my $hbuf = '';
    sysseek($fh, 0, SEEK_SET);
    my $nr = sysread($fh, $hbuf, HEADER_SIZE);
    my $hdr = ($nr && $nr == HEADER_SIZE) ? _unpack_header($hbuf) : undef;
    if (!defined $hdr || $hdr->{count} == 0) {
        flock($fh, LOCK_UN);
        close $fh;
        return [];
    }

    my $cap = $hdr->{capacity};
    my $want = defined $limit && $limit > 0 ? int($limit) : $hdr->{count};
    $want = $hdr->{count} if $want > $hdr->{count};

    my @out;
    for my $i (1 .. $want) {
        my $idx = ($hdr->{head} - $i) % $cap;
        my $off = HEADER_SIZE + ($idx * SLOT_SIZE);
        my $sbuf = '';
        sysseek($fh, $off, SEEK_SET);
        my $sr = sysread($fh, $sbuf, SLOT_SIZE);
        next unless defined $sr && $sr == SLOT_SIZE;
        my $rec = _unpack_slot($sbuf);
        push @out, $rec if defined $rec && $rec->{seq} > 0;
    }

    flock($fh, LOCK_UN);
    close $fh;
    return \@out;
}

sub stats {
    my ($self) = @_;
    my $path = $self->{path};
    return { exists => 0, path => $path, seq => 0, count => 0, capacity => $self->{capacity} }
        unless defined $path && -f $path && !-l $path;

    my $fh;
    sysopen($fh, $path, O_RDONLY) or return { exists => 0, path => $path, seq => 0, count => 0, capacity => $self->{capacity} };
    binmode($fh);
    flock($fh, LOCK_SH);
    my $hbuf = '';
    sysseek($fh, 0, SEEK_SET);
    my $nr = sysread($fh, $hbuf, HEADER_SIZE);
    flock($fh, LOCK_UN);
    close $fh;

    my $hdr = ($nr && $nr == HEADER_SIZE) ? _unpack_header($hbuf) : undef;
    return { exists => 0, path => $path, seq => 0, count => 0, capacity => $self->{capacity} } unless defined $hdr;
    return {
        exists   => 1,
        path     => $path,
        version  => $hdr->{version},
        capacity => $hdr->{capacity},
        slot_sz  => $hdr->{slot_sz},
        seq      => $hdr->{seq},
        head     => $hdr->{head},
        count    => $hdr->{count},
    };
}

1;
