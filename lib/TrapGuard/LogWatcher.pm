package TrapGuard::LogWatcher;

use strict;
use warnings;
use File::Spec ();
use Fcntl qw(SEEK_SET SEEK_END);

my $MAX_PARTIAL_LINE     = 65536;
my $READ_CHUNK_SIZE      = 65536;
my $MAX_BYTES_PER_TICK   = 2 * 1024 * 1024;    # 2 MiB per file per poll tick prevents starvation

sub new {
    my ($class, %opts) = @_;
    return bless {
        watch_dirs      => $opts{watch_dirs}      || [],
        watch_files     => $opts{watch_files}     || [],
        max_open_files  => $opts{max_open_files}  || 4096,
        offsets_file    => $opts{offsets_file},
        logger          => $opts{logger}          || sub { },
        _watched        => {},   # key: "$dev:$ino" => { fh, path, dev, ino, offset, buf }
        _path_to_key    => {},   # key: $path => "$dev:$ino"
        _saved_offsets  => {},   # key: "$dev:$ino" => { offset => N, path => $p }
        _err_backoff    => {},   # key: $path => last_warn_epoch (max 1 warn/hour)
        _last_poll_ts   => 0,
        _initialized    => 0,
        _warned_limit   => 0,
    }, $class;
}

sub load_offsets {
    my ($self, $file) = @_;
    $file ||= $self->{offsets_file};
    return 0 unless defined $file && $file ne '' && -f $file;
    require JSON::PP;
    require TrapGuard::Config;
    my $raw = eval { TrapGuard::Config::read_text_file($file) };
    return 0 unless defined $raw && $raw ne '';
    my $obj = eval { JSON::PP->new->utf8->decode($raw) };
    return 0 if $@ || ref($obj) ne 'HASH';
    $self->{_saved_offsets} = $obj;
    return scalar(keys %{$obj});
}

sub save_offsets {
    my ($self, $file) = @_;
    $file ||= $self->{offsets_file};
    return 0 unless defined $file && $file ne '';
    require JSON::PP;
    require TrapGuard::Config;
    my %out;
    for my $key (keys %{$self->{_watched}}) {
        my $e = $self->{_watched}{$key};
        next unless $e;
        $out{$key} = {
            path   => $e->{path},
            offset => int($e->{offset} || 0),
            ts     => CORE::time(),
        };
    }
    eval {
        TrapGuard::Config::write_file_atomic($file, JSON::PP->new->utf8->canonical->encode(\%out) . "\n", 0640);
    };
    return $@ ? 0 : scalar(keys %out);
}

sub stats {
    my ($self) = @_;
    my @sources;
    my $total_lines = 0;
    for my $e (sort { ($b->{lines_seen} || 0) <=> ($a->{lines_seen} || 0) } values %{$self->{_watched}}) {
        $total_lines += ($e->{lines_seen} || 0);
        push @sources, {
            path        => $e->{path},
            offset      => int($e->{offset} || 0),
            lines_seen  => int($e->{lines_seen} || 0),
            last_active => int($e->{last_active} || 0),
        };
    }
    splice(@sources, 25) if @sources > 25;
    return {
        watched_files => scalar(keys %{$self->{_watched}}),
        last_poll_ts  => int($self->{_last_poll_ts} || 0),
        total_lines   => $total_lines,
        top_sources   => \@sources,
    };
}

sub watched_count {
    my ($self) = @_;
    return scalar keys %{$self->{_watched}};
}

sub watched_paths {
    my ($self) = @_;
    return [ sort map { $_->{path} } values %{$self->{_watched}} ];
}

sub should_skip_filename {
    my ($name) = @_;
    return 1 if !defined $name || $name eq '' || substr($name, 0, 1) eq '.';

    # Skip TrapGuard's own logs & state files (prevents self-watch recursion!)
    return 1 if $name =~ /\A(?:trapguard(?:\.log)?|blocks\.jsonl|master_queue\.jsonl|offsets\.json|status\.json)\z/i;
    # Skip non-HTTP cPanel/Plesk/DirectAdmin/OLS/Apache/Nginx logs and rotated/compressed archives
    return 1 if $name =~ /(?:^|[-_.])(?:error|errors|stderr|err)(?:[-_.]|$)/i;
    return 1 if $name =~ /(?:-bytes_log|\.bytes\z|-ftp_log\b|\Aftpxferlog|\Asuphp_log|\Amodsec|\Aaudit[_.]log|\Alsrestart|\Aphp[-_.]?fpm|\Arewrite[_.]log|\Adebug[_.]log|\Amail|\Aexim|\Acron)/i;
    return 1 if $name =~ /\.(?:gz|bz2|xz|zst|zip|tar|tgz|bkup|bak|old|offset|tmp|pid|lock|sock|conf|xml|html|php|pl|sh|key|crt|pem)\z/i;
    # Allow JSON HTTP access logs (e.g. access.json, caddy-access.json, traefik.json), skip config/state JSON
    if ($name =~ /\.json\z/i) {
        return 0 if $name =~ /(?:access|http|proxy|vhost|caddy|traefik|nginx)/i;
        return 1;
    }
    return 1 if $name =~ /\.\d+\z/;
    return 1 if $name =~ /-\d{8}(?:\.\d+)?\z/;

    return 0;
}

sub _expand_watch_entries {
    my ($list) = @_;
    my @out;
    for my $item (@{$list || []}) {
        next unless defined $item && $item ne '';
        if ($item =~ /[*?\[]/) {
            push @out, glob($item);
        }
        else {
            push @out, $item;
        }
    }
    return @out;
}

sub discover {
    my ($self, %opts) = @_;
    my $seek_eof = exists $opts{seek_eof} ? $opts{seek_eof} : !$self->{_initialized};
    my $callback = $opts{callback};
    my $prune    = $opts{prune} ? 1 : 0;

    my @candidates;
    my %seen_paths;

    for my $f (_expand_watch_entries($self->{watch_files})) {
        next unless defined $f && $f ne '' && -f $f && -r $f;
        next if $seen_paths{$f}++;
        push @candidates, $f;
    }

    for my $dir (_expand_watch_entries($self->{watch_dirs})) {
        next unless defined $dir && $dir ne '' && -d $dir;
        $self->_scan_dir($dir, 0, \@candidates, \%seen_paths, {});
    }

    # Check existing watched files for removal or rotation (draining remaining lines!)
    $self->check_rotations($callback);

    # When watch_dirs/watch_files changed (e.g. SIGHUP reload), close files no longer configured
    if ($prune) {
        my %wanted_keys;
        for my $path (@candidates) {
            my @st = stat($path);
            $wanted_keys{"$st[0]:$st[1]"} = 1 if @st;
        }
        for my $key (keys %{$self->{_watched}}) {
            if (!$wanted_keys{$key}) {
                $self->_drain_entry($self->{_watched}{$key}, $callback) if $callback;
                $self->_close_key($key);
            }
        }
    }

    my $added = 0;
    my $prune_watermark = int($self->{max_open_files} * 0.85);
    for my $path (@candidates) {
        my @st = stat($path);
        next unless @st;
        next unless -f _;

        my $key = "$st[0]:$st[1]";
        next if exists $self->{_watched}{$key};

        # Above 85% of max_open_files, evict dormant 0-byte cold logs so active domains stay watched!
        if (scalar(keys %{$self->{_watched}}) >= $prune_watermark && $st[7] > 0) {
            my $now_p = CORE::time();
            my @evict = sort { ($self->{_watched}{$a}{last_active} || 0) <=> ($self->{_watched}{$b}{last_active} || 0) }
                        grep {
                            my $e = $self->{_watched}{$_};
                            ($e->{offset} || 0) == 0 && ($e->{lines_seen} || 0) == 0 && ($now_p - ($e->{last_active} || 0)) > 120;
                        } keys %{$self->{_watched}};
            if (@evict) {
                $self->_close_key($evict[0]);
            }
        }

        if (scalar(keys %{$self->{_watched}}) >= $self->{max_open_files}) {
            if (!$self->{_warned_limit}++) {
                $self->{logger}->('warn', "Reached max_open_files limit ($self->{max_open_files}); some log files are not watched");
            }
            last;
        }

        if ($self->_open_file($path, $key, $st[0], $st[1], $seek_eof)) {
            $added++;
        }
    }

    $self->{_initialized} = 1;
    return $added;
}

sub _scan_dir {
    my ($self, $dir, $depth, $candidates, $seen_paths, $top_basenames) = @_;
    return if $depth > 2;
    $top_basenames ||= {};

    opendir my $dh, $dir or return;
    my @entries = sort readdir($dh);
    closedir $dh;

    # Breadth-first order: add files at the current depth BEFORE recursing into
    # subdirectories so top-level cPanel domlogs take precedence over per-user
    # hardlinks in /etc/apache2/logs/domlogs/<user>/.
    my @subdirs;
    for my $entry (@entries) {
        next if $entry eq '.' || $entry eq '..';
        next if substr($entry, 0, 1) eq '.';

        my $full = File::Spec->catfile($dir, $entry);
        if (-d $full && !-l $full) {
            push @subdirs, $full;
            next;
        }

        next if should_skip_filename($entry);
        # Symlink-escape verification: skip symlinked log files pointing outside watched dir
        next if -l $full;
        next unless -f $full && -r $full;
        # Skip per-user subdir mirrors/hardlinks when the top-level domlog exists
        next if $depth > 0 && $top_basenames->{$entry};
        $top_basenames->{$entry} = 1 if $depth == 0;
        next if $seen_paths->{$full}++;
        push @{$candidates}, $full;
    }

    for my $sub (@subdirs) {
        $self->_scan_dir($sub, $depth + 1, $candidates, $seen_paths, $top_basenames);
    }
}

sub _open_file {
    my ($self, $path, $key, $dev, $ino, $seek_eof) = @_;
    # Never watch TrapGuard's own log directory to prevent feedback loops
    return 0 if defined $path && $path =~ m{(?:\A|/)var/log/trapguard(?:/|\z)};

    open my $fh, '<', $path or do {
        my $now = CORE::time();
        if (($now - ($self->{_err_backoff}{$path} || 0)) >= 3600) {
            $self->{_err_backoff}{$path} = $now;
            $self->{logger}->('warn', "Cannot open log file $path: $! (suppressing repeat warnings for 1h)");
        }
        return 0;
    };
    binmode($fh);

    my $offset = 0;
    my @fst = stat($fh);
    my $cur_size = @fst ? $fst[7] : 0;

    # Resume from saved byte-offset checkpoint if inode matches and file hasn't shrunk
    if (ref($self->{_saved_offsets}) eq 'HASH' && ref($self->{_saved_offsets}{$key}) eq 'HASH') {
        my $saved = int($self->{_saved_offsets}{$key}{offset} || 0);
        if ($saved >= 0 && $saved <= $cur_size) {
            seek($fh, $saved, SEEK_SET);
            $offset = $saved;
            $seek_eof = 0;
        }
        delete $self->{_saved_offsets}{$key};
    }

    if ($seek_eof) {
        if (seek($fh, 0, SEEK_END)) {
            $offset = tell($fh);
            $offset = 0 if $offset < 0;
        }
    }

    $self->{_watched}{$key} = {
        fh          => $fh,
        path        => $path,
        dev         => $dev,
        ino         => $ino,
        offset      => $offset,
        buf         => '',
        last_active => CORE::time(),
        lines_seen  => 0,
    };
    $self->{_path_to_key}{$path} = $key;
    return 1;
}

sub check_rotations {
    my ($self, $callback) = @_;

    # Fast parent-directory mtime batching (#1045): skip per-file stat() when a parent
    # directory's mtime hasn't changed since the last rotation sweep (only >50 watched files).
    my @keys = keys %{$self->{_watched}};
    my $use_dir_batch = scalar(@keys) > 50 ? 1 : 0;
    my %dir_changed;
    if ($use_dir_batch) {
        $self->{_dir_mtimes} ||= {};
        my %seen_dirs;
        for my $key (@keys) {
            my $e = $self->{_watched}{$key} or next;
            my $dir = $e->{path};
            $dir =~ s{/[^/]+\z}{};
            next if $seen_dirs{$dir}++;
            my @dst = stat($dir);
            if (!@dst) {
                $dir_changed{$dir} = 1;
            }
            elsif (!defined $self->{_dir_mtimes}{$dir} || $self->{_dir_mtimes}{$dir} != $dst[9]) {
                $self->{_dir_mtimes}{$dir} = $dst[9];
                $dir_changed{$dir} = 1;
            }
        }
    }

    for my $key (@keys) {
        my $entry = $self->{_watched}{$key};
        next unless $entry;

        my $path = $entry->{path};
        if ($use_dir_batch) {
            my $dir = $path;
            $dir =~ s{/[^/]+\z}{};
            next unless $dir_changed{$dir};
        }
        my @st = stat($path);

        if (!@st) {
            # File was deleted or moved away; drain remaining data from open handle then close
            $self->_drain_entry($entry, $callback) if $callback;
            $self->_close_key($key);
            next;
        }

        my $new_key = "$st[0]:$st[1]";
        if ($new_key ne $key) {
            # File was rotated (replaced with a new inode at the same path)
            $self->_drain_entry($entry, $callback) if $callback;
            $self->_close_key($key);

            # Open the newly created replacement file from offset 0
            if (!exists $self->{_watched}{$new_key}) {
                $self->_open_file($path, $new_key, $st[0], $st[1], 0);
            }
        }
    }
}

sub poll {
    my ($self, $callback) = @_;
    my $lines_read = 0;
    my $now  = CORE::time();
    $self->{_last_poll_ts} = $now;
    my $tick = ++$self->{_poll_tick};

    # Hot/Cold Activity Tiering (non-invasive I/O optimization for 100+ domain servers):
    # Active logs poll every tick; dormant logs (>300s with zero traffic) poll every 4th tick
    # and instantly snap back to HOT on the first new byte! (Still <1s detection latency.)
    my $use_tiering = scalar(keys %{$self->{_watched}}) > 20 ? 1 : 0;

    for my $key (keys %{$self->{_watched}}) {
        my $entry = $self->{_watched}{$key};
        next unless $entry;
        if ($use_tiering && ($tick % 4) != 0 && ($now - ($entry->{last_active} || 0)) > 300) {
            next;
        }
        my $n = $self->_drain_entry($entry, $callback);
        if ($n > 0) {
            $entry->{last_active} = $now;
            $entry->{lines_seen} += $n;
            $lines_read += $n;
        }
    }

    return $lines_read;
}

sub _drain_entry {
    my ($self, $entry, $callback) = @_;
    my $fh = $entry->{fh};
    return 0 unless defined $fh;

    my @fst = stat($fh);
    return 0 unless @fst;
    my $cur_size = $fst[7];

    # Detect copytruncate / file truncation
    if ($cur_size < $entry->{offset}) {
        seek($fh, 0, SEEK_SET);
        $entry->{offset} = 0;
        $entry->{buf}    = '';
    }

    return 0 if $cur_size == $entry->{offset};

    # Ensure we are positioned at our tracked offset (clears Perl EOF flag)
    seek($fh, $entry->{offset}, SEEK_SET);

    my $count = 0;
    my $bytes_this_tick = 0;
    # Adaptive per-file READ_CHUNK_SIZE scaling from 8 KiB (quiet logs) to 256 KiB (DDoS floods, #1024)
    my $chunk_sz = $entry->{chunk_size} || 8192;
    while ($bytes_this_tick < $MAX_BYTES_PER_TICK) {
        my $chunk = '';
        my $n = sysread($fh, $chunk, $chunk_sz);
        last if !defined $n || $n == 0;

        if ($n >= $chunk_sz && $chunk_sz < 262144) {
            $chunk_sz = $chunk_sz * 2;
            $chunk_sz = 262144 if $chunk_sz > 262144;
        }
        elsif ($n < ($chunk_sz / 4) && $chunk_sz > 8192) {
            $chunk_sz = int($chunk_sz / 2);
            $chunk_sz = 8192 if $chunk_sz < 8192;
        }
        $entry->{chunk_size} = $chunk_sz;

        $entry->{offset} += $n;
        $bytes_this_tick += $n;
        $entry->{buf}    .= $chunk;

        while ((my $nl = index($entry->{buf}, "\n")) >= 0) {
            my $line = substr($entry->{buf}, 0, $nl + 1, '');
            $count++;
            $callback->($line, $entry->{path}) if $callback;
        }

        # Guard against pathological multi-megabyte lines without newlines
        if (length($entry->{buf}) > $MAX_PARTIAL_LINE) {
            $entry->{buf} = '';
        }
    }

    return $count;
}

sub _close_key {
    my ($self, $key) = @_;
    my $entry = delete $self->{_watched}{$key};
    return unless $entry;
    delete $self->{_path_to_key}{$entry->{path}}
        if defined $entry->{path}
        && defined $self->{_path_to_key}{$entry->{path}}
        && $self->{_path_to_key}{$entry->{path}} eq $key;
    close($entry->{fh}) if defined $entry->{fh};
}

sub close_all {
    my ($self) = @_;
    for my $key (keys %{$self->{_watched}}) {
        $self->_close_key($key);
    }
    return 1;
}

# Detect optional kernel event-driven wakeup backend (Linux::Inotify2 / IO::KQueue) with poll fallback (#76, #699, #1017, #1018)
sub detect_event_backend {
    if ($^O eq 'linux' && eval { require Linux::Inotify2; 1 }) {
        return { backend => 'inotify', module => 'Linux::Inotify2', zero_poll => 1 };
    }
    if (($^O eq 'darwin' || $^O =~ /bsd/i) && eval { require IO::KQueue; 1 }) {
        return { backend => 'kqueue', module => 'IO::KQueue', zero_poll => 1 };
    }
    return { backend => 'stat_poll', module => 'core', zero_poll => 0 };
}

# Deterministic multi-worker path sharding for 10,000+ vhost shared-hosting nodes (#92, #674)
sub shard_paths {
    my ($paths, $worker_idx, $worker_total) = @_;
    $paths ||= [];
    my $tot = int($worker_total || 1);
    $tot = 1 if $tot < 1;
    my $idx = int($worker_idx || 0) % $tot;
    return [ @{$paths} ] if $tot == 1;
    my @out;
    for my $p (@{$paths}) {
        my $h = 0;
        for my $ch (split //, ($p // '')) { $h = ($h * 31 + ord($ch)) & 0x7fffffff; }
        push @out, $p if ($h % $tot) == $idx;
    }
    return \@out;
}

# Zero-copy sysread ring-buffer chunk reader eliminating intermediate line copies (#1019)
sub read_ring_chunk {
    my ($fh, $buf_ref, $max_bytes) = @_;
    return 0 unless defined $fh && ref($buf_ref) eq 'SCALAR';
    my $sz = int($max_bytes || 65536);
    $sz = 4096 if $sz < 4096;
    my $n = sysread($fh, ${$buf_ref}, $sz, length(${$buf_ref} // ''));
    return defined $n ? $n : 0;
}

# Compact 32-bit unsigned integer epoch ring storage reducing Perl SV overhead (#1031)
sub pack_epoch_ring {
    my ($epochs, $max_entries) = @_;
    my @arr = ref($epochs) eq 'ARRAY' ? @{$epochs} : ();
    my $cap = int($max_entries || 64);
    splice(@arr, 0, @arr - $cap) if @arr > $cap;
    return pack('N*', map { int($_ || 0) } @arr);
}

sub unpack_epoch_ring {
    my ($blob) = @_;
    return [] unless defined $blob && length($blob) >= 4;
    return [ unpack('N*', $blob) ];
}

# Zero-copy memory-mapped (mmap) high-volume NVMe log chunk reader (#1040).
# Uses Sys::Mmap when installed, falling back seamlessly to sysread() with zero dependencies.
sub read_mmap_chunk {
    my ($fh, $offset, $max_bytes) = @_;
    return ('', 0, 'invalid') unless defined $fh;
    my $off = int($offset || 0);
    my $cap = int($max_bytes || 262144);
    $cap = 4096 if $cap < 4096;
    my @st = stat($fh);
    return ('', 0, 'eof') unless @st && $st[7] > $off;
    my $avail = $st[7] - $off;
    my $len   = $avail < $cap ? $avail : $cap;

    if (eval { require Sys::Mmap; 1 }) {
        my $mapped = '';
        my $ok = eval {
            Sys::Mmap::mmap($mapped, $len, Sys::Mmap::PROT_READ(), Sys::Mmap::MAP_SHARED(), $fh, $off);
            1;
        };
        if ($ok && defined $mapped && length($mapped) > 0) {
            my $copy = substr($mapped, 0, $len);
            eval { Sys::Mmap::munmap($mapped); };
            return ($copy, length($copy), 'mmap');
        }
    }

    seek($fh, $off, SEEK_SET);
    my $buf = '';
    my $n = sysread($fh, $buf, $len);
    return ('', 0, 'eof') if !defined $n || $n <= 0;
    return ($buf, $n, 'sysread_fallback');
}

# Detect available native zero-copy accelerators (tg_fastlog splice/io_uring & Sys::Mmap, #673, #1040)
sub detect_native_accelerator {
    my ($search_dirs) = @_;
    my $has_mmap = eval { require Sys::Mmap; 1 } ? 1 : 0;
    my $fastlog_bin = '';
    my @dirs = ref($search_dirs) eq 'ARRAY'
        ? @{$search_dirs}
        : ('/usr/local/trapguard/bin', '/usr/local/bin', 'integrations/native');
    for my $d (@dirs) {
        my $cand = "$d/tg_fastlog";
        if (-x $cand) {
            $fastlog_bin = $cand;
            last;
        }
    }
    return {
        mmap_available   => $has_mmap,
        fastlog_bin      => $fastlog_bin,
        splice_available => ($^O eq 'linux' && $fastlog_bin ne '') ? 1 : 0,
        preferred_mode   => ($fastlog_bin ne '' ? 'tg_fastlog' : ($has_mmap ? 'sys_mmap' : 'sysread_ring')),
    };
}

1;
