package TrapGuard::CSF;

use strict;
use warnings;
use POSIX qw(strftime WNOHANG);
use Fcntl qw(:flock);
use JSON::PP ();
use TrapGuard::Config ();
use TrapGuard::IP ();

sub new {
    my ($class, %opts) = @_;
    return bless {
        csf_bin             => $opts{csf_bin}             || '/usr/sbin/csf',
        csf_timeout_sec     => $opts{csf_timeout_sec}     || 15,
        ban_mode            => $opts{ban_mode}            || 'permanent',
        temp_ban_ttl        => $opts{temp_ban_ttl}        || 86400,
        dry_run             => $opts{dry_run}             ? 1 : 0,
        cooldown_sec        => defined $opts{cooldown_sec} ? $opts{cooldown_sec} : 3600,
        record_history      => defined $opts{record_history} ? $opts{record_history} : 1,
        history_file        => $opts{history_file}        || TrapGuard::Config::default_paths()->{history_file},
        max_history_entries => $opts{max_history_entries} || 5000,
        logger              => $opts{logger}              || sub { },
        _cooldown           => {},
        _writes_since_trim  => 0,
    }, $class;
}

sub sanitize_comment {
    my ($text) = @_;
    return 'TrapGuard' unless defined $text && $text ne '';
    my $s = $text;
    $s =~ tr/\r\n\t/   /;
    $s =~ s/[^A-Za-z0-9._\/:@#()\[\] \-]/_/g;
    $s =~ s/\s+/ /g;
    $s =~ s/\A\s+//;
    $s =~ s/\s+\z//;
    $s = substr($s, 0, 120) if length($s) > 120;
    return $s ne '' ? $s : 'TrapGuard';
}

sub _prune_cooldown {
    my ($self, $now) = @_;
    my $ttl = $self->{cooldown_sec};
    for my $ip (keys %{$self->{_cooldown}}) {
        delete $self->{_cooldown}{$ip} if ($now - $self->{_cooldown}{$ip}) >= $ttl;
    }
}

sub in_cooldown {
    my ($self, $ip, $now) = @_;
    $now //= time();
    my $last = $self->{_cooldown}{$ip};
    return 0 unless defined $last;
    if (($now - $last) >= $self->{cooldown_sec}) {
        delete $self->{_cooldown}{$ip};
        return 0;
    }
    return 1;
}

sub clear_cooldown {
    my ($self, $ip) = @_;
    delete $self->{_cooldown}{$ip} if defined $ip;
}

sub ban_ip {
    my ($self, %args) = @_;
    my $now = $args{now} // time();
    my $ip  = TrapGuard::IP::normalize_ip($args{ip});
    if (!defined $ip) {
        return { ok => 0, status => 'invalid_ip', message => 'Invalid IP address' };
    }

    $self->_prune_cooldown($now) if scalar(keys %{$self->{_cooldown}}) > 2000;

    if ($self->in_cooldown($ip, $now)) {
        return { ok => 1, status => 'cooldown', ip => $ip, message => 'Already handled within cooldown window' };
    }

    my $domain = defined $args{domain} ? $args{domain} : 'unknown';
    my $path   = defined $args{path}   ? $args{path}   : '/';
    my $rule   = defined $args{rule}   ? $args{rule}   : 'unknown';
    my $method = defined $args{method} ? $args{method} : 'GET';
    my $status = defined $args{status} ? int($args{status}) : 0;
    my $ua     = defined $args{user_agent} ? substr($args{user_agent}, 0, 200) : '';

    my $comment = sanitize_comment("TrapGuard: $path on $domain (rule:$rule)");
    my $ban_mode = ($self->{ban_mode} eq 'temporary') ? 'temporary' : 'permanent';
    my $ttl      = ($ban_mode eq 'temporary') ? int($self->{temp_ban_ttl}) : 0;

    my ($ok, $action, $res_status, $msg);

    if ($self->{dry_run}) {
        $ok         = 1;
        $action     = 'dry_run';
        $res_status = 'dry_run';
        $msg        = "Dry-run match (would execute csf " . ($ban_mode eq 'temporary' ? "-td $ip $ttl" : "-d $ip") . ")";
        $self->{_cooldown}{$ip} = $now;
    }
    else {
        my @cmd = ($ban_mode eq 'temporary')
            ? ('-td', $ip, "$ttl", $comment)
            : ('-d',  $ip, $comment);

        my ($rc, $out) = $self->_run_csf(@cmd);
        $out =~ s/\s+\z//;

        if ($out =~ /already\s+(?:in\s+csf\.deny|blocked|in\s+temp)/i) {
            $ok         = 1;
            $action     = $ban_mode;
            $res_status = 'already_blocked';
            $msg        = $out || 'Already blocked in CSF';
            $self->{_cooldown}{$ip} = $now;
        }
        elsif ($out =~ /is\s+in\s+csf\.allow|allowed\s+in\s+csf/i) {
            $ok         = 1;
            $action     = 'skipped_csf_allow';
            $res_status = 'csf_allowed';
            $msg        = $out;
            $self->{_cooldown}{$ip} = $now;
        }
        elsif ($rc == 0) {
            $ok         = 1;
            $action     = $ban_mode;
            $res_status = 'blocked';
            $msg        = $out || 'Blocked via CSF';
            $self->{_cooldown}{$ip} = $now;
        }
        else {
            $ok         = 0;
            $action     = 'error';
            $res_status = 'csf_error';
            $msg        = $out || "csf exited with status $rc";
            $self->{logger}->('error', "CSF failed blocking $ip: $msg");
        }
    }

    my $record = {
        ts         => $now,
        iso_time   => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now)),
        ip         => $ip,
        domain     => $domain,
        path       => $path,
        method     => $method,
        status     => $status,
        rule       => $rule,
        action     => $action,
        ban_mode   => $ban_mode,
        ttl        => $ttl,
        csf_ok     => $ok ? JSON::PP::true : JSON::PP::false,
        message    => substr($msg, 0, 300),
        user_agent => $ua,
    };

    $self->_record_event($record);

    return {
        ok      => $ok,
        status  => $res_status,
        ip      => $ip,
        action  => $action,
        message => $msg,
        record  => $record,
    };
}

sub unban_ip {
    my ($self, $raw_ip) = @_;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    if (!defined $ip) {
        return { ok => 0, message => 'Invalid IP address' };
    }

    my ($rc_perm, $out_perm) = $self->_run_csf('-dr', $ip);
    my ($rc_temp, $out_temp) = $self->_run_csf('-tr', $ip);

    $self->clear_cooldown($ip);

    my $combined = join(' | ', grep { defined $_ && $_ ne '' } map { my $x = $_; $x =~ s/\s+\z//; $x } ($out_perm, $out_temp));
    my $ok = ($rc_perm == 0 || $rc_temp == 0) ? 1 : 0;

    my $now = time();
    $self->_record_event({
        ts         => $now,
        iso_time   => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now)),
        ip         => $ip,
        domain     => '-',
        path       => '-',
        method     => '-',
        status     => 0,
        rule       => 'manual-unban',
        action     => 'unban',
        ban_mode   => 'unban',
        ttl        => 0,
        csf_ok     => $ok ? JSON::PP::true : JSON::PP::false,
        message    => substr($combined || 'Removed from CSF deny/temp lists', 0, 300),
        user_agent => '',
    });

    return {
        ok      => $ok,
        ip      => $ip,
        message => $combined || 'Removed from CSF deny/temp lists',
    };
}

sub _run_csf {
    my ($self, @args) = @_;
    my $bin = $self->{csf_bin};

    if (!defined $bin || !-x $bin) {
        return (127, "CSF binary not found or not executable: " . (defined $bin ? $bin : 'undef'));
    }

    # Safe fork + list-form exec (NEVER invokes /bin/sh)
    pipe(my $rfh, my $wfh) or return (1, "pipe() failed: $!");
    my $pid = fork();
    if (!defined $pid) {
        close $rfh;
        close $wfh;
        return (1, "fork() failed: $!");
    }

    if ($pid == 0) {
        # Child process
        close $rfh;
        open(STDIN,  '<', '/dev/null');
        open(STDOUT, '>&', $wfh) or POSIX::_exit(126);
        open(STDERR, '>&', $wfh) or POSIX::_exit(126);
        close $wfh;
        {
            no warnings 'exec';
            exec { $bin } ($bin, @args);
        }
        print STDERR "exec($bin) failed: $!\n";
        POSIX::_exit(127);
    }

    # Parent process
    close $wfh;
    my $output   = '';
    my $timed_out = 0;
    my $timeout  = $self->{csf_timeout_sec} || 15;

    eval {
        local $SIG{ALRM} = sub { die "TIMEOUT\n" };
        alarm($timeout);
        while (my $line = <$rfh>) {
            $output .= $line if length($output) < 8192;
        }
        alarm(0);
    };
    my $err = $@;
    alarm(0);
    close $rfh;

    if ($err && $err eq "TIMEOUT\n") {
        $timed_out = 1;
        kill('TERM', $pid);
        select(undef, undef, undef, 0.2);
        kill('KILL', $pid) if waitpid($pid, WNOHANG) == 0;
    }

    waitpid($pid, 0);
    my $exit_code = ($? >> 8);
    return (124, "CSF command timed out after ${timeout}s") if $timed_out;
    return ($exit_code, $output);
}

sub _record_event {
    my ($self, $record) = @_;
    return 1 unless $self->{record_history};
    my $file = $self->{history_file};
    return unless defined $file && $file ne '';

    my $line = JSON::PP->new->utf8->canonical->encode($record) . "\n";
    eval { TrapGuard::Config::append_line_locked($file, $line, 0640); };
    if ($@) {
        $self->{logger}->('error', "Failed writing history event to $file: $@");
        return;
    }

    $self->{_writes_since_trim}++;
    if ($self->{_writes_since_trim} >= 100) {
        $self->{_writes_since_trim} = 0;
        $self->_trim_history();
    }
}

sub _trim_history {
    my ($self) = @_;
    my $file = $self->{history_file};
    my $max  = $self->{max_history_entries} || 5000;
    trim_history_file($file, $max);
}

# Trim a blocks.jsonl file down to its newest $max lines (module-level so the
# Firewall driver and the WHM UI can share it).
sub trim_history_file {
    my ($file, $max) = @_;
    $max ||= 5000;
    return unless defined $file && -f $file;

    # Acquire exclusive lock on a sidecar lock file so concurrent writers never lose lines
    my $lock_path = "$file.lock";
    open my $lfh, '+>>', $lock_path or return;
    if (!flock($lfh, LOCK_EX | LOCK_NB)) {
        close $lfh;
        return;
    }

    open my $fh, '<', $file or do { flock($lfh, LOCK_UN); close $lfh; return; };
    my @lines = <$fh>;
    close $fh;

    if (@lines > int($max * 1.25)) {
        my @keep = @lines[ (@lines - $max) .. $#lines ];
        eval { TrapGuard::Config::write_file_atomic($file, join('', @keep), 0640); };
    }

    flock($lfh, LOCK_UN);
    close $lfh;
}

sub read_history {
    my ($file, %opts) = @_;
    $file ||= TrapGuard::Config::default_paths()->{history_file};
    my $limit  = $opts{limit}  || 200;
    my $search = defined $opts{search} ? lc($opts{search}) : '';
    my $action = defined $opts{action} ? lc($opts{action}) : '';

    return [] unless -f $file;

    open my $fh, '<', $file or return [];
    my @lines = <$fh>;
    close $fh;

    my $json = JSON::PP->new->utf8;
    my @events;

    for my $line (reverse @lines) {
        next if $line !~ /\S/;
        my $obj = eval { $json->decode($line) };
        next unless ref($obj) eq 'HASH';

        if ($action ne '' && $action ne 'all') {
            my $a = lc($obj->{action} // '');
            next unless $a eq $action;
        }

        if ($search ne '') {
            my $hay = lc(join(' ',
                $obj->{ip}      // '',
                $obj->{domain}  // '',
                $obj->{path}    // '',
                $obj->{rule}    // '',
                $obj->{action}  // '',
                $obj->{message} // '',
            ));
            next if index($hay, $search) < 0;
        }

        push @events, $obj;
        last if @events >= $limit;
    }

    return \@events;
}

sub compute_stats {
    my ($file) = @_;
    $file ||= TrapGuard::Config::default_paths()->{history_file};

    my %stats = (
        total_blocked   => 0,
        blocked_24h     => 0,
        dry_run_matches => 0,
        unbans          => 0,
        errors          => 0,
        unique_ips      => 0,
    );

    return \%stats unless -f $file;

    my $cutoff = time() - 86400;
    my %unique_ips;
    my $json = JSON::PP->new->utf8;

    open my $fh, '<', $file or return \%stats;
    while (my $line = <$fh>) {
        next if $line !~ /\S/;
        my $obj = eval { $json->decode($line) };
        next unless ref($obj) eq 'HASH';

        my $act = $obj->{action} // '';
        my $ts  = $obj->{ts}     || 0;

        if ($act eq 'permanent' || $act eq 'temporary') {
            $stats{total_blocked}++;
            $stats{blocked_24h}++ if $ts >= $cutoff;
            $unique_ips{$obj->{ip}} = 1 if defined $obj->{ip};
        }
        elsif ($act eq 'dry_run') {
            $stats{dry_run_matches}++;
        }
        elsif ($act eq 'unban') {
            $stats{unbans}++;
        }
        elsif ($act eq 'error') {
            $stats{errors}++;
        }
    }
    close $fh;

    $stats{unique_ips} = scalar keys %unique_ips;
    return \%stats;
}

1;
