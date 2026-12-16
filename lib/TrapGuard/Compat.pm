package TrapGuard::Compat;

use strict;
use warnings;
use IO::Socket::INET;
use POSIX qw(WNOHANG);
use File::Spec ();

use TrapGuard::Config ();

# Coexistence helpers: keeps TrapGuard polite with the other security and
# panel software on the box (LFD process tracking, firewall ports, other
# WHM AppConfig plugins, other fail2ban jails).

our $MARKER_BEGIN = '# === TrapGuard managed entries (begin) ===';
our $MARKER_END   = '# === TrapGuard managed entries (end) ===';

# LFD (CSF's Login Failure Daemon) process-tracks long-running processes and
# emails alerts / may act on unrecognized ones. These pignore regex entries
# tell LFD our daemons are legitimate system services. Wrapped in marker
# comments so un/install is idempotent and never touches user entries.
my @PIGNORE_LIST = (
    'pcmd:.*trapguardd.*',
    'pcmd:.*trapguard-web.*',
);

sub csf_pignore_path {
    return $ENV{TRAPGUARD_CSF_PIGNORE} || '/etc/csf/csf.pignore';
}

# add=>1 : ensure the managed block exists exactly once (idempotent)
# remove=>1 : strip ONLY the managed block; user entries untouched
# Returns ($entries_written, $path) or (0, $path) for no-op remove.
sub csf_pignore_update {
    my (%opts) = @_;
    my $path = csf_pignore_path();

    my $original = (-f $path) ? TrapGuard::Config::read_text_file($path) : '';

    # Strip any previously managed block (everything between markers inclusive)
    my $kept = $original;
    if ($kept =~ /\Q$MARKER_BEGIN\E.*?\Q$MARKER_END\E[ \t]*\n?/s) {
        $kept = $` . $';
    }

    if ($opts{remove}) {
        return (0, $path) unless -f $path;
        TrapGuard::Config::write_file_atomic($path, $kept, 0600);
        return (0, $path);
    }

    # Normalize trailing newline, then append our block
    $kept =~ s/\n*\z/\n/;
    my $block = join("\n", $MARKER_BEGIN, @PIGNORE_LIST, $MARKER_END) . "\n";
    my $new = $kept . $block;

    TrapGuard::Config::write_file_atomic($path, $new, 0600);
    return (scalar @PIGNORE_LIST, $path);
}

# True when something is already LISTENING on host:port (bind probe).
sub port_in_use {
    my ($host, $port) = @_;
    $host ||= '127.0.0.1';
    $port = int($port);
    return 1 if $port < 1 || $port > 65535;

    my $sock = IO::Socket::INET->new(
        Listen => 1, LocalAddr => $host, LocalPort => $port, Proto => 'tcp',
    );
    if ($sock) { close($sock); return 0; }
    return 1;
}

# First free port starting at start (inclusive) for `tries` candidates.
# Used by the installer to dodge ports claimed by other panels/plugins
# (e.g. something else squatting on 8282).
sub pick_free_port {
    my (%opts) = @_;
    my $host  = $opts{host}  || '127.0.0.1';
    my $start = int($opts{start} // 8282);
    my $tries = int($opts{tries} // 32);

    return undef if $start < 1 || $start > 65535;
    my $max = ($start + $tries > 65535) ? 65535 : $start + $tries;

    for my $p ($start .. $max) {
        return $p unless port_in_use($host, $p);
    }
    return undef;
}

# Names of the AppConfig entries this plugin owns. Used by tests (and future
# install checks) to prove we stay namespaced away from ConfigServer's addon_*
# family and other common WHM plugins.
sub owned_appconfig_names {
    return ('trapguard');
}

# ---------------------------------------------------------------------------
# Imunify360 / ImunifyAV / ImunifyAV+ coexistence helpers
# ---------------------------------------------------------------------------
sub _find_imunify_cli {
    my @names = qw(imunify360-agent imunify-antivirus);
    my @dirs  = ('/usr/bin', '/usr/sbin', '/usr/local/bin', '/usr/local/sbin');
    if ($ENV{PATH}) {
        unshift @dirs, grep { $_ ne '' } split /:+/, $ENV{PATH};
    }
    for my $name (@names) {
        for my $d (@dirs) {
            my $p = File::Spec->catfile($d, $name);
            return ($p, ($name eq 'imunify360-agent' ? 'imunify360' : 'imunifyav')) if -x $p;
        }
    }
    return (undef, undef);
}

sub detect_imunify {
    my ($bin, $product) = _find_imunify_cli();
    return {
        installed => defined $bin ? 1 : 0,
        product   => $product || 'none',
        cli       => $bin,
        firewall  => (defined $product && $product eq 'imunify360') ? 1 : 0,
    };
}

# Register TrapGuard binaries, rules.conf (which contains exploit strings like
# eval-stdin.php / shell_exec), or deployed honeypot index.html files in
# Imunify's malware ignore list so Imunify never quarantines TrapGuard!
sub imunify_ignore_add {
    my (@paths) = grep { defined $_ && $_ ne '' } @_;
    return (0, 'No paths specified') unless @paths;
    my ($cli, $product) = _find_imunify_cli();
    return (0, 'Imunify not installed') unless defined $cli;

    my ($rc, $out) = _run_quiet($cli, 'malware', 'ignore', 'add', @paths);
    return ($rc == 0 ? 1 : 0, $out || ($rc == 0 ? "Added to $product ignore list" : "exited $rc"));
}

sub imunify_ignore_remove {
    my (@paths) = grep { defined $_ && $_ ne '' } @_;
    return (0, 'No paths specified') unless @paths;
    my ($cli, $product) = _find_imunify_cli();
    return (0, 'Imunify not installed') unless defined $cli;

    my ($rc, $out) = _run_quiet($cli, 'malware', 'ignore', 'delete', @paths);
    return ($rc == 0 ? 1 : 0, $out || ($rc == 0 ? "Removed from $product ignore list" : "exited $rc"));
}

# Optional dual-stack IPv4+IPv6 (IO::Socket::IP) and native TLS (IO::Socket::SSL) server listener (#339, #340)
sub create_listener {
    my (%opts) = @_;
    my $host      = $opts{host} || '127.0.0.1';
    my $port      = int($opts{port} // 0);
    my $tls_cert  = $opts{tls_cert} // '';
    my $tls_key   = $opts{tls_key}  // '';
    my $listen    = int($opts{listen} || 64);

    if ($tls_cert ne '' && $tls_key ne '') {
        my $has_ssl = eval { require IO::Socket::SSL; 1 };
        die "Native TLS requested but IO::Socket::SSL is not installed\n" unless $has_ssl;
        my $sock = IO::Socket::SSL->new(
            LocalAddr     => $host,
            LocalPort     => $port,
            Listen        => $listen,
            ReuseAddr     => 1,
            SSL_cert_file => $tls_cert,
            SSL_key_file  => $tls_key,
        );
        return ($sock, 'tls');
    }

    my $has_ip = eval { require IO::Socket::IP; 1 };
    if ($has_ip && ($host eq '::' || $host =~ /:/)) {
        my $sock = IO::Socket::IP->new(
            LocalHost => $host,
            LocalPort => $port,
            Listen    => $listen,
            ReuseAddr => 1,
            V6Only    => 0,
        );
        return ($sock, 'dual-stack') if $sock;
    }

    my $sock = IO::Socket::INET->new(
        LocalAddr => $host,
        LocalPort => $port,
        Proto     => 'tcp',
        Listen    => $listen,
        ReuseAddr => 1,
    );
    return ($sock, 'ipv4');
}

sub _run_quiet {
    my ($bin, @args) = @_;
    pipe(my $rfh, my $wfh) or return (1, "pipe failed: $!");
    my $pid = fork();
    if (!defined $pid) { close $rfh; close $wfh; return (1, "fork failed: $!"); }
    if ($pid == 0) {
        close $rfh;
        open(STDIN,  '<', '/dev/null');
        open(STDOUT, '>&', $wfh);
        open(STDERR, '>&', $wfh);
        close $wfh;
        { no warnings 'exec'; exec { $bin } ($bin, @args); }
        POSIX::_exit(127);
    }
    close $wfh;
    my $out = '';
    eval {
        local $SIG{ALRM} = sub { die "TIMEOUT\n" };
        alarm(20);
        while (my $line = <$rfh>) { $out .= $line if length($out) < 4096; }
        alarm(0);
    };
    my $err = $@;
    alarm(0);
    close $rfh;
    if ($err && $err eq "TIMEOUT\n") {
        kill('TERM', $pid);
        select(undef, undef, undef, 0.2);
        kill('KILL', $pid) if waitpid($pid, WNOHANG) == 0;
        waitpid($pid, 0);
        return (124, 'timeout');
    }
    waitpid($pid, 0);
    $out =~ s/\s+\z//;
    return ($? >> 8, $out);
}

1;
