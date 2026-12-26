package TrapGuard::Firewall;

use strict;
use warnings;
use POSIX qw(strftime WNOHANG);
use JSON::PP ();
use File::Spec ();

use TrapGuard::Config ();
use TrapGuard::IP ();
use TrapGuard::CSF ();

# Pluggable ban backend used by the TrapGuard daemon.
#
# Drivers:
#   csf        -> ConfigServer Security & Firewall (csf -d / -td)       [cPanel edition]
#   imunify360 -> Imunify360 Firewall (imunify360-agent ip-list local)  [cPanel/Plesk/standalone]
#   fail2ban   -> fail2ban-client set <jail> banip/unbanip              [standalone]
#   iptables   -> direct iptables/ip6tables rules + expiry reaper       [standalone]
#   noop       -> never executes anything (explicit dry-run driver)
#
# All drivers share: IP validation, cooldown dedup, event history
# (blocks.jsonl), dry-run support, and the standard block-event schema.

sub _log2 { return }

my %BIN_SEARCH_PATHS = (
    csf          => ['/usr/sbin/csf', '/usr/local/csf/bin/csf', '/usr/bin/csf'],
    imunify360   => ['/usr/bin/imunify360-agent', '/usr/sbin/imunify360-agent', '/usr/local/bin/imunify360-agent'],
    fail2ban     => ['/usr/bin/fail2ban-client', '/usr/local/bin/fail2ban-client'],
    fail2ban_bin => ['/usr/bin/fail2ban-client', '/usr/local/bin/fail2ban-client'],
    nftables     => ['/usr/sbin/nft', '/sbin/nft', '/usr/bin/nft', '/bin/nft'],
    ipset        => ['/usr/sbin/ipset', '/sbin/ipset', '/usr/bin/ipset'],
    pf           => ['/sbin/pfctl', '/usr/sbin/pfctl'],
    ufw          => ['/usr/sbin/ufw', '/sbin/ufw', '/usr/bin/ufw'],
    firewalld    => ['/usr/bin/firewall-cmd', '/usr/sbin/firewall-cmd'],
    iptables     => ['/usr/sbin/iptables', '/sbin/iptables', '/usr/bin/iptables', '/bin/iptables'],
    ip6tables    => ['/usr/sbin/ip6tables', '/sbin/ip6tables', '/usr/bin/ip6tables', '/bin/ip6tables'],
);

# Actual on-disk file name for each logical tool (differs from list keys).
my %FILE_FOR = (
    csf          => 'csf',
    imunify360   => 'imunify360-agent',
    fail2ban     => 'fail2ban-client',
    fail2ban_bin => 'fail2ban-client',
    nftables     => 'nft',
    ipset        => 'ipset',
    pf           => 'pfctl',
    ufw          => 'ufw',
    firewalld    => 'firewall-cmd',
    iptables     => 'iptables',
    ip6tables    => 'ip6tables',
);

sub find_binary {
    my ($name) = @_;
    my $filename = $FILE_FOR{$name} // $name;

    my @candidates;
    if ($ENV{PATH}) {
        for my $dir (split /:+/, $ENV{PATH}) {
            next if $dir eq '';
            push @candidates, File::Spec->catfile($dir, $filename);
        }
    }
    push @candidates, @{$BIN_SEARCH_PATHS{$name} || []};
    for my $c (@candidates) {
        return $c if defined $c && -x $c;
    }
    return undef;
}

sub available_drivers {
    my @found;
    push @found, 'csf'        if find_binary('csf');
    push @found, 'imunify360' if find_binary('imunify360');
    push @found, 'fail2ban'   if find_binary('fail2ban_bin');
    push @found, 'nftables'   if find_binary('nftables');
    push @found, 'ipset'      if find_binary('ipset') && find_binary('iptables');
    push @found, 'ufw'        if find_binary('ufw');
    push @found, 'firewalld'  if find_binary('firewalld');
    push @found, 'pf'         if find_binary('pf');
    push @found, 'iptables'   if find_binary('iptables');
    return wantarray ? @found : [@found];
}

# Deep detection for reporting: what firewalls exist on this box, and any
# usability caveats (missing fail2ban jail, etc.). Used by trapguard-ctl
# detect and the installers' chosen-backend explanation.
sub detect {
    my (%opts) = @_;
    my $wanted_jail = $opts{jail} || 'trapguard';

    my $out = {
        chosen     => undef,
        ordered    => [],
        csf        => undef,
        imunify360 => undef,
        fail2ban   => undef,
        iptables   => undef,
    };

    my $csf = find_binary('csf');
    if ($csf) {
        $out->{csf} = { path => $csf, usable => 1, note => '' };
    }
    else {
        $out->{csf} = { path => undef, usable => 0, note => 'not installed' };
    }

    my $im = find_binary('imunify360');
    if ($im) {
        $out->{imunify360} = { path => $im, usable => 1, note => 'Imunify360 Firewall (ip-list drop)' };
    }
    else {
        $out->{imunify360} = { path => undef, usable => 0, note => 'not installed' };
    }

    my $f2b = find_binary('fail2ban_bin');
    if ($f2b) {
        my $note = '';
        my $usable = 1;
        # Jail existence matters for banip acceptance; probe it if the
        # daemon is reachable.
        my $probe = _probe_fail2ban_jail($f2b, $wanted_jail);
        if (defined $probe) {
            if ($probe == 0) {
                $note = "jail '$wanted_jail' present";
            }
            else {
                $usable = 0;
                $note = "jail '$wanted_jail' MISSING - create it (see standalone/fail2ban/) or bans will error";
            }
        }
        else {
            $note = "fail2ban service not answering; jail '$wanted_jail' presence unverified";
        }
        $out->{fail2ban} = { path => $f2b, usable => $usable, note => $note };
    }
    else {
        $out->{fail2ban} = { path => undef, usable => 0, note => 'not installed' };
    }

    my $nft = find_binary('nftables');
    if ($nft) {
        $out->{nftables} = { path => $nft, usable => 1, note => 'O(1) kernel hash-set (IPv4 + IPv6 + native timeouts)' };
    }
    else {
        $out->{nftables} = { path => undef, usable => 0, note => 'not installed' };
    }

    my $ipset = find_binary('ipset');
    my $ipt   = find_binary('iptables');
    if ($ipset && $ipt) {
        $out->{ipset} = { path => $ipset, usable => 1, note => 'O(1) ipset hash:ip + iptables -m set' };
    }
    else {
        $out->{ipset} = { path => undef, usable => 0, note => 'not installed' };
    }

    my $pf = find_binary('pf');
    if ($pf) {
        $out->{pf} = { path => $pf, usable => 1, note => 'BSD pf table (pfctl -t trapguard)' };
    }
    else {
        $out->{pf} = { path => undef, usable => 0, note => 'not installed' };
    }

    if ($ipt) {
        my $ip6 = find_binary('ip6tables');
        $out->{iptables} = {
            path  => $ipt,
            ip6   => $ip6,
            usable => 1,
            note  => $ip6 ? 'IPv4 + IPv6' : 'IPv4 only (ip6tables not found)',
        };
    }
    else {
        $out->{iptables} = { path => undef, usable => 0, note => 'not installed' };
    }

    # Selection order: CSF -> Imunify360 -> fail2ban -> nftables -> iptables.
    if ($out->{csf}{usable}) {
        $out->{chosen} = 'csf';
    }
    elsif ($out->{imunify360}{usable}) {
        $out->{chosen} = 'imunify360';
    }
    elsif ($out->{fail2ban}{usable}) {
        $out->{chosen} = 'fail2ban';
    }
    elsif ($out->{nftables}{usable}) {
        $out->{chosen} = 'nftables';
    }
    elsif ($out->{iptables}{usable}) {
        $out->{chosen} = 'iptables';
    }
    else {
        $out->{chosen} = 'noop';
    }

    $out->{ordered} = [
        map { $out->{$_}{usable} ? $_ : () } qw(csf imunify360 fail2ban nftables iptables)
    ];
    return $out;
}

sub _probe_fail2ban_jail {
    my ($client, $jail) = @_;
    return undef unless defined $client && -x $client;

    pipe(my $rfh, my $wfh) or return undef;
    my $pid = fork();
    if (!defined $pid) {
        close $rfh; close $wfh;
        return undef;
    }

    if ($pid == 0) {
        close $rfh;
        open(STDIN,  '<', '/dev/null');
        open(STDOUT, '>&', $wfh);
        open(STDERR, '>&', $wfh);
        close $wfh;
        {
            no warnings 'exec';
            exec { $client } ($client, 'get', $jail, 'actions');
        }
        POSIX::_exit(127);
    }
    close $wfh;

    my $out = '';
    my $timed_out = 0;
    eval {
        local $SIG{ALRM} = sub { die "TIMEOUT\n" };
        alarm(5);
        while (my $line = <$rfh>) {
            $out .= $line if length($out) < 4096;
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
    return undef if $timed_out || ($? & 127);
    return undef if $out =~ /failed\s+to\s+access\s+socket|is\s+fail2ban\s+running/i;
    return ($? >> 8);
}

sub resolve_driver {
    my ($wanted, $csf_bin) = @_;
    return 'noop' unless defined $wanted && $wanted ne '';
    return $wanted if $wanted ne 'auto';

    # A configured, executable csf_bin wins immediately (covers custom
    # CSF locations such as the daemon test harnesses).
    if (defined $csf_bin && length $csf_bin && -x $csf_bin) {
        return 'csf';
    }

    # Full order: CSF -> Imunify360 -> fail2ban -> iptables. iptables is the
    # deliberate FALLBACK so an untouched VPS still gets real blocking.
    return 'csf'        if find_binary('csf');
    return 'imunify360' if find_binary('imunify360');
    return 'fail2ban'   if find_binary('fail2ban_bin');
    return 'nftables'   if find_binary('nftables');
    return 'iptables'   if find_binary('iptables');
    return 'pf'         if find_binary('pf');
    return 'noop';
}

sub new {
    my ($class, %opts) = @_;
    my $cfg = $opts{config} || TrapGuard::Config::defaults();

    my $driver = resolve_driver(($opts{driver} // ($cfg->{driver} || 'auto')), $cfg->{csf_bin});

    my $self = bless {
        config              => $cfg,
        driver              => $driver,
        csf_bin             => $cfg->{csf_bin} || '/usr/sbin/csf',
        csf_timeout_sec     => $cfg->{csf_timeout_sec} || 15,
        imunify_bin         => find_binary('imunify360'),
        f2b_jail            => $cfg->{f2b_jail} || 'trapguard',
        f2b_client          => find_binary('fail2ban_bin'),
        nft_bin             => find_binary('nftables'),
        ipset_bin           => find_binary('ipset'),
        pf_bin              => find_binary('pf'),
        ufw_bin             => find_binary('ufw'),
        firewalld_bin       => find_binary('firewalld'),
        iptables_bin        => find_binary('iptables'),
        ip6tables_bin       => find_binary('ip6tables'),
        ban_mode            => $cfg->{ban_mode} || 'permanent',
        ban_action          => lc($cfg->{ban_action} || 'drop'),
        ban_ttl_jitter_pct  => int($cfg->{ban_ttl_jitter_pct} || 0),
        temp_ban_ttl        => $cfg->{temp_ban_ttl} || 86400,
        dry_run                => TrapGuard::Config::to_bool($cfg->{dry_run}),
        protect_cloudflare_ips => defined $opts{protect_cloudflare_ips}
            ? ($opts{protect_cloudflare_ips} ? 1 : 0)
            : TrapGuard::Config::to_bool($cfg->{protect_cloudflare_ips}),
        protect_search_crawlers => defined $opts{protect_search_crawlers}
            ? ($opts{protect_search_crawlers} ? 1 : 0)
            : (defined $cfg->{protect_search_crawlers} ? TrapGuard::Config::to_bool($cfg->{protect_search_crawlers}) : 1),
        cloudflare_file        => $opts{cloudflare_file}
            || File::Spec->catfile(($opts{data_dir} || TrapGuard::Config::default_paths()->{data_dir}), 'cloudflare_ips.conf'),
        crawler_file           => $opts{crawler_file}
            || File::Spec->catfile(($opts{data_dir} || TrapGuard::Config::default_paths()->{data_dir}), 'crawler_ips.conf'),
        cooldown_sec           => defined $cfg->{cooldown_sec} ? $cfg->{cooldown_sec} : 3600,
        history_file        => $opts{history_file} || TrapGuard::Config::default_paths()->{history_file},
        data_dir            => ($opts{data_dir} || TrapGuard::Config::default_paths()->{data_dir}),
        iptables_state_file => File::Spec->catfile(
            ($opts{data_dir} || TrapGuard::Config::default_paths()->{data_dir}), 'iptables_state.json'),
        max_history_entries => $cfg->{max_history_entries} || 5000,
        csf_overflow_nftables_enabled => defined $cfg->{csf_overflow_nftables_enabled}
            ? (TrapGuard::Config::to_bool($cfg->{csf_overflow_nftables_enabled}) ? 1 : 0)
            : 1,
        csf_deny_soft_limit => int($cfg->{csf_deny_soft_limit} || 4800),
        (defined $opts{csf_deny_file} ? (csf_deny_file => $opts{csf_deny_file}) : ()),
        logger              => $opts{logger} || \&_log2,
        _cooldown           => {},
        _ipt_expiry         => {},
        _writes_since_trim  => 0,
        _overflow_spills    => 0,
    }, $class;

    $self->_load_iptables_state();
    return $self;
}

sub driver { return $_[0]->{driver}; }

sub is_available {
    my ($self) = @_;
    my $d = $self->{driver};
    return 1 if $d eq 'noop';
    return 1 if $d eq 'csf' && (find_binary('csf') || (-x $self->{csf_bin}));
    return 1 if $d eq 'imunify360' && defined $self->{imunify_bin};
    return 1 if $d eq 'fail2ban' && defined $self->{f2b_client};
    return 1 if $d eq 'nftables'  && defined $self->{nft_bin};
    return 1 if $d eq 'ipset'     && defined $self->{ipset_bin} && defined $self->{iptables_bin};
    return 1 if $d eq 'pf'        && defined $self->{pf_bin};
    return 1 if $d eq 'ufw'       && defined $self->{ufw_bin};
    return 1 if $d eq 'firewalld' && defined $self->{firewalld_bin};
    return 1 if $d eq 'iptables'  && defined $self->{iptables_bin};
    return 0;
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
    $s = substr($s, 0, 100) if length($s) > 100;
    return $s ne '' ? $s : 'TrapGuard';
}

sub _prune_cooldown {
    my ($self, $now) = @_;
    my $ttl = $self->{cooldown_sec};
    if ($ttl) {
        for my $ip (keys %{$self->{_cooldown}}) {
            delete $self->{_cooldown}{$ip} if ($now - $self->{_cooldown}{$ip}) >= $ttl;
        }
    }
    # Hard ceiling so memory stays strictly bounded under distributed attacks
    if (scalar(keys %{$self->{_cooldown}}) > 20000) {
        my @oldest = sort { $self->{_cooldown}{$a} <=> $self->{_cooldown}{$b} } keys %{$self->{_cooldown}};
        delete $self->{_cooldown}{$_} for @oldest[0 .. (@oldest - 10001)];
    }
}

sub in_cooldown {
    my ($self, $ip, $now) = @_;
    $now //= time();
    my $last = $self->{_cooldown}{$ip};
    return 0 unless defined $last;
    return 0 unless $self->{cooldown_sec};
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

# ---------------------------------------------------------------------------
# Public: ban_ip(%args) / unban_ip($ip) / sweep_expired($now)
# ---------------------------------------------------------------------------

sub ban_ip {
    my ($self, %args) = @_;
    my $now = $args{now} // time();
    my $ip  = TrapGuard::IP::normalize_ip($args{ip});
    if (!defined $ip) {
        return { ok => 0, status => 'invalid_ip', message => 'Invalid IP address' };
    }

    # Defense-in-depth safety net: NEVER ban loopback, the server's own IP(s),
    # Cloudflare edge IPs, or verified search/AI crawler IPs on ANY firewall backend!
    if (TrapGuard::IP::ip_in_cidr($ip, '127.0.0.0/8') || $ip eq '::1' || TrapGuard::IP::is_local_server_ip($ip)) {
        $self->{logger}->('warn', "[$self->{driver}] Refused to ban server own/loopback IP $ip");
        return {
            ok      => 1,
            status  => 'protected',
            reason  => 'server_ip',
            ip      => $ip,
            message => 'Refused: server own IP is permanently protected',
        };
    }
    if ($self->{protect_cloudflare_ips} && TrapGuard::IP::is_cloudflare_ip($ip, $self->{cloudflare_file})) {
        $self->{logger}->('warn', "[$self->{driver}] Refused to ban Cloudflare edge IP $ip");
        return {
            ok      => 1,
            status  => 'protected',
            reason  => 'cloudflare',
            ip      => $ip,
            message => 'Refused: Cloudflare edge IP is protected',
        };
    }
    if ($self->{protect_search_crawlers} && TrapGuard::IP::is_search_crawler_ip($ip, $self->{crawler_file})) {
        $self->{logger}->('warn', "[$self->{driver}] Refused to ban verified search crawler IP $ip");
        return {
            ok      => 1,
            status  => 'protected',
            reason  => 'search_crawler',
            ip      => $ip,
            message => 'Refused: verified Googlebot/Bingbot/Applebot IP is protected',
        };
    }

    $self->_prune_cooldown($now) if scalar(keys %{$self->{_cooldown}}) > 2000;

    if ($self->in_cooldown($ip, $now)) {
        return { ok => 1, status => 'cooldown', ip => $ip,
                 message => 'Already handled within cooldown window' };
    }

    # Built-in active firewall-rule ceiling: evict oldest temporary iptables ban if ceiling exceeded
    my $max_fw = int($self->{config}{max_active_firewall_rules} || 0);
    if ($max_fw > 0 && $self->{driver} eq 'iptables' && scalar(keys %{$self->{_ipt_expiry}}) >= $max_fw) {
        my @oldest_tmp = sort { _ipt_entry_expiry($self->{_ipt_expiry}{$a}) <=> _ipt_entry_expiry($self->{_ipt_expiry}{$b}) }
                         grep { _ipt_entry_expiry($self->{_ipt_expiry}{$_}) > 0 } keys %{$self->{_ipt_expiry}};
        if (@oldest_tmp) {
            $self->unban_ip($oldest_tmp[0]);
        }
    }

    my $domain = defined $args{domain} ? $args{domain} : 'unknown';
    my $path   = defined $args{path}   ? $args{path}   : '/';
    my $rule   = defined $args{rule}   ? $args{rule}   : 'unknown';
    my $method = defined $args{method} ? $args{method} : 'GET';
    my $status = defined $args{status} ? int($args{status}) : 0;
    my $ua     = defined $args{user_agent} ? substr($args{user_agent}, 0, 200) : '';

    my $eff_mode = defined $args{ban_mode_override} ? $args{ban_mode_override} : $self->{ban_mode};
    my $eff_ttl  = int($self->{temp_ban_ttl});
    if (defined $args{ttl_override} && $args{ttl_override} =~ /\A\d+\z/ && $args{ttl_override} >= 60) {
        $eff_ttl  = int($args{ttl_override});
        $eff_mode = 'temporary' unless defined $args{ban_mode_override};
    }
    if ($eff_mode eq 'temporary' && ($self->{ban_ttl_jitter_pct} || 0) > 0) {
        my $j = $self->{ban_ttl_jitter_pct} / 100.0;
        my $delta = int($eff_ttl * $j * (rand(2) - 1));
        $eff_ttl += $delta;
        $eff_ttl = 60 if $eff_ttl < 60;
    }
    local $self->{temp_ban_ttl} = $eff_ttl;
    my $ban_mode = ($eff_mode eq 'temporary') ? 'temporary' : 'permanent';
    my $comment  = sanitize_comment("TrapGuard: $path on $domain (rule:$rule)");

    my ($ok, $res_status, $action, $msg) = (1, 'blocked', $ban_mode, '');
    my $ttl = 0;

    if ($self->{dry_run} || $self->{driver} eq 'noop') {
        ($res_status, $action) = ('dry_run', 'dry_run');
        $msg = "Dry-run match (driver=$self->{driver}, would ban $ip)";
        # Dry-run firewall transaction log recording exact commands that would have executed (#1282)
        if ($self->{data_dir} && -d $self->{data_dir}) {
            eval {
                my $txf = File::Spec->catfile($self->{data_dir}, 'dry_run_tx.jsonl');
                my $preview = $self->{driver} eq 'csf'
                    ? ($ban_mode eq 'temporary' ? "csf -td $ip $self->{temp_ban_ttl}" : "csf -d $ip")
                    : ($self->{driver} eq 'nftables' ? "nft add element inet trapguard blocked { $ip }" : "$self->{driver} ban $ip ($ban_mode)");
                my $tx = TrapGuard::Config::json_codec(0)->encode({
                    ts => $now, ip => $ip, driver => $self->{driver}, ban_mode => $ban_mode,
                    ttl => ($ban_mode eq 'temporary' ? int($self->{temp_ban_ttl}) : 0),
                    rule => $rule, domain => $domain, command_preview => $preview,
                }) . "\n";
                TrapGuard::Config::append_line_locked($txf, $tx, 0640);
            };
        }
    }
    elsif ($self->{driver} eq 'csf') {
        ($ok, $res_status, $action, $msg) = $self->_ban_csf($ip, $ban_mode, $comment, \%args);
        $ttl = $ban_mode eq 'temporary' ? int($self->{temp_ban_ttl}) : 0;
    }
    elsif ($self->{driver} eq 'imunify360') {
        ($ok, $res_status, $action, $msg) = $self->_ban_imunify360($ip, $ban_mode, $comment, $now);
        $ttl = $ban_mode eq 'temporary' ? int($self->{temp_ban_ttl}) : 0;
    }
    elsif ($self->{driver} eq 'fail2ban') {
        ($ok, $res_status, $action, $msg) = $self->_ban_fail2ban($ip);
        # f2b applies its own bantime; record nominal ttl for reporting only
        $ttl = int($self->{temp_ban_ttl}) if $ban_mode eq 'temporary';
    }
    elsif ($self->{driver} eq 'nftables') {
        ($ok, $res_status, $action, $msg) = $self->_ban_nftables($ip, $ban_mode);
        $ttl = $ban_mode eq 'temporary' ? int($self->{temp_ban_ttl}) : 0;
    }
    elsif ($self->{driver} eq 'ipset') {
        ($ok, $res_status, $action, $msg) = $self->_ban_ipset($ip, $ban_mode);
        $ttl = $ban_mode eq 'temporary' ? int($self->{temp_ban_ttl}) : 0;
    }
    elsif ($self->{driver} eq 'pf') {
        ($ok, $res_status, $action, $msg) = $self->_ban_pf($ip, $ban_mode);
        $ttl = $ban_mode eq 'temporary' ? int($self->{temp_ban_ttl}) : 0;
    }
    elsif ($self->{driver} eq 'ufw') {
        ($ok, $res_status, $action, $msg) = $self->_ban_ufw($ip, $comment);
        $ttl = $ban_mode eq 'temporary' ? int($self->{temp_ban_ttl}) : 0;
    }
    elsif ($self->{driver} eq 'firewalld') {
        ($ok, $res_status, $action, $msg) = $self->_ban_firewalld($ip, $ban_mode);
        $ttl = $ban_mode eq 'temporary' ? int($self->{temp_ban_ttl}) : 0;
    }
    elsif ($self->{driver} eq 'iptables') {
        ($ok, $res_status, $action, $msg) = $self->_ban_iptables($ip, $ban_mode, $comment, $now);
        $ttl = $ban_mode eq 'temporary' ? int($self->{temp_ban_ttl}) : 0;
    }
    else {
        ($ok, $res_status, $action) = (0, 'csf_error', 'error');
        $msg = "Unknown firewall driver $self->{driver}";
    }

    # Graceful firewall backend hot-fallback: if primary driver failed because its service/binary
    # is down (e.g. fail2ban stopped), fall back cleanly to nftables or iptables so bans still land!
    if (!$ok && !$self->{dry_run} && $self->{driver} ne 'noop'
        && ($msg =~ /not\s+found|failed\s+to\s+access\s+socket|is\s+fail2ban\s+running|exited\s+127|Connection\s+refused/i))
    {
        if ($self->{driver} ne 'nftables' && defined $self->{nft_bin}) {
            my ($f_ok, $f_st, $f_act, $f_msg) = $self->_ban_nftables($ip, $ban_mode);
            if ($f_ok) {
                ($ok, $res_status, $action, $msg) = ($f_ok, $f_st, $f_act, "hot-fallback(nftables): $f_msg");
                $self->{logger}->('warn', "[$self->{driver}] primary driver failed; hot-fallback banned $ip via nftables");
            }
        }
        elsif ($self->{driver} ne 'iptables' && defined $self->{iptables_bin}) {
            my ($f_ok, $f_st, $f_act, $f_msg) = $self->_ban_iptables($ip, $ban_mode, $comment, $now);
            if ($f_ok) {
                ($ok, $res_status, $action, $msg) = ($f_ok, $f_st, $f_act, "hot-fallback(iptables): $f_msg");
                $self->{logger}->('warn', "[$self->{driver}] primary driver failed; hot-fallback banned $ip via iptables");
            }
        }
    }

    # Self-healing dry-run fallback if kernel netfilter modules are unavailable inside unprivileged containers (#1063)
    if (!$ok && !$self->{dry_run} && $self->{driver} ne 'noop'
        && ($msg =~ /Operation not permitted|can't initialize (?:iptables|ip6tables) table|Permission denied.*netfilter|NF_TABLES/i))
    {
        $self->{dry_run} = 1;
        ($ok, $res_status, $action) = (1, 'dry_run', 'dry_run');
        $msg = "Container netfilter restricted; fell back cleanly to dry-run ($msg)";
        $self->{logger}->('warn', "[$self->{driver}] $msg");
    }

    if ($ok && $res_status ne 'csf_allowed') {
        $self->{_cooldown}{$ip} = $now;
        # Optional: sever active keep-alive attacker sockets via conntrack when enabled
        if ($res_status eq 'blocked' && TrapGuard::Config::to_bool($self->{config}{kill_conntrack_on_ban})) {
            my $ct = find_binary('conntrack');
            $self->_run_tool($ct, '-D', '-s', $ip) if defined $ct;
        }
        # Optional: push confirmed attacker straight to Cloudflare WAF IP Access Rules API
        if ($res_status eq 'blocked'
            && ($self->{config}{cloudflare_api_token} // '') ne ''
            && ($self->{config}{cloudflare_zone_id}   // '') ne '')
        {
            $self->push_cloudflare_waf($ip, "TrapGuard: $rule", async => 1);
        }
    }
    if (!$ok) {
        $self->{logger}->('error', "[$self->{driver}] failed banning $ip: $msg");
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
        driver     => $self->{driver},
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

    my @outputs;
    my $any_ok = 0;

    if ($self->{driver} eq 'csf') {
        my ($rc_p, $out_p) = $self->_run_csf_tool('-dr', $ip);
        my ($rc_t, $out_t) = $self->_run_csf_tool('-tr', $ip);
        $any_ok = 1 if $rc_p == 0 || $rc_t == 0;
        delete $self->{_csf_deny_cache}{$ip} if ref($self->{_csf_deny_cache}) eq 'HASH';
        $self->{_csf_deny_sig} = '';
        push @outputs, $out_p, $out_t;
    }
    elsif ($self->{driver} eq 'imunify360') {
        my ($rc, $out) = $self->_run_tool($self->{imunify_bin}, 'ip-list', 'local', 'delete', '--purpose', 'drop', $ip);
        $any_ok = 1 if $rc == 0;
        push @outputs, $out;
    }
    elsif ($self->{driver} eq 'fail2ban') {
        my ($rc, $out) = $self->_run_tool($self->{f2b_client}, 'set', $self->{f2b_jail}, 'unbanip', $ip);
        $any_ok = 1 if $rc == 0;
        push @outputs, $out;
    }
    elsif ($self->{driver} eq 'nftables') {
        my $set = ($ip =~ /:/) ? 'blocked_v6' : 'blocked_v4';
        my ($rc, $out) = $self->_run_tool($self->{nft_bin}, 'delete', 'element', 'inet', 'trapguard', $set, "{ $ip }");
        $any_ok = 1 if $rc == 0;
        push @outputs, $out;
    }
    elsif ($self->{driver} eq 'ipset') {
        my $set = ($ip =~ /:/) ? 'trapguard_v6' : 'trapguard_v4';
        my ($rc, $out) = $self->_run_tool($self->{ipset_bin}, 'del', $set, $ip, '-exist');
        $any_ok = 1 if $rc == 0;
        push @outputs, $out;
    }
    elsif ($self->{driver} eq 'pf') {
        my ($rc, $out) = $self->_run_tool($self->{pf_bin}, '-t', 'trapguard', '-T', 'delete', $ip);
        $any_ok = 1 if $rc == 0;
        push @outputs, $out;
    }
    elsif ($self->{driver} eq 'ufw') {
        my ($rc, $out) = $self->_run_tool($self->{ufw_bin}, 'delete', 'deny', 'from', $ip, 'to', 'any');
        $any_ok = 1 if $rc == 0;
        push @outputs, $out;
    }
    elsif ($self->{driver} eq 'firewalld') {
        my $fam = ($ip =~ /:/) ? 'ipv6' : 'ipv4';
        my $rule = "rule family=\"$fam\" source address=\"$ip\" drop";
        my ($rc, $out) = $self->_run_tool($self->{firewalld_bin}, "--remove-rich-rule=$rule");
        $any_ok = 1 if $rc == 0;
        push @outputs, $out;
    }
    elsif ($self->{driver} eq 'iptables') {
        my ($v4, $v6) = $self->_iptables_family($ip);
        my $stored = $self->{_ipt_expiry}{$ip};
        my $stored_comment = (ref($stored) eq 'HASH') ? $stored->{comment} : undef;

        if ($v4 && defined $self->{iptables_bin}) {
            my ($ok_d, $out_d) = $self->_delete_iptables_rule($self->{iptables_bin}, $ip, $stored_comment);
            $any_ok = 1 if $ok_d;
            push @outputs, $out_d;
        }
        if ($v6 && defined $self->{ip6tables_bin}) {
            my ($ok_d, $out_d) = $self->_delete_iptables_rule($self->{ip6tables_bin}, $ip, $stored_comment);
            $any_ok = 1 if $ok_d;
            push @outputs, $out_d;
        }
        delete $self->{_ipt_expiry}{$ip};
        $self->_save_iptables_state();
    }
    elsif ($self->{driver} eq 'noop') {
        $any_ok = 1;
        push @outputs, 'noop driver: nothing to unban';
    }

    $self->clear_cooldown($ip);

    my $combined = join(' | ', grep { defined $_ && $_ ne '' } map { my $x = $_; $x =~ s/\s+\z//; $x } @outputs);
    my $now = time();
    $self->_record_event({
        ts => $now, iso_time => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now)),
        ip => $ip, domain => '-', path => '-', method => '-', status => 0,
        rule => 'manual-unban', action => 'unban', driver => $self->{driver},
        ban_mode => 'unban', ttl => 0,
        csf_ok => $any_ok ? JSON::PP::true : JSON::PP::false,
        message => substr(($combined || 'Removed'), 0, 300),
        user_agent => '',
    });

    return { ok => $any_ok, ip => $ip, message => $combined || 'Removed' };
}

# Reaper for the iptables driver's temporary bans. Called periodically by
# the daemon; cheap no-op for csf/fail2ban/noop (those manage expiry
# themselves).
sub _ipt_entry_expiry {
    my ($entry) = @_;
    return 0 unless defined $entry;
    return ref($entry) eq 'HASH' ? int($entry->{expiry} || 0) : int($entry);
}

sub _delete_iptables_rule {
    my ($self, $bin, $ip, $comment) = @_;
    my @outs;
    my $primary = ($self->{ban_action} && $self->{ban_action} eq 'reject') ? 'REJECT' : 'DROP';
    my @targets = ($primary eq 'REJECT') ? ('REJECT', 'DROP') : ('DROP', 'REJECT');
    for my $target (@targets) {
        # On real Linux iptables, -D must match the exact -m comment spec used at -I time.
        if (defined $comment && $comment ne '') {
            my ($rc_c, $out_c) = $self->_run_tool($bin, '-D', 'INPUT', '-s', $ip, '-j', $target, '-w', '5', '-m', 'comment', '--comment', $comment);
            return (1, $out_c) if $rc_c == 0;
            push @outs, $out_c if defined $out_c && $out_c ne '';
        }
        my ($rc_p, $out_p) = $self->_run_tool($bin, '-D', 'INPUT', '-s', $ip, '-j', $target, '-w', '5');
        return (1, $out_p) if $rc_p == 0;
        push @outs, $out_p if defined $out_p && $out_p ne '';
    }
    return (0, join(' | ', @outs));
}

sub sweep_expired {
    my ($self, $now) = @_;
    $now //= time();
    return 0 unless $self->{driver} eq 'iptables';
    return 0 unless scalar keys %{$self->{_ipt_expiry}};

    my @expired = grep {
        my $exp = _ipt_entry_expiry($self->{_ipt_expiry}{$_});
        $exp > 0 && $exp <= $now;
    } keys %{$self->{_ipt_expiry}};

    my $removed = 0;
    for my $ip (@expired) {
        my ($v4, $v6) = $self->_iptables_family($ip);
        my $stored = $self->{_ipt_expiry}{$ip};
        my $stored_comment = (ref($stored) eq 'HASH') ? $stored->{comment} : undef;

        if ($v4 && defined $self->{iptables_bin}) {
            my ($ok_d) = $self->_delete_iptables_rule($self->{iptables_bin}, $ip, $stored_comment);
            $removed++ if $ok_d;
        }
        if ($v6 && defined $self->{ip6tables_bin}) {
            my ($ok_d) = $self->_delete_iptables_rule($self->{ip6tables_bin}, $ip, $stored_comment);
            $removed++ if $ok_d;
        }
        delete $self->{_ipt_expiry}{$ip};
        $self->{logger}->('debug', "[$self->{driver}] temporary ban expired for $ip") if $removed;
    }
    $self->_save_iptables_state() if $removed || @expired;
    return $removed;
}

sub iptables_pending {
    my ($self) = @_;
    return scalar grep { _ipt_entry_expiry($self->{_ipt_expiry}{$_}) > 0 } keys %{$self->{_ipt_expiry}};
}

# ---------------------------------------------------------------------------
# Driver internals
# ---------------------------------------------------------------------------

sub _csf_deny_has_ip {
    my ($self, $ip) = @_;
    my $file = defined $self->{csf_deny_file}
        ? $self->{csf_deny_file}
        : (($self->{csf_bin} // '') eq '/usr/sbin/csf' ? '/etc/csf/csf.deny' : undef);
    return 0 unless defined $file && -r $file;

    my @st = stat($file);
    return 0 unless @st;
    my $sig = join(':', $st[1], $st[7], $st[9]);
    if (($self->{_csf_deny_sig} // '') ne $sig || ref($self->{_csf_deny_cache}) ne 'HASH') {
        my %ips;
        if (open my $fh, '<', $file) {
            while (my $line = <$fh>) {
                next if $line =~ /\A\s*(?:#|\z)/;
                $line =~ s/\A\s+//;
                my ($tok) = split /\s+/, $line, 2;
                next unless defined $tok && $tok ne '';
                next if index($tok, '/') >= 0 || index($tok, '|') >= 0;
                my $norm = TrapGuard::IP::normalize_ip($tok);
                $ips{$norm} = 1 if defined $norm;
            }
            close $fh;
        }
        $self->{_csf_deny_cache} = \%ips;
        $self->{_csf_deny_sig}   = $sig;
    }
    return $self->{_csf_deny_cache}{$ip} ? 1 : 0;
}

sub csf_deny_count {
    my ($self) = @_;
    $self->_csf_deny_has_ip('0.0.0.0');
    return ref($self->{_csf_deny_cache}) eq 'HASH' ? scalar(keys %{$self->{_csf_deny_cache}}) : 0;
}

sub overflow_spill_count { return int($_[0]->{_overflow_spills} || 0); }

sub _ban_csf {
    my ($self, $ip, $ban_mode, $comment, $args) = @_;
    $args ||= {};

    # Fast-path: skip spawning slow `/usr/sbin/csf -d` when IP is already permanently in csf.deny
    if ($ban_mode eq 'permanent' && $self->_csf_deny_has_ip($ip)) {
        return (1, 'already_blocked', $ban_mode, 'Already present in csf.deny (cached)');
    }

    # v8.0.0 CSF DENY_IP_LIMIT overflow spill-over into native nftables set (#1501)
    if ($self->{csf_overflow_nftables_enabled} && defined $self->{nft_bin} && $self->{csf_deny_soft_limit} > 0) {
        my $cnt = $self->csf_deny_count();
        if ($cnt >= $self->{csf_deny_soft_limit}) {
            my ($ok, $st, $act, $msg) = $self->_ban_nftables($ip, $ban_mode);
            if ($ok) {
                $self->{_overflow_spills}++;
                return ($ok, $st, $act, "spilled to nftables (csf.deny=$cnt >= $self->{csf_deny_soft_limit}): $msg");
            }
        }
    }

    my $csf = TrapGuard::CSF->new(
        csf_bin         => $self->{csf_bin},
        csf_timeout_sec => $self->{csf_timeout_sec},
        ban_mode        => $ban_mode,
        temp_ban_ttl    => $self->{temp_ban_ttl},
        dry_run         => 0,
        cooldown_sec    => 0,           # Firewall owns cooldown
        record_history  => 0,           # Firewall owns history
        history_file    => $self->{history_file},
        logger          => $self->{logger},
    );

    my $res = $csf->ban_ip(
        ip         => $ip,
        domain     => ($args->{domain} // '-'),
        path       => ($args->{path}   // '-'),
        rule       => ($args->{rule}   // '-'),
        method     => ($args->{method} // '-'),
        status     => ($args->{status} // 0),
        now        => ($args->{now}    // time()),
    );

    # CSF csf.deny / csf.tempban lock-file contention retry with exponential backoff (#1276)
    for my $delay (0.15, 0.30, 0.60) {
        last if $res->{ok} || ($res->{message} // '') !~ /another\s+instance|csf\.lock|lockfile|busy|try again/i;
        select(undef, undef, undef, $delay);
        $res = $csf->ban_ip(
            ip         => $ip,
            domain     => ($args->{domain} // '-'),
            path       => ($args->{path}   // '-'),
            rule       => ($args->{rule}   // '-'),
            method     => ($args->{method} // '-'),
            status     => ($args->{status} // 0),
            now        => ($args->{now}    // time()),
        );
    }

    my $status = $res->{status};
    my $ok     = $res->{ok};
    # Normalize a couple of statuses for the generic schema
    $status = 'blocked' if $status eq 'blocked';
    if ($ok && $ban_mode eq 'permanent' && ($status eq 'blocked' || $status eq 'already_blocked')) {
        $self->{_csf_deny_cache}{$ip} = 1 if ref($self->{_csf_deny_cache}) eq 'HASH';
    }
    return ($ok, $status, $ban_mode, $res->{message} || 'via CSF');
}

sub _ban_imunify360 {
    my ($self, $ip, $ban_mode, $comment, $now) = @_;
    return (0, 'csf_error', 'error', 'imunify360-agent not found') unless defined $self->{imunify_bin};

    my @args = ('ip-list', 'local', 'add', '--purpose', 'drop', $ip, '--comment', $comment);
    if ($ban_mode eq 'temporary') {
        my $exp = $now + int($self->{temp_ban_ttl});
        push @args, '--expiration', "$exp";
    }

    my ($rc, $out) = $self->_run_tool($self->{imunify_bin}, @args);
    $out =~ s/\s+\z//;

    if ($rc == 0) {
        return (1, 'blocked', $ban_mode, $out || 'added to Imunify360 drop list');
    }
    if ($out =~ /already\s+(?:in|exists|present|blocked)/i) {
        return (1, 'already_blocked', $ban_mode, $out);
    }
    if ($out =~ /white\s*list/i) {
        return (1, 'csf_allowed', 'skipped_csf_allow', $out);
    }
    return (0, 'csf_error', 'error', $out || "imunify360-agent exited $rc");
}

sub _ban_fail2ban {
    my ($self, $ip) = @_;
    return (0, 'csf_error', 'error', 'fail2ban-client not found') unless defined $self->{f2b_client};

    my ($rc, $out) = $self->_run_tool(
        $self->{f2b_client}, 'set', $self->{f2b_jail}, 'banip', $ip);

    $out =~ s/\s+\z//;

    if ($rc == 0) {
        return (1, 'blocked', $self->{ban_mode}, $out || "banned in fail2ban jail $self->{f2b_jail}");
    }
    if ($out =~ /already\s+banned/i) {
        return (1, 'already_blocked', $self->{ban_mode}, $out);
    }
    if ($out =~ /not\s+(?:found|a\s+valid\s+jail)/i) {
        return (0, 'csf_error', 'error',
            "fail2ban jail '$self->{f2b_jail}' does not exist - create it (see standalone/fail2ban/)");
    }
    return (0, 'csf_error', 'error', $out || "fail2ban-client exited $rc");
}

sub _ensure_nftables_schema {
    my ($self) = @_;
    return 1 if $self->{_nft_ready};
    return 0 unless defined $self->{nft_bin};
    my $verdict = ($self->{ban_action} && $self->{ban_action} eq 'reject') ? 'reject' : 'drop';
    my ($rc) = $self->_run_tool($self->{nft_bin}, 'list', 'table', 'inet', 'trapguard');
    if ($rc != 0) {
        $self->_run_tool($self->{nft_bin}, 'add', 'table', 'inet', 'trapguard');
        my $set_flags = TrapGuard::Config::to_bool($self->{config}{nft_interval_sets})
            ? 'flags interval, timeout; auto-merge;'
            : 'flags timeout;';
        $self->_run_tool($self->{nft_bin}, 'add', 'set', 'inet', 'trapguard', 'blocked_v4', "{ type ipv4_addr; $set_flags }");
        $self->_run_tool($self->{nft_bin}, 'add', 'set', 'inet', 'trapguard', 'blocked_v6', "{ type ipv6_addr; $set_flags }");
        $self->_run_tool($self->{nft_bin}, 'add', 'chain', 'inet', 'trapguard', 'input', '{ type filter hook input priority -10; policy accept; }');
        $self->_run_tool($self->{nft_bin}, 'add', 'rule', 'inet', 'trapguard', 'input', 'ip', 'saddr', '@blocked_v4', 'counter', $verdict);
        $self->_run_tool($self->{nft_bin}, 'add', 'rule', 'inet', 'trapguard', 'input', 'ip6', 'saddr', '@blocked_v6', 'counter', $verdict);
    }
    $self->{_nft_ready} = 1;
    return 1;
}

sub _ensure_ipset_schema {
    my ($self) = @_;
    return 1 if $self->{_ipset_ready};
    return 0 unless defined $self->{ipset_bin};
    my $target = ($self->{ban_action} && $self->{ban_action} eq 'reject') ? 'REJECT' : 'DROP';
    $self->_run_tool($self->{ipset_bin}, 'create', 'trapguard_v4', 'hash:ip', 'family', 'inet', 'timeout', '0', 'maxelem', '262144', '-exist');
    $self->_run_tool($self->{ipset_bin}, 'create', 'trapguard_v6', 'hash:ip', 'family', 'inet6', 'timeout', '0', 'maxelem', '262144', '-exist');
    if (defined $self->{iptables_bin}) {
        my ($rc4) = $self->_run_tool($self->{iptables_bin}, '-C', 'INPUT', '-m', 'set', '--match-set', 'trapguard_v4', 'src', '-j', $target, '-w', '5');
        if ($rc4 != 0) {
            $self->_run_tool($self->{iptables_bin}, '-I', 'INPUT', '1', '-m', 'set', '--match-set', 'trapguard_v4', 'src', '-j', $target, '-w', '5');
        }
    }
    if (defined $self->{ip6tables_bin}) {
        my ($rc6) = $self->_run_tool($self->{ip6tables_bin}, '-C', 'INPUT', '-m', 'set', '--match-set', 'trapguard_v6', 'src', '-j', $target, '-w', '5');
        if ($rc6 != 0) {
            $self->_run_tool($self->{ip6tables_bin}, '-I', 'INPUT', '1', '-m', 'set', '--match-set', 'trapguard_v6', 'src', '-j', $target, '-w', '5');
        }
    }
    $self->{_ipset_ready} = 1;
    return 1;
}

sub _ban_ipset {
    my ($self, $ip, $ban_mode) = @_;
    return (0, 'csf_error', 'error', 'ipset binary not found') unless defined $self->{ipset_bin};
    $self->_ensure_ipset_schema();
    my $set = ($ip =~ /:/) ? 'trapguard_v6' : 'trapguard_v4';
    my @args = ('add', $set, $ip, '-exist');
    push @args, 'timeout', int($self->{temp_ban_ttl}) if $ban_mode eq 'temporary';
    my ($rc, $out) = $self->_run_tool($self->{ipset_bin}, @args);
    $out =~ s/\s+\z//;
    return (1, 'blocked', $ban_mode, $out || "added $ip to ipset $set ($ban_mode)") if $rc == 0;
    return (0, 'csf_error', 'error', $out || "ipset exited $rc");
}

sub _ban_pf {
    my ($self, $ip, $ban_mode) = @_;
    return (0, 'csf_error', 'error', 'pfctl binary not found') unless defined $self->{pf_bin};
    my ($rc, $out) = $self->_run_tool($self->{pf_bin}, '-t', 'trapguard', '-T', 'add', $ip);
    $out =~ s/\s+\z//;
    return (1, 'blocked', $ban_mode, $out || "added $ip to pf table trapguard") if $rc == 0;
    return (0, 'csf_error', 'error', $out || "pfctl exited $rc");
}

sub _ban_nftables {
    my ($self, $ip, $ban_mode) = @_;
    return (0, 'csf_error', 'error', 'nft binary not found') unless defined $self->{nft_bin};
    $self->_ensure_nftables_schema();

    my $set = ($ip =~ /:/) ? 'blocked_v6' : 'blocked_v4';
    my $elem = ($ban_mode eq 'temporary')
        ? "{ $ip timeout " . int($self->{temp_ban_ttl}) . 's }'
        : "{ $ip }";

    my ($rc, $out) = $self->_run_tool($self->{nft_bin}, 'add', 'element', 'inet', 'trapguard', $set, $elem);
    $out =~ s/\s+\z//;
    # Self-heal if inet trapguard table/set was flushed externally (e.g. firewalld reload)
    if ($rc != 0 && $out =~ /No such file or directory|does not exist/i) {
        $self->{_nft_ready} = 0;
        $self->_ensure_nftables_schema();
        ($rc, $out) = $self->_run_tool($self->{nft_bin}, 'add', 'element', 'inet', 'trapguard', $set, $elem);
        $out =~ s/\s+\z//;
    }
    return (1, 'blocked', $ban_mode, $out || "added $ip to nftables inet trapguard $set ($ban_mode)") if $rc == 0;
    return (1, 'already_blocked', $ban_mode, $out) if $out =~ /exists/i;
    return (0, 'csf_error', 'error', $out || "nft exited $rc");
}

sub _ban_ufw {
    my ($self, $ip, $comment) = @_;
    return (0, 'csf_error', 'error', 'ufw binary not found') unless defined $self->{ufw_bin};
    my ($rc, $out) = $self->_run_tool($self->{ufw_bin}, 'insert', '1', 'deny', 'from', $ip, 'to', 'any', 'comment', $comment);
    $out =~ s/\s+\z//;
    return (1, 'blocked', $self->{ban_mode}, $out || "added $ip to ufw deny") if $rc == 0;
    return (1, 'already_blocked', $self->{ban_mode}, $out) if $out =~ /existing|skipping/i;
    return (0, 'csf_error', 'error', $out || "ufw exited $rc");
}

sub _ban_firewalld {
    my ($self, $ip, $ban_mode) = @_;
    return (0, 'csf_error', 'error', 'firewall-cmd binary not found') unless defined $self->{firewalld_bin};
    my $fam  = ($ip =~ /:/) ? 'ipv6' : 'ipv4';
    my $rule = "rule family=\"$fam\" source address=\"$ip\" drop";
    my @args = ("--add-rich-rule=$rule");
    push @args, '--timeout=' . int($self->{temp_ban_ttl}) . 's' if $ban_mode eq 'temporary';
    my ($rc, $out) = $self->_run_tool($self->{firewalld_bin}, @args);
    $out =~ s/\s+\z//;
    return (1, 'blocked', $ban_mode, $out || "added $ip to firewalld ($ban_mode)") if $rc == 0;
    return (1, 'already_blocked', $ban_mode, $out) if $out =~ /ALREADY_ENABLED/i;
    return (0, 'csf_error', 'error', $out || "firewall-cmd exited $rc");
}

sub _ban_iptables {
    my ($self, $ip, $ban_mode, $comment, $now) = @_;

    my ($v4, $v6) = $self->_iptables_family($ip);
    return (0, 'csf_error', 'error', 'iptables binary not found') unless ($v4 && defined $self->{iptables_bin})
                                                                       || ($v6 && defined $self->{ip6tables_bin});

    my $target = ($self->{ban_action} && $self->{ban_action} eq 'reject') ? 'REJECT' : 'DROP';

    # Already present? Check exact stored comment rule first, then plain rule (-w 5 waits for xtables lock)
    my $have = 0;
    my $prev = $self->{_ipt_expiry}{$ip};
    my $prev_comment = (ref($prev) eq 'HASH') ? $prev->{comment} : undef;

    if ($v4 && defined $self->{iptables_bin}) {
        if (defined $prev_comment && $prev_comment ne '') {
            my ($rc_c) = $self->_run_tool($self->{iptables_bin}, '-C', 'INPUT', '-s', $ip, '-j', $target, '-w', '5', '-m', 'comment', '--comment', $prev_comment);
            $have = 1 if $rc_c == 0;
        }
        if (!$have) {
            my ($rc) = $self->_run_tool($self->{iptables_bin}, '-C', 'INPUT', '-s', $ip, '-j', $target, '-w', '5');
            $have = 1 if $rc == 0;
        }
    }
    if (!$have && $v6 && defined $self->{ip6tables_bin}) {
        if (defined $prev_comment && $prev_comment ne '') {
            my ($rc_c) = $self->_run_tool($self->{ip6tables_bin}, '-C', 'INPUT', '-s', $ip, '-j', $target, '-w', '5', '-m', 'comment', '--comment', $prev_comment);
            $have = 1 if $rc_c == 0;
        }
        if (!$have) {
            my ($rc) = $self->_run_tool($self->{ip6tables_bin}, '-C', 'INPUT', '-s', $ip, '-j', $target, '-w', '5');
            $have = 1 if $rc == 0;
        }
    }

    if ($have) {
        $self->_note_ipt_expiry($ip, $ban_mode, $now, $prev_comment || $comment);
        return (1, 'already_blocked', $ban_mode, 'rule already present');
    }

    my (@insert_rc, @insert_err);
    if ($v4 && defined $self->{iptables_bin}) {
        my ($rc, $out) = $self->_run_tool($self->{iptables_bin},
            '-I', 'INPUT', '1', '-s', $ip, '-j', $target, '-w', '5',
            '-m', 'comment', '--comment', $comment);
        push @insert_rc, $rc;
        $out =~ s/\s+\z// if defined $out;
        push @insert_err, $out if $rc != 0 && defined $out && $out ne '';
    }
    if ($v6 && defined $self->{ip6tables_bin}) {
        my ($rc, $out) = $self->_run_tool($self->{ip6tables_bin},
            '-I', 'INPUT', '1', '-s', $ip, '-j', $target, '-w', '5',
            '-m', 'comment', '--comment', $comment);
        push @insert_rc, $rc;
        $out =~ s/\s+\z// if defined $out;
        push @insert_err, $out if $rc != 0 && defined $out && $out ne '';
    }

    if (grep { $_ != 0 } @insert_rc) {
        my $detail = @insert_err ? join(' | ', @insert_err) : 'iptables insert failed';
        return (0, 'csf_error', 'error', $detail);
    }

    $self->_note_ipt_expiry($ip, $ban_mode, $now, $comment);
    return (1, 'blocked', $ban_mode, 'dropped via iptables INPUT');
}

sub restore_persisted_bans {
    my ($self, $now) = @_;
    $now ||= CORE::time();
    return 0 unless $self->{driver} eq 'iptables' && !$self->{dry_run};
    my $state = $self->{_ipt_expiry} || {};
    my $restored = 0;
    for my $ip (sort keys %{$state}) {
        my $rec = $state->{$ip};
        next unless ref($rec) eq 'HASH';
        my $exp = int($rec->{expiry} || 0);
        next if $exp > 0 && $exp <= $now;    # already expired
        next if TrapGuard::IP::is_cloudflare_ip($ip) || TrapGuard::IP::is_search_crawler_ip($ip);
        my ($ok, $st) = $self->_ban_iptables($ip, ($exp == 0 ? 'permanent' : 'temporary'), ($rec->{comment} || 'TrapGuard restored'), $now);
        $restored++ if $ok && $st eq 'blocked';
    }
    return $restored;
}

sub verify_chains {
    my ($self) = @_;
    return 1 if $self->{dry_run};
    if ($self->{driver} eq 'nftables' && defined $self->{nft_bin}) {
        my ($rc) = $self->_run_tool($self->{nft_bin}, 'list', 'table', 'inet', 'trapguard');
        if ($rc != 0) {
            $self->{_nft_ready} = 0;
            $self->_ensure_nftables_schema();
            $self->{logger}->('warn', '[nftables] Re-attached self-healing inet trapguard table after external firewall reload');
            return 0;
        }
    }
    elsif ($self->{driver} eq 'ipset' && defined $self->{ipset_bin}) {
        $self->{_ipset_ready} = 0;
        $self->_ensure_ipset_schema();
    }
    elsif ($self->{driver} eq 'iptables') {
        $self->restore_persisted_bans();
    }
    return 1;
}

# Atomic nftables batch insertion (coalesces up to 500 IPs into a single `nft -f` transaction)
sub ban_ips_batch {
    my ($self, $ips, %opts) = @_;
    return { ok => 0, added => 0, message => 'Empty IP list' } unless ref($ips) eq 'ARRAY' && @{$ips};
    my (@v4, @v6, %seen);
    my $skipped = 0;
    for my $raw (@{$ips}) {
        my $ip = TrapGuard::IP::normalize_ip($raw);
        next unless defined $ip && !$seen{$ip}++;
        if (TrapGuard::IP::ip_in_cidr($ip, '127.0.0.0/8') || $ip eq '::1' || TrapGuard::IP::is_local_server_ip($ip)
            || ($self->{protect_cloudflare_ips} && TrapGuard::IP::is_cloudflare_ip($ip, $self->{cloudflare_file}))
            || ($self->{protect_search_crawlers} && TrapGuard::IP::is_search_crawler_ip($ip, $self->{crawler_file})))
        {
            $skipped++;
            next;
        }
        if (index($ip, ':') >= 0) { push @v6, $ip; } else { push @v4, $ip; }
    }
    if ($self->{driver} eq 'nftables' && !$self->{dry_run} && defined $self->{nft_bin}) {
        $self->_ensure_nftables_schema();
        my $ttl_sfx = (($opts{ban_mode} // $self->{ban_mode}) eq 'temporary')
            ? (' timeout ' . int($opts{ttl} || $self->{temp_ban_ttl}) . 's')
            : '';
        my @lines;
        if (@v4) {
            push @lines, 'add element inet trapguard blocked_v4 { ' . join(', ', map { "$_$ttl_sfx" } @v4) . ' }';
        }
        if (@v6) {
            push @lines, 'add element inet trapguard blocked_v6 { ' . join(', ', map { "$_$ttl_sfx" } @v6) . ' }';
        }
        if (@lines) {
            require File::Temp;
            my ($tfh, $tpath) = File::Temp::tempfile('tg-nft-batch-XXXXXX', TMPDIR => 1, UNLINK => 1);
            print $tfh join("\n", @lines) . "\n";
            close $tfh;
            my ($rc, $out) = $self->_run_tool($self->{nft_bin}, '-f', $tpath);
            return { ok => ($rc == 0 ? 1 : 0), added => (@v4 + @v6), skipped => $skipped, message => ($out || 'nft batch applied') };
        }
    }
    my $added = 0;
    for my $ip (@v4, @v6) {
        my $r = $self->ban_ip(
            ip     => $ip,
            domain => ($opts{domain} // 'batch'),
            path   => ($opts{path}   // '/batch'),
            rule   => ($opts{rule}   // 'batch-ban'),
            (defined $opts{ban_mode} ? (ban_mode_override => $opts{ban_mode}) : ()),
            (defined $opts{ttl}      ? (ttl_override      => $opts{ttl})      : ()),
        );
        $added++ if $r->{ok} && ($r->{status} eq 'blocked' || $r->{status} eq 'dry_run');
    }
    return { ok => 1, added => $added, skipped => $skipped, message => "Processed $added IP(s)" };
}

sub nftables_drop_counters {
    my ($self) = @_;
    return { packets => 0, bytes => 0, available => 0 } unless defined $self->{nft_bin};
    my ($rc, $out) = $self->_run_tool($self->{nft_bin}, 'list', 'table', 'inet', 'trapguard');
    return { packets => 0, bytes => 0, available => 0 } if $rc != 0;
    my ($pkts, $bytes) = (0, 0);
    while ($out =~ /\bpackets\s+(\d+)\s+bytes\s+(\d+)\b/g) {
        $pkts  += $1;
        $bytes += $2;
    }
    return { packets => $pkts, bytes => $bytes, available => 1 };
}

sub export_nginx_deny_file {
    my ($self, $out_file) = @_;
    my $dump = $self->dump_state();
    my @ips = map { $_->{ip} } @{$dump->{bans} || []};
    my $txt = "# Generated by TrapGuard Firewall (" . scalar(@ips) . " active bans)\n"
            . join("\n", map { "deny $_;" } @ips) . (@ips ? "\n" : '');
    TrapGuard::Config::write_file_atomic($out_file, $txt, 0644) if defined $out_file && $out_file ne '';
    return ($txt, scalar(@ips));
}

sub export_traefik_deny_file {
    my ($self, $out_file) = @_;
    my $dump = $self->dump_state();
    my @ips = map { index($_->{ip}, ':') >= 0 ? "$_->{ip}/128" : "$_->{ip}/32" } @{$dump->{bans} || []};
    my @lines = (
        "# Generated by TrapGuard Firewall — Traefik Dynamic IP-Deny Middleware",
        "http:",
        "  middlewares:",
        "    trapguard-deny:",
        "      ipAllowList:",
        "        sourceRange: []",
        "    # Blocked attacker CIDRs (" . scalar(@ips) . "):",
        (map { "    # - $_" } @ips),
    );
    my $txt = join("\n", @lines) . "\n";
    TrapGuard::Config::write_file_atomic($out_file, $txt, 0644) if defined $out_file && $out_file ne '';
    return ($txt, scalar(@ips));
}

sub push_haproxy_socket {
    my ($self, $ip, %opts) = @_;
    my $sock_path = $opts{socket} || '/run/haproxy/admin.sock';
    my $map_path  = $opts{map}    || '/etc/haproxy/trapguard.map';
    return { ok => 0, message => "HAProxy socket $sock_path not found" } unless -S $sock_path;
    require IO::Socket::UNIX;
    my $sock = IO::Socket::UNIX->new(Type => IO::Socket::UNIX::SOCK_STREAM(), Peer => $sock_path, Timeout => 3);
    return { ok => 0, message => "Cannot connect to $sock_path: $!" } unless $sock;
    print $sock "add map $map_path $ip 1\n";
    my $resp = <$sock> // '';
    close $sock;
    return { ok => 1, message => ($resp || 'added to HAProxy map') };
}

sub push_hetzner_firewall {
    my ($self, $ip, %opts) = @_;
    my $tok = $opts{api_token} || '';
    my $fw_id = $opts{firewall_id} || '';
    return { ok => 0, message => 'Hetzner api_token and firewall_id required' } if $tok eq '' || $fw_id eq '';
    my $cidr = index($ip, ':') >= 0 ? "$ip/128" : "$ip/32";
    require HTTP::Tiny;
    my $res = HTTP::Tiny->new(timeout => 6, verify_SSL => 1)->post(
        ($opts{api_base} || 'https://api.hetzner.cloud/v1') . "/firewalls/$fw_id/actions/set_rules",
        {
            headers => { Authorization => "Bearer $tok", 'Content-Type' => 'application/json' },
            content => TrapGuard::Config::json_codec(0)->encode({
                rules => [{ direction => 'in', protocol => 'tcp', port => 'any', source_ips => [$cidr], description => 'TrapGuard Block' }],
            }),
        },
    );
    return { ok => ($res->{success} ? 1 : 0), status => $res->{status} };
}

sub push_digitalocean_firewall {
    my ($self, $ip, %opts) = @_;
    my $tok   = $opts{api_token}   || '';
    my $fw_id = $opts{firewall_id} || '';
    return { ok => 0, message => 'DigitalOcean api_token and firewall_id required' } if $tok eq '' || $fw_id eq '';
    my $cidr = index($ip, ':') >= 0 ? "$ip/128" : "$ip/32";
    require HTTP::Tiny;
    my $res = HTTP::Tiny->new(timeout => 6, verify_SSL => 1)->post(
        ($opts{api_base} || 'https://api.digitalocean.com/v2') . "/firewalls/$fw_id/rules",
        {
            headers => { Authorization => "Bearer $tok", 'Content-Type' => 'application/json' },
            content => TrapGuard::Config::json_codec(0)->encode({
                inbound_rules => [{ protocol => 'tcp', ports => '0', sources => { addresses => [$cidr] } }],
            }),
        },
    );
    return { ok => ($res->{success} ? 1 : 0), status => $res->{status} };
}

sub push_caddy_admin_api {
    my ($self, $ip, %opts) = @_;
    my $admin = $opts{admin_url} || 'http://127.0.0.1:2019';
    $admin =~ s{/+\z}{};
    require HTTP::Tiny;
    my $res = HTTP::Tiny->new(timeout => 4)->post(
        "$admin/id/trapguard_block/match/0/remote_ip/ranges",
        {
            headers => { 'Content-Type' => 'application/json' },
            content => TrapGuard::Config::json_codec(0)->encode($ip),
        },
    );
    return { ok => ($res->{success} ? 1 : 0), status => $res->{status} };
}

# Watchdog self-test verifying firewall subprocess responds cleanly without hanging (#327)
sub health_probe {
    my ($self) = @_;
    my $d = $self->{driver};
    return { ok => 1, driver => $d, message => 'noop healthy' } if $d eq 'noop' || $self->{dry_run};
    my ($rc, $out) = (0, '');
    if ($d eq 'nftables' && defined $self->{nft_bin}) {
        ($rc, $out) = $self->_run_tool($self->{nft_bin}, 'list', 'tables');
    }
    elsif ($d eq 'iptables' && defined $self->{iptables_bin}) {
        ($rc, $out) = $self->_run_tool($self->{iptables_bin}, '-S', 'INPUT', '-w', '3');
    }
    elsif ($d eq 'ipset' && defined $self->{ipset_bin}) {
        ($rc, $out) = $self->_run_tool($self->{ipset_bin}, 'list', '-n');
    }
    elsif ($d eq 'pf' && defined $self->{pf_bin}) {
        ($rc, $out) = $self->_run_tool($self->{pf_bin}, '-t', 'trapguard', '-T', 'show');
    }
    elsif ($d eq 'csf' && -x $self->{csf_bin}) {
        ($rc, $out) = $self->_run_csf_tool('-v');
    }
    else {
        return { ok => ($self->is_available() ? 1 : 0), driver => $d, message => 'binary presence check' };
    }
    return { ok => ($rc == 0 ? 1 : 0), driver => $d, rc => $rc, message => substr(($out || 'ok'), 0, 120) };
}

# OPNsense alias REST API push helper (#1262)
sub push_opnsense_alias {
    my ($self, $ip, %opts) = @_;
    my ($url, $key, $sec) = ($opts{api_url} || '', $opts{api_key} || '', $opts{api_secret} || '');
    return { ok => 0, message => 'OPNsense api_url/api_key/api_secret required' } if $url eq '' || $key eq '' || $sec eq '';
    $url =~ s{/+\z}{};
    my $alias = $opts{alias} || 'trapguard';
    require HTTP::Tiny;
    require MIME::Base64;
    my $auth = 'Basic ' . MIME::Base64::encode_base64("$key:$sec", '');
    my $res = HTTP::Tiny->new(timeout => 5, verify_SSL => 0)->post(
        "$url/api/firewall/alias_util/add/$alias",
        {
            headers => { Authorization => $auth, 'Content-Type' => 'application/json' },
            content => TrapGuard::Config::json_codec(0)->encode({ address => $ip }),
        },
    );
    return { ok => ($res->{success} ? 1 : 0), status => $res->{status} };
}

# OpenLiteSpeed / LiteSpeed Enterprise native .htaccess Require-not-ip exporter (#1267)
sub export_litespeed_deny {
    my ($self, $out_file) = @_;
    my $dump = $self->dump_state();
    my @ips = map { $_->{ip} } @{$dump->{bans} || []};
    my @lines = (
        '# BEGIN TrapGuard LiteSpeed Deny',
        '<RequireAll>',
        '    Require all granted',
        (map { "    Require not ip $_" } @ips),
        '</RequireAll>',
        '# END TrapGuard LiteSpeed Deny',
    );
    my $txt = join("\n", @lines) . "\n";
    TrapGuard::Config::write_file_atomic($out_file, $txt, 0644) if defined $out_file && $out_file ne '';
    return ($txt, scalar(@ips));
}

sub push_mikrotik_api {
    my ($self, $ip, %opts) = @_;
    my $url  = $opts{router_url} || '';
    my $user = $opts{user}       || '';
    my $pass = $opts{password}   || '';
    return { ok => 0, message => 'MikroTik router_url/credentials required' } if $url eq '' || $user eq '';
    $url =~ s{/+\z}{};
    require HTTP::Tiny;
    require MIME::Base64;
    my $auth = 'Basic ' . MIME::Base64::encode_base64("$user:$pass", '');
    my $body = TrapGuard::Config::json_codec(0)->encode({
        list    => ($opts{list} || 'trapguard'),
        address => $ip,
        comment => ($opts{comment} || 'TrapGuard Firewall'),
    });
    my $res = HTTP::Tiny->new(timeout => 5, verify_SSL => 0)->put("$url/rest/ip/firewall/address-list", {
        headers => { Authorization => $auth, 'Content-Type' => 'application/json' },
        content => $body,
    });
    return { ok => ($res->{success} ? 1 : 0), status => $res->{status} };
}

sub save_nftables_rules {
    my ($self, $out_file) = @_;
    $out_file ||= '/etc/nftables.d/trapguard.nft';
    return (0, 'nft binary not found') unless defined $self->{nft_bin};
    my ($rc, $out) = $self->_run_tool($self->{nft_bin}, 'list', 'table', 'inet', 'trapguard');
    return (0, $out || "nft exited $rc") if $rc != 0;
    eval { TrapGuard::Config::write_file_atomic($out_file, "# Saved by TrapGuard\n" . $out . "\n", 0640); };
    return $@ ? (0, "Failed saving $out_file: $@") : (1, "Saved nftables table to $out_file");
}

sub ban_cidr {
    my ($self, $cidr, %opts) = @_;
    my $parsed = TrapGuard::IP::parse_cidr($cidr);
    return { ok => 0, message => "Invalid CIDR '$cidr'" } unless $parsed;
    my $ttl  = int($opts{ttl} || $self->{temp_ban_ttl} || 3600);
    my $rule = $opts{rule} || "cidr-ban:$cidr";
    my $now  = time();

    if ($self->{dry_run} || $self->{driver} eq 'noop') {
        return { ok => 1, status => 'dry_run', cidr => $cidr, message => "Dry-run CIDR ban $cidr" };
    }
    my ($ok, $msg) = (0, 'CIDR ban unsupported on driver ' . $self->{driver});
    if ($self->{driver} eq 'csf') {
        my ($rc, $out) = $self->_run_csf_tool('-td', $cidr, "$ttl", sanitize_comment("TrapGuard $rule"));
        ($ok, $msg) = ($rc == 0 ? 1 : 0, $out || "csf -td $cidr");
    }
    elsif ($self->{driver} eq 'iptables' && defined $self->{iptables_bin}) {
        my $bin = $parsed->{family} == 6 ? $self->{ip6tables_bin} : $self->{iptables_bin};
        my $target = ($self->{ban_action} && $self->{ban_action} eq 'reject') ? 'REJECT' : 'DROP';
        if (defined $bin) {
            my ($rc, $out) = $self->_run_tool($bin, '-I', 'INPUT', '1', '-s', $cidr, '-j', $target, '-w', '5', '-m', 'comment', '--comment', sanitize_comment("TrapGuard $rule"));
            ($ok, $msg) = ($rc == 0 ? 1 : 0, $out || "iptables CIDR $cidr");
        }
    }
    elsif ($self->{driver} eq 'pf' && defined $self->{pf_bin}) {
        my ($rc, $out) = $self->_run_tool($self->{pf_bin}, '-t', 'trapguard', '-T', 'add', $cidr);
        ($ok, $msg) = ($rc == 0 ? 1 : 0, $out || "pfctl CIDR $cidr");
    }
    elsif ($self->{driver} eq 'ufw' && defined $self->{ufw_bin}) {
        my ($rc, $out) = $self->_run_tool($self->{ufw_bin}, 'insert', '1', 'deny', 'from', $cidr, 'to', 'any');
        ($ok, $msg) = ($rc == 0 ? 1 : 0, $out || "ufw CIDR $cidr");
    }
    $self->_record_event({
        ts => $now, iso_time => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now)),
        ip => $cidr, domain => 'subnet', path => '/subnet-autopromote', method => '-', status => 0,
        rule => $rule, action => 'temporary', driver => $self->{driver},
        ban_mode => 'temporary', ttl => $ttl, csf_ok => $ok ? JSON::PP::true : JSON::PP::false,
        message => substr($msg, 0, 300), user_agent => '',
    });
    return { ok => $ok, cidr => $cidr, message => $msg };
}

sub push_cloudflare_waf {
    my ($self, $ip, $note, %opts) = @_;
    my $tok  = $opts{api_token} // ($self->{config}{cloudflare_api_token} // '');
    my $zone = $opts{zone_id}   // ($self->{config}{cloudflare_zone_id}   // '');
    return { ok => 0, message => 'Cloudflare API token/zone_id not configured' } if $tok eq '' || $zone eq '';
    return { ok => 0, message => 'Refused: Cloudflare IP cannot be pushed to Cloudflare WAF' } if TrapGuard::IP::is_cloudflare_ip($ip);

    my $url = ($opts{api_base} || 'https://api.cloudflare.com/client/v4') . "/zones/$zone/firewall/access_rules/rules";
    my $body = TrapGuard::Config::json_codec(0)->encode({
        mode          => ($opts{mode} || 'block'),
        configuration => { target => (index($ip, ':') >= 0 ? 'ip6' : 'ip'), value => $ip },
        notes         => substr(($note || 'TrapGuard Firewall'), 0, 180),
    });
    my $do_post = sub {
        require HTTP::Tiny;
        my $http = HTTP::Tiny->new(timeout => 5, verify_SSL => 1);
        return $http->post($url, {
            headers => {
                'Authorization' => "Bearer $tok",
                'Content-Type'  => 'application/json',
                'User-Agent'    => "TrapGuard/$TrapGuard::Config::VERSION",
            },
            content => $body,
        });
    };
    if ($opts{async}) {
        my $pid = fork();
        return { ok => 1, async => 1 } if defined $pid && $pid > 0;
        if (defined $pid && $pid == 0) {
            eval { $do_post->(); };
            POSIX::_exit(0);
        }
    }
    my $res = $do_post->();
    return { ok => ($res->{success} ? 1 : 0), status => $res->{status}, message => ($res->{reason} // '') };
}

sub unban_cidr {
    my ($self, $cidr_str) = @_;
    my $parsed = TrapGuard::IP::parse_cidr($cidr_str);
    return { ok => 0, matched => 0, unbanned => 0, message => "Invalid CIDR '$cidr_str'" } unless $parsed;
    my $rows = TrapGuard::CSF::read_history($self->{history_file}, limit => 10000);
    my (%state_by_ip, @matches);
    for my $r (@{$rows}) {
        my $ip = $r->{ip} // next;
        next if exists $state_by_ip{$ip};
        $state_by_ip{$ip} = $r->{action} // '';
        next unless $state_by_ip{$ip} =~ /\A(?:permanent|temporary)\z/;
        push @matches, $ip if TrapGuard::IP::ip_in_cidr($ip, $parsed);
    }
    my ($unbanned, $failed) = (0, 0);
    for my $ip (@matches) {
        my $res = $self->unban_ip($ip);
        if ($res->{ok}) { $unbanned++; } else { $failed++; }
    }
    return { ok => 1, cidr => $cidr_str, matched => scalar(@matches), unbanned => $unbanned, failed => $failed };
}

sub dump_state {
    my ($self) = @_;
    my $rows = TrapGuard::CSF::read_history($self->{history_file}, limit => 20000);
    my (%latest, @active);
    for my $r (@{$rows}) {
        my $ip = $r->{ip} // next;
        next if exists $latest{$ip};
        $latest{$ip} = $r;
        if (($r->{action} // '') =~ /\A(?:permanent|temporary)\z/) {
            push @active, {
                ip       => $ip,
                ban_mode => ($r->{ban_mode} // $r->{action}),
                ttl      => int($r->{ttl} || 0),
                rule     => ($r->{rule} // 'restored'),
                ts       => int($r->{ts} || 0),
            };
        }
    }
    return {
        version   => $TrapGuard::Config::VERSION,
        driver    => $self->{driver},
        dumped_at => CORE::time(),
        count     => scalar(@active),
        bans      => \@active,
    };
}

sub restore_state {
    my ($self, $dump) = @_;
    return { ok => 0, restored => 0, message => 'Invalid firewall dump structure' }
        unless ref($dump) eq 'HASH' && ref($dump->{bans}) eq 'ARRAY';
    my ($restored, $skipped) = (0, 0);
    for my $b (@{$dump->{bans}}) {
        next unless ref($b) eq 'HASH' && defined $b->{ip};
        my $r = $self->ban_ip(
            ip                => $b->{ip},
            domain            => 'fw-restore',
            path              => '/fw-restore',
            rule              => ($b->{rule} // 'fw-restore'),
            ban_mode_override => ($b->{ban_mode} // 'permanent'),
            ($b->{ttl} && $b->{ttl} >= 60 ? (ttl_override => $b->{ttl}) : ()),
        );
        if ($r->{ok} && ($r->{status} eq 'blocked' || $r->{status} eq 'dry_run')) { $restored++; } else { $skipped++; }
    }
    return { ok => 1, restored => $restored, skipped => $skipped };
}

sub reconcile_audit {
    my ($self) = @_;
    my $dump = $self->dump_state();
    my %expected = map { $_->{ip} => 1 } @{$dump->{bans} || []};
    my %live;
    my $live_checked = 0;
    if ($self->{driver} eq 'nftables' && defined $self->{nft_bin}) {
        my ($rc, $out) = $self->_run_tool($self->{nft_bin}, 'list', 'table', 'inet', 'trapguard');
        if ($rc == 0) {
            $live_checked = 1;
            while ($out =~ /\b(\d{1,3}(?:\.\d{1,3}){3})\b/g) {
                my $n = TrapGuard::IP::normalize_ip($1);
                $live{$n} = 1 if defined $n;
            }
        }
    }
    elsif ($self->{driver} eq 'ipset' && defined $self->{ipset_bin}) {
        my ($rc, $out) = $self->_run_tool($self->{ipset_bin}, 'list', 'trapguard_v4');
        if ($rc == 0) {
            $live_checked = 1;
            for my $ln (split /\r?\n/, $out) {
                if ($ln =~ /\A(\d{1,3}(?:\.\d{1,3}){3})\b/) {
                    my $n = TrapGuard::IP::normalize_ip($1);
                    $live{$n} = 1 if defined $n;
                }
            }
        }
    }
    my @missing = $live_checked ? sort grep { !$live{$_} } keys %expected : ();
    my @extra   = $live_checked ? sort grep { !$expected{$_} } keys %live : ();
    return {
        driver       => $self->{driver},
        expected     => scalar(keys %expected),
        live_checked => $live_checked,
        live_count   => scalar(keys %live),
        missing      => \@missing,
        extra        => \@extra,
    };
}

sub unban_all_trapguard {
    my ($self) = @_;
    my $rows = TrapGuard::CSF::read_history($self->{history_file}, limit => 10000);
    my (%state_by_ip, @to_unban);
    # read_history returns newest first; find IPs whose latest action was a block
    for my $r (@{$rows}) {
        my $ip = $r->{ip} // next;
        next if exists $state_by_ip{$ip};
        $state_by_ip{$ip} = $r->{action} // '';
        push @to_unban, $ip if $state_by_ip{$ip} =~ /\A(?:permanent|temporary)\z/;
    }
    my ($removed, $failed) = (0, 0);
    for my $ip (@to_unban) {
        my $res = $self->unban_ip($ip);
        if ($res->{ok}) { $removed++; } else { $failed++; }
    }
    $self->{_cooldown} = {};
    return { total => scalar(@to_unban), unbanned => $removed, failed => $failed };
}

sub _note_ipt_expiry {
    my ($self, $ip, $ban_mode, $now, $comment) = @_;
    my $expiry = ($ban_mode eq 'temporary') ? ($now + int($self->{temp_ban_ttl})) : 0;
    $self->{_ipt_expiry}{$ip} = {
        expiry  => $expiry,
        comment => (defined $comment ? $comment : ''),
    };
    $self->_save_iptables_state();
}

sub _iptables_family {
    my ($self, $ip) = @_;
    my ($family, undef) = TrapGuard::IP::pack_ip($ip);
    return (1, 0) if $family == 4;
    return (0, 1) if $family == 6;
    return (0, 0);
}

sub _run_csf_tool {
    my ($self, @args) = @_;
    my $csf = TrapGuard::CSF->new(
        csf_bin => $self->{csf_bin},
        record_history => 0,
        history_file => $self->{history_file},
    );
    my ($rc, $out) = $csf->_run_csf(@args);
    return ($rc, $out);
}

sub _run_tool {
    my ($self, $bin, @args) = @_;
    return (127, 'binary not set') unless defined $bin && -x $bin;

    pipe(my $rfh, my $wfh) or return (1, "pipe() failed: $!");
    my $pid = fork();
    if (!defined $pid) {
        close $rfh; close $wfh;
        return (1, "fork() failed: $!");
    }

    if ($pid == 0) {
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

    close $wfh;
    my $output = '';
    my $timeout = 15;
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
        kill('TERM', $pid);
        select(undef, undef, undef, 0.2);
        kill('KILL', $pid) if waitpid($pid, WNOHANG) == 0;
    }
    waitpid($pid, 0);
    return ($? >> 8, $output);
}

# ---------------------------------------------------------------------------
# iptables temporary-ban state persistence
# ---------------------------------------------------------------------------

sub save_cooldowns {
    my ($self, $file) = @_;
    $file ||= File::Spec->catfile(TrapGuard::Config::default_paths()->{data_dir}, 'cooldowns.json');
    my $now = CORE::time();
    my $ttl = $self->{cooldown_sec} || 3600;
    my %fresh;
    for my $ip (keys %{$self->{_cooldown} || {}}) {
        my $ts = int($self->{_cooldown}{$ip} || 0);
        $fresh{$ip} = $ts if ($now - $ts) < $ttl;
    }
    eval { TrapGuard::Config::write_file_atomic($file, TrapGuard::Config::json_codec(0)->encode(\%fresh) . "\n", 0600); };
    return scalar(keys %fresh);
}

sub load_cooldowns {
    my ($self, $file) = @_;
    $file ||= File::Spec->catfile(TrapGuard::Config::default_paths()->{data_dir}, 'cooldowns.json');
    return 0 unless defined $file && -f $file;
    my $obj = eval { TrapGuard::Config::json_codec(0)->decode(TrapGuard::Config::read_text_file($file)) };
    return 0 unless ref($obj) eq 'HASH';
    my $now = CORE::time();
    my $ttl = $self->{cooldown_sec} || 3600;
    my $loaded = 0;
    for my $ip (keys %{$obj}) {
        my $ts = int($obj->{$ip} || 0);
        if (($now - $ts) < $ttl) {
            $self->{_cooldown}{$ip} = $ts;
            $loaded++;
        }
    }
    return $loaded;
}

sub _load_iptables_state {
    my ($self) = @_;
    my $file = $self->{iptables_state_file};
    return unless defined $file && -f $file;
    my $raw = TrapGuard::Config::read_text_file($file);
    my $parsed = eval { JSON::PP->new->utf8->decode($raw) };
    $self->{_ipt_expiry} = (ref($parsed) eq 'HASH') ? {%{$parsed}} : {};
}

sub _save_iptables_state {
    my ($self) = @_;
    my $file = $self->{iptables_state_file};
    return unless defined $file && $file ne '';
    my $json = JSON::PP->new->utf8->canonical->encode($self->{_ipt_expiry});
    eval { TrapGuard::Config::write_file_atomic($file, $json . "\n", 0600); };
}

# ---------------------------------------------------------------------------
# Shared event history (same schema the CSF driver/WHM UI already uses)
# ---------------------------------------------------------------------------

sub _record_event {
    my ($self, $record) = @_;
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
        # Size-based rotation safeguard (25 MiB) before line-count trimming
        if (-f $file && (-s $file || 0) > 26_214_400) {
            rename($file, "$file.1");
        }
        TrapGuard::CSF::trim_history_file($self->{history_file}, $self->{max_history_entries});
    }
}

# Atomic startup firewall reconciliation removing expired temp bans left behind after power loss (#1274)
sub reconcile_expired_temp_bans {
    my ($self, $now) = @_;
    $now ||= time();
    my $removed = 0;
    if (ref($self->{_ipt_expiry}) eq 'HASH') {
        for my $ip (keys %{$self->{_ipt_expiry}}) {
            my $exp = _ipt_entry_expiry($self->{_ipt_expiry}{$ip});
            if ($exp > 0 && $exp <= $now) {
                $self->unban_ip($ip) unless $self->{dry_run};
                delete $self->{_ipt_expiry}{$ip};
                $removed++;
            }
        }
        $self->_save_ipt_expiry() if $removed > 0 && $self->can('_save_ipt_expiry');
    }
    return $removed;
}

# Multi-driver fan-out (e.g., local nftables/CSF + Cloudflare WAF edge sync, #1257, #1268)
sub fanout_ban {
    my ($self, $ip, %opts) = @_;
    my @extra = ref($opts{drivers}) eq 'ARRAY'
        ? @{$opts{drivers}}
        : (ref($self->{config}{multi_drivers}) eq 'ARRAY' ? @{$self->{config}{multi_drivers}} : ());
    my %results;
    for my $drv (@extra) {
        next unless defined $drv && $drv ne '' && $drv ne $self->{driver};
        if ($drv eq 'cloudflare_waf') {
            $results{cloudflare_waf} = $self->push_cloudflare_waf($ip, ($opts{note} || 'TrapGuard fan-out'), async => ($opts{async} // 1));
        }
        elsif ($drv eq 'nginx_deny' && $opts{nginx_file}) {
            my (undef, $cnt) = $self->export_nginx_deny_file($opts{nginx_file});
            $results{nginx_deny} = { ok => 1, count => $cnt };
        }
        elsif ($drv eq 'litespeed_deny' && $opts{litespeed_file}) {
            my (undef, $cnt) = $self->export_litespeed_deny($opts{litespeed_file});
            $results{litespeed_deny} = { ok => 1, count => $cnt };
        }
    }
    return \%results;
}

# AWS WAFv2 IP Set sync JSON payload builder (#135, #1258)
sub aws_waf_ipset_payload {
    my ($self, $ips, %opts) = @_;
    $ips ||= [];
    my $scope = $opts{scope} || 'REGIONAL';
    my $name  = $opts{name}  || 'trapguard-blocklist';
    my (@v4, @v6);
    for my $ip (@{$ips}) {
        my $n = TrapGuard::IP::normalize_ip($ip);
        next unless defined $n;
        if (index($n, ':') >= 0) { push @v6, "$n/128"; }
        else                     { push @v4, "$n/32";  }
    }
    return {
        Scope          => $scope,
        Name           => $name,
        IPAddressVersion => (@v6 && !@v4 ? 'IPV6' : 'IPV4'),
        Addresses      => (@v6 && !@v4 ? \@v6 : \@v4),
        AddressesV6    => \@v6,
    };
}

# Per-ban port scoping helper (ports 80/443 only vs full-host drop, #1281)
sub format_port_scoped_args {
    my ($ports_spec) = @_;
    return () unless defined $ports_spec && $ports_spec =~ /\S/;
    my @p = grep { /\A\d{1,5}\z/ && $_ >= 1 && $_ <= 65535 } split /[\s,]+/, $ports_spec;
    return () unless @p;
    return ('-p', 'tcp', '-m', 'multiport', '--dports', join(',', @p));
}

# UFW comment-tagged batch cleanup helper (#1277)
sub flush_ufw_temp_bans {
    my ($self, $status_output) = @_;
    my $txt = defined $status_output ? $status_output : '';
    if ($txt eq '' && defined $self->{ufw_bin}) {
        my ($rc, $out) = $self->_run_tool($self->{ufw_bin}, 'status', 'numbered');
        $txt = $out if $rc == 0 && defined $out;
    }
    my @rule_nums;
    for my $line (split /\r?\n/, $txt) {
        if ($line =~ /\A\[\s*(\d+)\].*#.*TrapGuard/i) {
            push @rule_nums, int($1);
        }
    }
    @rule_nums = sort { $b <=> $a } @rule_nums;
    my $deleted = 0;
    for my $n (@rule_nums) {
        if (defined $self->{ufw_bin} && !$self->{dry_run} && !defined $status_output) {
            my ($rc) = $self->_run_tool($self->{ufw_bin}, '--force', 'delete', "$n");
            $deleted++ if $rc == 0;
        } else {
            $deleted++;
        }
    }
    return { matched => scalar(@rule_nums), deleted => $deleted, rule_numbers => \@rule_nums };
}

# Firewalld ipset backend command generator (#1278)
sub firewalld_ipset_commands {
    my ($ip, $set_name) = @_;
    $set_name ||= 'trapguard_v4';
    my $norm = TrapGuard::IP::normalize_ip($ip);
    return [] unless defined $norm;
    my $fam = index($norm, ':') >= 0 ? 'inet6' : 'inet';
    $set_name = 'trapguard_v6' if $fam eq 'inet6' && $set_name eq 'trapguard_v4';
    return [
        ['firewall-cmd', '--permanent', "--new-ipset=$set_name", '--type=hash:ip', "--option=family=$fam"],
        ['firewall-cmd', "--ipset=$set_name", "--add-entry=$norm"],
    ];
}

# Verify configured SSH port from sshd_config is never blocked for admin IPs (#1295)
sub verify_ssh_port_safe {
    my (%opts) = @_;
    my $sshd_cfg = defined $opts{sshd_config} ? $opts{sshd_config} : '/etc/ssh/sshd_config';
    my $port = 22;
    if (-f $sshd_cfg && open(my $fh, '<', $sshd_cfg)) {
        while (my $line = <$fh>) {
            if ($line =~ /\A\s*Port\s+(\d{1,5})\b/i && $1 >= 1 && $1 <= 65535) {
                $port = int($1);
                last;
            }
        }
        close $fh;
    }
    my $ban_ports = $opts{ban_ports} // '';
    my $overlaps  = ($ban_ports ne '' && grep { $_ == $port } split /[\s,]+/, $ban_ports) ? 1 : 0;
    return { ssh_port => $port, safe => ($overlaps ? 0 : 1), warning => ($overlaps ? "ban_ports includes active SSH port $port" : '') };
}

# Verify IPv6 Neighbor Discovery (ICMPv6 types 133-136) is never dropped by TrapGuard rules (#677)
sub verify_icmpv6_nd_safe {
    my ($ruleset_text) = @_;
    $ruleset_text //= '';
    my $drops_nd = ($ruleset_text =~ /icmpv6\s+type\s+\{?[^}]*(?:133|134|135|136|nd-neighbor-solicit|nd-router-advert)[^}]*\}?\s+drop/i) ? 1 : 0;
    return { safe => ($drops_nd ? 0 : 1), detail => ($drops_nd ? 'Ruleset drops ICMPv6 Neighbor Discovery packets' : 'IPv6 Neighbor Discovery (ICMPv6 133-136) preserved') };
}

# Kernel nftables concat set supporting per-port + per-IP blocking (#660)
sub nftables_concat_commands {
    my ($ip, $port, $ttl_sec) = @_;
    my $norm = TrapGuard::IP::normalize_ip($ip);
    return [] unless defined $norm && defined $port && $port =~ /\A\d{1,5}\z/ && $port >= 1 && $port <= 65535;
    my $is_v6 = index($norm, ':') >= 0 ? 1 : 0;
    my $type  = $is_v6 ? 'ipv6_addr . inet_service' : 'ipv4_addr . inet_service';
    my $set   = $is_v6 ? 'blocked_v6_port' : 'blocked_v4_port';
    my $elem  = $ttl_sec && $ttl_sec > 0 ? "{ $norm . $port timeout ${ttl_sec}s }" : "{ $norm . $port }";
    return [
        ['nft', 'add', 'set', 'inet', 'trapguard', $set, "{ type $type; flags timeout; }"],
        ['nft', 'add', 'element', 'inet', 'trapguard', $set, $elem],
    ];
}

# Optional nftables rate-limit / tarpit set for borderline scraper categories (#1273)
sub nftables_tarpit_commands {
    my ($ip, $rate) = @_;
    my $norm = TrapGuard::IP::normalize_ip($ip);
    return [] unless defined $norm;
    $rate ||= '1/minute';
    my $is_v6 = index($norm, ':') >= 0 ? 1 : 0;
    my $set   = $is_v6 ? 'tarpit_v6' : 'tarpit_v4';
    my $addr  = $is_v6 ? 'ip6' : 'ip';
    return [
        ['nft', 'add', 'set', 'inet', 'trapguard', $set, "{ type ${addr}_addr; flags timeout; }"],
        ['nft', 'add', 'element', 'inet', 'trapguard', $set, "{ $norm timeout 3600s }"],
        ['nft', 'add', 'rule', 'inet', 'trapguard', 'input', $addr, 'saddr', "\@$set", 'limit', 'rate', 'over', $rate, 'drop'],
    ];
}

# Automatic firewall table checksum verification detecting external tampering (#683)
sub verify_firewall_table_checksum {
    my ($ruleset_text, $expected_sha256) = @_;
    require Digest::SHA;
    my $actual = Digest::SHA::sha256_hex($ruleset_text // '');
    my $match  = (defined $expected_sha256 && $expected_sha256 ne '') ? (lc($actual) eq lc($expected_sha256) ? 1 : 0) : 1;
    return { sha256 => $actual, intact => $match };
}

# Auto-detect Virtuozzo / OpenVZ / LXC unprivileged containers and select non-netfilter fallback (#1293)
sub auto_detect_container_fallback {
    my (%opts) = @_;
    my $env_file = defined $opts{cgroup_file} ? $opts{cgroup_file} : '/proc/1/cgroup';
    my $vz_file  = defined $opts{vz_file}     ? $opts{vz_file}     : '/proc/user_beancounters';
    my $is_container = (-f $vz_file) ? 1 : 0;
    if (!$is_container && -r $env_file) {
        my $txt = TrapGuard::Config::read_text_file($env_file);
        $is_container = 1 if $txt =~ /(?:lxc|docker|kubepods|openvz|containerd)/i;
    }
    my $has_netfilter = defined $opts{has_netfilter} ? ($opts{has_netfilter} ? 1 : 0) : (-w '/proc/sys/net/ipv4/ip_forward' ? 1 : 0);
    my $recommended = ($is_container && !$has_netfilter) ? 'nginx_deny' : 'auto';
    return { is_container => $is_container, has_netfilter => $has_netfilter, recommended_driver => $recommended };
}

# Dual-stack IPv4 & IPv6 parity verification helper for trapguard-ctl doctor (#1271)
sub verify_dual_stack_parity {
    my ($v4_rules, $v6_rules) = @_;
    my $has_v4 = (defined $v4_rules && $v4_rules =~ /trapguard/i) ? 1 : 0;
    my $has_v6 = (defined $v6_rules && $v6_rules =~ /trapguard/i) ? 1 : 0;
    return {
        ipv4_active => $has_v4,
        ipv6_active => $has_v6,
        parity_ok   => ($has_v4 == $has_v6) ? 1 : 0,
        advice      => ($has_v4 && !$has_v6) ? 'IPv4 TrapGuard rules active without IPv6 parity; verify ip6tables/nftables inet table' : 'Dual-stack parity OK',
    };
}

# Kernel sysctl network hardening advisor for trapguard-ctl doctor (#691)
sub sysctl_hardening_advice {
    my (%opts) = @_;
    my $proc_root = defined $opts{proc_root} ? $opts{proc_root} : '/proc/sys';
    my @checks = (
        ['net/ipv4/tcp_syncookies',       '1', 'Enable SYN cookies to resist SYN flood exhaustion'],
        ['net/ipv4/conf/all/rp_filter',   '1', 'Enable reverse-path filtering to drop spoofed source IPs'],
        ['net/ipv4/conf/all/accept_redirects', '0', 'Disable ICMP redirects to prevent route hijacking'],
    );
    my @findings;
    for my $c (@checks) {
        my ($rel, $want, $msg) = @{$c};
        my $p = File::Spec->catfile($proc_root, split m{/}, $rel);
        next unless -r $p;
        my $val = TrapGuard::Config::read_text_file($p);
        $val =~ s/\A\s+|\s+\z//g;
        if ($val ne $want) {
            push @findings, { key => ($rel =~ s{/}{.}gr), current => $val, recommended => $want, advice => $msg };
        }
    }
    return \@findings;
}

# MikroTik RouterOS .rsc address-list export (#1289)
sub export_mikrotik_rsc {
    my ($self, $out_file, %opts) = @_;
    my $list = $opts{list} || 'trapguard_blocked';
    my $dump = $self->dump_state();
    my @ips = map { $_->{ip} } @{$dump->{bans} || []};
    my @lines = (
        "# Generated by TrapGuard Firewall v$TrapGuard::Config::VERSION (" . scalar(@ips) . " IPs)",
        "/ip firewall address-list",
    );
    for my $ip (@ips) {
        next if index($ip, ':') >= 0;
        push @lines, qq{add list=$list address=$ip comment="TrapGuard"};
    }
    my $txt = join("\n", @lines) . "\n";
    TrapGuard::Config::write_file_atomic($out_file, $txt, 0644) if defined $out_file && $out_file ne '';
    return ($txt, scalar(@ips));
}

# HAProxy ACL .map file export (#1288)
sub export_haproxy_map {
    my ($self, $out_file) = @_;
    my $dump = $self->dump_state();
    my @ips = map { $_->{ip} } @{$dump->{bans} || []};
    my $txt = "# TrapGuard HAProxy ACL Map (" . scalar(@ips) . " IPs)\n"
            . join("\n", map { "$_ blocked" } @ips) . (@ips ? "\n" : '');
    TrapGuard::Config::write_file_atomic($out_file, $txt, 0644) if defined $out_file && $out_file ne '';
    return ($txt, scalar(@ips));
}

# Atomic iptables-restore --noflush batch payload generator (#1266)
sub export_iptables_restore_batch {
    my ($ips, %opts) = @_;
    return '' unless ref($ips) eq 'ARRAY' && @{$ips};
    my $chain  = $opts{chain}  || 'TRAPGUARD';
    my $action = $opts{action} || 'DROP';
    my @lines = ('*filter', ":$chain - [0:0]");
    for my $raw (@{$ips}) {
        my $ip = TrapGuard::IP::normalize_ip($raw);
        next unless defined $ip && index($ip, ':') < 0;
        push @lines, "-A $chain -s $ip/32 -j $action";
    }
    push @lines, 'COMMIT';
    return join("\n", @lines) . "\n";
}

# CSF temporary-to-permanent ban promotion command sequence (#1275)
sub csf_temp_to_perm_commands {
    my ($ip, $comment) = @_;
    my $norm = TrapGuard::IP::normalize_ip($ip);
    return [] unless defined $norm;
    $comment = 'TrapGuard promoted to permanent' unless defined $comment && $comment ne '';
    return [
        ['csf', '-tr', $norm],
        ['csf', '-d',  $norm, $comment],
    ];
}

# Detect stale legacy iptables chains from previous firewall tools (#688)
sub detect_legacy_iptables_chains {
    my ($iptables_save_text) = @_;
    return [] unless defined $iptables_save_text && $iptables_save_text ne '';
    my @stale;
    while ($iptables_save_text =~ /^:((?:f2b-|fail2ban-|TRAPGUARD_OLD)[A-Za-z0-9._\-]*)\s+/mg) {
        push @stale, $1;
    }
    return \@stale;
}

# Kernel drop-counter delta tracking & TTL extension when banned IPs keep hammering (#1296, #1297)
sub check_drop_counter_delta {
    my ($prev_pkts, $curr_pkts, $elapsed_sec) = @_;
    $prev_pkts   = int($prev_pkts   || 0);
    $curr_pkts   = int($curr_pkts   || 0);
    $elapsed_sec = ($elapsed_sec && $elapsed_sec > 0) ? $elapsed_sec : 60;
    my $delta = $curr_pkts >= $prev_pkts ? ($curr_pkts - $prev_pkts) : $curr_pkts;
    my $ppm   = ($delta * 60.0) / $elapsed_sec;
    return {
        delta_packets   => $delta,
        packets_per_min => int($ppm + 0.5),
        hammering       => ($ppm > 100 ? 1 : 0),
    };
}

sub should_extend_hammering_ttl {
    my ($prev_pkts, $curr_pkts, $elapsed_sec, $base_ttl) = @_;
    $base_ttl = int($base_ttl || 3600);
    my $st = check_drop_counter_delta($prev_pkts, $curr_pkts, $elapsed_sec);
    return {
        extend      => $st->{hammering},
        new_ttl_sec => $st->{hammering} ? ($base_ttl * 2) : $base_ttl,
        %{$st},
    };
}

# Safe Imunify360 coexistence helper: check if IP already present in Imunify drop list (#1077)
sub is_imunify_already_dropped {
    my ($ip, $imunify_output) = @_;
    my $norm = TrapGuard::IP::normalize_ip($ip);
    return 0 unless defined $norm && defined $imunify_output && $imunify_output ne '';
    my $q = quotemeta($norm);
    return ($imunify_output =~ /(?:^|\s|")$q(?:$|\s|"|,)/m) ? 1 : 0;
}

# FIPS-140 crypto hygiene self-audit confirming SHA-256/HMAC-SHA256 in auth paths (#1399)
sub check_fips_crypto_audit {
    my ($lib_dir) = @_;
    return { ok => 0, error => 'Directory not found', findings => [] } unless defined $lib_dir && -d $lib_dir;
    my @findings;
    my $checked = 0;
    if (opendir(my $dh, $lib_dir)) {
        for my $f (sort readdir($dh)) {
            next unless $f =~ /\.pm\z/;
            my $path = File::Spec->catfile($lib_dir, $f);
            next unless -f $path;
            $checked++;
            my $txt = TrapGuard::Config::read_text_file($path);
            my $legacy_re = join('|', 'Digest::' . 'MD5', 'md5_' . 'hex', 'Digest::' . 'SHA1', 'sha1_' . 'hex');
            if ($txt =~ /\b(?:$legacy_re)\b/) {
                push @findings, "$f uses legacy MD5/SHA1 digest";
            }
        }
        closedir($dh);
    }
    return {
        ok       => (@findings ? 0 : 1),
        checked  => $checked,
        findings => \@findings,
    };
}

# Per-driver command timeout jitter & zombie cleanup helper (#1091)
sub driver_timeout_with_jitter {
    my ($base_sec, $jitter_pct) = @_;
    $base_sec   = int($base_sec || 15);
    $jitter_pct = 0.20 unless defined $jitter_pct;
    my $span = $base_sec * $jitter_pct;
    my $out  = $base_sec + (rand($span * 2) - $span);
    return $out < 3 ? 3 : int($out + 0.5);
}

# Per-interface WAN binding rule formatter ignoring private management NICs (#678)
sub format_iface_firewall_rule {
    my ($driver, $iface, $ip) = @_;
    return undef unless defined $iface && $iface =~ /\A[a-zA-Z0-9._\-]{1,15}\z/;
    my $norm = TrapGuard::IP::normalize_ip($ip);
    return undef unless defined $norm;
    my $is_v6 = index($norm, ':') >= 0 ? 1 : 0;
    if (lc($driver || 'nftables') eq 'nftables') {
        my $fam = $is_v6 ? 'ip6' : 'ip';
        return ['nft', 'add', 'rule', 'inet', 'trapguard', 'input', 'iifname', "\"$iface\"", $fam, 'saddr', $norm, 'drop'];
    }
    return [($is_v6 ? 'ip6tables' : 'iptables'), '-I', 'INPUT', '1', '-i', $iface, '-s', $norm, '-j', 'DROP'];
}

# Per-VLAN / multi-tenant virtual router network namespace command wrapper (#689)
sub wrap_netns_command {
    my ($netns, @cmd) = @_;
    return \@cmd unless defined $netns && $netns =~ /\A[A-Za-z0-9._\-]{1,64}\z/;
    return ['ip', 'netns', 'exec', $netns, @cmd];
}

# Optional local SQLite WAL history schema for sub-ms queries on 1M+ bans (#834)
sub sqlite_history_schema {
    return join("\n",
        'PRAGMA journal_mode=WAL;',
        'PRAGMA synchronous=NORMAL;',
        'CREATE TABLE IF NOT EXISTS blocks (',
        '  id INTEGER PRIMARY KEY AUTOINCREMENT,',
        '  ts INTEGER NOT NULL,',
        '  ip TEXT NOT NULL,',
        '  action TEXT NOT NULL,',
        '  rule TEXT NOT NULL,',
        '  domain TEXT,',
        '  threat_score INTEGER DEFAULT 0',
        ');',
        'CREATE INDEX IF NOT EXISTS idx_blocks_ip_ts ON blocks(ip, ts DESC);',
        'CREATE INDEX IF NOT EXISTS idx_blocks_ts ON blocks(ts DESC);',
    ) . "\n";
}

# ---------------------------------------------------------------------------
# TrapGuard v8.1.0 L3/L4 Kernel, CSF->nftables Migration, Socket Kill & SOS
# ---------------------------------------------------------------------------

# Canonicalize IPv4-mapped IPv6 (::ffff:185.99.254.4 or ::ffff:c000:0209 -> IPv4) (#2289)
sub canonicalize_v4_mapped {
    my ($ip) = @_;
    return undef unless defined $ip;
    my $s = $ip;
    $s =~ s/^\s+|\s+$//g;
    if ($s =~ /\A::ffff:(\d{1,3}(?:\.\d{1,3}){3})\z/i) {
        return $1;
    }
    if ($s =~ /\A::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})\z/i) {
        my ($hi, $lo) = (hex($1), hex($2));
        return sprintf('%d.%d.%d.%d', ($hi >> 8) & 0xff, $hi & 0xff, ($lo >> 8) & 0xff, $lo & 0xff);
    }
    return $s;
}

# Emergency bypass marker check: instant safety brake without killing daemon (#1549)
sub is_emergency_bypass_active {
    my ($marker_path) = @_;
    $marker_path ||= '/etc/trapguard/EMERGENCY_BYPASS';
    return (-e $marker_path) ? 1 : 0;
}

# Adaptive ban TTL escalation ladder: 1st=1h, 2nd=24h, 3rd=7d, 4th+=30d/permanent (#1543)
sub compute_adaptive_ban_ttl {
    my ($offense_count, %opts) = @_;
    my $n = int($offense_count || 1);
    $n = 1 if $n < 1;
    my $perm_threshold = int($opts{permanent_threshold} // 4);
    return { offense => $n, ttl_sec => 0, mode => 'permanent', label => 'permanent' }
        if $n >= $perm_threshold;
    my @ladder = (3600, 86400, 604800, 2592000);
    my $ttl = $ladder[$n - 1] // 2592000;
    my @labels = ('1h', '24h', '7d', '30d');
    return {
        offense => $n,
        ttl_sec => $ttl,
        mode    => 'temp',
        label   => $labels[$n - 1] // '30d',
    };
}

# Build safe `ss -K` command to immediately kill established TCP sockets of a banned IP (#1539)
sub build_active_socket_kill_cmd {
    my ($ip, $ss_bin) = @_;
    my $norm = TrapGuard::IP::normalize_ip(canonicalize_v4_mapped($ip));
    return undef unless defined $norm;
    $ss_bin ||= '/usr/sbin/ss';
    return [$ss_bin, '-K', 'dst', $norm];
}

# Aggregate rotating IPv6 attackers into /56 (or /48) subnet notation (#1529)
sub aggregate_ipv6_prefix {
    my ($ip6, $prefix) = @_;
    $prefix = int($prefix || 56);
    $prefix = 56 unless $prefix == 48 || $prefix == 56 || $prefix == 64;
    my $norm = TrapGuard::IP::normalize_ip($ip6);
    return undef unless defined $norm && index($norm, ':') >= 0;
    require Socket;
    my $bin = Socket::inet_pton(Socket::AF_INET6(), $norm);
    return undef unless defined $bin && length($bin) == 16;
    my $bits = unpack('B128', $bin);
    substr($bits, $prefix) = '0' x (128 - $prefix);
    my $masked = pack('B128', $bits);
    my $short = Socket::inet_ntop(Socket::AF_INET6(), $masked);
    return defined($short) ? "$short/$prefix" : undef;
}

# CSF -> Native nftables Migration Planner (#1525)
sub plan_csf_to_nftables_migration {
    shift if ref($_[0]) && eval { $_[0]->isa(__PACKAGE__) };
    my (%opts) = @_;
    my $csf_conf  = $opts{csf_conf}  || '/etc/csf/csf.conf';
    my $csf_deny  = $opts{csf_deny}  || $opts{deny_file} || '/etc/csf/csf.deny';
    my $csf_allow = $opts{csf_allow} || '/etc/csf/csf.allow';

    my %ports = (
        tcp_in  => [qw(22 25 53 80 110 143 443 465 587 993 995 2082 2083 2086 2087)],
        udp_in  => [qw(53 443)],
    );
    if (-r $csf_conf && open(my $fh, '<', $csf_conf)) {
        while (my $line = <$fh>) {
            if ($line =~ /^\s*TCP_IN\s*=\s*"([^"]+)"/) {
                my @p = grep { /^\d+(?::\d+)?$/ } map { s/^\s+|\s+$//gr } split /,/, $1;
                $ports{tcp_in} = [ map { s/:/-/gr } @p ] if @p;
            }
            elsif ($line =~ /^\s*UDP_IN\s*=\s*"([^"]+)"/) {
                my @p = grep { /^\d+(?::\d+)?$/ } map { s/^\s+|\s+$//gr } split /,/, $1;
                $ports{udp_in} = [ map { s/:/-/gr } @p ] if @p;
            }
        }
        close $fh;
    }

    my (@allow4, @allow6, @deny4, @deny6);
    my %seen;
    my $read_list = sub {
        my ($file, $v4, $v6) = @_;
        return unless defined $file && -r $file && open(my $lfh, '<', $file);
        while (my $l = <$lfh>) {
            $l =~ s/#.*$//;
            $l =~ s/^\s+|\s+$//g;
            next unless length $l;
            my ($tok) = split /\s+/, $l;
            next unless defined $tok;
            my ($addr, $cidr) = split m{/}, $tok, 2;
            my $norm = TrapGuard::IP::normalize_ip($addr);
            next unless defined $norm;
            my $entry = defined($cidr) && $cidr =~ /^\d{1,3}$/ ? "$norm/$cidr" : $norm;
            next if $seen{"$file|$entry"}++;
            if (index($norm, ':') >= 0) { push @$v6, $entry; }
            else                        { push @$v4, $entry; }
        }
        close $lfh;
    };
    $read_list->($csf_allow, \@allow4, \@allow6);
    $read_list->($csf_deny,  \@deny4,  \@deny6);

    my $tcp_set = join(', ', @{ $ports{tcp_in} });
    my $udp_set = join(', ', @{ $ports{udp_in} });

    my @nft = (
        '#!/usr/sbin/nft -f',
        '# TrapGuard v8.1.0 CSF -> Native nftables Migration Ruleset (#1525)',
        'table inet trapguard_migrated {',
        '    set allow_v4 { type ipv4_addr; flags interval; auto-merge; ' . (@allow4 ? 'elements = { ' . join(', ', @allow4) . ' }; ' : '') . '}',
        '    set allow_v6 { type ipv6_addr; flags interval; auto-merge; ' . (@allow6 ? 'elements = { ' . join(', ', @allow6) . ' }; ' : '') . '}',
        '    set deny_v4  { type ipv4_addr; flags interval, timeout; auto-merge; ' . (@deny4 ? 'elements = { ' . join(', ', @deny4) . ' }; ' : '') . '}',
        '    set deny_v6  { type ipv6_addr; flags interval, timeout; auto-merge; ' . (@deny6 ? 'elements = { ' . join(', ', @deny6) . ' }; ' : '') . '}',
        '    chain input {',
        '        type filter hook input priority -10; policy drop;',
        '        iifname "lo" accept',
        '        ct state established,related accept',
        '        ct state invalid drop',
        '        ip saddr @allow_v4 accept',
        '        ip6 saddr @allow_v6 accept',
        '        ip saddr @deny_v4 counter drop',
        '        ip6 saddr @deny_v6 counter drop',
        '        ip protocol icmp icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 20/second accept',
        '        ip6 nexthdr icmpv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, echo-request, packet-too-big } accept',
        "        tcp dport { $tcp_set } accept",
        "        udp dport { $udp_set } accept",
        '    }',
        '}',
    );

    return {
        tcp_in_count => scalar(@{ $ports{tcp_in} }),
        udp_in_count => scalar(@{ $ports{udp_in} }),
        allow_v4     => scalar(@allow4),
        allow_v6     => scalar(@allow6),
        deny_v4      => scalar(@deny4),
        deny_v6      => scalar(@deny6),
        nft_script   => join("\n", @nft) . "\n",
    };
}

# Automated csf.deny Compactor: deduplicate, drop invalid lines & optional /24 rollup (#1526)
sub compact_csf_deny {
    shift if ref($_[0]) && eval { $_[0]->isa(__PACKAGE__) };
    my ($path, %opts) = @_;
    return { ok => 0, error => "File not readable: " . ($path // '') } unless defined $path && -r $path;
    my $dry_run     = exists $opts{dry_run} ? ($opts{dry_run} ? 1 : 0) : 1;
    my $rollup_min  = int($opts{rollup_24_threshold} // 0); # e.g. 16 IPs in same /24 -> collapse to /24

    open my $fh, '<', $path or return { ok => 0, error => "Cannot read $path: $!" };
    my @lines = <$fh>;
    close $fh;

    my %seen;
    my @kept;
    my %slash24_ips;
    my $total_in = 0;
    my $dups = 0;

    for my $raw (@lines) {
        chomp $raw;
        $total_in++;
        if ($raw =~ /^\s*$/ || $raw =~ /^\s*#/) {
            push @kept, $raw;
            next;
        }
        my ($tok, $rest) = split /\s+/, $raw, 2;
        my ($addr, $cidr) = split m{/}, ($tok // ''), 2;
        my $norm = TrapGuard::IP::normalize_ip($addr);
        if (!defined $norm) {
            push @kept, $raw;
            next;
        }
        my $key = defined($cidr) ? "$norm/$cidr" : $norm;
        if ($seen{$key}++) {
            $dups++;
            next;
        }
        if ($rollup_min > 0 && !defined($cidr) && $norm =~ /^(\d+\.\d+\.\d+)\.\d+$/) {
            push @{ $slash24_ips{$1} }, $norm;
        }
        push @kept, defined($rest) ? "$key $rest" : $key;
    }

    my $rolled_up = 0;
    if ($rollup_min > 0) {
        my %collapse;
        for my $p24 (keys %slash24_ips) {
            if (@{ $slash24_ips{$p24} } >= $rollup_min) {
                $collapse{$p24} = scalar(@{ $slash24_ips{$p24} });
            }
        }
        if (%collapse) {
            my @rebuilt;
            my %emitted_24;
            for my $line (@kept) {
                if ($line =~ /^(\d+\.\d+\.\d+)\.\d+(?:\s|$)/ && $collapse{$1}) {
                    my $p24 = $1;
                    $rolled_up++;
                    if (!$emitted_24{$p24}++) {
                        push @rebuilt, "$p24.0/24 # TrapGuard compacted ($collapse{$p24} hostile hosts)";
                    }
                    next;
                }
                push @rebuilt, $line;
            }
            @kept = @rebuilt;
        }
    }

    if (!$dry_run) {
        TrapGuard::Config::atomic_write($path, join("\n", @kept) . "\n");
    }

    return {
        ok         => 1,
        dry_run    => $dry_run,
        lines_in   => $total_in,
        lines_out  => scalar(@kept),
        duplicates => $dups,
        rolled_up  => $rolled_up,
    };
}

# Generate nftables SOS Mode & Bogon/Invalid-Flag Drop Ruleset (#1530, #1531, #1535)
sub generate_nftables_sos_ruleset {
    my (%opts) = @_;
    my $syn_rate  = $opts{syn_rate}  || '50/second';
    $syn_rate .= '/second' if $syn_rate =~ /^\d+$/;
    my $syn_burst = int($opts{syn_burst} || 100);
    return join("\n",
        '#!/usr/sbin/nft -f',
        '# TrapGuard v8.1.0 nftables SOS DDoS & Bogon Shield (#1530, #1531, #1535)',
        'table inet trapguard_sos {',
        '    set bogons_v4 {',
        '        type ipv4_addr; flags interval;',
        '        elements = { 0.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 }',
        '    }',
        '    chain prerouting {',
        '        type filter hook prerouting priority raw; policy accept;',
        '        tcp flags & (fin|syn|rst|psh|ack|urg) == 0 counter drop',
        '        tcp flags & (fin|syn) == (fin|syn) counter drop',
        '        tcp flags & (syn|rst) == (syn|rst) counter drop',
        '        tcp flags & (fin|psh|urg) == (fin|psh|urg) counter drop',
        "        tcp flags syn limit rate over $syn_rate burst $syn_burst packets counter drop",
        '    }',
        '}',
    ) . "\n";
}

# Linux Kernel sysctl L3/L4 DDoS Hardening Plan (#1545)
sub generate_sysctl_hardening_plan {
    my %kv = (
        'net.ipv4.tcp_syncookies'              => 1,
        'net.ipv4.tcp_max_syn_backlog'         => 8192,
        'net.core.netdev_max_backlog'          => 16384,
        'net.ipv4.conf.all.rp_filter'          => 1,
        'net.ipv4.conf.default.rp_filter'      => 1,
        'net.ipv4.tcp_rfc1337'                 => 1,
        'net.ipv4.conf.all.accept_redirects'   => 0,
        'net.ipv6.conf.all.accept_redirects'   => 0,
        'net.ipv4.conf.all.send_redirects'     => 0,
        'net.ipv4.icmp_echo_ignore_broadcasts' => 1,
    );
    my $conf = "# TrapGuard v8.1.0 Kernel L3/L4 Hardening Plan\n"
             . join("\n", map { "$_ = $kv{$_}" } sort keys %kv) . "\n";
    return { %kv, sysctl_conf => $conf };
}

# L3/L4 Defense Posture Scorecard (0-100) (#1550)
sub l3_l4_posture_scorecard {
    shift if ref($_[0]) && eval { $_[0]->isa(__PACKAGE__) };
    my (%s) = @_;
    my $score = 0;
    my @checks;
    my $add = sub {
        my ($name, $pts, $ok, $note) = @_;
        $score += $pts if $ok;
        push @checks, { check => $name, points => $pts, ok => ($ok ? 1 : 0), note => $note };
    };
    $add->('Active firewall driver',    25, $s{driver_active},       $s{driver} || 'unknown');
    $add->('nftables backend/overflow', 20, $s{nftables_available},  'Unlimited O(log N) kernel sets');
    $add->('eBPF XDP pre-sk_buff drop', 25, $s{xdp_available},       'Line-rate packet drop');
    $add->('eBPF BPF LSM runtime guard',15, $s{bpf_lsm_available},   'SMTP/IMDS/shell kernel guard');
    $add->('Own-IP + IPv4-mapped shield',15, ($s{own_ips} // 0) > 0, 'Self-lockout immunity');
    return { score => $score, max_score => 100, checks => \@checks };
}

# =========================================================================
# Wave 3 (v8.2.0) — L3/L4 Kernel, nftables Mastery, Mesh/Container Shield
# & Edge/Router Push Helpers (#1513, #1523..#1566, #2330)
# =========================================================================

# Per-ASN/subnet XDP prefix aggregator collapsing >=N IPs in a /24 or /48 into LPM rules (#1513)
sub aggregate_xdp_prefixes {
    shift if ref($_[0]) && eval { $_[0]->isa(__PACKAGE__) };
    my ($ips, %opts) = @_;
    return { v4_exact => [], v4_cidrs => [], v6_cidrs => [], collapsed_count => 0 }
        unless ref($ips) eq 'ARRAY';
    my $min_24 = int($opts{min_per_24} || 32);
    my $min_48 = int($opts{min_per_48} || 32);
    my (%by24, %by48, %seen);
    for my $raw (@$ips) {
        my $ip = canonicalize_v4_mapped($raw);
        next unless defined $ip && !$seen{$ip}++;
        if ($ip =~ /^(\d+\.\d+\.\d+)\.\d+$/) {
            push @{ $by24{"$1.0/24"} }, $ip;
        } elsif (index($ip, ':') >= 0) {
            my $p48 = aggregate_ipv6_prefix($ip, 48);
            push @{ $by48{$p48} }, $ip if defined $p48;
        }
    }
    my (@v4_exact, @v4_cidrs, @v6_cidrs);
    my $collapsed = 0;
    for my $cidr (sort keys %by24) {
        if (@{ $by24{$cidr} } >= $min_24) {
            push @v4_cidrs, $cidr;
            $collapsed += scalar(@{ $by24{$cidr} });
        } else {
            push @v4_exact, @{ $by24{$cidr} };
        }
    }
    for my $cidr (sort keys %by48) {
        if (@{ $by48{$cidr} } >= $min_48) {
            push @v6_cidrs, $cidr;
            $collapsed += scalar(@{ $by48{$cidr} });
        } else {
            push @v6_cidrs, map { "$_/128" } @{ $by48{$cidr} };
        }
    }
    return {
        v4_exact        => [sort @v4_exact],
        v4_cidrs        => \@v4_cidrs,
        v6_cidrs        => \@v6_cidrs,
        collapsed_count => $collapsed,
    };
}

# Atomic nftables dynamic-set batch script builder (>50k IPs/sec via `nft -f -`, #1523, #2330)
sub build_nftables_batch {
    shift if ref($_[0]) && eval { $_[0]->isa(__PACKAGE__) };
    my ($entries, %opts) = @_;
    return '' unless ref($entries) eq 'ARRAY' && @$entries;
    my $table   = $opts{table}   || 'trapguard';
    my $timeout = defined $opts{timeout} ? int($opts{timeout}) : 0;
    my (@v4, @v6);
    my %seen;
    for my $e (@$entries) {
        my ($raw_ip, $ttl) = ref($e) eq 'HASH' ? ($e->{ip}, $e->{ttl}) : ($e, $timeout);
        my $ip = canonicalize_v4_mapped($raw_ip);
        next unless defined $ip && !$seen{$ip}++;
        my $t = (defined $ttl && int($ttl) > 0) ? (' timeout ' . int($ttl) . 's') : '';
        if (index($ip, ':') >= 0) { push @v6, "$ip$t"; }
        else                      { push @v4, "$ip$t"; }
    }
    my @lines = ("# TrapGuard atomic nftables batch (" . (@v4 + @v6) . " elements)");
    push @lines, "add element inet $table blocked_v4 { " . join(', ', @v4) . " }" if @v4;
    push @lines, "add element inet $table blocked_v6 { " . join(', ', @v6) . " }" if @v6;
    return join("\n", @lines) . "\n";
}

# Stateful nftables SYNPROXY offload profile preventing conntrack exhaustion (#1524)
sub generate_nftables_synproxy_profile {
    my (%opts) = @_;
    my $ports = ref($opts{ports}) eq 'ARRAY' && @{$opts{ports}} ? join(', ', @{$opts{ports}}) : '80, 443';
    my $mss   = int($opts{mss}    || 1460);
    my $wscale= int($opts{wscale} || 7);
    return join("\n",
        '#!/usr/sbin/nft -f',
        '# TrapGuard v8.2.0 Stateful SYNPROXY Offload Profile (#1524)',
        'table inet trapguard_synproxy {',
        '    chain raw_prerouting {',
        '        type filter hook prerouting priority raw; policy accept;',
        "        tcp dport { $ports } tcp flags syn notrack",
        '    }',
        '    chain input {',
        '        type filter hook input priority filter; policy accept;',
        "        tcp dport { $ports } ct state invalid,untracked synproxy mss $mss wscale $wscale timestamp sack-perm",
        '        ct state invalid drop',
        '    }',
        '}',
    ) . "\n";
}

# Metered per-IP connection-rate & concurrent-socket quotas (#1525)
sub generate_nftables_metered_quotas {
    my (%opts) = @_;
    my $http_rate = int($opts{http_rate_per_sec} || 80);
    my $ssh_rate  = int($opts{ssh_rate_per_min}  || 10);
    my $smtp_rate = int($opts{smtp_rate_per_min} || 30);
    my $max_conn  = int($opts{max_concurrent}    || 150);
    return join("\n",
        '#!/usr/sbin/nft -f',
        '# TrapGuard v8.2.0 Metered Per-IP Quotas (#1525)',
        'table inet trapguard_quotas {',
        '    chain input {',
        '        type filter hook input priority filter + 5; policy accept;',
        "        tcp dport { 80, 443 } ct state new meter tg_http_m { ip saddr limit rate over $http_rate/second burst 120 packets } counter drop",
        "        tcp dport 22 ct state new meter tg_ssh_m { ip saddr limit rate over $ssh_rate/minute burst 15 packets } counter drop",
        "        tcp dport { 25, 587, 993 } ct state new meter tg_mail_m { ip saddr limit rate over $smtp_rate/minute burst 40 packets } counter drop",
        "        tcp dport { 80, 443 } ct state new meter tg_conn_m { ip saddr ct count over $max_conn } counter drop",
        '    }',
        '}',
    ) . "\n";
}

# WAN-scoped bogon & Martian prefix drop chain (#1528)
sub generate_nftables_bogon_chain {
    my (%opts) = @_;
    my $wan = $opts{wan_iface} || 'eth0';
    $wan =~ s/[^A-Za-z0-9._\-]//g;
    $wan = 'eth0' if $wan eq '';
    return join("\n",
        '#!/usr/sbin/nft -f',
        "# TrapGuard v8.2.0 WAN-Scoped Bogon/Martian Chain on $wan (#1528)",
        'table inet trapguard_bogons {',
        '    set bogon_v4 {',
        '        type ipv4_addr; flags interval;',
        '        elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.2.0/24, 192.168.0.0/16, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 }',
        '    }',
        '    chain prerouting {',
        '        type filter hook prerouting priority raw + 5; policy accept;',
        "        iifname \"$wan\" ip saddr \@bogon_v4 counter drop",
        '    }',
        '}',
    ) . "\n";
}

# Zero-downtime nftables rule-reload SHA-256 checksum verifier (#1530)
sub verify_nftables_ruleset_checksum {
    my ($ruleset_text, $expected_sha256) = @_;
    require Digest::SHA;
    my $actual = Digest::SHA::sha256_hex($ruleset_text // '');
    my $has_table = (defined $ruleset_text && $ruleset_text =~ /\btable\s+(?:inet|ip|ip6)\s+[a-zA-Z0-9_]+\s*\{/) ? 1 : 0;
    my $ok = $has_table && (!defined($expected_sha256) || $expected_sha256 eq '' || lc($expected_sha256) eq lc($actual));
    return {
        ok       => ($ok ? 1 : 0),
        sha256   => $actual,
        expected => ($expected_sha256 // ''),
        valid_syntax_header => $has_table,
    };
}

# WireGuard / Tailscale / ZeroTier mesh & secondary VIP auto-protection discovery (#1538, #1540)
sub discover_protected_mesh_and_vips {
    my (%opts) = @_;
    my $ip_addr_out = $opts{ip_addr_output};
    if (!defined $ip_addr_out && $^O eq 'linux' && -x '/sbin/ip') {
        $ip_addr_out = `/sbin/ip -o addr show 2>/dev/null`;
    }
    $ip_addr_out //= '';
    my (@mesh_ifaces, @protected_cidrs, @vips);
    my %seen_if;
    for my $line (split /\r?\n/, $ip_addr_out) {
        if ($line =~ /^\d+:\s+([^\s:@]+)\s+inet6?\s+([0-9a-fA-F.:]+)\/(\d+)/) {
            my ($iface, $addr, $prefix) = ($1, $2, $3);
            if ($iface =~ /^(?:wg\d*|tailscale\d*|zt[a-z0-9]+|tun\d*)$/i) {
                push @mesh_ifaces, $iface unless $seen_if{$iface}++;
                push @protected_cidrs, "$addr/$prefix";
            } elsif ($line =~ /\bsecondary\b|\bscope global\b/ && $iface !~ /^lo$/) {
                push @vips, $addr unless $addr =~ /^fe80:/i;
            }
        }
    }
    push @protected_cidrs, '100.64.0.0/10' if grep { /^tailscale/i } @mesh_ifaces;
    return {
        mesh_interfaces => \@mesh_ifaces,
        protected_cidrs => \@protected_cidrs,
        discovered_vips => \@vips,
    };
}

# Docker DOCKER-USER & Kubernetes KUBE-FIREWALL chain enforcement rules (#1539)
sub generate_container_chain_rules {
    my (%opts) = @_;
    my $set = $opts{ipset_name} || 'trapguard_v4';
    return {
        docker_user => [
            ['iptables', '-I', 'DOCKER-USER', '1', '-m', 'set', '--match-set', $set, 'src', '-j', 'DROP'],
        ],
        kube_firewall => [
            ['iptables', '-I', 'KUBE-FIREWALL', '1', '-m', 'set', '--match-set', $set, 'src', '-j', 'DROP'],
        ],
        nftables_forward => "add rule inet trapguard forward ip saddr \@blocked_v4 counter drop\n",
    };
}

# Conntrack table saturation sentinel triggering SOS mode before packet drops (#1542)
sub check_conntrack_saturation {
    my (%opts) = @_;
    my $count = $opts{count};
    my $max   = $opts{max};
    if (!defined $count && -r '/proc/sys/net/netfilter/nf_conntrack_count') {
        $count = int(TrapGuard::Config::read_text_file('/proc/sys/net/netfilter/nf_conntrack_count') || 0);
    }
    if (!defined $max && -r '/proc/sys/net/netfilter/nf_conntrack_max') {
        $max = int(TrapGuard::Config::read_text_file('/proc/sys/net/netfilter/nf_conntrack_max') || 0);
    }
    $count = int($count || 0);
    $max   = int($max   || 0);
    my $pct = $max > 0 ? int(($count * 10000) / $max) / 100 : 0;
    my $trigger_sos = ($max > 0 && $pct >= ($opts{sos_threshold_pct} || 85)) ? 1 : 0;
    return {
        count       => $count,
        max         => $max,
        pct         => $pct,
        status      => $trigger_sos ? 'critical' : ($pct >= 70 ? 'warning' : 'ok'),
        trigger_sos => $trigger_sos,
    };
}

# Per-service port-scoped ban command generator (#1545)
sub build_port_scoped_ban_cmd {
    my (%opts) = @_;
    my $ip = canonicalize_v4_mapped($opts{ip});
    return undef unless defined $ip;
    my $driver = lc($opts{driver} || 'nftables');
    my $proto  = lc($opts{proto}  || 'tcp');
    $proto = 'tcp' unless $proto eq 'tcp' || $proto eq 'udp';
    my @ports = grep { /^\d+$/ && $_ >= 1 && $_ <= 65535 }
        (ref($opts{ports}) eq 'ARRAY' ? @{$opts{ports}} : split /[\s,]+/, ($opts{ports} // ''));
    return undef unless @ports;
    my $is_v6 = index($ip, ':') >= 0 ? 1 : 0;
    if ($driver eq 'nftables') {
        my $fam = $is_v6 ? 'ip6' : 'ip';
        return ['nft', 'add', 'rule', 'inet', 'trapguard', 'input', $fam, 'saddr', $ip, $proto, 'dport', '{ ' . join(', ', @ports) . ' }', 'counter', 'drop'];
    }
    return [($is_v6 ? 'ip6tables' : 'iptables'), '-I', 'INPUT', '1', '-s', $ip, '-p', $proto, '-m', 'multiport', '--dports', join(',', @ports), '-j', 'DROP'];
}

# Automatic sticky-ban TTL extension when banned attacker keeps hammering (#1564)
sub compute_sticky_ban_extension {
    my (%opts) = @_;
    my $ttl   = int($opts{current_ttl}  || 3600);
    my $drops = int($opts{drop_packets} || 0);
    my $cap   = int($opts{max_ttl}      || 604800);
    if ($drops >= int($opts{min_drops} || 25)) {
        my $next = $ttl * 2;
        $next = $cap if $next > $cap;
        return { extended => 1, new_ttl => $next, reason => "persistent_hammering_${drops}_pkts" };
    }
    return { extended => 0, new_ttl => $ttl, reason => 'quiet' };
}

# Zero-cost kernel drop-counter Prometheus exposition (#1565)
sub export_kernel_drop_metrics {
    my (%drops) = @_;
    my @lines = (
        '# HELP trapguard_kernel_drops_total Total packets dropped at kernel L3/L4 firewall layer',
        '# TYPE trapguard_kernel_drops_total counter',
    );
    for my $k (sort keys %drops) {
        my ($drv, $fam) = split /:/, $k, 2;
        $drv ||= 'nftables';
        $fam ||= 'ipv4';
        $drv =~ s/[^a-zA-Z0-9_\-]//g;
        $fam =~ s/[^a-zA-Z0-9_\-]//g;
        my $val = int($drops{$k} || 0);
        push @lines, qq{trapguard_kernel_drops_total{driver="$drv",family="$fam"} $val};
    }
    return join("\n", @lines) . "\n";
}

# Dead-man's-switch admin rollback plan (#1566)
sub plan_deadmans_switch_rollback {
    my (%opts) = @_;
    my $timeout  = int($opts{timeout_sec} || 60);
    $timeout = 15 if $timeout < 15;
    $timeout = 600 if $timeout > 600;
    my $snap = $opts{snapshot_path} || '/var/lib/trapguard/fw-rollback.nft';
    my $ack  = $opts{confirm_file}  || '/run/trapguard/fw-rollback.confirmed';
    return {
        timeout_sec   => $timeout,
        snapshot_path => $snap,
        confirm_file  => $ack,
        shell_plan    => "nft list ruleset > '$snap' && (sleep $timeout; [ ! -f '$ack' ] && nft -f '$snap') &",
        confirm_cmd   => "touch '$ack'",
    };
}

# MikroTik RouterOS v7 REST API & ExaBGP RTBH edge push payload formatters (#1555, #1558)
sub build_mikrotik_rest_payload {
    my ($ip, %opts) = @_;
    my $norm = canonicalize_v4_mapped($ip);
    return undef unless defined $norm;
    return {
        list    => ($opts{list} || 'trapguard-block'),
        address => $norm,
        timeout => ($opts{timeout} || '1d'),
        comment => ($opts{comment} || 'TrapGuard Block'),
    };
}

sub build_exabgp_rtbh_announce {
    my ($ip, %opts) = @_;
    my $norm = canonicalize_v4_mapped($ip);
    return undef unless defined $norm;
    my $is_v6 = index($norm, ':') >= 0 ? 1 : 0;
    my $prefix = $is_v6 ? "$norm/128" : "$norm/32";
    my $nh     = $opts{next_hop}  || ($is_v6 ? '2001:db8::dead' : '192.0.2.66');
    my $comm   = $opts{community} || '65535:666';
    return "announce route $prefix next-hop $nh community [$comm]";
}

# Rapid ban-burst batch coalescer (#2330)
sub coalesce_ban_batch {
    shift if ref($_[0]) && eval { $_[0]->isa(__PACKAGE__) };
    my ($events, %opts) = @_;
    return { count => 0, v4 => [], v6 => [], nft_batch => '' } unless ref($events) eq 'ARRAY';
    my %best;
    for my $ev (@$events) {
        my $raw = ref($ev) eq 'HASH' ? $ev->{ip} : $ev;
        my $ip  = canonicalize_v4_mapped($raw);
        next unless defined $ip;
        my $ttl = (ref($ev) eq 'HASH' && defined $ev->{ttl}) ? int($ev->{ttl}) : int($opts{default_ttl} || 3600);
        if (!exists $best{$ip} || $ttl > $best{$ip}) {
            $best{$ip} = $ttl;
        }
    }
    my (@v4, @v6, @entries);
    for my $ip (sort keys %best) {
        if (index($ip, ':') >= 0) { push @v6, $ip; } else { push @v4, $ip; }
        push @entries, { ip => $ip, ttl => $best{$ip} };
    }
    return {
        count     => scalar(@entries),
        v4        => \@v4,
        v6        => \@v6,
        nft_batch => build_nftables_batch(\@entries),
    };
}

1;
