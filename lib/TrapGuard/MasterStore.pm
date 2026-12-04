package TrapGuard::MasterStore;

use strict;
use warnings;
use File::Spec ();
use File::Path qw(make_path);
use Fcntl qw(:flock);
use POSIX qw(strftime);
use Socket qw(AF_INET AF_INET6);
use Digest::SHA qw(sha256_hex hmac_sha256_hex);
use JSON::PP ();

use TrapGuard::Config ();
use TrapGuard::IP ();
use TrapGuard::LogParser ();
use TrapGuard::RuleEngine ();

# Central persistent storage & anti-abuse engine for TrapGuard Master Server
# (zero DB dependencies!).
#
# Layout under $data_dir (default: /var/lib/trapguard-master):
#   master_blacklist.json         -> Canonical master index of every unique IP
#   nodes.json                    -> Fleet nodes registry (last_seen, event counts)
#   tokens.json                   -> Unique per-install server tokens (SHA-256 hashed)
#   security_settings.json        -> Anti-fraud, quorum & per-server throttle quotas
#   master_allowlist.conf         -> Admin-editable protected IPs/CIDRs (never blacklisted)
#   rate_limits.json              -> Per-server multi-window submission quotas + dedup
#   reg_ratelimit.json            -> Anti-Sybil registration throttle per IP / subnet
#   nonce_cache.json              -> Replay-protection nonce cache for HMAC requests
#   submitter_blocks.json         -> Auto-blocked flooding/abusive submitter IPs
#   submitter_abuse.json          -> Rolling 1h abuse score per submitter IP
#   daily/YYYY-MM-DD.jsonl        -> Complete chronological log per UTC day
#   ip_history/<p>/<ip>.jsonl     -> O(1) full chronological history per IP
#   store.lock                    -> Exclusive flock serializing index updates

my @MASTER_PROTECTED_CIDRS = (
    # Non-routable / private / local
    '127.0.0.0/8', '0.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
    '100.64.0.0/10', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4',
    '::1/128', '::/128', 'fe80::/10', 'ff00::/8', 'fc00::/7',
    # Major public DNS resolvers
    '1.1.1.1/32', '1.0.0.1/32', '8.8.8.8/32', '8.8.4.4/32',
    '9.9.9.9/32', '149.112.112.112/32', '208.67.222.222/32', '208.67.220.220/32',
    '2606:4700:4700::1111/128', '2606:4700:4700::1001/128',
    '2001:4860:4860::8888/128', '2001:4860:4860::8844/128',
    # Verified major search engine crawlers (Googlebot, Bingbot, YandexBot, Applebot)
    @{ TrapGuard::IP::builtin_crawler_cidrs() },
);
my @_COMPILED_MASTER_PROTECTED;

my %BENIGN_PATHS = map { $_ => 1 } (
    '/', '/index.html', '/index.htm', '/index.php', '/robots.txt',
    '/favicon.ico', '/sitemap.xml', '/ads.txt', '/humans.txt',
);

my %VALID_HTTP_METHODS = map { $_ => 1 } qw(
    GET POST HEAD PUT DELETE OPTIONS PATCH PROPFIND CONNECT TRACE
);

sub default_security_settings {
    return {
        open_registration         => JSON::PP::true,
        quorum_required           => 2,
        require_log_proof         => JSON::PP::true,
        probation_per_min         => 10,
        probation_per_hour        => 50,
        probation_per_day         => 200,
        probation_max_batch       => 25,
        trusted_per_min           => 30,
        trusted_per_hour          => 250,
        trusted_per_day           => 1500,
        trusted_max_batch         => 100,
        dup_cooldown_sec          => 600,
        fraud_strikes_probation   => 10,
        fraud_strikes_trusted     => 50,
        submitter_block_threshold => 10,
        auto_blacklist_flooders   => JSON::PP::true,
        reg_per_ip_24h            => 3,
        reg_per_subnet_24h        => 5,
        ip_decay_days             => 0,
        public_api_per_min        => 60,
    };
}

sub new {
    my ($class, %opts) = @_;
    my $data_dir = $opts{data_dir} || $ENV{TRAPGUARD_MASTER_DATA_DIR} || '/var/lib/trapguard-master';
    make_path(
        $data_dir,
        File::Spec->catdir($data_dir, 'daily'),
        File::Spec->catdir($data_dir, 'ip_history'),
        { mode => 0750 },
    );

    my $self = bless {
        data_dir              => $data_dir,
        blacklist_file        => File::Spec->catfile($data_dir, 'master_blacklist.json'),
        nodes_file            => File::Spec->catfile($data_dir, 'nodes.json'),
        tokens_file           => File::Spec->catfile($data_dir, 'tokens.json'),
        security_file         => File::Spec->catfile($data_dir, 'security_settings.json'),
        allowlist_file        => File::Spec->catfile($data_dir, 'master_allowlist.conf'),
        rate_limits_file      => File::Spec->catfile($data_dir, 'rate_limits.json'),
        reg_ratelimit_file    => File::Spec->catfile($data_dir, 'reg_ratelimit.json'),
        nonce_cache_file      => File::Spec->catfile($data_dir, 'nonce_cache.json'),
        submitter_blocks_file => File::Spec->catfile($data_dir, 'submitter_blocks.json'),
        submitter_abuse_file  => File::Spec->catfile($data_dir, 'submitter_abuse.json'),
        master_rules_file     => File::Spec->catfile($data_dir, 'master_rules.conf'),
        rules_meta_file       => File::Spec->catfile($data_dir, 'master_rules.meta.json'),
        daily_summary_file    => File::Spec->catfile($data_dir, 'daily_summary.json'),
        appeals_file          => File::Spec->catfile($data_dir, 'appeals.json'),
        audit_file            => File::Spec->catfile($data_dir, 'admin_audit.jsonl'),
        daily_dir             => File::Spec->catdir($data_dir, 'daily'),
        ip_dir                => File::Spec->catdir($data_dir, 'ip_history'),
        lock_file             => File::Spec->catfile($data_dir, 'store.lock'),
        _rule_engine          => undef,
        _rule_engine_mt       => 0,
    }, $class;

    $self->_seed_master_rules_if_missing($opts{seed_rules_file});
    $self->_seed_allowlist_if_missing();
    return $self;
}

sub _seed_master_rules_if_missing {
    my ($self, $seed_file) = @_;
    return if -f $self->{master_rules_file};
    my @candidates = grep { defined && -f $_ } (
        $seed_file,
        '/etc/trapguard/rules.conf',
        '/usr/local/trapguard/config/rules.conf',
        File::Spec->catfile(File::Spec->curdir(), 'config', 'rules.conf'),
    );
    my $txt = @candidates
        ? TrapGuard::Config::read_text_file($candidates[0])
        : "# TrapGuard Master Rules\npasswords.txt\nbackup.zip\n.env\n.env.*\n*/.git/*\nwp-config.php.bak\n*.sql.gz\nua:artex\nua:norma/\n";
    eval { $self->save_master_rules($txt, allow_small => 1); };
}

sub _seed_allowlist_if_missing {
    my ($self) = @_;
    return if -f $self->{allowlist_file};
    my $seed = "# TrapGuard Master Protected Allowlist\n"
             . "# One IPv4/IPv6 address or CIDR per line. These can NEVER be blacklisted by any server.\n"
             . "# Built-in protections (RFC1918, Loopback, all 22 Cloudflare CIDRs, Google/Cloudflare/Quad9 DNS,\n"
             . "# Googlebot/Bingbot, and active registered server IPs) are always enforced automatically.\n";
    eval { TrapGuard::Config::write_file_atomic($self->{allowlist_file}, $seed, 0640); };
}

sub _rand_hex {
    my ($bytes) = @_;
    $bytes ||= 32;
    my $hex = '';
    if (open my $ur, '<', '/dev/urandom') {
        binmode($ur);
        my $buf;
        $hex = unpack('H*', $buf) if read($ur, $buf, $bytes);
        close $ur;
    }
    $hex .= unpack('H*', sha256_hex($$ . time() . rand() . {} . $hex)) while length($hex) < $bytes * 2;
    return substr($hex, 0, $bytes * 2);
}

sub _const_eq {
    my ($a, $b) = @_;
    return 0 unless defined $a && defined $b;
    return 0 if length($a) == 0 || length($a) != length($b);
    my $diff = 0;
    for my $i (0 .. length($a) - 1) {
        $diff |= ord(substr($a, $i, 1)) ^ ord(substr($b, $i, 1));
    }
    return $diff == 0 ? 1 : 0;
}

sub ip_subnet_key {
    my ($raw_ip) = @_;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return 'unknown' unless defined $ip;
    my ($fam, $packed) = TrapGuard::IP::pack_ip($ip);
    return 'unknown' unless defined $fam;
    if ($fam == 4) {
        my @o = unpack('C4', $packed);
        return "$o[0].$o[1].$o[2].0/24";
    }
    my @g = unpack('n8', $packed);
    return sprintf('%x:%x:%x::/48', $g[0], $g[1], $g[2]);
}

# ---------------------------------------------------------------------------
# Security Settings & Master Protected Allowlist
# ---------------------------------------------------------------------------
sub get_security_settings {
    my ($self) = @_;
    my $def = default_security_settings();
    my $cur = _read_json_hash($self->{security_file});
    return { %{$def}, %{$cur} };
}

sub save_security_settings {
    my ($self, $in) = @_;
    return (0, 'Invalid settings') unless ref($in) eq 'HASH';
    my $def = default_security_settings();
    my $s   = $self->get_security_settings();

    for my $bk (qw(open_registration require_log_proof auto_blacklist_flooders)) {
        if (exists $in->{$bk}) {
            $s->{$bk} = TrapGuard::Config::to_bool($in->{$bk}) ? JSON::PP::true : JSON::PP::false;
        }
    }
    my %bounds = (
        quorum_required           => [1, 10],
        probation_per_min         => [1, 500],
        probation_per_hour        => [1, 5000],
        probation_per_day         => [1, 20000],
        probation_max_batch       => [1, 200],
        trusted_per_min           => [1, 1000],
        trusted_per_hour          => [1, 10000],
        trusted_per_day           => [1, 50000],
        trusted_max_batch         => [1, 200],
        dup_cooldown_sec          => [0, 86400],
        fraud_strikes_probation   => [2, 100],
        fraud_strikes_trusted     => [5, 500],
        submitter_block_threshold => [3, 200],
        reg_per_ip_24h            => [1, 50],
        reg_per_subnet_24h        => [1, 100],
        ip_decay_days             => [0, 3650],
        public_api_per_min        => [10, 600],
    );
    for my $k (keys %bounds) {
        if (defined $in->{$k} && $in->{$k} =~ /\A\d+\z/) {
            my $v = int($in->{$k});
            my ($lo, $hi) = @{$bounds{$k}};
            $v = $lo if $v < $lo;
            $v = $hi if $v > $hi;
            $s->{$k} = $v;
        }
        elsif (!defined $s->{$k}) {
            $s->{$k} = $def->{$k};
        }
    }

    return $self->_with_lock(sub {
        _write_json_hash($self->{security_file}, $s);
        return (1, 'Saved anti-abuse & throttling settings.', $s);
    });
}

sub get_master_allowlist {
    my ($self) = @_;
    return -f $self->{allowlist_file} ? TrapGuard::Config::read_text_file($self->{allowlist_file}) : '';
}

sub save_master_allowlist {
    my ($self, $text) = @_;
    $text = defined $text ? $text : '';
    $text =~ s/\r\n/\n/g;
    $text .= "\n" if $text ne '' && substr($text, -1) ne "\n";

    my ($ok, $errs, $cnt) = TrapGuard::IP::validate_allowlist_text($text);
    return (0, 'Invalid allowlist entry: ' . join(' | ', @{$errs})) unless $ok;

    return $self->_with_lock(sub {
        TrapGuard::Config::write_file_atomic($self->{allowlist_file}, $text, 0640);
        return (1, "Saved Master Protected Allowlist ($cnt custom entries).");
    });
}

sub is_protected_ip {
    my ($self, $raw_ip, %opts) = @_;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return (1, 'invalid_ip') unless defined $ip;

    my ($fam, $packed) = TrapGuard::IP::pack_ip($ip);
    return (1, 'invalid_ip') unless defined $fam;

    # 1. Built-in protected ranges (private/loopback/DNS/all official Googlebot + Bingbot CIDRs)
    if (!@_COMPILED_MASTER_PROTECTED) {
        @_COMPILED_MASTER_PROTECTED = grep { defined } map { TrapGuard::IP::parse_cidr($_) } (
            @MASTER_PROTECTED_CIDRS,
            @{ TrapGuard::IP::builtin_crawler_cidrs() },
        );
    }
    for my $c (@_COMPILED_MASTER_PROTECTED) {
        next if $c->{family} != $fam;
        return (1, "protected_range:$c->{raw}") if ($packed & $c->{mask}) eq $c->{network};
    }

    # 2. All 22 official Cloudflare edge CIDRs
    if (TrapGuard::IP::is_cloudflare_ip($ip)) {
        return (1, 'cloudflare_edge');
    }

    # 3. Admin-editable Master Protected Allowlist
    if (-f $self->{allowlist_file}) {
        my $txt = TrapGuard::Config::read_text_file($self->{allowlist_file});
        for my $line (split /\r?\n/, $txt) {
            $line =~ s/#.*\z//;
            $line =~ s/\A\s+|\s+\z//g;
            next if $line eq '';
            my $c = TrapGuard::IP::parse_cidr($line);
            next unless $c && $c->{family} == $fam;
            return (1, "master_allowlist:$c->{raw}") if ($packed & $c->{mask}) eq $c->{network};
        }
    }

    # 4. Never allow a server to blacklist itself or another active registered server!
    unless ($opts{skip_fleet_check}) {
        if (defined $opts{remote_addr} && $opts{remote_addr} ne '') {
            my $ra = TrapGuard::IP::normalize_ip($opts{remote_addr});
            return (1, 'submitter_self_ip') if defined $ra && $ra eq $ip;
        }
        my $tokens = $opts{_tokens} || _read_json_hash($self->{tokens_file});
        for my $t (values %{$tokens}) {
            next unless ($t->{status} // '') eq 'active';
            my $rip = TrapGuard::IP::normalize_ip($t->{registered_ip});
            return (1, 'registered_server_ip') if defined $rip && $rip eq $ip;
        }
    }

    return (0, '');
}

# ---------------------------------------------------------------------------
# Unique Per-Install Server Tokens & Registration
# ---------------------------------------------------------------------------
sub tier_quotas {
    my ($self, $tier) = @_;
    my $s = $self->get_security_settings();
    if (($tier // 'probation') eq 'trusted') {
        return {
            per_min   => int($s->{trusted_per_min}   || 30),
            per_hour  => int($s->{trusted_per_hour}  || 250),
            per_day   => int($s->{trusted_per_day}   || 1500),
            max_batch => int($s->{trusted_max_batch} || 100),
        };
    }
    return {
        per_min   => int($s->{probation_per_min}   || 10),
        per_hour  => int($s->{probation_per_hour}  || 50),
        per_day   => int($s->{probation_per_day}   || 200),
        max_batch => int($s->{probation_max_batch} || 25),
    };
}

sub register_server_token {
    my ($self, $payload, %opts) = @_;
    $payload = {} unless ref($payload) eq 'HASH';
    my $remote_addr  = _clean_str($opts{remote_addr} // '', 64);
    my $is_enrolled  = $opts{enrolled}    ? 1 : 0;   # valid enrollment_key supplied
    my $is_admin     = $opts{admin_mint}  ? 1 : 0;   # minted directly from Admin Panel
    my $s            = $self->get_security_settings();
    my $now          = time();

    # Check if submitter IP is blocked
    if (!$is_admin && $remote_addr ne '') {
        my ($blk, $brec) = $self->is_submitter_blocked($remote_addr);
        return { ok => 0, http_code => 403, error => 'submitter_ip_blocked', reason => ($brec->{reason} // 'Blocked for API abuse') }
            if $blk;
    }

    # Check open_registration policy
    if (!$is_admin && !$is_enrolled && !TrapGuard::Config::to_bool($s->{open_registration})) {
        $self->record_submitter_abuse($remote_addr, 2, 'registration_closed') if $remote_addr ne '';
        return { ok => 0, http_code => 403, error => 'registration_closed', reason => 'Master server requires an enrollment key to register new servers.' };
    }

    return $self->_with_lock(sub {
        # Anti-Sybil registration throttling per IP and per /24 (/48) subnet
        if (!$is_admin && !$is_enrolled && $remote_addr ne '') {
            my $rl     = _read_json_hash($self->{reg_ratelimit_file});
            my $subnet = ip_subnet_key($remote_addr);
            my $cutoff = $now - 86400;

            my @ip_ts  = grep { $_ > $cutoff } @{$rl->{"ip:$remote_addr"} || []};
            my @sub_ts = grep { $_ > $cutoff } @{$rl->{"sub:$subnet"}     || []};

            my $max_ip  = int($s->{reg_per_ip_24h}     || 3);
            my $max_sub = int($s->{reg_per_subnet_24h} || 5);

            if (@ip_ts >= $max_ip || @sub_ts >= $max_sub) {
                $self->_record_submitter_abuse_unlocked($remote_addr, 5, 'registration_flood', $now, $s);
                return {
                    ok          => 0,
                    http_code   => 429,
                    error       => 'registration_rate_limited',
                    reason      => "Too many server registrations from this IP/subnet (max $max_ip/24h per IP, $max_sub/24h per subnet)",
                    retry_after => 3600,
                };
            }

            push @ip_ts,  $now;
            push @sub_ts, $now;
            $rl->{"ip:$remote_addr"} = \@ip_ts;
            $rl->{"sub:$subnet"}     = \@sub_ts;
            _write_json_hash($self->{reg_ratelimit_file}, $rl, 0600);
        }

        my $raw_token      = 'tgs_' . _rand_hex(32);
        my $token_hash     = sha256_hex($raw_token);
        my $token_id       = substr($raw_token, 0, 12);
        my $signing_secret = _rand_hex(32);

        my $base_node = _clean_node($payload->{node} // $payload->{hostname} // ('server-' . substr($token_id, 4)));
        my $tokens    = _read_json_hash($self->{tokens_file});
        my $nodes     = _read_json_hash($self->{nodes_file});

        # Ensure unique node name across active tokens
        my $node = $base_node;
        my %used_nodes = map { ($_->{node} // '') => 1 } values %{$tokens};
        if ($used_nodes{$node}) {
            $node = _clean_node($base_node . '-' . substr($token_id, 4, 6));
        }

        my $tier = ($is_admin && ($payload->{trust_tier} // '') eq 'probation') ? 'probation'
                 : ($is_admin || $is_enrolled)                                  ? 'trusted'
                 : 'probation';

        my $iso    = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now));
        my $subnet = $remote_addr ne '' ? ip_subnet_key($remote_addr) : 'admin-minted';
        my $plat   = _clean_str($payload->{platform} // 'Linux', 100);
        my $panel  = _clean_str($payload->{panel}    // 'Standalone Linux', 64);
        my $driver = lc(_clean_str($payload->{driver} // 'auto', 24));

        $tokens->{$token_hash} = {
            token_id          => $token_id,
            token_hash        => $token_hash,
            signing_secret    => $signing_secret,
            node              => $node,
            hostname          => _clean_str($payload->{hostname} // $node, 120),
            install_id        => _clean_str($payload->{install_id} // '', 64),
            platform          => $plat,
            panel             => $panel,
            driver            => $driver,
            version           => _clean_str($payload->{version} // '1.0.0', 24),
            trust_tier        => $tier,
            status            => 'active',
            registered_ip     => $remote_addr,
            registered_subnet => $subnet,
            source_ips_24h    => ($remote_addr ne '' ? { $remote_addr => $now } : {}),
            created_at        => $iso,
            created_ts        => $now,
            last_used_at      => $iso,
            last_used_ts      => $now,
            total_submitted   => 0,
            total_accepted    => 0,
            total_rejected    => 0,
            total_throttled   => 0,
            fraud_strikes     => 0,
            suspend_reason    => '',
        };
        _write_json_hash($self->{tokens_file}, $tokens, 0600);

        # Also create/update fleet node entry immediately so it appears in Admin -> Registered Servers
        $nodes->{$node} = {
            node            => $node,
            token_id        => $token_id,
            trust_tier      => $tier,
            token_status    => 'active',
            hostname        => _clean_str($payload->{hostname} // $node, 120),
            platform        => $plat,
            panel           => $panel,
            last_driver     => $driver,
            version         => _clean_str($payload->{version} // '1.0.0', 24),
            first_seen      => $iso,
            last_seen       => $iso,
            last_ts         => $now,
            last_checkin    => $iso,
            last_checkin_ts => $now,
            total_events    => 0,
            remote_addr     => $remote_addr,
        };
        _write_json_hash($self->{nodes_file}, $nodes);

        my $quotas = $self->tier_quotas($tier);
        return {
            ok              => 1,
            http_code       => 201,
            token           => $raw_token,
            token_id        => $token_id,
            signing_secret  => $signing_secret,
            node            => $node,
            trust_tier      => $tier,
            quotas          => $quotas,
            quorum_required => int($s->{quorum_required} || 2),
        };
    });
}

# Authenticate a Bearer token (supports per-install `tgs_...` tokens AND legacy `agent_key`).
# Returns hashref: { ok => 0|1, http_code, error, token_id, token_hash, node, trust_tier,
#                    signing_secret, is_legacy_key, registered_subnet, record }
sub authenticate_agent {
    my ($self, $raw_token, %opts) = @_;
    my $remote_addr = _clean_str($opts{remote_addr} // '', 64);
    my $legacy_key  = $opts{legacy_agent_key} // '';
    my $now         = time();

    # 1. Check submitter IP block FIRST
    if ($remote_addr ne '') {
        my ($blk, $brec) = $self->is_submitter_blocked($remote_addr);
        if ($blk) {
            return {
                ok        => 0,
                http_code => 403,
                error     => 'submitter_ip_blocked',
                reason    => ($brec->{reason} // 'Submitter IP blocked for abuse'),
            };
        }
    }

    if (!defined $raw_token || $raw_token eq '') {
        $self->record_submitter_abuse($remote_addr, 1, 'missing_auth') if $remote_addr ne '' && $opts{count_abuse};
        return { ok => 0, http_code => 401, error => 'unauthorized' };
    }

    # 2. Per-install server token (`tgs_...`)
    if ($raw_token =~ /\Atgs_[0-9a-f]{32,128}\z/i) {
        my $hash = sha256_hex($raw_token);
        return $self->_with_lock(sub {
            my $tokens = _read_json_hash($self->{tokens_file});
            my $t      = $tokens->{$hash};
            if (!$t) {
                $self->_record_submitter_abuse_unlocked($remote_addr, 2, 'invalid_token', $now, $self->get_security_settings())
                    if $remote_addr ne '' && $opts{count_abuse};
                return { ok => 0, http_code => 401, error => 'invalid_token' };
            }

            if (($t->{status} // '') ne 'active') {
                return {
                    ok        => 0,
                    http_code => 403,
                    error     => 'token_' . ($t->{status} // 'revoked'),
                    reason    => ($t->{suspend_reason} || 'Server token is not active'),
                };
            }

            # Detect stolen/shared token sprayed across >4 distinct egress IPs in 24h
            if ($remote_addr ne '') {
                my $sips   = ref($t->{source_ips_24h}) eq 'HASH' ? $t->{source_ips_24h} : {};
                my $cutoff = $now - 86400;
                for my $k (keys %{$sips}) { delete $sips->{$k} if ($sips->{$k} || 0) < $cutoff; }
                $sips->{$remote_addr} = $now;
                $t->{source_ips_24h} = $sips;

                if (scalar(keys %{$sips}) > 4) {
                    $t->{status}         = 'suspended';
                    $t->{suspend_reason} = 'Auto-suspended: token used from ' . scalar(keys %{$sips}) . ' distinct IPs in 24h (possible theft/sharing)';
                    _write_json_hash($self->{tokens_file}, $tokens, 0600);
                    return {
                        ok        => 0,
                        http_code => 403,
                        error     => 'token_suspended',
                        reason    => $t->{suspend_reason},
                    };
                }

                # First connection for an admin-minted token binds its IP/subnet
                if (($t->{registered_ip} // '') eq '') {
                    $t->{registered_ip}     = $remote_addr;
                    $t->{registered_subnet} = ip_subnet_key($remote_addr);
                }
            }

            $t->{last_used_at} = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now));
            $t->{last_used_ts} = $now;
            _write_json_hash($self->{tokens_file}, $tokens, 0600);

            return {
                ok                => 1,
                token_id          => $t->{token_id},
                token_hash        => $hash,
                node              => $t->{node},
                trust_tier        => $t->{trust_tier} || 'probation',
                signing_secret    => $t->{signing_secret} || '',
                is_legacy_key     => 0,
                registered_subnet => $t->{registered_subnet} || ip_subnet_key($remote_addr),
                record            => $t,
            };
        });
    }

    # 3. Legacy shared agent_key (backwards compatible, treated as trusted tier)
    if ($legacy_key ne '' && _const_eq($raw_token, $legacy_key)) {
        return {
            ok                => 1,
            token_id          => 'legacy_agent_key',
            token_hash        => 'legacy_agent_key',
            node              => '',    # legacy key allows per-event node name
            trust_tier        => 'trusted',
            signing_secret    => '',
            is_legacy_key     => 1,
            registered_subnet => ip_subnet_key($remote_addr),
            record            => {},
        };
    }

    $self->record_submitter_abuse($remote_addr, 2, 'invalid_token') if $remote_addr ne '' && $opts{count_abuse};
    return { ok => 0, http_code => 401, error => 'unauthorized' };
}

# Verify HMAC-SHA256 request signature & anti-replay nonce for per-install tokens.
sub verify_request_signature {
    my ($self, $auth, $raw_body, $hdrs, $remote_addr) = @_;
    return (1, '') if $auth->{is_legacy_key} || !$auth->{signing_secret};

    my $ts    = $hdrs->{'x-trapguard-timestamp'} // '';
    my $nonce = $hdrs->{'x-trapguard-nonce'}     // '';
    my $sig   = $hdrs->{'x-trapguard-signature'} // '';

    if ($ts !~ /\A\d{9,12}\z/ || $nonce !~ /\A[0-9a-fA-F]{12,64}\z/ || $sig !~ /\A[0-9a-fA-F]{64}\z/) {
        $self->record_submitter_abuse($remote_addr, 3, 'missing_or_malformed_hmac_signature') if $remote_addr;
        return (0, 'Missing or malformed X-TrapGuard HMAC signature headers (must come from TrapGuard agent)');
    }

    my $now = time();
    if (abs($now - int($ts)) > 300) {
        $self->record_submitter_abuse($remote_addr, 2, 'expired_hmac_timestamp') if $remote_addr;
        return (0, 'Request timestamp outside +/-300s window');
    }

    my $expected = hmac_sha256_hex("$ts\n$nonce\n$raw_body", $auth->{signing_secret});
    if (!_const_eq(lc($sig), lc($expected))) {
        $self->record_submitter_abuse($remote_addr, 3, 'invalid_hmac_signature') if $remote_addr;
        return (0, 'Invalid X-TrapGuard-Signature HMAC');
    }

    # Anti-replay nonce check
    my $replay = $self->_with_lock(sub {
        my $cache  = _read_json_hash($self->{nonce_cache_file});
        my $cutoff = $now - 600;
        for my $k (keys %{$cache}) { delete $cache->{$k} if ($cache->{$k} || 0) < $cutoff; }
        my $nk = $auth->{token_id} . ':' . lc($nonce);
        if (exists $cache->{$nk}) {
            return 1;
        }
        $cache->{$nk} = $now;
        _write_json_hash($self->{nonce_cache_file}, $cache, 0600);
        return 0;
    });

    if ($replay) {
        $self->record_submitter_abuse($remote_addr, 3, 'replayed_request_nonce') if $remote_addr;
        return (0, 'Replayed request nonce rejected');
    }

    return (1, '');
}

# ---------------------------------------------------------------------------
# Submitter IP Auto-Blocking (Stops Flooding Fake IPs)
# ---------------------------------------------------------------------------
sub is_submitter_blocked {
    my ($self, $raw_ip) = @_;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return (0, undef) unless defined $ip;
    my $blks = _read_json_hash($self->{submitter_blocks_file});
    my $rec  = $blks->{$ip};
    return (0, undef) unless ref($rec) eq 'HASH';
    if (!$rec->{permanent} && ($rec->{blocked_until} || 0) <= time()) {
        return (0, undef);
    }
    return (1, $rec);
}

sub list_submitter_blocks {
    my ($self) = @_;
    my $blks = _read_json_hash($self->{submitter_blocks_file});
    my $now  = time();
    my @out  = grep { $_->{permanent} || ($_->{blocked_until} || 0) > $now }
               sort { ($b->{blocked_ts} || 0) <=> ($a->{blocked_ts} || 0) }
               values %{$blks};
    return \@out;
}

sub unblock_submitter_ip {
    my ($self, $raw_ip) = @_;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return (0, 'Invalid IP address') unless defined $ip;
    return $self->_with_lock(sub {
        my $blks  = _read_json_hash($self->{submitter_blocks_file});
        my $abuse = _read_json_hash($self->{submitter_abuse_file});
        delete $blks->{$ip};
        delete $abuse->{$ip};
        _write_json_hash($self->{submitter_blocks_file}, $blks,  0600);
        _write_json_hash($self->{submitter_abuse_file},  $abuse, 0600);
        return (1, "Unblocked submitter IP $ip and cleared abuse score.");
    });
}

sub record_submitter_abuse {
    my ($self, $raw_ip, $points, $reason) = @_;
    return 0 unless defined $raw_ip && $raw_ip ne '';
    return $self->_with_lock(sub {
        return $self->_record_submitter_abuse_unlocked($raw_ip, $points, $reason, time(), $self->get_security_settings());
    });
}

sub _record_submitter_abuse_unlocked {
    my ($self, $raw_ip, $points, $reason, $now, $settings) = @_;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return 0 unless defined $ip;

    my $abuse  = _read_json_hash($self->{submitter_abuse_file});
    my $cutoff = $now - 3600;
    my $rec    = $abuse->{$ip} ||= { events => [], score => 0 };
    my @fresh  = grep { ($_->{ts} || 0) > $cutoff } @{$rec->{events} || []};
    push @fresh, { ts => $now, pts => int($points || 1), reason => ($reason || 'abuse') };
    @fresh = @fresh[-100 .. -1] if @fresh > 100;

    my $score = 0;
    $score += ($_->{pts} || 0) for @fresh;
    $abuse->{$ip} = { events => \@fresh, score => $score, last_ts => $now, last_reason => ($reason || 'abuse') };
    _write_json_hash($self->{submitter_abuse_file}, $abuse, 0600);

    my $thresh = int($settings->{submitter_block_threshold} || 10);
    if ($score >= $thresh) {
        $self->_block_submitter_ip_unlocked($ip, $score, $reason, $now, $settings);
        return 1;
    }
    return 0;
}

sub _block_submitter_ip_unlocked {
    my ($self, $ip, $score, $reason, $now, $settings) = @_;
    my $blks = _read_json_hash($self->{submitter_blocks_file});
    my $prev = $blks->{$ip} || {};
    my $offenses = int($prev->{offenses} || 0) + 1;
    my $dur = $offenses == 1 ? 86400 : ($offenses == 2 ? 7 * 86400 : 0);
    my $perm = $offenses >= 3 ? JSON::PP::true : JSON::PP::false;
    my $iso  = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now));

    $blks->{$ip} = {
        ip            => $ip,
        reason        => "Auto-blocked for flooding/fake IP submissions ($reason; abuse_score=$score)",
        offenses      => $offenses,
        abuse_score   => $score,
        blocked_at    => $iso,
        blocked_ts    => $now,
        blocked_until => $perm ? 0 : ($now + $dur),
        expires_at    => $perm ? 'permanent' : strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now + $dur)),
        permanent     => $perm,
    };
    _write_json_hash($self->{submitter_blocks_file}, $blks, 0600);

    # Suspend every token registered from or used by this abusive IP & purge its uncorroborated IPs!
    my $tokens = _read_json_hash($self->{tokens_file});
    my @rogue_token_ids;
    my $changed_toks = 0;
    for my $th (keys %{$tokens}) {
        my $t = $tokens->{$th};
        my $match = (defined $t->{registered_ip} && $t->{registered_ip} eq $ip)
                 || (ref($t->{source_ips_24h}) eq 'HASH' && exists $t->{source_ips_24h}{$ip});
        if ($match && ($t->{status} // '') eq 'active') {
            $t->{status}         = 'suspended';
            $t->{suspend_reason} = "Submitter IP $ip auto-blocked ($reason)";
            push @rogue_token_ids, $t->{token_id};
            $changed_toks = 1;
        }
    }
    _write_json_hash($self->{tokens_file}, $tokens, 0600) if $changed_toks;

    if (@rogue_token_ids) {
        $self->_purge_uncorroborated_for_tokens_unlocked(\@rogue_token_ids, $settings);
    }

    # Optionally add the abusive public submitter IP itself to the Master Blacklist!
    if (TrapGuard::Config::to_bool($settings->{auto_blacklist_flooders})) {
        my ($prot) = $self->is_protected_ip($ip, skip_fleet_check => 1);
        if (!$prot) {
            my $bl  = _read_json_hash($self->{blacklist_file});
            my $day = strftime('%Y-%m-%d', gmtime($now));
            my $rec = $bl->{$ip} ||= {
                ip               => $ip,
                status           => 'blocked',
                first_ts         => $now,
                first_seen       => $iso,
                last_ts          => $now,
                last_seen        => $iso,
                hit_count        => 0,
                servers          => ['master-antifraud'],
                platforms        => ['TrapGuard Master'],
                reasons          => ['master-api-fake-ip-flood'],
                categories       => ['API Abuse / Fake IP Flooder'],
                paths            => ['/api/v1/events'],
                reporter_tokens  => ['master-antifraud'],
                reporter_subnets => ['master'],
                trusted_reports  => 1,
                last_reason      => 'master-api-fake-ip-flood',
                last_path        => '/api/v1/events',
                last_domain      => 'master',
                last_server      => 'master-antifraud',
                last_platform    => 'TrapGuard Master',
                last_driver      => 'master',
                last_action      => 'permanent',
                last_ua          => '',
            };
            $rec->{status}    = 'blocked';
            $rec->{last_ts}   = $now;
            $rec->{last_seen} = $iso;
            $rec->{hit_count} = int($rec->{hit_count} || 0) + 1;
            $rec->{risk_score}= 95;
            _write_json_hash($self->{blacklist_file}, $bl);

            my $ev_line = JSON::PP->new->utf8->canonical->encode({
                ts => $now, iso_time => $iso, day => $day, node => 'master-antifraud',
                platform => 'TrapGuard Master', ip => $ip, action => 'permanent', driver => 'master',
                ban_mode => 'permanent', ttl => 0, domain => 'master', path => '/api/v1/events',
                method => 'POST', status => 403, rule => 'master-api-fake-ip-flood',
                reason => 'master-api-fake-ip-flood', category => 'API Abuse / Fake IP Flooder',
                severity => 'critical', message => "Auto-blacklisted flooding submitter ($reason)",
                user_agent => '',
            }) . "\n";
            TrapGuard::Config::append_line_locked(File::Spec->catfile($self->{daily_dir}, "$day.jsonl"), $ev_line, 0640);
            TrapGuard::Config::append_line_locked($self->_ip_history_path($ip), $ev_line, 0640);
        }
    }
}

sub _purge_uncorroborated_for_tokens_unlocked {
    my ($self, $token_ids, $settings) = @_;
    return 0 unless ref($token_ids) eq 'ARRAY' && @{$token_ids};
    my %bad = map { $_ => 1 } @{$token_ids};
    my $bl  = _read_json_hash($self->{blacklist_file});
    my $quorum = int($settings->{quorum_required} || 2);
    my $purged = 0;

    for my $ip (keys %{$bl}) {
        my $r = $bl->{$ip};
        my $rt = $r->{reporter_tokens};
        next unless ref($rt) eq 'ARRAY' && grep { $bad{$_} } @{$rt};

        my @remaining = grep { !$bad{$_} } @{$rt};
        $r->{reporter_tokens} = \@remaining;

        if (!@remaining) {
            delete $bl->{$ip};
            $purged++;
        }
        elsif (($r->{trusted_reports} || 0) == 0 && scalar(@remaining) < $quorum) {
            $r->{status} = 'pending';
            $purged++;
        }
    }

    _write_json_hash($self->{blacklist_file}, $bl) if $purged > 0;
    return $purged;
}

# ---------------------------------------------------------------------------
# Token Admin Controls (Promote / Demote / Unsuspend / Revoke & Purge)
# ---------------------------------------------------------------------------
sub list_tokens {
    my ($self) = @_;
    my $tokens = _read_json_hash($self->{tokens_file});
    my $rl     = _read_json_hash($self->{rate_limits_file});
    my $now    = time();
    my @out;
    for my $t (sort { ($b->{last_used_ts} || 0) <=> ($a->{last_used_ts} || 0) } values %{$tokens}) {
        my $tid = $t->{token_id} // '';
        my $tsl = ($rl->{tokens} && $rl->{tokens}{$tid}) ? $rl->{tokens}{$tid} : [];
        my $used_hr  = scalar(grep { $_ > $now - 3600  } @{$tsl});
        my $used_day = scalar(grep { $_ > $now - 86400 } @{$tsl});
        my $q = $self->tier_quotas($t->{trust_tier});
        push @out, {
            %{$t},
            signing_secret => undef,    # never expose secret in lists
            used_hour      => $used_hr,
            limit_hour     => $q->{per_hour},
            used_day       => $used_day,
            limit_day      => $q->{per_day},
        };
    }
    return \@out;
}

sub update_token_state {
    my ($self, $token_id, $op) = @_;
    return (0, 'Missing token ID') unless defined $token_id && $token_id ne '';
    return $self->_with_lock(sub {
        my $tokens = _read_json_hash($self->{tokens_file});
        my $nodes  = _read_json_hash($self->{nodes_file});
        my $found_hash;
        for my $h (keys %{$tokens}) {
            if (($tokens->{$h}{token_id} // '') eq $token_id) {
                $found_hash = $h;
                last;
            }
        }
        return (0, "Token $token_id not found") unless defined $found_hash;
        my $t = $tokens->{$found_hash};
        my $msg = '';

        if ($op eq 'trust') {
            $t->{trust_tier}     = 'trusted';
            $t->{status}         = 'active';
            $t->{suspend_reason} = '';
            # Retroactively publish existing pending verified IPs from this newly trusted server!
            my $bl = _read_json_hash($self->{blacklist_file});
            my $promoted_ips = 0;
            for my $ip (keys %{$bl}) {
                my $r = $bl->{$ip};
                next unless ($r->{status} // '') eq 'pending';
                if (grep { $_ eq $token_id } @{$r->{reporter_tokens} || []}) {
                    $r->{status} = 'blocked';
                    $r->{trusted_reports} = int($r->{trusted_reports} || 0) + 1;
                    $r->{risk_score} = compute_risk_score($r);
                    $promoted_ips++;
                }
            }
            _write_json_hash($self->{blacklist_file}, $bl) if $promoted_ips > 0;
            $msg = "Promoted $t->{node} ($token_id) to TRUSTED tier" . ($promoted_ips ? " and published $promoted_ips pending IP(s)." : '.');
        }
        elsif ($op eq 'probation') {
            $t->{trust_tier} = 'probation';
            $msg = "Moved $t->{node} ($token_id) to PROBATION tier.";
        }
        elsif ($op eq 'unsuspend') {
            $t->{status}         = 'active';
            $t->{fraud_strikes}  = 0;
            $t->{suspend_reason} = '';
            $msg = "Reactivated $t->{node} ($token_id) and reset fraud strikes.";
        }
        elsif ($op eq 'revoke' || $op eq 'revoke_purge') {
            $t->{status}         = 'revoked';
            $t->{suspend_reason} = 'Revoked by Master Admin';
            my $purged = 0;
            if ($op eq 'revoke_purge') {
                $purged = $self->_purge_uncorroborated_for_tokens_unlocked([$token_id], $self->get_security_settings());
            }
            $msg = "Revoked $t->{node} ($token_id)" . ($op eq 'revoke_purge' ? " and purged $purged uncorroborated IP(s)." : '.');
        }
        else {
            return (0, "Unknown operation '$op'");
        }

        if ($nodes->{$t->{node}}) {
            $nodes->{$t->{node}}{trust_tier}   = $t->{trust_tier};
            $nodes->{$t->{node}}{token_status} = $t->{status};
            _write_json_hash($self->{nodes_file}, $nodes);
        }
        _write_json_hash($self->{tokens_file}, $tokens, 0600);
        return (1, $msg);
    });
}

# ---------------------------------------------------------------------------
# Master Rules & Evidence Verification
# ---------------------------------------------------------------------------
sub get_master_rules {
    my ($self) = @_;
    my $txt  = (-f $self->{master_rules_file}) ? TrapGuard::Config::read_text_file($self->{master_rules_file}) : '';
    my $meta = _read_json_hash($self->{rules_meta_file});
    if (!$meta->{sha256} && $txt ne '') {
        my (undef, undef, $cnt) = TrapGuard::RuleEngine::validate_rules_text($txt, 1);
        $meta = {
            sha256     => sha256_hex($txt),
            rule_count => $cnt,
            updated_at => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime()),
        };
    }
    return ($txt, $meta);
}

sub _master_rule_engine {
    my ($self) = @_;
    my @st = -f $self->{master_rules_file} ? stat($self->{master_rules_file}) : ();
    my $mt = @st ? $st[9] : 0;
    if (!$self->{_rule_engine} || $self->{_rule_engine_mt} != $mt) {
        $self->{_rule_engine}    = TrapGuard::RuleEngine->new(
            case_insensitive => 1,
            rules_file       => $self->{master_rules_file},
        );
        $self->{_rule_engine_mt} = $mt;
    }
    return $self->{_rule_engine};
}

sub save_master_rules {
    my ($self, $text, %opts) = @_;
    $text = defined $text ? $text : '';
    $text =~ s/\r\n/\n/g;
    $text .= "\n" if $text ne '' && substr($text, -1) ne "\n";

    my ($ok, $errs, $cnt) = TrapGuard::RuleEngine::validate_rules_text($text, 1);
    return (0, 'Invalid rule syntax: ' . join(' | ', @{$errs}), 0) unless $ok;
    if (!$opts{allow_small} && $cnt < 5) {
        return (0, "Master rules list must contain at least 5 rules (got $cnt)", 0);
    }

    return $self->_with_lock(sub {
        TrapGuard::Config::write_file_atomic($self->{master_rules_file}, $text, 0644);
        my $sha = sha256_hex($text);
        my $meta = {
            sha256     => $sha,
            rule_count => $cnt,
            updated_at => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime()),
            updated_ts => time(),
        };
        _write_json_hash($self->{rules_meta_file}, $meta);
        $self->{_rule_engine} = undef;
        return (1, "Published $cnt Master rules (sha256:" . substr($sha, 0, 12) . ")", $cnt, $meta);
    });
}

# Verify that a submitted event contains genuine log-watcher proof AND coherent attack evidence.
# Returns ($ok, $reject_code).
sub verify_event_evidence {
    my ($self, $ev, $auth, $settings) = @_;
    my $ip     = $ev->{ip}         // '';
    my $rule   = $ev->{rule}       // '';
    my $path   = $ev->{path}       // '/';
    my $method = uc($ev->{method}  // 'GET');
    my $status = int($ev->{status} || 0);
    my $ua     = $ev->{user_agent} // '';

    return (0, 'invalid_method') unless $VALID_HTTP_METHODS{$method};

    # 1. Genuine LogWatcher proof (required for per-install tgs_... tokens when require_log_proof is on)
    my $parsed_target = '';
    my $require_lp = TrapGuard::Config::to_bool($settings->{require_log_proof});
    if ($require_lp && !$auth->{is_legacy_key}) {
        my $src  = lc($ev->{source} // '');
        my $lh   = $ev->{log_source_hash} // '';
        my $ex   = $ev->{log_excerpt}     // '';

        return (0, 'missing_log_proof') unless ($src eq 'logwatcher' || $src eq 'daemon');
        return (0, 'missing_log_proof') unless $lh =~ /\A[0-9a-fA-F]{64}\z/;
        return (0, 'missing_log_proof') unless length($ex) >= 20;

        my $parsed = TrapGuard::LogParser::parse_line($ex);
        return (0, 'forged_log_excerpt') unless ref($parsed) eq 'HASH';

        my $log_ip = TrapGuard::IP::normalize_ip($parsed->{ip});
        return (0, 'log_ip_mismatch') unless defined $log_ip && $log_ip eq $ip;
        return (0, 'log_method_mismatch') unless uc($parsed->{method} // '') eq $method;

        # Normalize BOTH the raw log_excerpt target and the submitted path with the exact
        # same URL normalizer so double-encoded / Tomcat ;param / absolute-URI attacks
        # NEVER falsely fail as log_path_mismatch!
        $parsed_target = $parsed->{target} // $parsed->{path} // '';
        my ($lp_norm) = TrapGuard::RuleEngine::normalize_url_path(_redact_decoy_marker($parsed_target));
        my ($sp_norm) = TrapGuard::RuleEngine::normalize_url_path(_redact_decoy_marker($path));
        return (0, 'log_path_mismatch') unless lc($lp_norm) eq lc($sp_norm);
    }

    # 2. Attack Rule Evidence Cross-Check
    # Case A: Decoy login honeypot (supports /login.php, secret marker, and legacy /admin)
    if ($rule =~ /honeypot/i) {
        return (1, '') if $path =~ /(?:tgdecoy|decoy-login-trap|login\.php|\/admin\b|\/wp-admin\b)/i
                       || $parsed_target =~ /(?:tgdecoy|decoy-login-trap|login\.php)/i;
        return (0, 'invalid_honeypot_evidence');
    }

    # Case B: Burst scan (per-IP >= 15 errors OR distributed /24 subnet >= 4 distinct IPs)
    if ($rule =~ /\Aburst-scan:(\d+)-errors\/(\d+)s\z/i) {
        my ($cnt, $win) = (int($1), int($2));
        return (0, 'invalid_burst_evidence') if $cnt < 15 || $win < 5 || $win > 600;
        if ($status > 0 && $status !~ /\A(?:400|401|403|404|405|429)\z/) {
            return (0, 'invalid_burst_status');
        }
        return (1, '');
    }
    if ($rule =~ /\Aburst-scan:subnet-(\d+)-ips\/(\d+)s\z/i) {
        my ($cnt, $win) = (int($1), int($2));
        return (0, 'invalid_burst_evidence') if $cnt < 4 || $win < 10 || $win > 600;
        if ($status > 0 && $status !~ /\A(?:400|401|403|404|405|429)\z/) {
            return (0, 'invalid_burst_status');
        }
        return (1, '');
    }
    # Case B2: HTTP Method Anomaly (method in verified log_excerpt MUST match TRACE/TRACK/CONNECT)
    if ($rule =~ /\Amethod-anomaly:(TRACE|TRACK|CONNECT)\z/i) {
        return (1, '') if uc($method) eq uc($1);
        return (0, 'invalid_method_anomaly_evidence');
    }
    # Case B3: Fake Search Crawler Spoofing (UA claims Googlebot/Bingbot/YandexBot from non-official IP)
    if ($rule =~ /\Afake-crawler-spoof:(Googlebot|Bingbot|YandexBot)\z/i) {
        my $want = $1;
        if ($ua =~ /\b\Q$want\E\b/i && !TrapGuard::IP::is_search_crawler_ip($ip)) {
            return (1, '');
        }
        return (0, 'invalid_fake_crawler_evidence');
    }
    # Case B4: Login / XML-RPC POST Credential Brute-Force
    if ($rule =~ /\A(?:login|xmlrpc)-brute:(\d+)-posts\/(\d+)s\z/i) {
        my ($cnt, $win) = (int($1), int($2));
        return (0, 'invalid_brute_evidence') if $cnt < 6 || $win < 10 || $win > 600;
        return (1, '') if uc($method) eq 'POST';
        return (0, 'invalid_brute_method');
    }
    # Case B5: HTTP 401 Auth-Spray
    if ($rule =~ /\Aauth-spray:(\d+)-401s\/(\d+)s\z/i) {
        my ($cnt, $win) = (int($1), int($2));
        return (0, 'invalid_auth_spray_evidence') if $cnt < 10 || $win < 10 || $win > 600;
        return (1, '') if $status == 0 || $status == 401;
        return (0, 'invalid_auth_spray_status');
    }
    # Case B6: Shared-Hosting Cross-Domain Mass Scanner
    if ($rule =~ /\Across-domain-scan:(\d+)-domains\/(\d+)s\z/i) {
        my ($cnt, $win) = (int($1), int($2));
        return (0, 'invalid_cross_domain_evidence') if $cnt < 3 || $win < 10 || $win > 600;
        if ($status > 0 && $status !~ /\A(?:400|401|403|404|405|429)\z/) {
            return (0, 'invalid_cross_domain_status');
        }
        return (1, '');
    }

    # Case C: Path / Query / User-Agent rule verification
    # Evaluate against BOTH submitted path AND raw parsed_target from log_excerpt
    # (so query-string SQLi/JNDI/SSRF attacks always verify even if path omitted query!)
    my @targets = ($path);
    push @targets, $parsed_target if $parsed_target ne '' && $parsed_target ne $path;

    my ($path_no_q) = TrapGuard::RuleEngine::normalize_url_path($path);
    $path_no_q = lc($path_no_q // '/');

    my $eng = $self->_master_rule_engine();
    for my $t (@targets) {
        my $m = $eng->match($t, $ev->{domain} // '', $ua);
        return (1, '') if defined $m;
    }

    if ($rule ne '' && $rule ne 'unknown') {
        my ($valid) = TrapGuard::RuleEngine::validate_rules_text("$rule\n", 1);
        if ($valid) {
            my $tmp = TrapGuard::RuleEngine->new(case_insensitive => 1, rules_text => "$rule\n");
            for my $t (@targets) {
                my $cm = $tmp->match($t, $ev->{domain} // '', $ua);
                if (defined $cm) {
                    if ($BENIGN_PATHS{$path_no_q} && $rule !~ /\A(?:ua:|query:)/i) {
                        return (0, 'benign_path_rejected');
                    }
                    return (1, '');
                }
            }
        }
    }

    return (0, 'evidence_mismatch');
}

# Detect synthetic sequential IP flooding in a single batch (e.g., 5+ consecutive IPs in same /24)
sub _is_synthetic_ip_flood {
    my ($events) = @_;
    return 0 unless ref($events) eq 'ARRAY' && @{$events} >= 5;
    my %by_24;
    for my $ev (@{$events}) {
        next unless ref($ev) eq 'HASH' && defined $ev->{ip};
        my $ip = TrapGuard::IP::normalize_ip($ev->{ip});
        next unless defined $ip && $ip =~ /\A(\d+\.\d+\.\d+)\.(\d+)\z/;
        $by_24{$1}{int($2)} = 1;
    }
    for my $prefix (keys %by_24) {
        my @last = sort { $a <=> $b } keys %{$by_24{$prefix}};
        next if @last < 5;
        my $run = 1;
        for my $i (1 .. $#last) {
            if ($last[$i] == $last[$i - 1] + 1) {
                $run++;
                return 1 if $run >= 5;
            }
            else {
                $run = 1;
            }
        }
    }
    return 0;
}

sub record_checkin {
    my ($self, $payload, $remote_addr, %opts) = @_;
    return (0, 'Invalid payload') unless ref($payload) eq 'HASH';
    my $auth = $opts{auth};
    my $node = ($auth && !$auth->{is_legacy_key} && ($auth->{node} // '') ne '')
        ? $auth->{node}
        : _clean_node($payload->{node} // $payload->{hostname} // 'unknown-node');
    my $now  = time();
    my $iso  = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now));

    return $self->_with_lock(sub {
        my $nodes = _read_json_hash($self->{nodes_file});
        my $nd = $nodes->{$node} ||= {
            node         => $node,
            first_seen   => $iso,
            total_events => 0,
        };
        $nd->{hostname}        = _clean_str($payload->{hostname} // $node, 120);
        $nd->{platform}        = _clean_str($payload->{platform} // $nd->{platform} // 'Linux', 100);
        $nd->{panel}           = _clean_str($payload->{panel}    // $nd->{panel}    // 'Standalone Linux', 64);
        $nd->{last_driver}     = lc(_clean_str($payload->{driver} // $nd->{last_driver} // 'auto', 24));
        $nd->{version}         = _clean_str($payload->{version}  // '1.0.0', 24);
        $nd->{rules_count}     = int($payload->{rules_count}    || 0);
        $nd->{watched_logs}    = int($payload->{watched_logs}   || 0);
        $nd->{blocked_24h}     = int($payload->{blocked_24h}    || 0);
        $nd->{total_blocked}   = int($payload->{total_blocked}  || 0);
        $nd->{honeypot_sites}  = int($payload->{honeypot_sites} || 0);
        $nd->{dry_run}         = $payload->{dry_run} ? JSON::PP::true : JSON::PP::false;
        $nd->{enabled}         = (defined $payload->{enabled} ? $payload->{enabled} : 1) ? JSON::PP::true : JSON::PP::false;
        $nd->{last_checkin}    = $iso;
        $nd->{last_checkin_ts} = $now;
        $nd->{last_seen}       = $iso;
        $nd->{last_ts}         = $now;
        $nd->{remote_addr}     = _clean_str($remote_addr // '', 64) if defined $remote_addr && $remote_addr ne '';
        if ($auth && $auth->{token_id}) {
            $nd->{token_id}     = $auth->{token_id};
            $nd->{trust_tier}   = $auth->{trust_tier} // 'trusted';
            $nd->{token_status} = 'active';
        }

        _write_json_hash($self->{nodes_file}, $nodes);
        my (undef, $rmeta) = $self->get_master_rules();
        return (1, $node, $rmeta);
    });
}

sub _with_lock {
    my ($self, $cb) = @_;
    open my $lfh, '+>>', $self->{lock_file} or die "Cannot open master lock: $!\n";
    flock($lfh, LOCK_EX) or die "Cannot lock master store: $!\n";
    my @res = eval { $cb->() };
    my $err = $@;
    flock($lfh, LOCK_UN);
    close $lfh;
    die $err if $err;
    return wantarray ? @res : $res[0];
}

sub _read_json_hash {
    my ($file) = @_;
    return {} unless defined $file && -f $file;
    my $raw = TrapGuard::Config::read_text_file($file);
    return {} if $raw eq '';
    my $obj = eval { JSON::PP->new->utf8->decode($raw) };
    return ref($obj) eq 'HASH' ? $obj : {};
}

sub _write_json_hash {
    my ($file, $hash, $mode) = @_;
    my $txt = JSON::PP->new->utf8->canonical->pretty->encode($hash);
    TrapGuard::Config::write_file_atomic($file, $txt, defined $mode ? $mode : 0640);
}

sub _ip_history_path {
    my ($self, $canonical_ip) = @_;
    my $safe = $canonical_ip;
    $safe =~ s/[^0-9a-fA-F.]/_/g;
    my $prefix = substr($safe, 0, 2);
    $prefix = '00' if length($prefix) < 2;
    my $dir = File::Spec->catdir($self->{ip_dir}, $prefix);
    make_path($dir, { mode => 0750 }) unless -d $dir;
    return File::Spec->catfile($dir, "$safe.jsonl");
}

sub _clean_str {
    my ($s, $max) = @_;
    return '' unless defined $s;
    $s =~ tr/\r\n\t/   /;
    $s =~ s/\A\s+|\s+\z//g;
    $s = substr($s, 0, $max) if defined $max && length($s) > $max;
    return $s;
}

sub _clean_node {
    my ($s) = @_;
    $s = _clean_str($s, 64);
    $s =~ s/[^A-Za-z0-9._\-]/_/g;
    return $s ne '' ? $s : 'unknown-node';
}

my $_UNAMBIGUOUS_TLDS =
    'co\.uk|org\.uk|ac\.uk|gov\.uk|com\.au|net\.au|org\.au|co\.nz|co\.za|co\.in|co\.jp|co\.kr|co\.il|co\.id|'
  . 'com\.br|com\.mx|com\.ar|com\.tr|com\.sg|com\.hk|com\.tw|com\.my|com\.ph|com\.vn|com\.ua|com\.pl|com\.sa|'
  . 'com\.eg|com\.pk|com\.ng|com\.co|com\.pe|com\.cl|com\.cn|net\.cn|org\.cn|com\.ae|'
  . 'com|net|org|edu|gov|mil|int|biz|info|name|pro|mobi|tel|jobs|travel|aero|coop|museum|asia|cat|xxx|'
  . 'xyz|site|online|store|shop|tech|cloud|digital|agency|studio|media|news|blog|wiki|world|global|network|'
  . 'systems|solutions|services|consulting|ventures|capital|finance|group|company|center|club|space|live|life|'
  . 'today|zone|design|works|tools|host|hosting|domains|website|email|press|reviews|guide|academy|institute|'
  . 'foundation|charity|church|community|social|team|care|health|clinic|dental|law|legal|realty|estate|homes|'
  . 'house|property|rentals|villas|luxury|hotels|tours|events|market|deals|exchange|trade|trading|'
  . 'fund|holdings|partners|associates|management|international|industries|enterprises|engineering|construction|'
  . 'maintenance|security|software|codes|plus|vip|top|icu|fun|win|bid|click|link|lol|wtf|art|nyc|london|dubai|'
  . 'berlin|paris|tokyo|miami|vegas|melbourne|sydney|africa|lat|kiwi|one|ooo|run|fyi|bio|eco|green|blue|red|'
  . 'black|gold|silver|cash|money|bank|pay|loan|loans|credit|insure|tax|accounting|marketing|productions|'
  . 'graphics|photos|photography|gallery|video|film|music|audio|games|gaming|casino|bet|poker|sport|sports|'
  . 'fitness|yoga|coffee|cafe|bar|pizza|restaurant|kitchen|recipes|food|wine|beer|fashion|style|beauty|'
  . 'boutique|shoes|watch|jewelry|gifts|flowers|garden|farm|pet|dog|auto|car|cars|bike|boats|flights|cruises|'
  . 'vacations|holiday|camp|golf|ski|surf|racing|dating|singles|wedding|family|kids|college|university|courses|'
  . 'study|training|coach|expert|guru|ninja|rocks|cool|best|free|monster|quest|bond|cfd|sbs|cyou|buzz|rest|'
  . 'cam|casa|ink|kim|uno|wang|xin|ren|dpdns\.org|duckdns\.org|eu\.org|'
  . 'ae|uk|de|fr|nl|be|ch|au|nz|ca|us|eu|ro|ru|ua|cz|sk|hu|bg|hr|gr|se|no|dk|fi|ie|jp|kr|sg|hk|tw|vn|th|ph|'
  . 'sa|qa|kw|bh|om|jo|lb|eg|za|ng|ke|br|ar|cl|mx|uy|ec|pk|bd|lk|kz|uz|az|ee|lv|lt|lu|mt|cy';

my $_AMBIGUOUS_TLDS =
    'io|ai|co|app|dev|me|tv|cc|gg|ly|to|it|es|pt|in|id|my|vc|im|fm|st|ws|nu|su|tk|cn|pl|ma|ge|is|properties|pub';

my %_GENERIC_SYS_USERS = map { $_ => 1 } qw(
    * root admin administrator ubuntu ec2-user centos debian alpine fedora rocky alma rhel suse arch
    user users guest test demo www-data nginx apache httpd nobody node app deploy vagrant bitnami forge
    docker runner jenkins gitlab-runner postgres postgresql mysql mariadb redis mongo mongodb ftp anonymous
    public default git www web site service system
);

my %_GENERIC_VHOST_DIRS = map { $_ => 1 } qw(
    * html public public_html htdocs httpdocs default localhost www site sites web app apps wordpress wp
    vhosts cgi-bin all available enabled api static assets media uploads files shared current releases
    staging dev test prod production backup backups tmp temp
);

my %_GENERIC_ROUTE_SEGS = map { $_ => 1 } qw(
    login logout signin sign_in sign-in signup sign_up sign-up register password passwords reset forgot
    recover recovery verify confirm activate profile profiles settings edit update delete remove create new
    add list all search find me self current index home dashboard billing orders payments invoices api auth
    oauth sso token tokens session sessions avatar photo image images export import feed rss xml json admin
    administrator root guest test demo anonymous system support staff moderator editor info status health
    help docs check validate callback webhook webhooks notify subscribe unsubscribe preferences security
    privacy terms contact about invite join welcome setup portal panel console manage management overview
    summary activity history notifications messages inbox chat groups teams roles permissions keys mfa 2fa
    devices apps logs audit usage plan plans subscription subscriptions checkout cart downloads uploads
    files media posts comments reviews reports analytics metrics stats themes plugins modules templates
    pages forms tags categories items products services events tickets tasks projects clients customers
    contacts backup backups restore sync ping version config env debug graphql rest v1 v2 v3 internal
    public private static assets cache tmp temp error errors
);

my %_GENERIC_ARCHIVE_WORDS = map { $_ => 1 } qw(
    db database databases dump dumps mysqldump pgdump backup backups bak bkp fullbackup sitebackup
    webbackup dbbackup mysql mariadb postgres postgresql pgsql pg mongo mongodb redis sqlite sqlite3 sql
    data datafile schema structure seed init install installer setup test testing tests dev devel
    development stage staging uat qa prod production live local localhost old new temp tmp copy orig
    original archive archives export exports import imports full complete all master main default sample
    demo example site sites website websites web www app apps api admin cms blog shop store forum portal
    panel wordpress wp joomla drupal magento laravel symfony opencart prestashop woocommerce moodle phpbb
    vbulletin xenforo ghost typo3 users user orders members clients customers invoices products posts pages
    tables logs log today latest current final public html htdocs httpdocs home root webroot wwwroot files
    file assets uploads media images img src source code repo git dist build release releases cpanel plesk
    directadmin vhosts var etc opt srv config conf configs settings secret secrets credentials creds
    password passwords passwd rockyou wordlist wordlists txt csv json xml php env tar gz bz2 zip migration
    migrations migrate snapshot snapshots restore recovery deploy deployment package bundle theme themes
    plugin plugins module modules vendor storage cache session sessions mail email emails contact contacts
    leads crm erp billing payment payments account accounts auth login register profile profiles dashboard
    backend frontend server client mobile android ios desktop docs documentation help support ticket
    tickets chat wiki news press video audio music photo photos gallery calendar events booking bookings
    catalog inventory shipping checkout cart review reviews analytics metrics stats report reports audit
    security firewall proxy vpn dns ssl tls cert certs key keys token tokens index about info search query
    feed rss sitemap robots favicon manifest worker cron job jobs queue task tasks script scripts tool
    tools util utils lib libs bin sbin usr core base common shared global system ftp sftp ssh http https
    net network internal external my our the project service services node cluster replica primary
    secondary mirror sync clean fresh empty blank lite pro plus enterprise business personal free trial
    beta alpha rc nightly daily weekly monthly yearly hourly auto manual duplicator updraft akeeba
    jetbackup softaculous installatron phpmyadmin adminer bigdump a b c x y z
);

my %_GENERIC_DOMAIN_LABELS = map { $_ => 1 } qw(
    www mail webmail smtp imap pop ftp cpanel whm webdisk autoconfig autodiscover admin panel portal blog
    shop store forum wiki docs help support status api app apps dev test stage staging beta alpha demo
    sandbox prod production live site sites web static assets cdn media img images files download downloads
    login auth sso account accounts secure my home server host node cloud ns1 ns2 dns vpn proxy access
    default unknown master wordpress drupal joomla magento laravel backup backups database mysql public
    private internal client clients customer customers service services security probes network hosting
    domain website content include includes plugin plugins theme themes upload uploads image photo video
    music world global digital smart super quick first index about asset style brand apple google script
    cache debug error check member system config secret secrets local localhost
);

sub _redact_decoy_marker {
    my ($path) = @_;
    return '/' unless defined $path && $path ne '';
    my $p = $path;
    $p =~ s/\btgdecoy[a-z0-9_]+\b/[decoy-login-trap]/ig;
    return $p;
}

sub _is_generic_name {
    my ($name, $allow) = @_;
    my $low = lc($name // '');
    $low =~ s/\A\s+|\s+\z//g;
    return 1 if $low eq '' || $low =~ /\A\[(?:redacted|decoy)-/;
    return $allow->{$low} ? 1 : 0;
}

sub _redact_domains_and_paths {
    my ($text) = @_;

    # 1. Scheme URLs with optional userinfo
    $text =~ s{\b(https?|ftp|sftp|ssh)://(?:([^/\@\s]+)\@)?([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+)(:\d{1,5})?}{
        my ($scheme, $user, $host, $port) = ($1, $2 // '', $3, $4 // '');
        my $uout = $user ne '' ? '[redacted-user]@' : '';
        (defined TrapGuard::IP::normalize_ip($host) || lc($host) eq 'localhost')
            ? "$scheme://$uout$host$port"
            : "$scheme://$uout\[redacted-site]$port";
    }ige;

    # 2. Email addresses
    $text =~ s/\b[a-z0-9._%+\-]{1,64}\@[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+\b/[redacted-email]/ig;

    # 3. Explicit FQDNs with unambiguous TLDs
    $text =~ s{(?<![a-z0-9.\[])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:$_UNAMBIGUOUS_TLDS)(?=\z|/|\?|#|:\d{1,5}\b|[_-]|\.(?:sql|zip|tar|gz|tgz|bz2|tbz2|xz|zst|7z|rar|bak|old|dump|dmp|sqlite3?|rdb|log|txt|conf|cfg|ini|json|xml|ya?ml|csv|db)\b)}{
        my $m = $&;
        defined TrapGuard::IP::normalize_ip($m) ? $m : '[redacted-site]';
    }ige;

    # 4. Ambiguous TLDs in unambiguous domain context
    $text =~ s{(?<![a-z0-9.\[])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:$_AMBIGUOUS_TLDS)(?=:\d{1,5}\b|\.(?:sql|zip|tar|gz|tgz|bz2|tbz2|xz|zst|7z|rar|dump|dmp|sqlite3?|rdb)\b)}{[redacted-site]}ig;
    $text =~ s{(?<![a-z0-9.\[])www\.(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:$_AMBIGUOUS_TLDS)(?=\z|/|\?|#|:\d{1,5}\b|[_-])}{[redacted-site]}ig;

    # 5. Hosting vhost / site directories
    $text =~ s{((?:\A|/)(?:var/www/vhosts|var/www|srv/www|vhosts|domains|sites)/)([^/?#]+)}{
        my ($pre, $seg) = ($1, $2);
        (_is_generic_name($seg, \%_GENERIC_VHOST_DIRS) || $seg =~ /\A\./ || $seg =~ /\.(?:php|html?|js|css|json|xml|txt|png|jpe?g|gif|svg|ico|webp)\z/i)
            ? "$pre$seg"
            : "$pre\[redacted-site]";
    }ige;

    # 6. Apache/cPanel mod_userdir tilde usernames (preserves literal /~/.aws/credentials)
    $text =~ s{(/~)([a-z0-9][a-z0-9._\-]{1,47})(?=/|\z)}{
        my ($pre, $u) = ($1, $2);
        (lc($u) eq 'root' || lc($u) =~ /\A\[redacted-/) ? "$pre$u" : "$pre\[redacted-user]";
    }ige;

    # 7. Home directory usernames
    $text =~ s{((?:\A|/)home\d*/)([^/?#]+)(?=/|\z)}{
        my ($pre, $u) = ($1, $2);
        (_is_generic_name($u, \%_GENERIC_SYS_USERS) || $u =~ /\A\./) ? "$pre$u" : "$pre\[redacted-user]";
    }ige;
    $text =~ s{((?:\A|/|C:/)Users/)([^/?#]+)(?=/|\z)}{
        my ($pre, $u) = ($1, $2);
        (_is_generic_name($u, \%_GENERIC_SYS_USERS) || _is_generic_name($u, \%_GENERIC_ROUTE_SEGS) || $u =~ /\A\./)
            ? "$pre$u" : "$pre\[redacted-user]";
    }ge;

    # 8. Web / CMS user/author/profile/cpanel path segments
    $text =~ s{((?:\A|/)(?:author|user|users|u|profile|profiles|member|members|account|accounts|cpanel)/)([^/?#]+)(?=/|\z)}{
        my ($pre, $u) = ($1, $2);
        ($u =~ /\A\d+\z/ || $u =~ /\A\./ || _is_generic_name($u, \%_GENERIC_ROUTE_SEGS)
         || $u =~ /\.(?:php|html?|js|css|json|xml|txt|png|jpe?g|gif|svg|ico|webp|asp|aspx|jsp|cfm|cgi|pl|py|rb|sh|do|action|axd)\z/i)
            ? "$pre$u" : "$pre\[redacted-user]";
    }ige;

    # 9. Hosting backup filename patterns with usernames
    my $arc_ext = '(?:\.sql(?:\.(?:gz|bz2|xz|zst|zip|tar\.gz|tgz))?|\.sqlite3?|\.rdb|\.dump|\.dmp|\.tar\.(?:gz|bz2|xz|zst)|\.tgz|\.tbz2|\.tar|\.zip|\.7z|\.rar)';
    $text =~ s{((?:\A|/)cpmove-)([a-z0-9][a-z0-9._\-]{1,47})($arc_ext)\z}{$1\[redacted-user]$3}i;
    $text =~ s{((?:\A|/)backup-\d{1,2}\.\d{1,2}\.\d{4}_\d{2}-\d{2}-\d{2}_)([a-z0-9][a-z0-9._\-]{1,47})($arc_ext)\z}{$1\[redacted-user]$3}i;
    $text =~ s{((?:\A|/)(?:cpanel|plesk|directadmin|whm)[-_])([a-z0-9][a-z0-9._\-]{1,47})($arc_ext)\z}{
        my ($pre, $u, $ext) = ($1, $2, $3);
        _is_generic_name($u, \%_GENERIC_ARCHIVE_WORDS) ? "$pre$u$ext" : "$pre\[redacted-user]$ext";
    }ie;

    # 10. Non-TLD site/username database dumps & archives
    $text =~ s{(\A|/)([^/?#]+)($arc_ext)\z}{
        my ($pre, $stem, $ext) = ($1, $2, $3);
        if ($stem =~ /\[(?:redacted|decoy)-/
            || $stem =~ /\.(?:php|json|ya?ml|xml|txt|csv|ini|conf|cfg|env|js|css|html?|htaccess|htpasswd|key|pem|crt|log|md|sh|py|pl|rb|asp|aspx|jsp|inc)\z/i)
        {
            "$pre$stem$ext";
        } else {
            my $custom = 0;
            for my $tok (split /[-_.]+/, lc($stem)) {
                next if $tok eq '';
                next if $tok =~ /\A(?:\d+|v\d+|(?:db|site|web|www|backup|dump|test|old|new|copy|dev|prod|stage|bak|app|archive)\d+)\z/;
                if (!$_GENERIC_ARCHIVE_WORDS{$tok}) { $custom = 1; last; }
            }
            $custom ? "$pre\[redacted-site]$ext" : "$pre$stem$ext";
        }
    }ie;

    return $text;
}

sub _redact_context_domain {
    my ($text, $context_domain) = @_;
    return $text unless defined $context_domain && $context_domain ne '';
    my $dom = lc($context_domain);
    $dom =~ s/\A\s+|\s+\z//g;
    $dom =~ s/:\d+\z//;
    $dom =~ s/\Awww\.//;
    return $text if $dom eq '' || defined TrapGuard::IP::normalize_ip($dom) || index($dom, '.') < 0;
    return $text if $dom =~ /\A(?:unknown|master|server-default|default|localhost|security-probes)\z/;

    my $qdom = quotemeta($dom);
    $text =~ s/(?<![a-z0-9])$qdom(?![a-z0-9])/[redacted-site]/ig;

    my @parts = split /\./, $dom;
    if (@parts >= 2) {
        pop @parts;
        pop @parts if @parts >= 2 && $parts[-1] =~ /\A(?:co|com|net|org|gov|ac|edu)\z/;
    }

    my (@cands, @primary, %seen);
    for my $lbl (@parts) {
        next if length($lbl) < 4 || $_GENERIC_DOMAIN_LABELS{$lbl};
        push @cands,   $lbl unless $seen{$lbl}++;
        push @primary, $lbl;
        (my $col = $lbl) =~ s/-//g;
        if ($col ne $lbl && length($col) >= 4 && !$_GENERIC_DOMAIN_LABELS{$col}) {
            push @cands, $col unless $seen{$col}++;
        }
    }
    for my $lbl (@cands) {
        my $ql = quotemeta($lbl);
        $text =~ s/(?<![a-z0-9])$ql(?![a-z0-9])/[redacted-site]/ig;
    }
    if (@primary) {
        $text =~ s{(\A|/)([^/?#]+)\z}{
            my ($pre, $base) = ($1, $2);
            $base =~ s{(?<![a-z0-9\[])([a-z][a-z0-9]{4,31})(?=[-_](?:logo|brand|icon|banner|header|footer|favicon|backup|dump|db|sql|site|web|archive|export|staging|prod|dev|old|new|\d{4})\b)}{
                my $tok = lc($1);
                my $hit = 0;
                if (!$_GENERIC_DOMAIN_LABELS{$tok} && !$_GENERIC_ARCHIVE_WORDS{$tok}) {
                    for my $pl (@primary) {
                        if (index($pl, $tok) == 0) { $hit = 1; last; }
                    }
                }
                $hit ? '[redacted-site]' : $1;
            }ige;
            "$pre$base";
        }e;
    }
    return $text;
}

sub sanitize_public_path {
    my ($path, $context_domain) = @_;
    return '/' unless defined $path && $path ne '';
    my $p = _redact_decoy_marker($path);

    my $qpos = index($p, '?');
    my $path_part  = $qpos < 0 ? $p : substr($p, 0, $qpos);
    my $query_part = $qpos < 0 ? undef : substr($p, $qpos + 1);

    $path_part = _redact_context_domain(_redact_domains_and_paths($path_part), $context_domain);

    if (defined $query_part) {
        my %user_keys = map { $_ => 1 } qw(user username user_name uname login log author author_name email mail e-mail account acct cpanel_user owner member);
        my %site_keys = map { $_ => 1 } qw(domain host hostname site sitename site_name vhost tenant org organization company client customer);
        my %gen_vals  = map { $_ => 1 } qw(admin administrator root test demo guest user users true false null none localhost default example);

        my @pairs = split /&/, $query_part, -1;
        for my $pair (@pairs) {
            my $eq = index($pair, '=');
            if ($eq < 0) {
                $pair = _redact_context_domain(_redact_domains_and_paths($pair), $context_domain);
                next;
            }
            my $k = substr($pair, 0, $eq);
            my $v = substr($pair, $eq + 1);
            (my $klow = lc($k)) =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
            (my $vdec = $v)     =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
            my $is_atk = ($vdec =~ /['"<>()\\]|(?:\.\.\/|\$\{|union\s+select|select\s+|invokefunction)/i) ? 1 : 0;

            if ($site_keys{$klow} && $vdec ne '' && !$is_atk && $vdec !~ /\A\d+\z/ && !$gen_vals{lc($vdec)}) {
                $pair = "$k=[redacted-site]";
            } elsif ($user_keys{$klow} && $vdec ne '' && !$is_atk && $vdec !~ /\A\d+\z/ && !$gen_vals{lc($vdec)}) {
                $pair = "$k=" . (index($vdec, '@') >= 0 ? '[redacted-email]' : '[redacted-user]');
            } else {
                my $vc = _redact_context_domain(_redact_domains_and_paths($v), $context_domain);
                $pair = "$k=$vc";
            }
        }
        $query_part = join('&', @pairs);
    }

    my $out = defined $query_part ? "$path_part?$query_part" : $path_part;
    $out =~ s/\[redacted-site\](?:\.\[redacted-site\])+/[redacted-site]/g;
    return $out;
}

sub sanitize_public_paths {
    my ($paths, $context_domain) = @_;
    my (@out, %seen);
    for my $p (@{$paths || []}) {
        my $sp = sanitize_public_path($p, $context_domain);
        push @out, $sp unless $seen{$sp}++;
    }
    return \@out;
}

sub classify_attack {
    my ($rule, $path, $ua) = @_;
    $rule = defined $rule ? $rule : '';
    $path = defined $path ? $path : '';
    $ua   = defined $ua   ? $ua   : '';

    if ($rule =~ /master-api-fake-ip-flood/i) {
        return { category => 'API Abuse / Fake IP Flooder', slug => 'api_abuse', severity => 'critical', desc => 'Attempted to flood or poison the TrapGuard Master API with fake IP submissions' };
    }
    if ($rule =~ /honeypot/i || $path =~ /tgdecoy|decoy-login-trap/i) {
        return { category => 'Decoy Admin Login Trap',     slug => 'honeypot',    severity => 'critical', desc => 'Submitted credentials to a hidden fictional admin login page' };
    }
    if ($rule =~ /\Amethod-anomaly:/i) {
        return { category => 'HTTP Method / Proxy Abuse',   slug => 'method_abuse', severity => 'high',     desc => 'Sent unsolicited TRACE, TRACK, or CONNECT proxy/method abuse requests' };
    }
    if ($rule =~ /\Afake-crawler-spoof:/i) {
        return { category => 'Fake Search-Bot Spoofing',    slug => 'fake_crawler', severity => 'high',     desc => 'Impersonated Googlebot or Bingbot User-Agent from an unauthorized non-search IP' };
    }
    if ($rule =~ /\A(?:login|xmlrpc)-brute:/i) {
        return { category => 'Credential / Login Brute-Force', slug => 'login_brute', severity => 'high', desc => 'Flooded login or XML-RPC endpoints with automated POST credential stuffing' };
    }
    if ($rule =~ /\Aauth-spray:/i) {
        return { category => 'HTTP 401 Auth Spray',           slug => 'auth_spray',  severity => 'high', desc => 'Sprayed unauthorized Basic/Bearer credentials triggering rapid HTTP 401 errors' };
    }
    if ($rule =~ /\Across-domain-scan:/i) {
        return { category => 'Cross-Domain Mass Scanner',     slug => 'cross_domain', severity => 'high', desc => 'Swept 404/403 exploit probes across multiple unrelated hosted domains simultaneously' };
    }
    if ($rule =~ /\Aburst-scan:/i) {
        return { category => 'Directory Burst Fuzzing',    slug => 'burst',       severity => 'high',     desc => 'Automated high-speed directory & file enumeration storm' };
    }
    if ($rule =~ /\Aua:/i) {
        return { category => 'AI / Exploit Scanner Agent', slug => 'scanner_ua',  severity => 'high',     desc => 'Identified offensive security scanner or agentic attack tool (e.g. ARTEX, Nuclei, ffuf)' };
    }
    if ($rule =~ /\Aquery:/i || $path =~ /union\s+select|\.\.\/|\/etc\/passwd|information_schema/i) {
        return { category => 'SQLi / Path Traversal',      slug => 'injection',   severity => 'critical', desc => 'Attempted SQL injection, local file inclusion, or directory traversal' };
    }
    if ($rule =~ /(?:\.env|secrets|credentials|appsettings|web\.config|\.aws|\.azure|\.kube|id_rsa|id_ed25519|id_ecdsa|private\.key|server\.key|\.pgpass|\.my\.cnf|\.netrc|\.npmrc)/i
        || $path =~ /\/\.env|\/\.aws\/|\/\.ssh\/|id_rsa/i)
    {
        return { category => 'Secret & .env Harvesting',   slug => 'secrets',     severity => 'high',     desc => 'Probed for environment secrets, cloud API keys, or private SSH/TLS keys' };
    }
    if ($rule =~ /(?:password|passwd|creds|\.htpasswd)/i || $path =~ /passwords?\.txt/i) {
        return { category => 'Credential File Probing',    slug => 'credentials', severity => 'high',     desc => 'Probed for plaintext password lists or credential dumps' };
    }
    if ($rule =~ /(?:\.sql|backup|dump\.sql|site\.zip|www\.zip|public_html|home\.zip|\.sqlite)/i || $path =~ /backup.*\.(?:zip|tar|gz|sql)/i) {
        return { category => 'Backup & DB Dumping',        slug => 'backups',     severity => 'high',     desc => 'Probed for full-site archive backups or raw SQL database dumps' };
    }
    if ($rule =~ /(?:\.git|\.svn|\.hg|\.DS_Store|\.vscode|\.idea)/i || $path =~ /\/\.git\//i) {
        return { category => 'Source / VCS Exposure',      slug => 'vcs',         severity => 'medium',   desc => 'Attempted to download exposed Git/SVN source repositories or metadata' };
    }
    if ($rule =~ /(?:wp-config|wlwmanifest|phpunit|eval-stdin|kcfinder|filemanager|phpinfo|configuration\.php)/i) {
        return { category => 'CMS & RCE Exploit Probing',  slug => 'cms_exploit', severity => 'critical', desc => 'Targeted known CMS config leaks, PHPUnit RCE, or file-upload exploits' };
    }
    if ($ua =~ /\b(?:artex|norma\/|nuclei|ffuf|gobuster|feroxbuster|sqlmap|nikto|wpscan)\b/i) {
        return { category => 'AI / Exploit Scanner Agent', slug => 'scanner_ua',  severity => 'high',     desc => 'Identified offensive security scanner or agentic attack tool (e.g. ARTEX, Nuclei, ffuf)' };
    }
    return { category => 'Web Exploit Probing', slug => 'probe', severity => 'medium', desc => 'Probed restricted or sensitive web paths' };
}

sub compute_risk_score {
    my ($rec) = @_;
    return 0 unless ref($rec) eq 'HASH';
    return 15 if ($rec->{status} // '') eq 'unbanned';
    return 35 if ($rec->{status} // '') eq 'pending';

    my $hits    = int($rec->{hit_count} || 1);
    my $srvs    = scalar(@{$rec->{servers}   || []});
    my $plats   = scalar(@{$rec->{platforms} || []});
    my $reasons = $rec->{reasons} || [];

    my $score = 55;
    $score += ($hits >= 10 ? 20 : $hits * 2);
    $score += ($srvs > 1   ? 12 : 0);
    $score += ($plats > 1  ? 8  : 0);

    for my $r (@{$reasons}) {
        my $cls = classify_attack($r, '', '');
        if ($cls->{severity} eq 'critical') { $score += 15; last; }
    }

    $score = 100 if $score > 100;
    return $score;
}

# Ingest one or more block events with full anti-fraud, log-watcher verification,
# protected-IP veto, per-server multi-window throttling, quorum gating, and
# submitter-IP auto-blocking.
sub ingest_events {
    my ($self, $events, %meta) = @_;
    return { accepted => 0, rejected => 0, deduped => 0, throttled => 0, http_code => 200 }
        unless ref($events) eq 'ARRAY' && @{$events};

    my $remote_addr  = _clean_str($meta{remote_addr} // '', 64);
    my $default_node = _clean_node($meta{node} // 'unknown-node');
    my $auth         = $meta{auth};    # undef => internal / admin direct call
    my $is_remote    = ref($auth) eq 'HASH' ? 1 : 0;
    my $now          = time();

    return $self->_with_lock(sub {
        my $settings = $self->get_security_settings();
        my $bl       = _read_json_hash($self->{blacklist_file});
        my $nodes    = _read_json_hash($self->{nodes_file});
        my $tokens   = _read_json_hash($self->{tokens_file});
        my $rl       = _read_json_hash($self->{rate_limits_file});
        $rl->{tokens} ||= {};
        $rl->{dedup}  ||= {};

        my $tier   = $is_remote ? ($auth->{trust_tier} || 'probation') : 'trusted';
        my $tid    = $is_remote ? ($auth->{token_id}   || 'legacy_agent_key') : 'internal';
        my $quotas = $self->tier_quotas($tier);
        my $quorum = int($settings->{quorum_required} || 2);
        my $dup_cd = int($settings->{dup_cooldown_sec} // 600);
        my $subnet = $is_remote
            ? ($auth->{registered_subnet} || ip_subnet_key($remote_addr))
            : 'internal';

        # Synthetic sequential IP flood detection on remote API submissions
        if ($is_remote && _is_synthetic_ip_flood($events)) {
            my $blocked_now = 0;
            if ($remote_addr ne '') {
                $blocked_now = $self->_record_submitter_abuse_unlocked($remote_addr, 6, 'synthetic_sequential_ip_flood', $now, $settings);
            }
            if (!$auth->{is_legacy_key} && $tokens->{$auth->{token_hash}}) {
                my $t = $tokens->{$auth->{token_hash}};
                $t->{fraud_strikes}   = int($t->{fraud_strikes}   || 0) + 5;
                $t->{total_rejected}  = int($t->{total_rejected}  || 0) + scalar(@{$events});
                $t->{status}          = 'suspended';
                $t->{suspend_reason}  = 'Auto-suspended: synthetic sequential IP flood detected';
                _write_json_hash($self->{tokens_file}, $tokens, 0600);
            }
            return {
                ok           => 0,
                http_code    => 403,
                error        => $blocked_now ? 'submitter_ip_blocked' : 'synthetic_ip_flood',
                reason       => 'Rejected batch: synthetic sequential IP flood detected',
                accepted     => 0,
                rejected     => scalar(@{$events}),
                deduped      => 0,
                throttled    => 0,
                blocked_ip   => $blocked_now ? 1 : 0,
            };
        }

        # Enforce per-batch limit
        my @work = @{$events};
        my $batch_throttled = 0;
        if ($is_remote && @work > $quotas->{max_batch}) {
            $batch_throttled = scalar(@work) - $quotas->{max_batch};
            @work = @work[0 .. $quotas->{max_batch} - 1];
        }

        # Prune rolling timestamps for this token (24h window) & dedup cache
        my $ts_list = $rl->{tokens}{$tid} || [];
        my @fresh_ts = grep { $_ > $now - 86400 } @{$ts_list};
        if (scalar(keys %{$rl->{dedup}}) > 5000) {
            for my $dk (keys %{$rl->{dedup}}) {
                delete $rl->{dedup}{$dk} if ($rl->{dedup}{$dk} || 0) < $now - $dup_cd;
            }
        }

        my $used_min  = scalar(grep { $_ > $now - 60   } @fresh_ts);
        my $used_hour = scalar(grep { $_ > $now - 3600 } @fresh_ts);
        my $used_day  = scalar(@fresh_ts);

        my $json = JSON::PP->new->utf8->canonical;
        my ($accepted, $pending_cnt, $rejected, $deduped, $throttled) = (0, 0, 0, 0, $batch_throttled);
        my %reject_reasons;
        my $abuse_points_batch = 0;
        my $fraud_strikes_batch = 0;
        my $last_abuse_reason  = '';
        my %daily_buf;
        my %ip_buf;

        for my $ev (@work) {
            if (ref($ev) ne 'HASH') { $rejected++; $reject_reasons{malformed}++; next; }
            my $ip = TrapGuard::IP::normalize_ip($ev->{ip});
            if (!defined $ip) { $rejected++; $reject_reasons{invalid_ip}++; next; }

            my $ts = (defined $ev->{ts} && $ev->{ts} =~ /\A\d+\z/ && $ev->{ts} > 1000000000)
                ? int($ev->{ts})
                : $now;
            if ($is_remote && $ts > $now + 86400) {
                $rejected++; $reject_reasons{future_timestamp}++;
                $abuse_points_batch += 2; $fraud_strikes_batch++;
                $last_abuse_reason = 'future_timestamp';
                next;
            }

            my $node = ($is_remote && !$auth->{is_legacy_key} && ($auth->{node} // '') ne '')
                ? $auth->{node}
                : _clean_node($ev->{node} // $default_node);

            my $action = lc(_clean_str($ev->{action} // 'permanent', 24));
            $action = 'permanent' unless $action =~ /\A(?:permanent|temporary|dry_run|unban|manual|error)\z/;

            # Gate 2: Remote agents cannot submit global unban or manual blocks
            if ($is_remote && ($action eq 'unban' || $action eq 'manual')) {
                $rejected++; $reject_reasons{forbidden_action}++;
                $abuse_points_batch += 2; $fraud_strikes_batch++;
                $last_abuse_reason = 'forbidden_action';
                next;
            }

            # Gate 3: Strict Protected-IP Veto (impossible to blacklist Cloudflare, DNS, private, crawlers, or fleet servers!)
            if ($is_remote) {
                my ($is_prot, $prot_why) = $self->is_protected_ip($ip, remote_addr => $remote_addr, _tokens => $tokens);
                if ($is_prot) {
                    $rejected++; $reject_reasons{protected_ip}++;
                    $abuse_points_batch += 3; $fraud_strikes_batch += 2;
                    $last_abuse_reason = "protected_ip:$prot_why";
                    next;
                }
            }

            my $rule   = _clean_str($ev->{rule}   // $ev->{reason} // 'unknown', 120) || 'unknown';
            my $domain = _clean_str($ev->{domain} // 'unknown', 120) || 'unknown';
            my $path   = _clean_str($ev->{path}   // '/', 300) || '/';
            my $method = uc(_clean_str($ev->{method} // 'GET', 16)) || 'GET';
            my $status = (defined $ev->{status} && $ev->{status} =~ /\A\d{1,3}\z/) ? int($ev->{status}) : 0;
            my $driver = lc(_clean_str($ev->{driver} // 'unknown', 24)) || 'unknown';
            my $ua     = _clean_str($ev->{user_agent} // '', 200);

            # Gate 4: Genuine LogWatcher Proof + Rule Evidence Cross-Check
            if ($is_remote) {
                my ($ev_ok, $ev_err) = $self->verify_event_evidence({
                    %{$ev}, ip => $ip, rule => $rule, path => $path, method => $method,
                    status => $status, user_agent => $ua, domain => $domain,
                }, $auth, $settings);
                if (!$ev_ok) {
                    $rejected++; $reject_reasons{$ev_err}++;
                    my $pts = ($ev_err =~ /log_|forged|missing_log/) ? 3 : 2;
                    $abuse_points_batch += $pts; $fraud_strikes_batch++;
                    $last_abuse_reason = $ev_err;
                    next;
                }
            }

            # Gate 5: Per-server duplicate IP cooldown
            if ($is_remote && $dup_cd > 0) {
                my $dkey = "$tid|$node|$ip";
                if (($rl->{dedup}{$dkey} || 0) > $now - $dup_cd) {
                    $deduped++;
                    next;
                }
            }

            # Gate 6: Multi-window per-server IP submission throttle
            if ($is_remote) {
                if ($used_min >= $quotas->{per_min} || $used_hour >= $quotas->{per_hour} || $used_day >= $quotas->{per_day}) {
                    $throttled++;
                    next;
                }
                push @fresh_ts, $now;
                $used_min++; $used_hour++; $used_day++;
                $rl->{dedup}{"$tid|$node|$ip"} = $now if $dup_cd > 0;
            }

            my $platform = _clean_str($ev->{platform} // '', 80);
            if ($platform eq '') {
                $platform = $driver eq 'csf'        ? 'cPanel/WHM (CSF)'
                          : $driver eq 'imunify360' ? 'Linux (Imunify360)'
                          : $driver eq 'fail2ban'   ? 'Standalone Linux (fail2ban)'
                          : $driver eq 'iptables'   ? 'Standalone Linux (iptables)'
                          : 'Linux';
            }
            my $bmode = lc(_clean_str($ev->{ban_mode} // $action, 24)) || $action;
            my $ttl   = (defined $ev->{ttl} && $ev->{ttl} =~ /\A\d+\z/) ? int($ev->{ttl}) : 0;
            my $msg   = _clean_str($ev->{message} // '', 300);
            my $cls   = classify_attack($rule, $path, $ua);
            my $iso   = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($ts));
            my $day   = strftime('%Y-%m-%d', gmtime($ts));

            my $clean = {
                ts           => $ts,
                iso_time     => $iso,
                day          => $day,
                node         => $node,
                token_id     => $tid,
                trust_tier   => $tier,
                platform     => $platform,
                ip           => $ip,
                action       => $action,
                driver       => $driver,
                ban_mode     => $bmode,
                ttl          => $ttl,
                domain       => $domain,
                path         => $path,
                method       => $method,
                status       => $status,
                rule         => $rule,
                reason       => $rule,
                category     => $cls->{category},
                severity     => $cls->{severity},
                message      => $msg,
                user_agent   => $ua,
                log_verified => ($is_remote && !$auth->{is_legacy_key}) ? JSON::PP::true : JSON::PP::false,
            };

            my $line = $json->encode($clean) . "\n";
            $daily_buf{$day} .= $line;
            $ip_buf{$ip}     .= $line;

            # Gate 7: Quorum / Trust-Tier Publication Gate
            my $rec = $bl->{$ip};
            if (!$rec) {
                $rec = {
                    ip               => $ip,
                    status           => ($action eq 'unban' ? 'unbanned' : ($action eq 'dry_run' ? 'observed' : ($tier eq 'trusted' ? 'blocked' : 'pending'))),
                    first_ts         => $ts,
                    first_seen       => $iso,
                    last_ts          => $ts,
                    last_seen        => $iso,
                    hit_count        => 0,
                    servers          => [],
                    platforms        => [],
                    reasons          => [],
                    categories       => [],
                    paths            => [],
                    reporter_tokens  => [],
                    reporter_subnets => [],
                    trusted_reports  => 0,
                    last_reason      => $rule,
                    last_path        => $path,
                    last_domain      => $domain,
                    last_server      => $node,
                    last_platform    => $platform,
                    last_driver      => $driver,
                    last_action      => $action,
                    last_ua          => $ua,
                };
                $bl->{$ip} = $rec;
            }
            $rec->{platforms}        ||= [];
            $rec->{categories}       ||= [];
            $rec->{paths}            ||= [];
            $rec->{reporter_tokens}  ||= [];
            $rec->{reporter_subnets} ||= [];

            _add_unique_capped($rec->{reporter_tokens},  $tid,    100);
            _add_unique_capped($rec->{reporter_subnets}, $subnet, 100);
            $rec->{trusted_reports} = int($rec->{trusted_reports} || 0) + 1 if $tier eq 'trusted' && $action ne 'unban';

            if ($action eq 'unban') {
                $rec->{status} = 'unbanned';
            }
            elsif ($action eq 'permanent' || $action eq 'temporary' || $action eq 'manual') {
                $rec->{hit_count} = int($rec->{hit_count} || 0) + 1;
                if ($tier eq 'trusted' || !$is_remote) {
                    $rec->{status} = 'blocked';
                }
                else {
                    # Probation server: require quorum of distinct /24 (/48) subnets AND distinct tokens!
                    my $sub_cnt = scalar(@{$rec->{reporter_subnets}});
                    my $tok_cnt = scalar(@{$rec->{reporter_tokens}});
                    if (($rec->{status} // '') eq 'blocked' || ($sub_cnt >= $quorum && $tok_cnt >= $quorum)) {
                        $rec->{status} = 'blocked';
                    }
                    else {
                        $rec->{status} = 'pending';
                        $pending_cnt++;
                    }
                }
            }
            else {
                $rec->{hit_count} = int($rec->{hit_count} || 0) + 1;
            }

            if ($ts >= ($rec->{last_ts} || 0)) {
                $rec->{last_ts}       = $ts;
                $rec->{last_seen}     = $iso;
                $rec->{last_server}   = $node;
                $rec->{last_platform} = $platform;
                $rec->{last_driver}   = $driver;
                $rec->{last_action}   = $action;
                if ($action ne 'unban') {
                    $rec->{last_reason} = $rule;
                    $rec->{last_path}   = $path;
                    $rec->{last_domain} = $domain;
                    $rec->{last_ua}     = $ua if $ua ne '';
                }
            }
            if ($ts < ($rec->{first_ts} || $ts)) {
                $rec->{first_ts}   = $ts;
                $rec->{first_seen} = $iso;
            }

            _add_unique_capped($rec->{servers},   $node,     50);
            _add_unique_capped($rec->{platforms}, $platform, 20);
            if ($action ne 'unban') {
                _add_unique_capped($rec->{reasons},    $rule,                                30);
                _add_unique_capped($rec->{categories}, $cls->{category},                     15);
                _add_unique_capped($rec->{paths},      sanitize_public_path($path, $domain), 12);
            }
            $rec->{risk_score} = compute_risk_score($rec);

            my $nd = $nodes->{$node} ||= {
                node         => $node,
                platform     => $platform,
                first_seen   => $iso,
                last_seen    => $iso,
                last_ts      => $ts,
                total_events => 0,
                last_driver  => $driver,
                remote_addr  => $remote_addr,
            };
            $nd->{total_events}++;
            $nd->{last_seen}   = $iso;
            $nd->{last_ts}     = $ts;
            $nd->{platform}    = $platform if $platform ne '';
            $nd->{last_driver} = $driver   if $driver ne 'unknown';
            $nd->{remote_addr} = $remote_addr if $remote_addr ne '';
            if ($is_remote) {
                $nd->{token_id}   = $tid;
                $nd->{trust_tier} = $tier;
            }

            $accepted++;
        }

        # Persist rate limits & token counters
        if ($is_remote) {
            $rl->{tokens}{$tid} = \@fresh_ts;
            _write_json_hash($self->{rate_limits_file}, $rl, 0600);

            if (!$auth->{is_legacy_key} && $tokens->{$auth->{token_hash}}) {
                my $t = $tokens->{$auth->{token_hash}};
                $t->{total_submitted} = int($t->{total_submitted} || 0) + scalar(@{$events});
                $t->{total_accepted}  = int($t->{total_accepted}  || 0) + $accepted;
                $t->{total_rejected}  = int($t->{total_rejected}  || 0) + $rejected;
                $t->{total_throttled} = int($t->{total_throttled} || 0) + $throttled;
                $t->{fraud_strikes}   = int($t->{fraud_strikes}   || 0) + $fraud_strikes_batch;

                my $max_strikes = $tier eq 'trusted'
                    ? int($settings->{fraud_strikes_trusted}   || 50)
                    : int($settings->{fraud_strikes_probation} || 10);
                if ($t->{fraud_strikes} >= $max_strikes && ($t->{status} // '') eq 'active') {
                    $t->{status}         = 'suspended';
                    $t->{suspend_reason} = "Auto-suspended: $t->{fraud_strikes} fraud strikes ($last_abuse_reason)";
                }
                _write_json_hash($self->{tokens_file}, $tokens, 0600);
            }
        }

        # Persist accepted events
        if ($accepted > 0) {
            for my $day (keys %daily_buf) {
                my $df = File::Spec->catfile($self->{daily_dir}, "$day.jsonl");
                TrapGuard::Config::append_line_locked($df, $daily_buf{$day}, 0640);
            }
            for my $ip (keys %ip_buf) {
                my $ipf = $self->_ip_history_path($ip);
                TrapGuard::Config::append_line_locked($ipf, $ip_buf{$ip}, 0640);
            }
            $self->_maybe_auto_decay_unlocked($bl, $settings, $now);
            _write_json_hash($self->{blacklist_file}, $bl);
            _write_json_hash($self->{nodes_file},     $nodes);
        }

        # Record submitter-IP abuse score -> auto-block flooding/fake submitter IP!
        my $submitter_blocked_now = 0;
        if ($is_remote && $remote_addr ne '' && $abuse_points_batch > 0) {
            $submitter_blocked_now = $self->_record_submitter_abuse_unlocked(
                $remote_addr, $abuse_points_batch, ($last_abuse_reason || 'fake_ip_submission'), $now, $settings
            );
        }

        my $http_code = 200;
        my $err_code  = '';
        my $retry_after = 0;
        if ($submitter_blocked_now) {
            $http_code = 403;
            $err_code  = 'submitter_ip_blocked';
        }
        elsif ($accepted == 0 && $throttled > 0 && $rejected == 0) {
            $http_code   = 429;
            $err_code    = 'rate_limit_exceeded';
            $retry_after = $used_min >= $quotas->{per_min} ? 60 : ($used_hour >= $quotas->{per_hour} ? 900 : 3600);
        }

        return {
            ok               => ($http_code == 200 ? 1 : 0),
            http_code        => $http_code,
            ($err_code ne '' ? (error => $err_code) : ()),
            ($retry_after > 0 ? (retry_after => $retry_after) : ()),
            accepted         => $accepted,
            pending_quorum   => $pending_cnt,
            rejected         => $rejected,
            deduped          => $deduped,
            throttled        => $throttled,
            reject_reasons   => \%reject_reasons,
            submitter_blocked=> $submitter_blocked_now ? 1 : 0,
            quota            => {
                tier            => $tier,
                minute_used     => $used_min,
                minute_limit    => $quotas->{per_min},
                hour_used       => $used_hour,
                hour_limit      => $quotas->{per_hour},
                hour_remaining  => ($quotas->{per_hour} > $used_hour ? $quotas->{per_hour} - $used_hour : 0),
                day_used        => $used_day,
                day_limit       => $quotas->{per_day},
                day_remaining   => ($quotas->{per_day} > $used_day ? $quotas->{per_day} - $used_day : 0),
            },
        };
    });
}

sub _add_unique_capped {
    my ($arr, $val, $cap) = @_;
    return unless defined $val && $val ne '';
    return if grep { $_ eq $val } @{$arr};
    push @{$arr}, $val if @{$arr} < $cap;
}

sub set_ip_status {
    my ($self, $raw_ip, $new_status, $reason, $node) = @_;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return (0, 'Invalid IP address') unless defined $ip;

    my $action = ($new_status eq 'unbanned') ? 'unban' : 'manual';
    $self->ingest_events([{
        ip       => $ip,
        node     => $node || 'master-panel',
        action   => $action,
        driver   => 'master',
        ban_mode => $action eq 'unban' ? 'unban' : 'permanent',
        domain   => 'master',
        path     => $action eq 'unban' ? '/master-unban' : '/master-blacklist',
        rule     => $reason || ($action eq 'unban' ? 'master-unban' : 'master-manual-block'),
        message  => $action eq 'unban' ? 'Marked unbanned in Master Blacklist' : 'Manually blacklisted / approved via Master Panel',
    }]);
    return (1, $ip);
}

# Master Blacklist query (sorted newest last_ts first)
sub query_blacklist {
    my ($self, %opts) = @_;
    my $status = lc($opts{status} // 'all');
    my $search = lc($opts{search} // '');
    my $server = lc($opts{server} // '');
    my $limit  = int($opts{limit} || 200);

    my $bl = _read_json_hash($self->{blacklist_file});
    my @rows = sort { ($b->{last_ts} || 0) <=> ($a->{last_ts} || 0) || ($a->{ip} // q{}) cmp ($b->{ip} // q{}) } values %{$bl};

    my @out;
    for my $r (@rows) {
        if ($status ne '' && $status ne 'all') {
            next unless lc($r->{status} // '') eq $status;
        }
        if ($server ne '' && $server ne 'all') {
            my @srvs = map { lc($_) } @{$r->{servers} || []};
            next unless grep { $_ eq $server } @srvs;
        }
        if ($search ne '') {
            my $hay = lc(join(' ',
                $r->{ip}          // '',
                $r->{last_reason} // '',
                $r->{last_path}   // '',
                $r->{last_domain} // '',
                $r->{last_server} // '',
                @{$r->{servers}   || []},
                @{$r->{reasons}   || []},
            ));
            next if index($hay, $search) < 0;
        }
        push @out, $r;
        last if @out >= $limit;
    }
    return \@out;
}

# Plain-text active blacklist export (ONLY confirmed 'blocked' IPs; pending quorum excluded!)
sub export_active_ips {
    my ($self) = @_;
    my $bl = _read_json_hash($self->{blacklist_file});
    my @active = sort { ($b->{last_ts} || 0) <=> ($a->{last_ts} || 0) || ($a->{ip} // q{}) cmp ($b->{ip} // q{}) }
                 grep { ($_->{status} // '') eq 'blocked' } values %{$bl};
    return [ map { $_->{ip} } @active ];
}

sub list_days {
    my ($self) = @_;
    my @days;
    return \@days unless -d $self->{daily_dir};

    opendir my $dh, $self->{daily_dir} or return \@days;
    my @files = sort { $b cmp $a } grep { /\A\d{4}-\d{2}-\d{2}\.jsonl\z/ } readdir($dh);
    closedir $dh;

    my $cache = _read_json_hash($self->{daily_summary_file});
    my $dirty = 0;
    my $json  = JSON::PP->new->utf8;
    for my $f (@files) {
        (my $date = $f) =~ s/\.jsonl\z//;
        my $path = File::Spec->catfile($self->{daily_dir}, $f);
        my $mt   = (stat($path))[9] || 0;
        my $sz   = (stat($path))[7] || 0;
        my $c    = $cache->{$date};
        if (ref($c) eq 'HASH' && ($c->{mtime} // -1) == $mt && ($c->{size} // -1) == $sz) {
            push @days, $c;
            next;
        }
        my ($events, $blocks, %ips) = (0, 0);
        if (open my $fh, '<', $path) {
            while (my $line = <$fh>) {
                next unless $line =~ /\S/;
                $events++;
                my $obj = eval { $json->decode($line) };
                if (ref($obj) eq 'HASH') {
                    $ips{$obj->{ip}} = 1 if defined $obj->{ip};
                    my $a = $obj->{action} // '';
                    $blocks++ if $a eq 'permanent' || $a eq 'temporary' || $a eq 'manual';
                }
            }
            close $fh;
        }
        my $row = { date => $date, events => $events, blocks => $blocks, unique_ips => scalar(keys %ips), mtime => $mt, size => $sz };
        $cache->{$date} = $row;
        $dirty = 1;
        push @days, $row;
    }
    _write_json_hash($self->{daily_summary_file}, $cache, 0640) if $dirty;
    return \@days;
}

sub read_day {
    my ($self, $date, %opts) = @_;
    return [] unless defined $date && $date =~ /\A\d{4}-\d{2}-\d{2}\z/;

    my $path = File::Spec->catfile($self->{daily_dir}, "$date.jsonl");
    return [] unless -f $path;

    my $search = lc($opts{search} // '');
    my $server = lc($opts{server} // '');
    my $action = lc($opts{action} // '');
    my $limit  = int($opts{limit} || 500);

    open my $fh, '<', $path or return [];
    my @lines = <$fh>;
    close $fh;

    my $json = JSON::PP->new->utf8;
    my @events;
    for my $line (reverse @lines) {
        next unless $line =~ /\S/;
        my $obj = eval { $json->decode($line) };
        next unless ref($obj) eq 'HASH';

        if ($server ne '' && $server ne 'all') {
            next unless lc($obj->{node} // '') eq $server;
        }
        if ($action ne '' && $action ne 'all') {
            next unless lc($obj->{action} // '') eq $action;
        }
        if ($search ne '') {
            my $hay = lc(join(' ',
                $obj->{ip}         // '',
                $obj->{node}       // '',
                $obj->{domain}     // '',
                $obj->{path}       // '',
                $obj->{rule}       // '',
                $obj->{message}    // '',
                $obj->{user_agent} // '',
            ));
            next if index($hay, $search) < 0;
        }
        push @events, $obj;
        last if @events >= $limit;
    }
    return \@events;
}

sub lookup_ip {
    my ($self, $raw_ip, %opts) = @_;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return { valid => 0, error => 'Invalid IPv4 or IPv6 address' } unless defined $ip;

    my $limit = int($opts{limit} || 500);
    my $bl    = _read_json_hash($self->{blacklist_file});
    my $rec   = $bl->{$ip};

    my @history;
    my $ipf = $self->_ip_history_path($ip);
    if (-f $ipf && open(my $fh, '<', $ipf)) {
        my @lines = <$fh>;
        close $fh;
        my $json = JSON::PP->new->utf8;
        for my $line (reverse @lines) {
            next unless $line =~ /\S/;
            my $obj = eval { $json->decode($line) };
            push @history, $obj if ref($obj) eq 'HASH';
            last if @history >= $limit;
        }
    }

    return {
        valid   => 1,
        ip      => $ip,
        found   => (defined $rec || @history) ? 1 : 0,
        summary => $rec,
        history => \@history,
    };
}

sub list_nodes {
    my ($self) = @_;
    my $nodes = _read_json_hash($self->{nodes_file});
    return [ sort { ($b->{last_ts} || 0) <=> ($a->{last_ts} || 0) } values %{$nodes} ];
}

sub _maybe_auto_decay_unlocked {
    my ($self, $bl, $settings, $now) = @_;
    my $days = int($settings->{ip_decay_days} || 0);
    return 0 if $days <= 0;
    my $marker = File::Spec->catfile($self->{data_dir}, '.last_decay_ts');
    my $last   = -f $marker ? int(TrapGuard::Config::read_text_file($marker) || 0) : 0;
    return 0 if ($now - $last) < 21600;    # at most every 6 hours
    my $cutoff = $now - ($days * 86400);
    my $n = 0;
    for my $ip (keys %{$bl}) {
        my $r = $bl->{$ip};
        next unless ($r->{status} // '') eq 'blocked';
        next unless int($r->{last_ts} || 0) > 0 && int($r->{last_ts}) < $cutoff;
        $r->{status} = 'expired';
        $n++;
    }
    eval { TrapGuard::Config::write_file_atomic($marker, "$now\n", 0640); };
    return $n;
}

sub compute_stats {
    my ($self) = @_;
    my $bl    = _read_json_hash($self->{blacklist_file});
    my $nodes = _read_json_hash($self->{nodes_file});
    my $blks  = $self->list_submitter_blocks();
    my $today = strftime('%Y-%m-%d', gmtime());
    my $days  = $self->list_days();

    my ($active_blacklisted, $pending_ips, $unbanned, $total_hits) = (0, 0, 0, 0);
    for my $r (values %{$bl}) {
        my $st = $r->{status} // '';
        $active_blacklisted++ if $st eq 'blocked';
        $pending_ips++        if $st eq 'pending';
        $unbanned++           if $st eq 'unbanned';
        $total_hits += int($r->{hit_count} || 0);
    }

    my $today_events = 0;
    my $today_blocks = 0;
    for my $d (@{$days}) {
        if ($d->{date} eq $today) {
            $today_events = $d->{events};
            $today_blocks = $d->{blocks};
            last;
        }
    }

    return {
        active_blacklisted => $active_blacklisted,
        pending_ips        => $pending_ips,
        unbanned_ips       => $unbanned,
        total_unique_ips   => scalar(keys %{$bl}),
        total_hits         => $total_hits,
        today_date         => $today,
        today_events       => $today_events,
        today_blocks       => $today_blocks,
        total_days         => scalar(@{$days}),
        connected_nodes    => scalar(keys %{$nodes}),
        blocked_submitters => scalar(@{$blks}),
        open_appeals       => $self->open_appeals_count(),
    };
}

sub category_breakdown {
    my ($self) = @_;
    my $bl = _read_json_hash($self->{blacklist_file});
    my %counts;
    my $total = 0;
    for my $r (values %{$bl}) {
        next unless ($r->{status} // '') eq 'blocked';
        my $cats = $r->{categories};
        if (!$cats || !@{$cats}) {
            my $c = classify_attack($r->{last_reason}, $r->{last_path}, $r->{last_ua});
            $cats = [$c->{category}];
        }
        for my $cat (@{$cats}) {
            $counts{$cat}++;
            $total++;
        }
    }
    my @rows = map {
        {
            category => $_,
            count    => $counts{$_},
            pct      => $total > 0 ? int(($counts{$_} * 100 / $total) + 0.5) : 0,
        }
    } sort { $counts{$b} <=> $counts{$a} || $a cmp $b } keys %counts;
    return \@rows;
}

sub platform_breakdown {
    my ($self) = @_;
    my $bl = _read_json_hash($self->{blacklist_file});
    my %counts;
    for my $r (values %{$bl}) {
        next unless ($r->{status} // '') eq 'blocked';
        my $plats = ($r->{platforms} && @{$r->{platforms}}) ? $r->{platforms} : [$r->{last_platform} || 'Linux'];
        for my $pl (@{$plats}) {
            $counts{$pl}++;
        }
    }
    return [ map { { platform => $_, count => $counts{$_} } } sort { $counts{$b} <=> $counts{$a} || $a cmp $b } keys %counts ];
}

# ---------------------------------------------------------------------------
# v2.0 Parity: analytics, subnet correlation, appeals, audit log, decay, backup
# ---------------------------------------------------------------------------
sub top_subnets {
    my ($self, $limit) = @_;
    $limit ||= 10;
    my $bl = _read_json_hash($self->{blacklist_file});
    my (%counts, %hits);
    for my $r (values %{$bl}) {
        next unless ($r->{status} // '') eq 'blocked';
        my $sub = ip_subnet_key($r->{ip});
        next if $sub eq 'unknown';
        $counts{$sub}++;
        $hits{$sub} += int($r->{hit_count} || 1);
    }
    my @keys = sort { $counts{$b} <=> $counts{$a} || $a cmp $b } keys %counts;
    splice(@keys, $limit) if @keys > $limit;
    return [ map { { subnet => $_, ips => $counts{$_}, hits => $hits{$_} } } @keys ];
}

sub top_paths {
    my ($self, $limit) = @_;
    $limit ||= 10;
    my $bl = _read_json_hash($self->{blacklist_file});
    my %counts;
    for my $r (values %{$bl}) {
        next unless ($r->{status} // '') eq 'blocked';
        my $ctx_dom = $r->{last_domain} // '';
        my @p = @{$r->{paths} || []};
        @p = ($r->{last_path} // '/') unless @p;
        $counts{$_}++ for @{sanitize_public_paths(\@p, $ctx_dom)};
    }
    my @keys = sort { $counts{$b} <=> $counts{$a} || $a cmp $b } keys %counts;
    splice(@keys, $limit) if @keys > $limit;
    return [ map { { path => $_, count => $counts{$_} } } @keys ];
}

sub related_subnet_ips {
    my ($self, $raw_ip, $limit) = @_;
    $limit ||= 15;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return { subnet => '', peers => [] } unless defined $ip;
    my $sub = ip_subnet_key($ip);
    my $bl  = _read_json_hash($self->{blacklist_file});
    my @peers;
    for my $r (values %{$bl}) {
        next unless ($r->{status} // '') eq 'blocked';
        next if ($r->{ip} // '') eq $ip;
        next unless ip_subnet_key($r->{ip}) eq $sub;
        push @peers, public_ip_record($r);
        last if @peers >= $limit;
    }
    return { subnet => $sub, peers => \@peers };
}

sub export_hostile_cidrs {
    my ($self, $min_ips) = @_;
    $min_ips ||= 3;
    return [ map  { $_->{subnet} }
             grep { $_->{ips} >= $min_ips && $_->{subnet} =~ m{/24\z} }
             @{ $self->top_subnets(2000) } ];
}

sub bulk_lookup {
    my ($self, $raw_ips, $max) = @_;
    $max ||= 50;
    my $bl  = _read_json_hash($self->{blacklist_file});
    my (%seen, @out);
    for my $raw (@{$raw_ips || []}) {
        my $ip = TrapGuard::IP::normalize_ip($raw);
        next unless defined $ip && !$seen{$ip}++;
        my $rec = $bl->{$ip};
        push @out, {
            ip         => $ip,
            found      => $rec ? 1 : 0,
            status     => $rec ? ($rec->{status} // 'blocked') : 'clean',
            risk_score => $rec ? int(defined $rec->{risk_score} ? $rec->{risk_score} : compute_risk_score($rec)) : 0,
            hit_count  => $rec ? int($rec->{hit_count} || 0) : 0,
            categories => $rec ? ($rec->{categories} || []) : [],
            last_seen  => $rec ? ($rec->{last_seen} // '') : '',
        };
        last if @out >= $max;
    }
    return \@out;
}

sub submit_appeal {
    my ($self, $raw_ip, $contact, $reason, $requester_ip) = @_;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return (0, 'Please enter a valid IPv4 or IPv6 address.') unless defined $ip;
    $contact = _clean_str($contact // '', 120);
    $reason  = _clean_str($reason  // '', 500);
    return (0, 'Please provide a brief explanation (at least 10 characters).') if length($reason) < 10;

    return $self->_with_lock(sub {
        my $appeals = _read_json_hash($self->{appeals_file});
        my $now = time();
        my $recent = grep { ($_->{requester_ip} // '') eq ($requester_ip // '') && ($now - ($_->{created_ts} || 0)) < 86400 } values %{$appeals};
        return (0, 'Rate limit exceeded: max 3 delist appeals per 24 hours.') if $recent >= 3;
        my $id = 'apl_' . unpack('H12', join('', map { chr(int(rand(256))) } 1 .. 6));
        $appeals->{$id} = {
            id           => $id,
            ip           => $ip,
            contact      => $contact,
            reason       => $reason,
            requester_ip => $requester_ip // '',
            status       => 'open',
            created_at   => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now)),
            created_ts   => $now,
        };
        _write_json_hash($self->{appeals_file}, $appeals, 0600);
        return (1, "Appeal $id submitted for $ip. An administrator will review your delist request.");
    });
}

sub list_appeals {
    my ($self) = @_;
    my @a = sort { ($b->{created_ts} || 0) <=> ($a->{created_ts} || 0) } values %{ _read_json_hash($self->{appeals_file}) };
    return \@a;
}

sub open_appeals_count {
    my ($self) = @_;
    return scalar grep { ($_->{status} // '') eq 'open' } @{ $self->list_appeals() };
}

sub resolve_appeal {
    my ($self, $id, $decision) = @_;
    return (0, 'Missing appeal ID') unless defined $id && $id ne '';
    my ($ok, $ip) = $self->_with_lock(sub {
        my $appeals = _read_json_hash($self->{appeals_file});
        return (0, '') unless $appeals->{$id};
        my $a = $appeals->{$id};
        $a->{status}      = ($decision // '') eq 'reject' ? 'rejected' : 'approved';
        $a->{resolved_at} = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime());
        $appeals->{$id} = $a;
        _write_json_hash($self->{appeals_file}, $appeals, 0600);
        return (1, $a->{ip});
    });
    return (0, $ip) unless $ok;
    return ($ok, "Rejected appeal $id for $ip.") if ($decision // '') eq 'reject';

    $self->set_ip_status($ip, 'unbanned', "appeal-approved:$id");
    if (($decision // '') eq 'approve_allowlist') {
        my $cur = $self->get_master_allowlist();
        $self->save_master_allowlist($cur . "$ip # Approved delist appeal $id\n") unless index($cur, $ip) >= 0;
        return (1, "Approved appeal $id - marked $ip unbanned and added to Master Protected Allowlist.");
    }
    return ($ok, "Approved appeal $id - marked $ip unbanned.");
}

sub prune_expired_ips {
    my ($self, $days) = @_;
    $days = int($days || 0);
    $days = 90 if $days <= 0;    # manual prune falls back to a 90-day window
    return $self->_with_lock(sub {
        my $bl = _read_json_hash($self->{blacklist_file});
        my $cutoff = time() - ($days * 86400);
        my $n = 0;
        for my $ip (keys %{$bl}) {
            my $r = $bl->{$ip};
            next unless ($r->{status} // '') eq 'blocked';
            next unless (int($r->{last_ts} || 0) > 0 && int($r->{last_ts}) < $cutoff);
            $r->{status} = 'expired';
            $n++;
        }
        _write_json_hash($self->{blacklist_file}, $bl) if $n;
        return ($n, "Expired $n stale IP(s) idle for over $days day(s).");
    });
}

sub append_audit {
    my ($self, $action, $detail, $actor_ip) = @_;
    my $line = JSON::PP->new->utf8->canonical->encode({
        ts       => time(),
        iso_time => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime()),
        actor_ip => $actor_ip // '',
        action   => $action // '',
        detail   => _clean_str($detail // '', 260),
    }) . "\n";
    eval { TrapGuard::Config::append_line_locked($self->{audit_file}, $line, 0640); };
}

sub read_audit_log {
    my ($self, $limit) = @_;
    $limit ||= 60;
    return [] unless -f $self->{audit_file};
    open my $fh, '<', $self->{audit_file} or return [];
    my @lines = <$fh>;
    close $fh;
    my $json = JSON::PP->new->utf8;
    my @out;
    for my $line (reverse @lines) {
        my $o = eval { $json->decode($line) };
        push @out, $o if ref($o) eq 'HASH';
        last if @out >= $limit;
    }
    return \@out;
}

sub export_backup_snapshot {
    my ($self) = @_;
    my ($txt, $meta) = $self->get_master_rules();
    return {
        exported_at       => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime()),
        stats             => $self->compute_stats(),
        security_settings => $self->get_security_settings(),
        master_rules_meta => $meta,
        master_rules_text => $txt,
        master_allowlist  => $self->get_master_allowlist(),
        tokens            => $self->list_tokens(),
        nodes             => $self->list_nodes(),
        submitter_blocks  => $self->list_submitter_blocks(),
        appeals           => $self->list_appeals(),
        blacklist         => $self->query_blacklist(limit => 50000),
    };
}

sub public_ip_record {
    my ($rec, %opts) = @_;
    return undef unless ref($rec) eq 'HASH';
    my $show_dom = $opts{show_domains} ? 1 : 0;
    my $cats = ($rec->{categories} && @{$rec->{categories}})
        ? $rec->{categories}
        : [ classify_attack($rec->{last_reason}, $rec->{last_path}, $rec->{last_ua})->{category} ];
    my $plats = ($rec->{platforms} && @{$rec->{platforms}})
        ? $rec->{platforms}
        : [ $rec->{last_platform} || 'Linux' ];
    my $ctx_dom = $rec->{last_domain} // '';
    my $paths = ($rec->{paths} && @{$rec->{paths}})
        ? sanitize_public_paths($rec->{paths}, $ctx_dom)
        : [ sanitize_public_path($rec->{last_path} // '/', $ctx_dom) ];

    return {
        ip          => $rec->{ip},
        status      => $rec->{status} // 'blocked',
        risk_score  => defined $rec->{risk_score} ? int($rec->{risk_score}) : compute_risk_score($rec),
        hit_count   => int($rec->{hit_count} || 0),
        first_seen  => $rec->{first_seen} // '',
        last_seen   => $rec->{last_seen}  // '',
        platforms   => $plats,
        server_count=> scalar(@{$rec->{servers} || []}) || 1,
        categories  => $cats,
        reasons     => $rec->{reasons} || [ $rec->{last_reason} // 'probe' ],
        paths       => $paths,
        last_path   => sanitize_public_path($rec->{last_path} // '/', $ctx_dom),
        last_reason => $rec->{last_reason} // 'probe',
        last_driver => $rec->{last_driver} // 'firewall',
        ($show_dom ? (last_domain => ($rec->{last_domain} // '')) : ()),
    };
}

1;
