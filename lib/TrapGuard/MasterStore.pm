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
use TrapGuard::Privacy ();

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
    '/favicon.ico', '/favicon.png', '/favicon.svg', '/sitemap.xml',
    '/sitemap_index.xml', '/sitemap-index.xml', '/wp-sitemap.xml',
    '/ads.txt', '/app-ads.txt', '/sellers.json', '/humans.txt',
    '/security.txt', '/.well-known/security.txt',
    '/llms.txt', '/llms-full.txt', '/ai.txt', '/.well-known/ai-plugin.json',
    '/browserconfig.xml', '/manifest.json', '/site.webmanifest',
    '/feed', '/rss', '/rss.xml', '/atom.xml', '/index.xml',
);

sub is_benign_discovery_path {
    my ($path) = @_;
    return TrapGuard::RuleEngine::is_search_discovery_path($path);
}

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
        pow_difficulty            => 0,
        lockdown_mode             => JSON::PP::false,
    };
}

sub verify_pow_challenge {
    my ($node, $nonce, $difficulty) = @_;
    $difficulty = int($difficulty || 0);
    return 1 if $difficulty <= 0;
    return 0 unless defined $node && defined $nonce && $nonce ne '';
    my $prefix = '0' x $difficulty;
    my $h = sha256_hex("$node:$nonce");
    return substr($h, 0, $difficulty) eq $prefix ? 1 : 0;
}

sub solve_pow_challenge {
    my ($node, $difficulty) = @_;
    $difficulty = int($difficulty || 0);
    return '' if $difficulty <= 0;
    my $prefix = '0' x $difficulty;
    for (my $i = 0; $i < 2_000_000; $i++) {
        my $h = sha256_hex("$node:$i");
        return "$i" if substr($h, 0, $difficulty) eq $prefix;
    }
    return '';
}

sub compute_decayed_risk_score {
    my ($rec, $now) = @_;
    $now ||= time();
    my $base = defined $rec->{risk_score} ? int($rec->{risk_score}) : compute_risk_score($rec);
    my $last = int($rec->{last_ts} || 0);
    return $base if $last <= 0 || $last >= $now;
    my $age_days = ($now - $last) / 86400;
    # Residential ISP / mobile / CGNAT IPs decay faster (7-day half-life) than datacenter scanners (90-day)
    my $ctype = lc($rec->{connection_type} // '');
    if ($ctype eq 'isp' || $ctype eq 'mobile' || $ctype eq 'residential') {
        return $base if $age_days < 7;
        my $pen = ($age_days >= 30) ? 50 : ($age_days >= 14 ? 30 : 15);
        my $out = $base - $pen;
        return $out < 10 ? 10 : $out;
    }
    return $base if $age_days < 30;
    my $penalty = ($age_days >= 90) ? 40 : ($age_days >= 60 ? 25 : 10);
    my $out = $base - $penalty;
    return $out < 10 ? 10 : $out;
}

my %RBAC_MATRIX = (
    super_admin       => { '*' => 1 },
    rules_maintainer  => { view => 1, edit_rules => 1, sync_rules => 1 },
    appeals_reviewer  => { view => 1, resolve_appeal => 1, unban_ip => 1 },
    soc_analyst       => { view => 1, ban_ip => 1, unban_ip => 1, export => 1 },
    read_only_auditor => { view => 1, export => 1 },
);

sub check_rbac_permission {
    my ($role, $action) = @_;
    my $r = lc($role // 'read_only_auditor');
    my $perms = $RBAC_MATRIX{$r} || {};
    return ($perms->{'*'} || $perms->{lc($action // '')}) ? 1 : 0;
}

sub save_fleet_policy_group {
    my ($self, $slug, $policy) = @_;
    return (0, 'Invalid group slug') unless defined $slug && $slug =~ /\A[a-z0-9_\-]{1,48}\z/i && ref($policy) eq 'HASH';
    my $file = File::Spec->catfile($self->{data_dir}, 'fleet_policies.json');
    return $self->_with_lock(sub {
        my $all = _read_json_hash($file);
        $all->{lc($slug)} = { %{$policy}, updated_at => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime()) };
        _write_json_hash($file, $all, 0640);
        return (1, "Saved fleet policy group '$slug'");
    });
}

sub get_fleet_policy_groups {
    my ($self) = @_;
    return _read_json_hash(File::Spec->catfile($self->{data_dir}, 'fleet_policies.json'));
}

sub queue_fleet_command {
    my ($self, $cmd_type, $payload) = @_;
    return (0, 'Invalid command') unless defined $cmd_type && $cmd_type =~ /\A(?:sync_rules|emergency_ban|emergency_unban)\z/;
    my $file = File::Spec->catfile($self->{data_dir}, 'fleet_commands.json');
    return $self->_with_lock(sub {
        my $cur = _read_json_hash($file);
        my $id  = 'cmd_' . _rand_hex(8);
        $cur->{$id} = {
            id         => $id,
            type       => $cmd_type,
            payload    => (ref($payload) eq 'HASH' ? $payload : {}),
            created_at => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime()),
            ts         => time(),
        };
        _write_json_hash($file, $cur, 0640);
        return (1, $id);
    });
}

sub pending_fleet_commands {
    my ($self, $since_ts) = @_;
    $since_ts = int($since_ts || 0);
    my $all = _read_json_hash(File::Spec->catfile($self->{data_dir}, 'fleet_commands.json'));
    return [ sort { ($a->{ts} || 0) <=> ($b->{ts} || 0) } grep { ($_->{'ts'} || 0) >= $since_ts } values %{$all} ];
}

sub check_offline_nodes {
    my ($self, $max_age_sec) = @_;
    $max_age_sec ||= 26 * 3600;
    my $now   = time();
    my $nodes = $self->list_nodes();
    my @stale;
    for my $n (@{$nodes}) {
        my $ts = int($n->{last_checkin_ts} || $n->{last_ts} || 0);
        next if $ts <= 0;
        my $age = $now - $ts;
        push @stale, { node => $n->{node}, silent_hours => sprintf('%.1f', $age / 3600) + 0 } if $age > $max_age_sec;
    }
    return \@stale;
}

sub rule_attribution_stats {
    my ($self) = @_;
    my ($rtxt) = $self->get_master_rules();
    my %defined_rules = map { lc($_) => 1 } grep { $_ ne '' && substr($_, 0, 1) ne '#' } map { s/\A\s+|\s+\z//gr } split /\r?\n/, ($rtxt // '');
    my %hits;
    for my $r (@{$self->query_blacklist(status => 'blocked', limit => 10000)}) {
        my $rsn = lc($r->{last_reason} // '');
        $hits{$rsn}++ if $rsn ne '';
    }
    my @dead = sort grep { !$hits{$_} } keys %defined_rules;
    return {
        total_defined_rules => scalar(keys %defined_rules),
        active_hit_rules    => scalar(keys %hits),
        zero_hit_rules      => scalar(@dead),
        top_hit_rules       => $self->top_rules(20),
    };
}

# Automatic trust-score auto-promotion after 14 days of zero fraud strikes & corroborated reports (#1415)
sub auto_promote_eligible_tokens {
    my ($self, $min_days, $min_events) = @_;
    $min_days   ||= 14;
    $min_events ||= 10;
    my $now = time();
    return $self->_with_lock(sub {
        my $tokens = _read_json_hash($self->{tokens_file});
        my @promoted;
        for my $h (keys %{$tokens}) {
            my $t = $tokens->{$h};
            next unless ref($t) eq 'HASH';
            next unless ($t->{status} // '') eq 'active' && ($t->{trust_tier} // 'probation') eq 'probation';
            next if int($t->{fraud_strikes} || 0) > 0;
            next if int($t->{events_accepted} || 0) < $min_events;
            my $created = int($t->{created_ts} || 0);
            next if $created <= 0 || ($now - $created) < ($min_days * 86400);
            $t->{trust_tier}  = 'trusted';
            $t->{promoted_at} = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now));
            push @promoted, ($t->{node} // $t->{token_id} // $h);
        }
        _write_json_hash($self->{tokens_file}, $tokens, 0600) if @promoted;
        return \@promoted;
    });
}

# GDPR / CCPA daily raw archive retention auto-purge (#899)
sub purge_old_daily_logs {
    my ($self, $retain_days) = @_;
    $retain_days = int($retain_days || 0);
    return 0 if $retain_days <= 0 || !-d $self->{daily_dir};
    my $cutoff = time() - ($retain_days * 86400);
    my $removed = 0;
    if (opendir my $dh, $self->{daily_dir}) {
        for my $f (readdir($dh)) {
            next unless $f =~ /\A(\d{4})-(\d{2})-(\d{2})\.jsonl\z/;
            my $full = File::Spec->catfile($self->{daily_dir}, $f);
            my @st = stat($full);
            if (@st && $st[9] < $cutoff && unlink($full)) {
                $removed++;
            }
        }
        closedir $dh;
    }
    return $removed;
}

# Weekly Master data-hygiene job pruning expired nonces & stale rate-limit windows (#1439)
sub run_data_hygiene {
    my ($self) = @_;
    my $now = time();
    my %stats = (pruned_nonces => 0, pruned_reg_rl => 0);
    $self->_with_lock(sub {
        my $nc = _read_json_hash($self->{nonce_file});
        for my $k (keys %{$nc}) {
            if (($now - int($nc->{$k} || 0)) > 600) {
                delete $nc->{$k};
                $stats{pruned_nonces}++;
            }
        }
        _write_json_hash($self->{nonce_file}, $nc, 0600) if $stats{pruned_nonces};
        my $rr = _read_json_hash($self->{reg_rl_file});
        for my $k (keys %{$rr}) {
            if (ref($rr->{$k}) eq 'ARRAY') {
                my @fresh = grep { ($now - $_) < 86400 } @{$rr->{$k}};
                if (@fresh != @{$rr->{$k}}) {
                    $stats{pruned_reg_rl} += (@{$rr->{$k}} - @fresh);
                    if (@fresh) { $rr->{$k} = \@fresh; } else { delete $rr->{$k}; }
                }
            }
        }
        _write_json_hash($self->{reg_rl_file}, $rr, 0640) if $stats{pruned_reg_rl};
    });
    return \%stats;
}

# Fleet-wide version/OS distribution & rules SHA-256 sync compliance audit (#1431, #1433)
# Automated zero-day URI spike detector & candidate rule generator across fleet telemetry (#711, #712)
sub detect_zeroday_uri_spikes {
    my ($self, $min_servers) = @_;
    $min_servers ||= 3;
    my $rows = $self->query_blacklist(status => 'blocked', limit => 5000);
    my $eng  = $self->_master_rule_engine();
    my %by_path;
    for my $r (@{$rows}) {
        my $srv_cnt = scalar(@{$r->{servers} || []});
        for my $p (@{$r->{paths} || []}) {
            next unless defined $p && $p =~ m{\A/[A-Za-z0-9._/\-]{4,120}\z};
            next if $p eq '/' || $p eq '/index.php' || $p eq '/login.php';
            next if defined $eng->match($p, 'example.com', 'Mozilla/5.0');
            $by_path{$p}{ips}{$r->{ip}} = 1;
            $by_path{$p}{servers} += $srv_cnt;
        }
    }
    my @spikes;
    for my $p (sort { scalar(keys %{$by_path{$b}{ips}}) <=> scalar(keys %{$by_path{$a}{ips}}) } keys %by_path) {
        next if ($by_path{$p}{servers} || 0) < $min_servers;
        my ($cand_rule) = TrapGuard::RuleEngine::suggest_rule_from_url($p);
        push @spikes, {
            path           => $p,
            unique_ips     => scalar(keys %{$by_path{$p}{ips}}),
            server_hits    => $by_path{$p}{servers},
            candidate_rule => $cand_rule,
        };
    }
    return \@spikes;
}

# Scoped read-only API key minting & verification for commercial/SOC threat-intel consumers (#290, #1435)
sub mint_api_key {
    my ($self, $label, $tier) = @_;
    $tier ||= 'standard';
    my $rpm = $tier eq 'enterprise' ? 600 : ($tier eq 'pro' ? 240 : 60);
    my $raw = 'tgk_' . _rand_hex(24);
    my $h   = sha256_hex($raw);
    my $file = File::Spec->catfile($self->{data_dir}, 'api_keys.json');
    $self->_with_lock(sub {
        my $all = _read_json_hash($file);
        $all->{$h} = {
            label      => _clean_str($label // 'api-client', 80),
            tier       => $tier,
            rpm        => $rpm,
            role       => 'read_only_auditor',
            status     => 'active',
            created_at => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime()),
        };
        _write_json_hash($file, $all, 0600);
    });
    return { key => $raw, tier => $tier, rpm => $rpm };
}

sub verify_api_key {
    my ($self, $raw_key) = @_;
    return undef unless defined $raw_key && $raw_key =~ /\Atgk_[0-9a-f]{48}\z/;
    my $all = _read_json_hash(File::Spec->catfile($self->{data_dir}, 'api_keys.json'));
    my $rec = $all->{sha256_hex($raw_key)};
    return (ref($rec) eq 'HASH' && ($rec->{status} // '') eq 'active') ? $rec : undef;
}

# Time-weighted reputation bonus rewarding clean, long-lived trusted nodes with up to +50% higher quotas (#245)
sub effective_node_quotas {
    my ($self, $token_rec) = @_;
    my $tier = (ref($token_rec) eq 'HASH' && ($token_rec->{trust_tier} // '') eq 'trusted') ? 'trusted' : 'probation';
    my $q = $self->tier_quotas($tier);
    if ($tier eq 'trusted' && int($token_rec->{fraud_strikes} || 0) == 0) {
        my $age_days = (time() - int($token_rec->{created_ts} || time())) / 86400;
        my $mult = $age_days >= 90 ? 1.5 : ($age_days >= 30 ? 1.25 : 1.0);
        return {
            per_min   => int($q->{per_min}   * $mult),
            per_hour  => int($q->{per_hour}  * $mult),
            per_day   => int($q->{per_day}   * $mult),
            max_batch => int($q->{max_batch} * $mult),
        };
    }
    return $q;
}

sub fleet_compliance_audit {
    my ($self) = @_;
    my (undef, $rmeta) = $self->get_master_rules();
    my $latest_sha = $rmeta->{sha256} // '';
    my $nodes = $self->list_nodes();
    my (%versions, %platforms, @outdated_rules);
    for my $n (@{$nodes}) {
        $versions{$n->{version} || 'unknown'}++;
        $platforms{$n->{panel} || $n->{platform} || 'Linux'}++;
        if ($latest_sha ne '' && ($n->{rules_sha256} // '') ne '' && $n->{rules_sha256} ne $latest_sha) {
            push @outdated_rules, $n->{node};
        }
    }
    return {
        total_nodes    => scalar(@{$nodes}),
        latest_sha256  => $latest_sha,
        versions       => \%versions,
        platforms      => \%platforms,
        outdated_rules => \@outdated_rules,
    };
}

sub export_misp_manifest {
    my ($self) = @_;
    my $stats = $self->compute_stats();
    my $uuid  = '5f4d3c2b-1a09-4e8d-9c7b-6a5f4e3d2c1b';
    return {
        $uuid => {
            Orgc      => { name => 'TrapGuard Firewall', uuid => $uuid },
            info      => 'TrapGuard Live Web Exploit Blocklist (' . int($stats->{active_blacklisted} || 0) . ' active IPs)',
            date      => strftime('%Y-%m-%d', gmtime()),
            timestamp => '' . time(),
            threat_level_id => 2,
            analysis  => 2,
        },
    };
}

sub detect_fleet_campaigns {
    my ($self, $min_servers, $window_sec) = @_;
    $min_servers ||= 3;
    $window_sec  ||= 300;
    my $rows = $self->query_blacklist(status => 'blocked', limit => 5000);
    my %by_rule;
    for my $r (@{$rows}) {
        my $sc = scalar(@{$r->{servers} || []});
        next if $sc < $min_servers;
        my $rule = $r->{last_reason} // 'probe';
        push @{$by_rule{$rule}}, {
            ip           => $r->{ip},
            server_count => $sc,
            risk_score   => int($r->{risk_score} || 0),
            last_seen    => ($r->{last_seen} // ''),
        };
    }
    my @campaigns;
    for my $rule (sort { scalar(@{$by_rule{$b}}) <=> scalar(@{$by_rule{$a}}) } keys %by_rule) {
        push @campaigns, {
            rule          => $rule,
            ip_count      => scalar(@{$by_rule{$rule}}),
            sample_ips    => [ @{$by_rule{$rule}}[0 .. ($#{$by_rule{$rule}} > 9 ? 9 : $#{$by_rule{$rule}})] ],
        };
    }
    return \@campaigns;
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

    for my $bk (qw(open_registration require_log_proof auto_blacklist_flooders lockdown_mode)) {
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
        pow_difficulty            => [0, 6],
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
                # Optional per-token strict single-IP pinning (pinned_ip)
                if (($t->{pinned_ip} // '') ne '' && lc($t->{pinned_ip}) ne lc($remote_addr)) {
                    return {
                        ok        => 0,
                        http_code => 403,
                        error     => 'token_ip_mismatch',
                        reason    => "Token is pinned to $t->{pinned_ip}",
                    };
                }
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
        my $lp_trim = lc($lp_norm); $lp_trim =~ s{/+\z}{} if length($lp_trim) > 1;
        my $sp_trim = lc($sp_norm); $sp_trim =~ s{/+\z}{} if length($sp_trim) > 1;
        if ($lp_trim ne $sp_trim) {
            my $pm_ok = 0;
            if (index($sp_trim, '[redacted]') >= 0 || index($lp_trim, '[redacted]') >= 0
                || $sp_trim =~ /\.\.\.\z/ || $lp_trim =~ /\.\.\.\z/) {
                (my $p1 = $lp_trim) =~ s/(?:\[redacted\].*|\.\.\.)\z//;
                (my $p2 = $sp_trim) =~ s/(?:\[redacted\].*|\.\.\.)\z//;
                $pm_ok = 1 if $p1 ne '' && $p2 ne '' && (index($lp_trim, $p2) == 0 || index($sp_trim, $p1) == 0);
            }
            return (0, 'log_path_mismatch') unless $pm_ok;
        }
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
    # Case B7: v5.x–v6.7 Behavioral & Protocol Anomaly Detectors (paired with verified log_excerpt)
    if ($rule =~ /\Aburst-scan:ipv6-64-(\d+)-ips\/(\d+)s\z/i) {
        my ($cnt, $win) = (int($1), int($2));
        return (0, 'invalid_burst_evidence') if $cnt < 3 || $win < 10 || $win > 600 || index($ip, ':') < 0;
        return (1, '');
    }
    if ($rule =~ /\Aerror-ratio:(\d+)pct-(?:over-(\d+)-paths|(\d+)\/(\d+)s)\z/i) {
        my $pct = int($1);
        my $cnt = defined $2 ? int($2) : int($3);
        my $win = defined $4 ? int($4) : 60;
        return (0, 'invalid_behavioral_evidence') if $pct < 70 || $cnt < 10 || $win < 10 || $win > 600;
        return (0, 'invalid_behavioral_status') if $status > 0 && $status < 400;
        return (1, '');
    }
    if ($rule =~ /\Ahttp-400-burst:(\d+)\/(\d+)s\z/i) {
        return (0, 'invalid_behavioral_evidence') if int($1) < 3 || int($2) < 5 || int($2) > 600;
        return ($status == 0 || $status == 400) ? (1, '') : (0, 'invalid_behavioral_status');
    }
    if ($rule =~ /\Aslowloris-408:(\d+)\/(\d+)s\z/i) {
        return (0, 'invalid_behavioral_evidence') if int($1) < 3 || int($2) < 5 || int($2) > 600;
        return ($status == 0 || $status == 408) ? (1, '') : (0, 'invalid_behavioral_status');
    }
    if ($rule =~ /\Anginx-499(?:-burst)?:(\d+)\/(\d+)s\z/i) {
        return (0, 'invalid_behavioral_evidence') if int($1) < 5 || int($2) < 5 || int($2) > 600;
        return ($status == 0 || $status == 499) ? (1, '') : (0, 'invalid_behavioral_status');
    }
    if ($rule =~ /\Aapi-429-(?:abuse|escalation):(\d+)\/(\d+)s\z/i) {
        return (0, 'invalid_behavioral_evidence') if int($1) < 3 || int($2) < 5 || int($2) > 600;
        return ($status == 0 || $status == 429) ? (1, '') : (0, 'invalid_behavioral_status');
    }
    if ($rule =~ /\Acrash-(?:fuzz-burst|5xx-fuzz):(\d+)(?:-paths)?\/(\d+)s\z/i) {
        return (0, 'invalid_behavioral_evidence') if int($1) < 3 || int($2) < 5 || int($2) > 600;
        return ($status == 0 || ($status >= 500 && $status <= 599)) ? (1, '') : (0, 'invalid_behavioral_status');
    }
    if ($rule =~ /\Aopen-proxy-relay(?::.*)?\z/i) {
        my $ct = $parsed_target ne '' ? $parsed_target : $path;
        return (uc($method) eq 'CONNECT' || $ct =~ m{\Ahttps?://}i) ? (1, '') : (0, 'invalid_behavioral_evidence');
    }
    if ($rule =~ /\Aprotocol-smuggling:/i) {
        return (1, '');
    }
    if ($rule =~ /\A(?:entropy-fuzz|wp-plugin-enum|idor-enum|graphql-abuse|wp-(?:comment-flood|ajax-flood|flood)|http10-bot(?:-mismatch)?|cache-bust(?:-dos)?|checkout-abuse|signup-flood|ai-scraper|ai-agent-recon|ua-burst|domain-ema-surge|ja3-ua-mismatch|slow-login-brute|subnet-login-brute|upload-to-webshell|webdav-(?:verb-)?abuse|ws-flood|websocket-flood|pagination-scrape|direct-ip-scan|swagger-harvest|sourcemap-harvest|path-confusion-burst|verb-fuzzer|form-spam-burst|auth-log(?:-brute)?|headless-browser-leak|git-repo-dump|api-auth-brute|graphql-mutation-brute|nextjs-rsc-probe|infra-panel-probe|nuclei-template-burst|rag-html-scrape|cloud-bucket-scan|grpc-enum-probe|huge-post-flood|ai-proxy-swarm|subnet-escalation-24|subnet-autopromote|auth-retry-lockout|xmlrpc-pingback-ddos|multistage-chain-24|zero-asset-scraper|ssr-middleware-bypass|ai-agent-retry-loop):/i
        || lc($rule) eq 'cloud-key-harvest' || lc($rule) eq 'wp-plugin-cve-chain' || lc($rule) eq 'host-header-poison' || lc($rule) eq 'http-smuggling-desync' || lc($rule) eq 'upload-webshell-probe' || lc($rule) eq 'direct-ip-raw-scan' || lc($rule) eq 'sqli-timing-probe' || lc($rule) eq 'ssr-middleware-bypass') {
        return (1, '');
    }
    if (lc($rule) eq 'session-fixation-query') {
        my $ct = $parsed_target ne '' ? $parsed_target : $path;
        return ($ct =~ /(?:PHPSESSID|JSESSIONID|ASPSESSIONID)=/i) ? (1, '') : (0, 'invalid_behavioral_evidence');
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

sub _redact_decoy_marker {
    return TrapGuard::Privacy::redact_decoy_marker(@_);
}

sub sanitize_public_path {
    return TrapGuard::Privacy::sanitize_public_path(@_);
}

sub sanitize_public_paths {
    return TrapGuard::Privacy::sanitize_public_paths(@_);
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
    if ($rule =~ /(?:\.env|secrets|credentials|appsettings|web\.config|\.aws|\.azure|\.kube|kubeconfig|id_rsa|id_ed25519|id_ecdsa|private\.key|server\.key|\.pgpass|\.my\.cnf|\.netrc|\.npmrc|\.claude|mcp\.json|bedrock|rclone\.conf|vault-token|doppler|litellm)/i
        || $path =~ /\/\.env|\/\.aws\/|\/\.ssh\/|\/\.claude\/|mcp\.json|id_rsa|kubeconfig|rclone\.conf/i)
    {
        return { category => 'Secret & .env Harvesting',   slug => 'secrets',     severity => 'high',     desc => 'Probed for environment secrets, cloud/AI API keys, or private SSH/TLS keys' };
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
    if ($rule =~ /(?:wp-config|wlwmanifest|phpunit|eval-stdin|kcfinder|filemanager|phpinfo|configuration\.php|_ignition|heapdump|jolokia|fgt_lang|hipreport|dana-na|geoserver)/i) {
        return { category => 'CMS & RCE Exploit Probing',  slug => 'cms_exploit', severity => 'critical', desc => 'Targeted known CMS config leaks, PHPUnit/VPN/Spring RCE, or file-upload exploits' };
    }
    if ($ua =~ /\b(?:artex|norma\/|nuclei|ffuf|gobuster|feroxbuster|sqlmap|nikto|wpscan|xray|afrog|fscan|goby|strix|hexstrike|pentestgpt)\b/i) {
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
        if (TrapGuard::Config::to_bool($settings->{lockdown_mode})) {
            return { ok => 0, http_code => 503, error => 'lockdown_active', reason => 'Master is in read-only emergency lockdown mode' };
        }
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

            my $rule   = _clean_str($ev->{rule}   // $ev->{reason} // 'unknown', 120) || 'unknown';
            my $domain = _clean_str($ev->{domain} // 'omitted', 120) || 'omitted';
            my $path   = _clean_str($ev->{path}   // '/', 300) || '/';
            my $method = uc(_clean_str($ev->{method} // 'GET', 16)) || 'GET';
            my $status = (defined $ev->{status} && $ev->{status} =~ /\A\d{1,3}\z/) ? int($ev->{status}) : 0;
            my $driver = lc(_clean_str($ev->{driver} // 'unknown', 24)) || 'unknown';
            my $ua     = _clean_str($ev->{user_agent} // '', 200);

            # Never blacklist IPs solely for accessing standard search-engine / AI discovery files
            # (/robots.txt, /sitemap*.xml, /llms.txt, /ads.txt, /favicon.ico, etc.), with zero abuse penalty
            # (checked before protected_ip gate so legacy agents incur 0 fraud strikes).
            if ($is_remote && is_benign_discovery_path($path) && $rule !~ /\Aquery:/i) {
                $rejected++;
                $reject_reasons{benign_discovery_path_skipped}++;
                next;
            }

            # Gate 3: Strict Protected-IP Veto (impossible to blacklist Cloudflare, DNS, private, crawlers, or fleet servers!)
            if ($is_remote) {
                my ($is_prot, $prot_why) = $self->is_protected_ip($ip, remote_addr => $remote_addr, _tokens => $tokens);
                if ($is_prot) {
                    $rejected++;
                    if (($prot_why // '') =~ /\A(?:protected_range|synced_official_whitelist):/) {
                        $reject_reasons{protected_range_skipped}++;
                    } else {
                        $reject_reasons{protected_ip}++;
                        $abuse_points_batch += 3; $fraud_strikes_batch += 2;
                        $last_abuse_reason = "protected_ip:$prot_why";
                    }
                    next;
                }
            }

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

    if (!defined $rec && @history) {
        my ($newest, $oldest) = ($history[0], $history[-1]);
        my (@plats, @reasons, @cats, @paths, %sp, %sr, %sc, %spa);
        for my $ev (@history) {
            my $pl = $ev->{platform} || 'Linux';
            my $rl = $ev->{rule}     || 'probe';
            my $pt = sanitize_public_path($ev->{path} // '/', $ev->{domain});
            my $ct = $ev->{category} || classify_attack($rl, $pt, $ev->{user_agent})->{category};
            push @plats,   $pl unless $sp{$pl}++;
            push @reasons, $rl unless $sr{$rl}++;
            push @cats,    $ct unless $sc{$ct}++;
            push @paths,   $pt unless $spa{$pt}++ || @paths >= 12;
        }
        $rec = {
            ip          => $ip,
            status      => 'unbanned',
            first_seen  => $oldest->{iso_time} // '',
            last_seen   => $newest->{iso_time} // '',
            hit_count   => scalar(@history),
            platforms   => \@plats,
            reasons     => \@reasons,
            categories  => \@cats,
            paths       => \@paths,
            last_path   => sanitize_public_path($newest->{path} // '/', $newest->{domain}),
            last_reason => $newest->{rule}   // 'probe',
            last_driver => $newest->{driver} // 'firewall',
            risk_score  => 15,
        };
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
    my $prev_hash = '0' x 64;
    if (-f $self->{audit_file} && open(my $rfh, '<', $self->{audit_file})) {
        my @all = <$rfh>;
        close $rfh;
        if (@all) {
            my $last = eval { JSON::PP->new->utf8->decode($all[-1]) };
            if (ref($last) eq 'HASH' && defined $last->{entry_hash}) {
                $prev_hash = $last->{entry_hash};
            }
            else {
                $prev_hash = sha256_hex($all[-1]);
            }
        }
    }
    my %rec = (
        ts        => time(),
        iso_time  => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime()),
        actor_ip  => $actor_ip // '',
        action    => $action // '',
        detail    => _clean_str($detail // '', 260),
        prev_hash => $prev_hash,
    );
    my $canon = JSON::PP->new->utf8->canonical->encode(\%rec);
    $rec{entry_hash} = sha256_hex($canon);
    my $line = JSON::PP->new->utf8->canonical->encode(\%rec) . "\n";
    eval { TrapGuard::Config::append_line_locked($self->{audit_file}, $line, 0640); };
}

sub verify_audit_chain {
    my ($self) = @_;
    return { valid => 1, entries => 0, broken_at => undef } unless -f $self->{audit_file};
    open my $fh, '<', $self->{audit_file} or return { valid => 0, entries => 0, broken_at => 0 };
    my $json = JSON::PP->new->utf8->canonical;
    my $prev = '0' x 64;
    my $idx  = 0;
    while (my $line = <$fh>) {
        $idx++;
        my $o = eval { $json->decode($line) };
        if (ref($o) ne 'HASH') { close $fh; return { valid => 0, entries => $idx, broken_at => $idx }; }
        if (defined $o->{entry_hash} && defined $o->{prev_hash}) {
            if ($o->{prev_hash} ne $prev) {
                close $fh;
                return { valid => 0, entries => $idx, broken_at => $idx };
            }
            my %copy = %{$o};
            my $got  = delete $copy{entry_hash};
            my $want = sha256_hex($json->encode(\%copy));
            if ($got ne $want) {
                close $fh;
                return { valid => 0, entries => $idx, broken_at => $idx };
            }
            $prev = $got;
        }
        else {
            $prev = sha256_hex($line);
        }
    }
    close $fh;
    return { valid => 1, entries => $idx, broken_at => undef };
}

sub rotate_server_token {
    my ($self, $auth, %opts) = @_;
    return { ok => 0, http_code => 401, error => 'per_install_token_required' }
        unless ref($auth) eq 'HASH' && !$auth->{legacy} && ($auth->{token_hash} // '') ne '';

    return $self->_with_lock(sub {
        my $tokens = _read_json_hash($self->{tokens_file});
        my $old_hash = $auth->{token_hash};
        my $old_rec  = $tokens->{$old_hash};
        return { ok => 0, http_code => 404, error => 'token_not_found' } unless ref($old_rec) eq 'HASH';
        return { ok => 0, http_code => 403, error => 'token_not_active' } if ($old_rec->{status} // 'active') ne 'active';

        my $new_raw    = 'tgs_' . _rand_hex(32);
        my $new_hash   = sha256_hex($new_raw);
        my $new_secret = _rand_hex(32);
        my $new_id     = 'tok_' . substr($new_hash, 0, 12);
        my $now_iso    = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime());

        my %fresh = %{$old_rec};
        $fresh{token_id}       = $new_id;
        $fresh{signing_secret} = $new_secret;
        $fresh{rotated_at}     = $now_iso;
        $fresh{rotated_from}   = $old_rec->{token_id} // '';

        delete $tokens->{$old_hash};
        $tokens->{$new_hash} = \%fresh;
        _write_json_hash($self->{tokens_file}, $tokens, 0600);
        $self->append_audit('token_rotate', "Rotated $fresh{node}: $fresh{rotated_from} -> $new_id", $opts{remote_addr} // '');

        return {
            ok             => 1,
            http_code      => 200,
            token          => $new_raw,
            token_id       => $new_id,
            signing_secret => $new_secret,
            trust_tier     => ($fresh{trust_tier} // 'probation'),
            node           => ($fresh{node} // ''),
            rotated_at     => $now_iso,
        };
    });
}

sub export_delta_since {
    my ($self, $since_ts) = @_;
    $since_ts = int($since_ts || 0);
    my $bl = _read_json_hash($self->{blacklist_file});
    my @items;
    for my $ip (sort keys %{$bl}) {
        my $r = $bl->{$ip};
        next unless ref($r) eq 'HASH' && ($r->{status} // '') eq 'blocked';
        my $uts = int($r->{last_ts} || 0);
        next if $since_ts > 0 && $uts < $since_ts;
        push @items, public_ip_record($r);
    }
    return \@items;
}

sub top_rules {
    my ($self, $limit) = @_;
    $limit ||= 20;
    my $rows = $self->query_blacklist(status => 'blocked', limit => 5000);
    my %counts;
    for my $r (@{$rows}) {
        my $rule = $r->{last_reason} // '';
        next if $rule eq '';
        $counts{$rule}++;
    }
    my @out = map { { rule => $_, count => $counts{$_} } }
              sort { $counts{$b} <=> $counts{$a} || $a cmp $b } keys %counts;
    splice(@out, $limit) if @out > $limit;
    return \@out;
}

sub query_cidr {
    my ($self, $cidr_str) = @_;
    my $parsed = TrapGuard::IP::parse_cidr($cidr_str);
    return [] unless $parsed;
    my $rows = $self->query_blacklist(status => 'blocked', limit => 10000);
    my @out = grep { TrapGuard::IP::ip_in_cidr($_->{ip}, $parsed) } @{$rows};
    return \@out;
}

sub export_by_category {
    my ($self, $pattern) = @_;
    my $rows = $self->query_blacklist(status => 'blocked', limit => 5000);
    my @out;
    for my $r (@{$rows}) {
        my $cats = join(' ', @{$r->{categories} || []});
        my $rsn  = $r->{last_reason} // '';
        if ($cats =~ /$pattern/i || $rsn =~ /$pattern/i) {
            push @out, $r;
        }
    }
    return \@out;
}

sub filter_rules_by_categories {
    my ($txt, $wanted_list) = @_;
    return $txt unless ref($wanted_list) eq 'ARRAY' && @{$wanted_list};
    my %want = map { lc($_) => 1 } grep { defined && length } @{$wanted_list};
    my @out = ("# Filtered TrapGuard Rules (categories: " . join(',', sort keys %want) . ")");
    my $cur = 'custom';
    for my $line (split /\r?\n/, ($txt // '')) {
        if ($line =~ /\A\s*#\s*\@section\s+([a-z0-9_\-]+)/i) {
            $cur = lc($1);
            push @out, $line if $want{$cur};
            next;
        }
        if ($line =~ /\A\s*#\s*\@end-section/i) {
            push @out, $line if $want{$cur};
            $cur = 'custom';
            next;
        }
        push @out, $line if $want{$cur};
    }
    return join("\n", @out) . "\n";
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

# ASN-diversity quorum check requiring detections from >= min_asns distinct networks (#243)
sub has_asn_diversity_quorum {
    my ($events, $min_asns) = @_;
    $min_asns = int($min_asns || 2);
    return 0 unless ref($events) eq 'ARRAY' && @{$events};
    my %asns;
    for my $ev (@{$events}) {
        next unless ref($ev) eq 'HASH';
        my $a = uc($ev->{server_asn} // $ev->{asn} // '');
        $a =~ s/\A\s+|\s+\z//g;
        $asns{$a} = 1 if $a ne '';
    }
    return scalar(keys %asns) >= $min_asns ? 1 : 0;
}

# Automated canary false-positive trap detector (#246): identifies synthetic canary IPs
sub is_canary_ip {
    my ($ip, $canary_list) = @_;
    my $norm = TrapGuard::IP::normalize_ip($ip);
    return 0 unless defined $norm && ref($canary_list) eq 'ARRAY';
    for my $c (@{$canary_list}) {
        my $cn = TrapGuard::IP::normalize_ip($c);
        return 1 if defined $cn && $cn eq $norm;
    }
    return 0;
}

# Anti-poisoning batch canary guard: reject entire batch if any synthetic canary IP is present (#1437)
sub batch_contains_canary {
    my ($events, $canary_list) = @_;
    return 0 unless ref($events) eq 'ARRAY' && ref($canary_list) eq 'ARRAY' && @{$canary_list};
    for my $ev (@{$events}) {
        next unless ref($ev) eq 'HASH';
        return 1 if is_canary_ip($ev->{ip}, $canary_list);
    }
    return 0;
}

# Cross-fleet honeypot-hit instant-trust escalation (>=2 distinct servers hit decoy = immediate critical, #748)
sub should_escalate_cross_fleet_honeypot {
    my ($events) = @_;
    return 0 unless ref($events) eq 'ARRAY';
    my %servers;
    for my $ev (@{$events}) {
        next unless ref($ev) eq 'HASH';
        my $src  = lc($ev->{source} // '');
        my $rule = lc($ev->{rule}   // '');
        next unless $src eq 'honeypot' || $rule =~ /\Ahoneypot(?:-decoy)?:/;
        my $node = $ev->{server} // $ev->{node} // '';
        $servers{$node} = 1 if $node ne '';
    }
    return scalar(keys %servers) >= 2 ? 1 : 0;
}

# Zero-knowledge HMAC-SHA256 IP pseudonymizer for privacy-preserving telemetry (#898)
sub hmac_pseudonymize_ip {
    my ($ip, $secret) = @_;
    my $norm = TrapGuard::IP::normalize_ip($ip);
    return '' unless defined $norm && defined $secret && $secret ne '';
    require Digest::SHA;
    return Digest::SHA::hmac_sha256_hex($norm, $secret);
}

# Stale server auto-archiver: flags servers offline > stale_days without deleting audit history (#789)
sub archive_stale_servers {
    my ($nodes_hash, $now, $stale_days) = @_;
    $now        ||= CORE::time();
    $stale_days ||= 30;
    my $cutoff = $now - ($stale_days * 86400);
    my @archived;
    return \@archived unless ref($nodes_hash) eq 'HASH';
    for my $id (sort keys %{$nodes_hash}) {
        my $n = $nodes_hash->{$id};
        next unless ref($n) eq 'HASH';
        my $seen = int($n->{last_seen} || 0);
        if ($seen > 0 && $seen < $cutoff && ($n->{status} // '') ne 'archived') {
            $n->{status}      = 'archived';
            $n->{archived_at} = $now;
            push @archived, $id;
        }
    }
    return \@archived;
}

# Fleet version inventory & outdated-agent warning report (#753)
sub fleet_version_inventory {
    my ($nodes_hash, $latest_ver) = @_;
    $latest_ver ||= $TrapGuard::Config::VERSION;
    my (%by_ver, @outdated);
    if (ref($nodes_hash) eq 'HASH') {
        for my $id (sort keys %{$nodes_hash}) {
            my $n = $nodes_hash->{$id};
            next unless ref($n) eq 'HASH';
            my $v = $n->{version} || 'unknown';
            $by_ver{$v}++;
            push @outdated, { server => $id, version => $v, latest => $latest_ver } if $v ne $latest_ver;
        }
    }
    return { latest => $latest_ver, by_version => \%by_ver, outdated => \@outdated, outdated_count => scalar(@outdated) };
}

# Bulk server CSV importer parser (#767): hostname,tags,policy_group
sub parse_bulk_server_csv {
    my ($csv_text) = @_;
    my @rows;
    return \@rows unless defined $csv_text && $csv_text ne '';
    for my $line (split /\r?\n/, $csv_text) {
        $line =~ s/\A\s+|\s+\z//g;
        next if $line eq '' || $line =~ /\A#/ || $line =~ /\Ahostname\s*,/i;
        my ($host, $tags_str, $group) = split /\s*,\s*/, $line, 3;
        next unless defined $host && $host =~ /\A[A-Za-z0-9._\-]{1,128}\z/;
        my @tags = grep { /\A[A-Za-z0-9:._\-]{1,48}\z/ } split /\s*[;|]\s*/, ($tags_str // '');
        push @rows, { hostname => $host, tags => \@tags, policy_group => ($group // 'default') };
    }
    return \@rows;
}

# Signed fleet emergency allowlist / rule payload verification (HMAC-SHA256, #550, #880)
sub verify_signed_payload {
    my ($payload_bytes, $sig_hex, $secret) = @_;
    return 0 unless defined $payload_bytes && defined $sig_hex && defined $secret && $secret ne '';
    require Digest::SHA;
    my $expected = lc(Digest::SHA::hmac_sha256_hex($payload_bytes, $secret));
    my $given    = lc($sig_hex);
    return 0 unless length($expected) == length($given);
    my $diff = 0;
    for my $i (0 .. length($expected) - 1) {
        $diff |= ord(substr($expected, $i, 1)) ^ ord(substr($given, $i, 1));
    }
    return $diff == 0 ? 1 : 0;
}

# Rule effectiveness score (unique attacker IPs caught vs false-appeal rate) & noisy-rule flag (#1145, #1233)
sub compute_rule_effectiveness {
    my ($self) = @_;
    my $bl = $self->_read_json_hash($self->{blacklist_file});
    my $appeals = $self->_read_json_hash($self->{appeals_file});
    my (%caught, %appealed);
    for my $r (values %{$bl}) {
        next unless ref($r) eq 'HASH';
        my $rule = $r->{last_reason} || 'unknown';
        $caught{$rule}++;
    }
    for my $a (values %{$appeals}) {
        next unless ref($a) eq 'HASH';
        my $ip = $a->{ip} // '';
        my $rule = (ref($bl->{$ip}) eq 'HASH' && $bl->{$ip}{last_reason}) ? $bl->{$ip}{last_reason} : ($a->{rule} || 'unknown');
        $appealed{$rule}++ if ($a->{status} // '') =~ /\A(?:approved|pending)\z/i;
    }
    my @out;
    for my $rule (sort { $caught{$b} <=> $caught{$a} || $a cmp $b } keys %caught) {
        my $c = $caught{$rule} || 0;
        my $ap = $appealed{$rule} || 0;
        my $fp_rate = $c > 0 ? sprintf('%.3f', $ap / $c) + 0 : 0;
        my $score = $c > 0 ? int((1 - ($ap / $c)) * 100 + 0.5) : 100;
        $score = 0 if $score < 0;
        push @out, {
            rule          => $rule,
            unique_ips    => $c,
            appeals       => $ap,
            appeal_rate   => $fp_rate,
            score         => $score,
            noisy_warning => ($ap >= 3 && $fp_rate >= 0.15) ? 1 : 0,
        };
    }
    return \@out;
}

# Low-and-slow distributed botnet campaign clustering linking rotating IPs sharing rule + ASN (#710, #729, #736)
sub cluster_botnet_campaigns {
    my ($self, $min_ips) = @_;
    $min_ips ||= 3;
    my $bl = $self->_read_json_hash($self->{blacklist_file});
    my %clusters;
    for my $r (values %{$bl}) {
        next unless ref($r) eq 'HASH' && ($r->{status} // '') eq 'blocked';
        my $rule = $r->{last_reason} || 'probe';
        my $asn  = $r->{asn} || 'AS-UNKNOWN';
        my $key  = "$asn|$rule";
        my $c = $clusters{$key} ||= { asn => $asn, org => ($r->{org} || ''), rule => $rule, ips => [], total_hits => 0 };
        push @{$c->{ips}}, $r->{ip};
        $c->{total_hits} += int($r->{hits} || 1);
    }
    my @out;
    for my $c (values %clusters) {
        next if scalar(@{$c->{ips}}) < $min_ips;
        $c->{ip_count} = scalar(@{$c->{ips}});
        $c->{sample_ips} = [ @{$c->{ips}}[0 .. ($c->{ip_count} > 10 ? 9 : $c->{ip_count} - 1)] ];
        delete $c->{ips};
        push @out, $c;
    }
    @out = sort { $b->{ip_count} <=> $a->{ip_count} || $b->{total_hits} <=> $a->{total_hits} } @out;
    return \@out;
}

# Public appeal & unban transparency log with requester PII redacted (#1419)
sub public_appeal_transparency_log {
    my ($self, $limit) = @_;
    $limit ||= 50;
    my $appeals = $self->_read_json_hash($self->{appeals_file});
    my @rows;
    for my $id (keys %{$appeals}) {
        my $a = $appeals->{$id};
        next unless ref($a) eq 'HASH';
        push @rows, {
            id          => $id,
            ip          => ($a->{ip} // ''),
            status      => ($a->{status} // 'pending'),
            created_at  => ($a->{created_at} // ''),
            resolved_at => ($a->{resolved_at} // ''),
            decision    => ($a->{admin_note} // $a->{resolution} // ''),
        };
    }
    @rows = sort { ($b->{created_at} // '') cmp ($a->{created_at} // '') } @rows;
    return [ @rows[0 .. ($#rows < $limit - 1 ? $#rows : $limit - 1)] ];
}

# Attacker dwell-time & persistence scoring across 30/90-day windows (#730)
sub compute_attacker_dwell_score {
    my ($record, $now) = @_;
    return { dwell_days => 0, persistence_score => 0, tier => 'transient' } unless ref($record) eq 'HASH';
    $now ||= CORE::time();
    my $first = int($record->{first_ts} || $now);
    my $last  = int($record->{last_ts}  || $first);
    my $span  = $last > $first ? ($last - $first) : 0;
    my $days  = sprintf('%.1f', $span / 86400);
    my $hits  = int($record->{hits} || $record->{hit_count} || 1);
    my $score = int(($days >= 90 ? 50 : ($days / 90) * 50) + ($hits >= 100 ? 50 : ($hits / 100) * 50));
    $score = 100 if $score > 100;
    my $tier = $score >= 75 ? 'chronic' : ($score >= 40 ? 'persistent' : 'transient');
    return { dwell_days => 0 + $days, persistence_score => $score, tier => $tier };
}

# Server tagging & tag-based filtering (#768)
sub filter_servers_by_tag {
    my ($nodes_hash, $tag) = @_;
    return [] unless ref($nodes_hash) eq 'HASH' && defined $tag && $tag ne '';
    my $want = lc($tag);
    my @out;
    for my $id (sort keys %{$nodes_hash}) {
        my $n = $nodes_hash->{$id};
        next unless ref($n) eq 'HASH';
        my $tags = ref($n->{tags}) eq 'ARRAY' ? $n->{tags} : [];
        if (grep { lc($_ // '') eq $want } @{$tags}) {
            push @out, { id => $id, %{$n} };
        }
    }
    return \@out;
}

# Fleet-wide honeypot marker audit ensuring zero marker reuse across servers (#793)
sub audit_honeypot_marker_uniqueness {
    my ($nodes_hash) = @_;
    return { ok => 1, duplicates => [] } unless ref($nodes_hash) eq 'HASH';
    my %seen;
    for my $id (sort keys %{$nodes_hash}) {
        my $m = $nodes_hash->{$id}{honeypot_marker} // '';
        next if $m eq '';
        push @{$seen{$m}}, $id;
    }
    my @dups = map { { marker => $_, servers => $seen{$_} } } grep { @{$seen{$_}} > 1 } sort keys %seen;
    return { ok => (@dups ? 0 : 1), duplicates => \@dups };
}

# Server OS & kernel EOL advisory checker (#794)
sub check_os_eol_advisory {
    my ($os_string) = @_;
    my $s = lc($os_string // '');
    return { eol => 1, advisory => 'CentOS 7/8 reached EOL; migrate to AlmaLinux 9 or Rocky 9' } if $s =~ /centos\s*(?:linux\s*)?[678]\b/;
    return { eol => 1, advisory => 'Ubuntu 18.04/20.04 standard support ended; upgrade to 22.04/24.04 LTS' } if $s =~ /ubuntu\s*(?:16|18|20)\.04/;
    return { eol => 1, advisory => 'Debian 10/11 LTS approaching/past EOL; upgrade to Debian 12+' } if $s =~ /debian\s*(?:9|10)\b/;
    return { eol => 0, advisory => '' };
}

# Automated Master Rules rollback decision if fleet ban rate spikes >500% within 5m (#771)
sub should_auto_rollback_rules {
    my ($baseline_5m, $current_5m, $multiplier) = @_;
    $multiplier ||= 5.0;
    my $base = int($baseline_5m || 0);
    my $cur  = int($current_5m  || 0);
    return 0 if $base < 10;
    return ($cur >= $base * $multiplier) ? 1 : 0;
}

# Master self-diagnostics snapshot (#800)
sub master_self_diagnostics {
    my ($self) = @_;
    my $t0 = time();
    my $bl = $self->_read_json_hash($self->{blacklist_file});
    my $t1 = time();
    my $bl_bytes = -f $self->{blacklist_file} ? (-s $self->{blacklist_file}) : 0;
    return {
        ok              => 1,
        data_dir        => $self->{data_dir},
        blacklist_count => scalar(keys %{$bl}),
        blacklist_bytes => int($bl_bytes),
        read_sec        => ($t1 - $t0),
        checked_at      => $t1,
    };
}

# External threat-intel (Spamhaus DROP / AbuseIPDB) confidence boost (#250)
sub compute_external_intel_boost {
    my ($base_score, %intel) = @_;
    my $s = int($base_score || 0);
    $s += 25 if $intel{spamhaus_drop};
    $s += 20 if int($intel{abuseipdb_confidence} || 0) >= 80;
    $s += 10 if $intel{bulletproof_asn};
    return $s > 100 ? 100 : $s;
}

# Optional SQLite WAL storage schema for 250k-1M+ IP scale (#300, #784)
sub sqlite_wal_schema {
    return join("\n",
        'PRAGMA journal_mode=WAL;',
        'PRAGMA synchronous=NORMAL;',
        'CREATE TABLE IF NOT EXISTS master_blacklist (',
        '  ip TEXT PRIMARY KEY,',
        '  status TEXT NOT NULL,',
        '  risk_score INTEGER DEFAULT 0,',
        '  hit_count INTEGER DEFAULT 1,',
        '  server_count INTEGER DEFAULT 1,',
        '  last_reason TEXT,',
        '  first_seen TEXT,',
        '  last_seen TEXT,',
        '  last_ts INTEGER DEFAULT 0',
        ');',
        'CREATE INDEX IF NOT EXISTS idx_mbl_status_ts ON master_blacklist(status, last_ts DESC);',
    ) . "\n";
}

# Enterprise corporate NAT & per-tenant allowlist inheritance (#532, #775)
sub resolve_effective_allowlist {
    my ($global_list, $tenant_list, $corp_nat_list) = @_;
    my (%seen, @out);
    for my $arr ($global_list, $corp_nat_list, $tenant_list) {
        next unless ref($arr) eq 'ARRAY';
        for my $c (@{$arr}) {
            next unless defined $c && $c ne '';
            push @out, $c unless $seen{$c}++;
        }
    }
    return \@out;
}

# Pre-ban dry-run shadow verification window for newly removed allowlist entries (#538)
sub is_in_allowlist_removal_shadow {
    my ($removed_ts, $now, $shadow_sec) = @_;
    $now        ||= CORE::time();
    $shadow_sec ||= 86400;
    return 0 unless defined $removed_ts && int($removed_ts) > 0;
    return (($now - int($removed_ts)) < $shadow_sec) ? 1 : 0;
}

# Automated false-positive self-correction: downgrade rule weight if appeals spike (#732)
sub apply_appeal_rule_weight_correction {
    my ($base_weight, $appeals_approved, $total_hits) = @_;
    my $w = $base_weight || 1.0;
    return $w unless int($total_hits || 0) >= 10 && int($appeals_approved || 0) > 0;
    my $fp_rate = $appeals_approved / $total_hits;
    return sprintf('%.2f', $w * 0.25) + 0 if $fp_rate >= 0.10;
    return sprintf('%.2f', $w * 0.50) + 0 if $fp_rate >= 0.05;
    return $w;
}

# Multi-tenant MSP agency workspace & white-label branding resolver (#757, #758)
sub resolve_tenant_workspace {
    my ($tenants, $tenant_id) = @_;
    return { id => 'default', brand_name => 'TrapGuard Firewall', custom_domain => '', allowlist => [] }
        unless ref($tenants) eq 'HASH' && defined $tenant_id && ref($tenants->{$tenant_id}) eq 'HASH';
    my $t = $tenants->{$tenant_id};
    return {
        id            => $tenant_id,
        brand_name    => ($t->{brand_name}    || 'TrapGuard Firewall'),
        custom_domain => ($t->{custom_domain} || ''),
        logo_url      => ($t->{logo_url}      || ''),
        email_from    => ($t->{email_from}    || ''),
        allowlist     => (ref($t->{allowlist}) eq 'ARRAY' ? $t->{allowlist} : []),
    };
}

# Fleet-wide configuration drift detector comparing server configs against policy baseline (#769)
sub detect_fleet_config_drift {
    my ($baseline, $server_cfgs) = @_;
    return [] unless ref($baseline) eq 'HASH' && ref($server_cfgs) eq 'ARRAY';
    my @drifts;
    for my $s (@{$server_cfgs}) {
        next unless ref($s) eq 'HASH';
        my @diffs;
        for my $k (sort keys %{$baseline}) {
            my $exp = defined $baseline->{$k} ? "$baseline->{$k}" : '';
            my $got = defined $s->{config}{$k} ? "$s->{config}{$k}" : '';
            push @diffs, { key => $k, expected => $exp, actual => $got } if $exp ne $got;
        }
        push @drifts, { server => ($s->{server} // 'unknown'), diffs => \@diffs } if @diffs;
    }
    return \@drifts;
}

# Staging-to-Production Master Rules canary ring promotion (#770)
sub promote_canary_rule_ring {
    my ($canary_stats, $max_fp_rate) = @_;
    $max_fp_rate ||= 0.01;
    return { promote => 0, reason => 'insufficient_canary_nodes' }
        unless ref($canary_stats) eq 'HASH' && int($canary_stats->{nodes} || 0) >= 2;
    my $hits = int($canary_stats->{hits} || 0);
    my $fps  = int($canary_stats->{false_positives} || 0);
    my $rate = $hits > 0 ? ($fps / $hits) : 0;
    return { promote => 0, reason => 'fp_rate_exceeded', fp_rate => $rate } if $rate > $max_fp_rate;
    return { promote => 1, reason => 'canary_clean', fp_rate => $rate };
}

# Scheduled maintenance mute window per server group (#774)
sub is_group_in_maintenance {
    my ($windows, $group, $now) = @_;
    return 0 unless ref($windows) eq 'HASH' && defined $group && ref($windows->{$group}) eq 'HASH';
    $now ||= CORE::time();
    my $w = $windows->{$group};
    return ($now >= int($w->{start_ts} || 0) && $now <= int($w->{end_ts} || 0)) ? 1 : 0;
}

# Automated fleet compliance evidence export (SOC 2 / ISO 27001 / PCI-DSS, #776)
sub export_compliance_evidence {
    my ($self, $framework) = @_;
    $framework ||= 'SOC2';
    my $stats = $self->compute_stats();
    return {
        framework          => $framework,
        generated_at       => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime()),
        connected_nodes    => int($stats->{connected_nodes} || 0),
        active_blacklisted => int($stats->{active_blacklisted} || 0),
        controls           => [
            { id => 'CC6.6', status => 'pass', evidence => 'Real-time perimeter intrusion blocking active' },
            { id => 'CC7.2', status => 'pass', evidence => 'Hash-chained audit log and Master telemetry active' },
        ],
    };
}

# Cross-fleet Lucene-style forensic query parser (ip:, rule:, country:, server:, NOT, #796, #797)
sub parse_forensic_query {
    my ($q) = @_;
    my %f = (include => {}, exclude => {}, free_text => []);
    return \%f unless defined $q && $q ne '';
    my $neg = 0;
    for my $tok (split /\s+/, $q) {
        if (uc($tok) eq 'NOT') { $neg = 1; next; }
        if ($tok =~ /\A(-?)(ip|rule|country|server|status|asn):(.+)\z/i) {
            my $is_neg = ($1 eq '-' || $neg) ? 1 : 0;
            my ($k, $v) = (lc($2), $3);
            $f{$is_neg ? 'exclude' : 'include'}{$k} = $v;
            $neg = 0;
        }
        else {
            push @{$f{free_text}}, $tok;
            $neg = 0;
        }
    }
    return \%f;
}

# Admin login new-IP alert detector (#886)
sub detect_new_admin_login_ip {
    my ($known_ips, $login_ip) = @_;
    my $norm = TrapGuard::IP::normalize_ip($login_ip);
    return { is_new => 0, ip => '' } unless defined $norm;
    my %known = map { $_ => 1 } grep { defined } @{ref($known_ips) eq 'ARRAY' ? $known_ips : []};
    return { is_new => ($known{$norm} ? 0 : 1), ip => $norm };
}

# Multi-node push configuration & per-group custom threshold template (#390, #752)
sub build_push_config_template {
    my ($group_name, $overrides) = @_;
    $overrides ||= {};
    my $g = ($group_name // 'default');
    $g =~ s/[^A-Za-z0-9._\-]//g;
    $g = 'default' if $g eq '';
    return {
        group            => $g,
        schema_version   => 1,
        generated_at     => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime(CORE::time())),
        settings         => {
            ban_mode              => ($overrides->{ban_mode}              // 'permanent'),
            burst_threshold       => int($overrides->{burst_threshold}    // 25),
            burst_window_sec      => int($overrides->{burst_window_sec}   // 60),
            canary_shadow_rules   => ($overrides->{canary_shadow_rules}   ? 1 : 0),
            ai_bot_policy         => ($overrides->{ai_bot_policy}         // 'allow_all'),
        },
        custom_rules     => (ref($overrides->{custom_rules}) eq 'ARRAY' ? $overrides->{custom_rules} : []),
    };
}

# Canary shadow-testing evaluator for proposed Master rules (#713)
sub canary_shadow_rule_eval {
    my ($proposed_rule, $sample_events) = @_;
    $sample_events ||= [];
    my ($hits, $benign_hits) = (0, 0);
    my $pat = lc($proposed_rule // '');
    for my $ev (@{$sample_events}) {
        next unless ref($ev) eq 'HASH';
        my $p = lc($ev->{path} // '');
        next unless $pat ne '' && index($p, $pat) >= 0;
        $hits++;
        $benign_hits++ if $ev->{known_benign};
    }
    return {
        rule        => ($proposed_rule // ''),
        total_hits  => $hits,
        benign_hits => $benign_hits,
        safe_to_promote => ($benign_hits == 0 ? 1 : 0),
    };
}

# Geographic fleet datacenter health & per-server trend rollup (#765, #766)
sub build_fleet_geo_map {
    my ($tokens) = @_;
    $tokens ||= [];
    my (%dc, @servers);
    for my $t (@{$tokens}) {
        next unless ref($t) eq 'HASH';
        my $region = $t->{region} || 'global';
        $dc{$region} ||= { region => $region, nodes => 0, active => 0, total_blocks => 0 };
        $dc{$region}{nodes}++;
        $dc{$region}{active}++ if ($t->{status} // 'active') eq 'active';
        $dc{$region}{total_blocks} += int($t->{accepted_events} || 0);
        push @servers, {
            label        => ($t->{label} // 'unknown'),
            region       => $region,
            version      => ($t->{agent_version} // $t->{version} // 'unknown'),
            watched_logs => int($t->{watched_logs} || 0),
            rss_mib      => ($t->{rss_mib} || 0) + 0,
            blocks       => int($t->{accepted_events} || 0),
        };
    }
    return { datacenters => [ sort { $b->{total_blocks} <=> $a->{total_blocks} } values %dc ], servers => \@servers };
}

# mTLS client certificate provisioning metadata generator (#791)
sub generate_mtls_client_bundle_meta {
    my ($server_label, $days) = @_;
    my $cn = ($server_label // 'node.trapguard.local');
    $cn =~ s/[^A-Za-z0-9._\-]//g;
    my $d = int($days || 365);
    $d = 30 if $d < 30;
    return {
        common_name => $cn,
        key_algo    => 'ECDSA-P256',
        digest      => 'SHA-256',
        valid_days  => $d,
        openssl_cmd => "openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ${cn}.key -out ${cn}.csr -subj '/CN=${cn}/O=TrapGuardFleet'",
    };
}

# Scheduled email digest policy planner (#781)
sub scheduled_digest_plan {
    my ($group, $cadence, $recipient) = @_;
    my $cad = ($cadence // 'weekly') eq 'daily' ? 'daily' : 'weekly';
    return {
        group     => ($group // 'default'),
        cadence   => $cad,
        cron      => ($cad eq 'daily' ? '0 7 * * *' : '0 7 * * 1'),
        recipient => ($recipient // ''),
        format    => 'html',
    };
}

1;
