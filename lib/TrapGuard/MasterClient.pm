package TrapGuard::MasterClient;

use strict;
use warnings;
use Fcntl qw(:flock);
use File::Basename qw(dirname);
use File::Path qw(make_path);
use POSIX qw(strftime uname WNOHANG);
use Digest::SHA qw(sha256_hex hmac_sha256_hex);
use JSON::PP ();
use HTTP::Tiny ();

use TrapGuard::Config ();
use TrapGuard::LogDiscovery ();
use TrapGuard::RuleEngine ();
use TrapGuard::Privacy ();

# Non-blocking agent reporter for TrapGuard Master Server.
#
# Design:
#   - Every local block/unban is appended to a durable local spool file
#     (master_queue.jsonl) in <0.2ms so local firewall blocking is NEVER
#     delayed by network latency or a down Master server.
#   - Flushed asynchronously (or synchronously in tests / CLI) in batches of
#     up to 100 events via POST <master_url>/api/v1/events with Bearer auth.
#   - If the Master server is temporarily unreachable, queued events remain
#     safely spooled (capped at 5,000 events) and auto-drain when it returns.

my $MAX_QUEUE_EVENTS = 5000;
my $BATCH_SIZE       = 25;

sub new {
    my ($class, %opts) = @_;
    my $cfg = $opts{config} || {};
    my (undef, $host) = uname();
    my $node = (defined $cfg->{master_node_name} && $cfg->{master_node_name} ne '')
        ? $cfg->{master_node_name}
        : ($host || 'trapguard-node');

    my $url = $cfg->{master_url} // '';
    $url =~ s{/+\z}{};
    my $rules_url = $cfg->{master_rules_url} // '';
    if ($rules_url eq '' && $url ne '') {
        $rules_url = "$url/feeds/rules.txt";
    }
    my $plat = $opts{platform} || TrapGuard::LogDiscovery::detect_platform()->{label} || 'Linux';
    my $dpaths = TrapGuard::Config::default_paths();

    return bless {
        config           => $cfg,
        enabled          => TrapGuard::Config::to_bool($cfg->{master_enabled}),
        auto_register    => TrapGuard::Config::to_bool($cfg->{master_auto_register}),
        rules_sync       => TrapGuard::Config::to_bool($cfg->{master_rules_sync}),
        url              => $url,
        rules_url        => $rules_url,
        api_key          => $cfg->{master_api_key}        // '',
        signing_secret   => $cfg->{master_signing_secret} // '',
        token_id         => $cfg->{master_token_id}       // '',
        trust_tier       => $cfg->{master_trust_tier}     // '',
        install_id       => $cfg->{server_install_id}     // '',
        node_name        => $node,
        platform         => $plat,
        checkin_hour_utc => defined $cfg->{master_checkin_hour_utc} ? int($cfg->{master_checkin_hour_utc}) : 0,
        timeout_sec      => int($cfg->{master_timeout_sec} || 6),
        queue_file       => $opts{queue_file}       || $dpaths->{master_queue_file},
        master_rules_file=> $opts{master_rules_file}|| $dpaths->{master_rules_file},
        meta_file        => $opts{meta_file}        || $dpaths->{master_meta_file},
        logger           => $opts{logger}           || sub { },
        _flush_pid       => undef,
        _sync_pid        => undef,
    }, $class;
}

# mTLS client-certificate SSL_options builder for enterprise fleet nodes (#244)
sub build_mtls_ssl_options {
    my ($cfg) = @_;
    return {} unless ref($cfg) eq 'HASH';
    my %ssl;
    $ssl{SSL_ca_file}   = $cfg->{mtls_ca_file}   if defined $cfg->{mtls_ca_file}   && $cfg->{mtls_ca_file}   ne '' && -r $cfg->{mtls_ca_file};
    $ssl{SSL_cert_file} = $cfg->{mtls_cert_file} if defined $cfg->{mtls_cert_file} && $cfg->{mtls_cert_file} ne '' && -r $cfg->{mtls_cert_file};
    $ssl{SSL_key_file}  = $cfg->{mtls_key_file}  if defined $cfg->{mtls_key_file}  && $cfg->{mtls_key_file}  ne '' && -r $cfg->{mtls_key_file};
    return \%ssl;
}

# Extract Master-echoed outbound NAT gateway IP for automatic self-protection (#541)
sub extract_nat_egress_ip {
    my ($resp) = @_;
    return undef unless ref($resp) eq 'HASH';
    for my $k (qw(egress_ip remote_ip client_ip server_ip)) {
        next unless defined $resp->{$k} && $resp->{$k} ne '';
        my $norm = TrapGuard::IP::normalize_ip($resp->{$k});
        return $norm if defined $norm && !TrapGuard::IP::is_bogon_ip($norm);
    }
    return undef;
}

sub _rand_nonce {
    my $hex = '';
    if (open my $ur, '<', '/dev/urandom') {
        binmode($ur);
        my $buf;
        $hex = unpack('H*', $buf) if read($ur, $buf, 12);
        close $ur;
    }
    $hex = substr(sha256_hex($$ . time() . rand() . {}), 0, 24) if length($hex) < 24;
    return $hex;
}

sub signed_headers {
    my ($self, $raw_body) = @_;
    my %h = (
        'Content-Type'  => 'application/json',
        'Authorization' => 'Bearer ' . $self->{api_key},
        'User-Agent'    => "TrapGuard/$TrapGuard::Config::VERSION",
    );
    $h{'X-TrapGuard-Token-Id'} = $self->{token_id} if defined $self->{token_id} && $self->{token_id} ne '';

    if (defined $self->{signing_secret} && $self->{signing_secret} ne '') {
        my $ts    = time();
        my $nonce = _rand_nonce();
        my $sig   = hmac_sha256_hex("$ts\n$nonce\n$raw_body", $self->{signing_secret});
        $h{'X-TrapGuard-Timestamp'} = "$ts";
        $h{'X-TrapGuard-Nonce'}     = $nonce;
        $h{'X-TrapGuard-Signature'} = $sig;
    }
    return \%h;
}

# Obtain a unique per-install server token (`tgs_...`) + HMAC signing secret from Master.
# Returns ($ok, $message, $resp_hash).
sub register_server {
    my ($self, %opts) = @_;
    my $url = $opts{url} || $self->{url};
    $url =~ s{/+\z}{};
    return (0, 'Master URL is empty', {}) unless defined $url && $url ne '';

    my (undef, $host) = uname();
    my $disc = TrapGuard::LogDiscovery::detect_platform();
    my $node = $opts{node} || $self->{node_name} || $host || 'trapguard-node';
    my $inst = $opts{install_id} || $self->{install_id} || ('tgid_' . _rand_nonce());

    my %payload = (
        node       => $node,
        hostname   => $host || $node,
        install_id => $inst,
        platform   => $opts{platform} || $disc->{label} || $self->{platform},
        panel      => $opts{panel}    || $disc->{panel} || 'Standalone Linux',
        driver     => $opts{driver}   || 'auto',
        version    => $TrapGuard::Config::VERSION,
    );
    my $ekey = $opts{enrollment_key} // '';
    $payload{enrollment_key} = $ekey if $ekey ne '';

    my $json = JSON::PP->new->utf8;
    my $http = HTTP::Tiny->new(timeout => $self->{timeout_sec}, verify_SSL => 0);
    my %hdrs = (
        'Content-Type' => 'application/json',
        'User-Agent'   => "TrapGuard/$TrapGuard::Config::VERSION",
    );
    $hdrs{'Authorization'} = "Bearer $ekey" if $ekey ne '';

    my $res = $http->post("$url/api/v1/register", {
        headers => \%hdrs,
        content => $json->encode(\%payload),
    });

    my $parsed = eval { $json->decode($res->{content} // '') } || {};
    if (!$res->{success} || !$parsed->{ok} || !($parsed->{token} // '')) {
        my $why = $parsed->{reason} || $parsed->{error} || "HTTP $res->{status} $res->{reason}";
        return (0, "Server registration failed ($url/api/v1/register): $why", $parsed);
    }

    $self->{url}            = $url;
    $self->{api_key}        = $parsed->{token};
    $self->{signing_secret} = $parsed->{signing_secret} // '';
    $self->{token_id}       = $parsed->{token_id}       // '';
    $self->{trust_tier}     = $parsed->{trust_tier}     // 'probation';
    $self->{node_name}      = $parsed->{node}           || $node;
    $self->{install_id}     = $inst;
    $self->{enabled}        = 1;

    return (
        1,
        "Registered unique server token $self->{token_id} for '$self->{node_name}' (tier: " . uc($self->{trust_tier}) . ")",
        $parsed,
    );
}

# Zero-downtime server token rotation: exchanges current valid token for a new tgs_<64hex> + HMAC secret.
sub rotate_token {
    my ($self) = @_;
    return (0, 'Master reporting is not configured', {}) unless $self->{url} ne '' && $self->{api_key} ne '';
    my $raw = JSON::PP->new->utf8->canonical->encode({
        node     => $self->{node_name},
        token_id => $self->{token_id},
    });
    my $http = HTTP::Tiny->new(timeout => $self->{timeout_sec}, verify_SSL => 0);
    my $res  = $http->post("$self->{url}/api/v1/token/rotate", {
        headers => $self->signed_headers($raw),
        content => $raw,
    });
    my $obj = eval { JSON::PP->new->utf8->decode($res->{content} // '') };
    if (!$res->{success} || ref($obj) ne 'HASH' || !$obj->{ok} || ($obj->{token} // '') eq '') {
        my $err = (ref($obj) eq 'HASH' && $obj->{error}) ? $obj->{error} : "HTTP $res->{status}";
        return (0, "Token rotation failed ($err)", {});
    }
    $self->{api_key}        = $obj->{token};
    $self->{signing_secret} = $obj->{signing_secret} // $self->{signing_secret};
    $self->{token_id}       = $obj->{token_id}       // $self->{token_id};
    return (1, "Rotated server token cleanly (token_id=$self->{token_id})", $obj);
}

sub rules_sync_enabled {
    my ($self) = @_;
    return ($self->{rules_sync} && defined $self->{rules_url} && $self->{rules_url} ne '') ? 1 : 0;
}

sub read_meta {
    my ($self) = @_;
    my $f = $self->{meta_file};
    return {} unless defined $f && -f $f;
    my $obj = eval { JSON::PP->new->utf8->decode(TrapGuard::Config::read_text_file($f)) };
    return ref($obj) eq 'HASH' ? $obj : {};
}

sub write_meta {
    my ($self, $meta) = @_;
    my $f = $self->{meta_file};
    return 0 unless defined $f && $f ne '';
    eval { TrapGuard::Config::write_file_atomic($f, JSON::PP->new->utf8->canonical->pretty->encode($meta), 0640); };
    return $@ ? 0 : 1;
}

# Deterministic 0..899 second jitter offset from node_name so fleets checking in
# at midnight UTC spread smoothly over 00:00..00:15 instead of thundering-herding.
sub checkin_jitter_sec {
    my ($self) = @_;
    my $hex = substr(sha256_hex($self->{node_name} || 'node'), 0, 8);
    return hex($hex) % 900;
}

sub is_daily_window_due {
    my ($self, $now) = @_;
    $now //= time();
    my ($sec, $min, $hour, $mday, $mon, $year) = gmtime($now);
    my $today = sprintf('%04d-%02d-%02d', $year + 1900, $mon + 1, $mday);

    my $meta = $self->read_meta();
    my $last_day = $meta->{last_daily_date} // '';
    return 0 if $last_day eq $today;

    my $target_hour = int($self->{checkin_hour_utc} || 0);
    my $sec_of_day  = $hour * 3600 + $min * 60 + $sec;
    my $target_sec  = $target_hour * 3600 + $self->checkin_jitter_sec();
    return ($sec_of_day >= $target_sec) ? 1 : 0;
}

# Fetch & strictly validate the latest Master Rules list from the website/Master.
# Returns ($ok, $changed, $message, $rule_count).
sub sync_rules {
    my ($self, %opts) = @_;
    my $url = $opts{url} || $self->{rules_url};
    return (0, 0, 'Master rules URL is empty', 0) unless defined $url && $url ne '';

    my $fetcher = $opts{fetcher};
    my ($ok_http, $body, $reason);
    if (ref($fetcher) eq 'CODE') {
        ($ok_http, $body, $reason) = $fetcher->($url);
    }
    else {
        my $http = HTTP::Tiny->new(timeout => $self->{timeout_sec}, verify_SSL => 0);
        my %hdrs = ('User-Agent' => "TrapGuard/$TrapGuard::Config::VERSION");
        $hdrs{'Authorization'} = 'Bearer ' . $self->{api_key} if $self->{api_key} ne '';
        my $res = $http->get($url, { headers => \%hdrs });
        ($ok_http, $body, $reason) = ($res->{success} ? 1 : 0, $res->{content} // '', "HTTP $res->{status} $res->{reason}");
    }

    return (0, 0, "Failed fetching Master rules from $url: $reason", 0) unless $ok_http;
    return (0, 0, "Rejected HTML/non-rules response from $url", 0) if $body =~ /<\s*(?:!DOCTYPE|html|head|body)\b/i;

    my ($valid, $errs, $count) = TrapGuard::RuleEngine::validate_rules_text($body, 1);
    if (!$valid) {
        return (0, 0, 'Master rules validation failed (kept previous rules): ' . join('; ', @{$errs}[0 .. ($#{$errs} > 2 ? 2 : $#{$errs})]), 0);
    }
    if ($count < 10) {
        return (0, 0, "Master rules list too small ($count rules; minimum 10 required) — kept previous rules", 0);
    }

    my $sha  = sha256_hex($body);
    my $pin  = lc($self->{config}{master_rules_pin_sha256} // '');
    if ($pin ne '' && lc($sha) ne $pin) {
        return (1, 0, "Master rules pinned to sha256:" . substr($pin, 0, 12) . " (upstream is " . substr($sha, 0, 12) . "); kept pinned rules", $count);
    }

    my $meta = $self->read_meta();
    my $changed = (($meta->{rules_sha256} // '') ne $sha || !-f $self->{master_rules_file}) ? 1 : 0;

    if ($changed) {
        # Optional automatic shadow-mode testing for newly downloaded Master rules before enforcement
        my $shadow_sec = int($self->{config}{master_rules_shadow_sec} || 0);
        if ($shadow_sec > 0 && -f $self->{master_rules_file}) {
            my $old_txt = TrapGuard::Config::read_text_file($self->{master_rules_file});
            my %old_set = map { lc($_) => 1 } grep { $_ ne '' && substr($_, 0, 1) ne '#' } map { s/\A\s+|\s+\z//gr } split /\r?\n/, $old_txt;
            my $until = time() + $shadow_sec;
            my %new_shadow;
            for my $ln (split /\r?\n/, $body) {
                $ln =~ s/\A\s+|\s+\z//g;
                next if $ln eq '' || substr($ln, 0, 1) eq '#';
                $new_shadow{lc($ln)} = $until unless $old_set{lc($ln)};
            }
            if (%new_shadow) {
                my $sfile = File::Spec->catfile(dirname($self->{master_rules_file}), 'master_shadow_rules.json');
                eval { TrapGuard::Config::write_file_atomic($sfile, TrapGuard::Config::json_codec(0)->encode(\%new_shadow) . "\n", 0640); };
            }
        }
        TrapGuard::Config::write_file_atomic($self->{master_rules_file}, $body, 0640);
    }

    my $now = time();
    $meta->{rules_sha256}    = $sha;
    $meta->{rules_count}     = $count;
    $meta->{rules_url}       = $url;
    $meta->{rules_synced_at} = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now));
    $meta->{rules_synced_ts} = $now;
    $self->write_meta($meta);

    my $msg = $changed
        ? "Synced $count updated Master rules from $url (sha256:" . substr($sha, 0, 12) . ")"
        : "Master rules already up to date ($count rules, sha256:" . substr($sha, 0, 12) . ")";
    return (1, $changed, $msg, $count);
}

# Register / check in this server with the Master Admin Panel (usually midnight UTC).
# Returns ($ok, $message, $response_hash).
sub checkin {
    my ($self, %telemetry) = @_;
    return (0, 'Master reporting is disabled or missing URL/API key', {}) unless $self->is_enabled();

    my (undef, $host) = uname();
    my $disc = TrapGuard::LogDiscovery::detect_platform();
    my $now  = time();

    my %payload = (
        node           => $self->{node_name},
        hostname       => $host || $self->{node_name},
        platform       => $telemetry{platform}       || $disc->{label} || $self->{platform},
        panel          => $telemetry{panel}          || $disc->{panel} || 'Standalone Linux',
        webservers     => $telemetry{webservers}     || $disc->{webservers} || [],
        driver         => $telemetry{driver}         || 'auto',
        version        => $TrapGuard::Config::VERSION,
        rules_count    => int($telemetry{rules_count}    || 0),
        watched_logs   => int($telemetry{watched_logs}   || 0),
        blocked_24h    => int($telemetry{blocked_24h}    || 0),
        total_blocked  => int($telemetry{total_blocked}  || 0),
        honeypot_sites => int($telemetry{honeypot_sites} || 0),
        dry_run        => $telemetry{dry_run} ? JSON::PP::true : JSON::PP::false,
        enabled        => (defined $telemetry{enabled} ? $telemetry{enabled} : 1) ? JSON::PP::true : JSON::PP::false,
        ts             => $now,
        iso_time       => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now)),
    );

    my $endpoint = $self->{url} . '/api/v1/checkin';
    my $json     = JSON::PP->new->utf8;
    my $http     = HTTP::Tiny->new(timeout => $self->{timeout_sec}, verify_SSL => 0);
    my $raw_body = $json->encode(\%payload);

    my $res = $http->post($endpoint, {
        headers => $self->signed_headers($raw_body),
        content => $raw_body,
    });

    if (!$res->{success}) {
        return (0, "Master check-in failed (HTTP $res->{status} $res->{reason})", {});
    }

    my $parsed = eval { $json->decode($res->{content}) } || {};
    my $meta = $self->read_meta();
    $meta->{last_checkin_at} = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now));
    $meta->{last_checkin_ts} = $now;
    $meta->{last_daily_date} = strftime('%Y-%m-%d', gmtime($now));
    $self->write_meta($meta);

    return (1, "Registered/checked in server '$self->{node_name}' with $self->{url}", $parsed);
}

sub is_enabled {
    my ($self) = @_;
    return ($self->{enabled} && $self->{url} ne '' && $self->{api_key} ne '') ? 1 : 0;
}

sub enqueue {
    my ($self, $record) = @_;
    return 0 unless $self->is_enabled();
    return 0 unless ref($record) eq 'HASH' && defined $record->{ip};
    # Remote agents only submit block detections, never global unbans
    return 0 if lc($record->{action} // '') eq 'unban';

    # Privacy-by-design: omit customer domain names and redact any detected site names,
    # emails, or usernames from path, message, and log_excerpt BEFORE leaving the server.
    my $ctx_dom  = defined $record->{source_domain} ? $record->{source_domain} : ($record->{domain} // '');
    my $ctx_user = $record->{source_user} // '';
    my $safe_path    = substr(TrapGuard::Privacy::sanitize_public_path($record->{path} // '/', $ctx_dom, $ctx_user), 0, 300);
    my $safe_msg     = TrapGuard::Privacy::sanitize_outbound_message($record->{message} // '', $ctx_dom, $ctx_user);
    my $safe_excerpt = TrapGuard::Privacy::sanitize_log_excerpt($record->{log_excerpt} // '', $ctx_dom, $ctx_user);

    my %payload = (
        node            => $self->{node_name},
        platform        => ($record->{platform} || $self->{platform} || 'Linux'),
        ts              => int($record->{ts} || time()),
        iso_time        => $record->{iso_time} || strftime('%Y-%m-%dT%H:%M:%SZ', gmtime()),
        ip              => $record->{ip},
        action          => $record->{action}          // 'permanent',
        driver          => $record->{driver}          // 'unknown',
        ban_mode        => $record->{ban_mode}        // 'permanent',
        ttl             => int($record->{ttl}         || 0),
        path            => $safe_path,
        method          => $record->{method}          // 'GET',
        status          => int($record->{status}      || 0),
        rule            => $record->{rule}            // 'unknown',
        reason          => $record->{rule}            // 'unknown',
        message         => $safe_msg,
        user_agent      => substr(($record->{user_agent}  // ''), 0, 200),
        source          => $record->{source}          // 'logwatcher',
        log_source_hash => $record->{log_source_hash} // '',
        log_excerpt     => $safe_excerpt,
    );

    my $line = JSON::PP->new->utf8->canonical->encode(\%payload) . "\n";
    eval {
        # Guard against unbounded spool growth during extended Master outages (> 8 MiB)
        if (-f $self->{queue_file} && (-s $self->{queue_file} || 0) > 8_388_608) {
            if (open my $rfh, '<', $self->{queue_file}) {
                my @ql = grep { /\S/ } <$rfh>;
                close $rfh;
                if (@ql > $MAX_QUEUE_EVENTS) {
                    @ql = @ql[ (@ql - $MAX_QUEUE_EVENTS) .. $#ql ];
                    TrapGuard::Config::write_file_atomic($self->{queue_file}, join('', @ql), 0600);
                }
            }
        }
        TrapGuard::Config::append_line_locked($self->{queue_file}, $line, 0600);
    };
    if ($@) {
        $self->{logger}->('warn', "Master queue write failed: $@");
        return 0;
    }
    return 1;
}

sub prune_stale_queue {
    my ($self, $max_age_sec) = @_;
    $max_age_sec ||= 7 * 86400;
    my $qf = $self->{queue_file};
    return 0 unless defined $qf && -f $qf && -s $qf;
    open my $rfh, '<', $qf or return 0;
    my @lines = <$rfh>;
    close $rfh;
    my $cutoff = time() - $max_age_sec;
    my $codec  = TrapGuard::Config::json_codec(0);
    my (@kept, $dropped);
    $dropped = 0;
    for my $ln (@lines) {
        next unless $ln =~ /\S/;
        my $o = eval { $codec->decode($ln) };
        if (ref($o) eq 'HASH' && ($o->{ts} || 0) > 0 && $o->{ts} < $cutoff) {
            $dropped++;
            next;
        }
        push @kept, $ln;
    }
    if ($dropped > 0) {
        eval { TrapGuard::Config::write_file_atomic($qf, join('', @kept), 0600); };
    }
    return $dropped;
}

# Non-blocking async flush: spawns at most ONE short-lived child at a time.
sub flush_async {
    my ($self) = @_;
    return 0 unless $self->is_enabled();
    return 0 unless defined $self->{queue_file} && -f $self->{queue_file} && -s $self->{queue_file};

    if (defined $self->{_flush_pid}) {
        my $done = waitpid($self->{_flush_pid}, WNOHANG);
        return 0 if $done == 0;    # Previous background flush still running
        $self->{_flush_pid} = undef;
    }

    my $pid = fork();
    return 0 unless defined $pid;
    if ($pid == 0) {
        eval { $self->flush_sync(); };
        POSIX::_exit(0);
    }
    $self->{_flush_pid} = $pid;
    return 1;
}

sub reap {
    my ($self) = @_;
    for my $k (qw(_flush_pid _sync_pid)) {
        if (defined $self->{$k}) {
            my $done = waitpid($self->{$k}, WNOHANG);
            $self->{$k} = undef if $done != 0;
        }
    }
}

# Synchronous flush (also used by background child & tests).
# Returns ($ok, $sent_count, $message).
sub flush_sync {
    my ($self) = @_;
    return (1, 0, 'Master reporting disabled') unless $self->is_enabled();

    my $qfile = $self->{queue_file};
    return (1, 0, 'Queue empty') unless defined $qfile && -f $qfile && -s $qfile;

    # Respect server-instructed Retry-After backoff (429 throttle or 403 suspension)
    my $meta = $self->read_meta();
    if (($meta->{backoff_until} || 0) > time()) {
        my $rem = int($meta->{backoff_until} - time());
        return (0, 0, "Master backoff active (${rem}s remaining)");
    }

    my $lock_path = "$qfile.lock";
    my $dir = dirname($lock_path);
    make_path($dir, { mode => 0755 }) unless -d $dir;

    open my $lfh, '+>>', $lock_path or return (0, 0, "Cannot open queue lock: $!");
    if (!flock($lfh, LOCK_EX | LOCK_NB)) {
        close $lfh;
        return (1, 0, 'Flush already in progress');
    }

    my @lines;
    if (open my $fh, '<', $qfile) {
        @lines = grep { /\S/ } <$fh>;
        close $fh;
    }

    if (!@lines) {
        flock($lfh, LOCK_UN);
        close $lfh;
        return (1, 0, 'Queue empty');
    }

    # Cap offline backlog so disk never grows unbounded if Master is down for days
    if (@lines > $MAX_QUEUE_EVENTS) {
        @lines = @lines[ (@lines - $MAX_QUEUE_EVENTS) .. $#lines ];
    }

    my $json = JSON::PP->new->utf8;
    my $http = HTTP::Tiny->new(
        timeout    => $self->{timeout_sec},
        verify_SSL => 0,    # Allow self-signed internal TLS certs; reverse-proxy/CA certs also work
    );

    my $total_sent = 0;
    my $endpoint   = $self->{url} . '/api/v1/events';

    while (@lines) {
        my $take = @lines < $BATCH_SIZE ? scalar(@lines) : $BATCH_SIZE;
        my @slice = @lines[0 .. $take - 1];

        my @events;
        for my $l (@slice) {
            my $obj = eval { $json->decode($l) };
            push @events, $obj if ref($obj) eq 'HASH';
        }

        if (!@events) {
            splice(@lines, 0, $take);
            next;
        }

        my $body = $json->encode({
            node   => $self->{node_name},
            events => \@events,
        });

        my $res = $http->post($endpoint, {
            headers => $self->signed_headers($body),
            content => $body,
        });

        if ($res->{success}) {
            $total_sent += scalar(@events);
            splice(@lines, 0, $take);
        }
        elsif ($res->{status} == 429 || $res->{status} == 403) {
            my $ra = int($res->{headers}{'retry-after'} || ($res->{status} == 403 ? 900 : 120));
            $ra = 60 if $ra < 60;
            my $m = $self->read_meta();
            $m->{backoff_until} = time() + $ra;
            $m->{last_error}    = "HTTP $res->{status}";
            $self->write_meta($m);
            eval { TrapGuard::Config::write_file_atomic($qfile, join('', @lines), 0600); };
            $self->{logger}->('warn', "Master server throttled/rejected batch (HTTP $res->{status}); backing off ${ra}s");
            flock($lfh, LOCK_UN);
            close $lfh;
            return (0, $total_sent, "HTTP $res->{status} (backoff ${ra}s)");
        }
        else {
            # Persist remaining unsent events and stop trying until next cycle
            eval { TrapGuard::Config::write_file_atomic($qfile, join('', @lines), 0600); };
            my $err = "HTTP $res->{status} $res->{reason}";
            $self->{logger}->('warn', "Master server unreachable ($endpoint): $err (retained " . scalar(@lines) . " queued event(s))");
            flock($lfh, LOCK_UN);
            close $lfh;
            return (0, $total_sent, $err);
        }
    }

    # All events sent; truncate queue cleanly
    eval { TrapGuard::Config::write_file_atomic($qfile, '', 0600); };
    flock($lfh, LOCK_UN);
    close $lfh;
    return (1, $total_sent, "Delivered $total_sent event(s) to $endpoint");
}

sub test_connection {
    my ($self) = @_;
    return (0, 'Master URL is empty')     if !defined $self->{url}     || $self->{url}     eq '';
    return (0, 'Master API Key is empty') if !defined $self->{api_key} || $self->{api_key} eq '';

    my $http = HTTP::Tiny->new(timeout => $self->{timeout_sec}, verify_SSL => 0);
    my $endpoint = $self->{url} . '/api/v1/ping';
    my $res = $http->get($endpoint, {
        headers => {
            'Authorization' => 'Bearer ' . $self->{api_key},
            'X-TrapGuard-Node' => $self->{node_name},
        },
    });

    if ($res->{success}) {
        return (1, "Connected cleanly to Master server at $self->{url} (node: $self->{node_name})");
    }
    return (0, "Master server check failed (HTTP $res->{status} $res->{reason})");
}

# Fetch and validate the published Master live blocklist (/feeds/blocklist.txt).
# Returns ($ok, \@valid_ips, $message).
sub sync_blocklist {
    my ($self, %opts) = @_;
    my $url = $opts{url} || ($self->{url} ? "$self->{url}/feeds/blocklist.txt" : '');
    return (0, [], 'Master URL is empty') unless defined $url && $url ne '';

    my ($ok_http, $body, $reason);
    if (ref($opts{fetcher}) eq 'CODE') {
        ($ok_http, $body, $reason) = $opts{fetcher}->($url);
    }
    else {
        my $http = HTTP::Tiny->new(timeout => $self->{timeout_sec}, verify_SSL => 0);
        my $res  = $http->get($url, { headers => { 'User-Agent' => "TrapGuard/$TrapGuard::Config::VERSION" } });
        ($ok_http, $body, $reason) = ($res->{success} ? 1 : 0, $res->{content} // '', "HTTP $res->{status} $res->{reason}");
    }
    return (0, [], "Failed fetching Master blocklist from $url: $reason") unless $ok_http;
    return (0, [], "Rejected HTML response from $url") if $body =~ /<\s*(?:!DOCTYPE|html|head|body)\b/i;

    require TrapGuard::IP;
    my (@ips, %seen);
    for my $line (split /\r?\n/, $body) {
        $line =~ s/#.*\z//;
        $line =~ s/\A\s+|\s+\z//g;
        next if $line eq '';
        my $ip = TrapGuard::IP::normalize_ip($line);
        next unless defined $ip;
        next if $seen{$ip}++;
        push @ips, $ip;
    }
    return (1, \@ips, "Fetched " . scalar(@ips) . " validated IP(s) from $url");
}

# Exponential backoff with jitter for upstream 5xx rules fetches (#346)
sub backoff_delay_sec {
    my ($attempt, %opts) = @_;
    my $n   = int($attempt || 1);
    $n      = 1 if $n < 1;
    my $base = int($opts{base_sec} || 15);
    my $cap  = int($opts{max_sec}  || 3600);
    my $exp  = $base * (2 ** ($n - 1));
    $exp     = $cap if $exp > $cap;
    my $j    = defined $opts{jitter_frac} ? $opts{jitter_frac} : rand(0.25);
    return int($exp + ($exp * $j));
}

# Build hardened HTTP::Tiny client with strict TLS verification & optional certificate SHA-256 pinning (#861, #862)
sub build_http_client {
    my ($self, %opts) = @_;
    my $verify = defined $self->{config}{master_verify_tls}
        ? TrapGuard::Config::to_bool($self->{config}{master_verify_tls})
        : 1;
    my $pin = $self->{config}{master_tls_pin_sha256} // '';
    $pin =~ s/\A\s+|\s+\z//g;
    my %ssl_opts;
    if ($pin =~ /\A[0-9a-fA-F]{64}\z/) {
        $ssl_opts{SSL_fingerprint} = 'sha256$' . lc($pin);
    }
    return HTTP::Tiny->new(
        timeout    => ($opts{timeout} || $self->{timeout_sec} || 6),
        verify_SSL => $verify ? 1 : 0,
        (%ssl_opts ? (SSL_options => \%ssl_opts) : ()),
    );
}

# Offline Ed25519 signature verification for signed Master rule bundles (#792)
sub verify_ed25519_bundle {
    my ($bundle_path, $sig_path, $pubkey_path, %opts) = @_;
    return (0, 'Missing bundle, signature, or public key path')
        unless defined $bundle_path && -f $bundle_path && defined $sig_path && -f $sig_path && defined $pubkey_path && -f $pubkey_path;
    my $openssl = $opts{openssl_bin} || '/usr/bin/openssl';
    $openssl = 'openssl' unless -x $openssl;
    my $pid = open my $fh, '-|';
    return (0, 'fork failed') unless defined $pid;
    if ($pid == 0) {
        open STDERR, '>&', \*STDOUT;
        exec $openssl, 'pkeyutl', '-verify', '-pubin', '-inkey', $pubkey_path, '-rawin', '-in', $bundle_path, '-sigfile', $sig_path;
        exit 127;
    }
    local $/;
    my $out = <$fh> // '';
    close $fh;
    my $rc = $? >> 8;
    $out =~ s/\s+\z//;
    return ($rc == 0 ? 1 : 0, $out || ($rc == 0 ? 'Signature Verified Successfully' : "openssl exited $rc"));
}

# Reusable pre-allocated scratch buffer queue compaction reducing GC churn (#1044)
sub compact_queue_reusable {
    my ($lines, $max_keep, $scratch_ref) = @_;
    return [] unless ref($lines) eq 'ARRAY';
    my $cap = int($max_keep || 2000);
    $cap = 1 if $cap < 1;
    my $buf = (ref($scratch_ref) eq 'ARRAY') ? $scratch_ref : [];
    @{$buf} = ();
    my $start = @{$lines} > $cap ? (@{$lines} - $cap) : 0;
    for my $i ($start .. $#{$lines}) {
        next unless defined $lines->[$i] && $lines->[$i] =~ /\S/;
        push @{$buf}, $lines->[$i];
    }
    return $buf;
}

1;
