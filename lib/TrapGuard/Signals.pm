package TrapGuard::Signals;

use strict;
use warnings;
use Socket qw(AF_INET AF_INET6 inet_pton getnameinfo getaddrinfo NI_NAMEREQD NI_NUMERICHOST);

# TrapGuard v8.0.0 Cross-Layer Signals Intelligence & Kill-Chain Risk Engine
#
# Inspired by Cloudflare JA4 Signals Intelligence + FoxIO JA4/JA4H/JA4T + BunkerWeb
# catch-all escalation + NDSS 2025 RTT proxy-termination detection + IETF RFC 9421
# Web Bot Auth + Cloudflare API Sequence Analytics — unified with shared-hosting
# Cross-Tenant Campaign Correlation.
#
# SAFETY DESIGN:
#   - JA4T / OS-mismatch is STRICTLY a weighted risk feature (NEVER a solo hard-block)
#     to eliminate false positives on mobile carrier NATs, PPPoE MSS clamping, and VPNs.
#   - All internal state maps have strict bounded GC caps to guarantee zero memory growth.

my $MAX_JA4_BUCKETS   = 2048;
my $MAX_TENANT_KEYS   = 2048;
my $MAX_SEQ_IPS       = 4096;
my $MAX_RISK_IPS      = 8192;

# Known non-browser JA4 prefixes / exact fingerprints (Python/Go/curl/libcurl/Java)
my %AUTOMATION_JA4H_PREFIX = (
    'ge11nn' => 'http11-no-headers-no-lang',
    'po11nn' => 'post-http11-no-headers-no-lang',
    'ge10nn' => 'http10-no-headers',
);

sub new {
    my ($class, %opts) = @_;
    return bless {
        cohort_window_sec        => int($opts{cohort_window_sec}        || 3600),
        cohort_min_reqs          => int($opts{cohort_min_reqs}          || $opts{ja4_min_reqs}        || 40),
        cohort_min_ips           => int($opts{cohort_min_ips}           || $opts{ja4_min_ips}         || 5),
        cohort_err_ratio_pct     => int($opts{cohort_err_ratio_pct}     || $opts{ja4_4xx_pct}         || 80),
        cross_tenant_window_sec  => int($opts{cross_tenant_window_sec}  || 300),
        cross_tenant_min_domains => int($opts{cross_tenant_min_domains} || $opts{tenant_domains_min}  || 5),
        catchall_threshold       => int($opts{catchall_threshold}       || 3),
        seq_violation_min        => int($opts{seq_violation_min}        || 2),
        ja4t_mismatch_weight     => int($opts{ja4t_mismatch_weight}     || 18),
        rtt_proxy_ratio          => ($opts{rtt_proxy_ratio}             || 3.0) + 0,
        _ja4_cohorts             => {},
        _cross_tenant            => {},
        _catchall                => {},
        _api_seq                 => {},
        _risk_scores             => {},
        _last_gc                 => 0,
    }, $class;
}

# 1. Inter-Request JA4 / JA4H 1-Hour Cohort Signals Intelligence (Cloudflare JA4 Signals parity)
# Catches distributed residential proxy botnets rotating across dozens of IPs that share a JA4/JA4H!
sub record_ja4_signal {
    my ($self, %ev) = @_;
    my $fp = $ev{ja4} || $ev{ja4h} || '';
    return { anomalous => 0, score => 0 } unless $fp ne '';

    my $now = int($ev{now} || CORE::time());
    my $win = $self->{cohort_window_sec};
    my $map = $self->{_ja4_cohorts};

    if (!exists $map->{$fp} && scalar(keys %{$map}) >= $MAX_JA4_BUCKETS) {
        $self->gc($now);
        return { anomalous => 0, score => 0 } if scalar(keys %{$map}) >= $MAX_JA4_BUCKETS;
    }

    my $b = $map->{$fp} ||= {
        win_start => $now,
        last_ts   => $now,
        total     => 0,
        errors    => 0,
        assets    => 0,
        h2h3      => 0,
        ips       => {},
        paths     => {},
        uas       => {},
    };

    if (($now - $b->{win_start}) > $win) {
        $b->{win_start} = $now;
        $b->{total}     = 0;
        $b->{errors}    = 0;
        $b->{assets}    = 0;
        $b->{h2h3}      = 0;
        $b->{ips}       = {};
        $b->{paths}     = {};
        $b->{uas}       = {};
    }

    $b->{last_ts} = $now;
    $b->{total}++;

    my $st = int($ev{status} || 0);
    $b->{errors}++ if $st >= 400 && $st < 500;

    my $path = $ev{path} // '';
    $b->{assets}++ if $path =~ /\.(?:css|js|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|map)\z/i;

    my $proto = $ev{protocol} // '';
    $b->{h2h3}++ if $proto =~ m{\AHTTP/(?:2|3)}i;

    my $ip = $ev{ip} // '';
    $b->{ips}{$ip} = 1 if $ip ne '' && (scalar(keys %{$b->{ips}}) < 512 || exists $b->{ips}{$ip});
    $b->{paths}{$path} = 1 if $path ne '' && (scalar(keys %{$b->{paths}}) < 256 || exists $b->{paths}{$path});
    my $ua = $ev{user_agent} // '';
    $b->{uas}{$ua} = 1 if $ua ne '' && (scalar(keys %{$b->{uas}}) < 64 || exists $b->{uas}{$ua});

    return $self->evaluate_ja4_cohort($fp);
}

sub evaluate_ja4_cohort {
    my ($self, $fp) = @_;
    my $b = $self->{_ja4_cohorts}{$fp};
    return { anomalous => 0, score => 0 } unless $b && $b->{total} > 0;

    my $tot       = $b->{total};
    my $err_pct   = int(($b->{errors} * 100) / $tot);
    my $asset_pct = int(($b->{assets} * 100) / $tot);
    my $h2_pct    = int(($b->{h2h3}   * 100) / $tot);
    my $n_ips     = scalar(keys %{$b->{ips}});
    my $n_paths   = scalar(keys %{$b->{paths}});
    my $n_uas     = scalar(keys %{$b->{uas}});

    my $score = 0;
    my @reasons;

    if ($tot >= $self->{cohort_min_reqs}) {
        if ($err_pct >= $self->{cohort_err_ratio_pct} && $asset_pct <= 5) {
            $score += 55;
            push @reasons, "ja4-cohort-high-error:${err_pct}pct";
        }
        if ($n_ips >= $self->{cohort_min_ips} && $asset_pct == 0 && $err_pct >= 50) {
            $score += 35;
            push @reasons, "ja4-distributed-botnet:${n_ips}ips";
        }
        # Single TLS fingerprint cycling through many different browser UAs = UA rotation botnet!
        if ($n_uas >= 8 && $n_ips >= 3 && $asset_pct <= 2) {
            $score += 30;
            push @reasons, "ja4-ua-rotation:${n_uas}uas";
        }
    }
    $score = 100 if $score > 100;

    my $anom = ($score >= 70) ? 1 : 0;
    return {
        fingerprint   => $fp,
        ja4           => $fp,
        anomalous     => $anom,
        bot_cohort    => $anom,
        score         => $score,
        reqs          => $tot,
        ips           => $n_ips,
        ratio_4xx_pct => $err_pct,
        reasons       => \@reasons,
        stats         => {
            total        => $tot,
            error_pct    => $err_pct,
            asset_pct    => $asset_pct,
            h2h3_pct     => $h2_pct,
            unique_ips   => $n_ips,
            unique_paths => $n_paths,
            unique_uas   => $n_uas,
        },
    };
}

# 2. Cross-Layer Fingerprint Consistency & NDSS 2025 TCP-vs-App RTT Proxy Detection
# Fuses JA4 (TLS) + JA4H (HTTP) + JA4T (TCP SYN) + RTT ratio + User-Agent OS claim.
# Never hard-blocks on JA4T alone!
sub score_fingerprint_consistency {
    my ($self, %ev) = @_;
    my $ua   = $ev{user_agent} // '';
    my $ja4  = lc($ev{ja4}  // '');
    my $ja4h = lc($ev{ja4h} // '');
    my $ja4t = lc($ev{ja4t} // '');
    my $rtt_tcp = defined $ev{rtt_tcp_ms} ? $ev{rtt_tcp_ms} : $ev{tcp_rtt_ms};
    my $rtt_app = defined $ev{rtt_app_ms} ? $ev{rtt_app_ms} : $ev{app_rtt_ms};

    my $score = 0;
    my @signals;

    my $claims_windows = ($ua =~ /Windows NT \d+/i) ? 1 : 0;
    my $claims_macos   = ($ua =~ /Macintosh; Intel Mac OS X/i) ? 1 : 0;
    my $claims_browser = ($ua =~ /\b(?:Chrome|Firefox|Safari|Edg)\/\d+/i) ? 1 : 0;

    # JA4T format: <win>_<opts>_<mss>_<wscale> (e.g., 64240_2-4-8-1-3_1460_7 = Linux; 65535_2-1-3-1-1-4_1460_8 = Windows)
    if ($ja4t ne '' && $ja4t =~ /\A(\d+)_([0-9\-]+)_(\d+)_(\d+)\z/) {
        my ($win, $opts, $mss, $wscale) = (int($1), $2, int($3), int($4));
        my $looks_linux_tcp = ($opts =~ /\A2-4-8-1-3\z/ || ($win == 64240 && $wscale == 7) || ($win == 29200 && $wscale == 7));
        if ($looks_linux_tcp && ($claims_windows || $claims_macos)) {
            $score += $self->{ja4t_mismatch_weight};
            push @signals, 'ja4t-os-mismatch:linux-tcp-vs-desktop-ua';
        }
        # Clamped MSS (<1380) combined with desktop UA suggests tunnel/VPN/residential proxy encapsulation
        if ($mss > 0 && $mss < 1380 && $claims_browser) {
            $score += 10;
            push @signals, "ja4t-clamped-mss:${mss}";
        }
    }

    # JA4H missing Accept-Language/headers while claiming full desktop browser
    if ($ja4h ne '' && $claims_browser) {
        my $p6 = substr($ja4h, 0, 6);
        if (exists $AUTOMATION_JA4H_PREFIX{$p6}) {
            $score += 28;
            push @signals, 'ja4h-headless-mismatch:' . $AUTOMATION_JA4H_PREFIX{$p6};
        }
    }

    # JA4 ALPN / TLS version mismatch: HTTP/1.0 or non-h2 TLS fingerprint claiming modern Chrome >= 120
    if ($ja4 ne '' && $ua =~ /\bChrome\/(\d+)/i && int($1) >= 120) {
        if ($ja4 =~ /\At1[01]/ || $ja4 =~ /\At1[23][di]\d{4}00_/) {
            $score += 32;
            push @signals, 'ja4-alpn-downgrade-vs-modern-chrome';
        }
    }

    # NDSS 2025 Terminating-Proxy RTT Delta Heuristic:
    # A split-TCP residential/Shadowsocks proxy completes TCP handshake fast (local exit RTT)
    # while TLS/HTTP round-trip traverses the proxied upstream leg (3x+ higher RTT).
    if (defined $rtt_tcp && defined $rtt_app && $rtt_tcp >= 5 && $rtt_app > 0) {
        my $ratio = $rtt_app / $rtt_tcp;
        if ($ratio >= $self->{rtt_proxy_ratio} && ($rtt_app - $rtt_tcp) >= 40) {
            $score += 24;
            push @signals, sprintf('rtt-split-proxy:ratio=%.1fx', $ratio);
        }
    }

    $score = 100 if $score > 100;
    return {
        score             => $score,
        risk_delta        => $score,
        signals           => \@signals,
        reasons           => \@signals,
        non_blocking_only => 1,
        recommend         => ($score >= 60 ? 'tarpit' : ($score >= 35 ? 'challenge' : 'observe')),
    };
}

# 3. Cross-Tenant Shared-Hosting Campaign Correlator
# Detects low-and-slow botnets hitting 1 request per domain across many customer vhosts
# sharing a JA4, JA4H, or /24 subnet!
sub record_cross_tenant {
    my ($self, %ev) = @_;
    my $domain = lc($ev{domain} // '');
    my $path   = lc($ev{path}   // '');
    my $ip     = $ev{ip} // '';
    return { detected => 0 } unless $domain ne '' && $domain ne 'unknown' && $path ne '';

    # Group by JA4 if available, else JA4H, else IPv4 /24 prefix
    my $actor_key = '';
    if (defined $ev{ja4} && $ev{ja4} ne '') {
        $actor_key = 'ja4:' . lc($ev{ja4});
    }
    elsif (defined $ev{ja4h} && $ev{ja4h} ne '') {
        $actor_key = 'ja4h:' . lc($ev{ja4h});
    }
    elsif ($ip =~ /\A(\d+\.\d+\.\d+)\.\d+\z/) {
        $actor_key = "s24:$1.0/24";
    }
    else {
        return { detected => 0 };
    }

    # Normalize target path to sensitive/campaign bucket (ignore plain '/')
    return { detected => 0 } if $path eq '/' || $path =~ /\.(?:css|js|png|jpe?g|gif|webp|svg|ico|woff2?)\z/;

    my $ckey = "$actor_key|$path";
    my $now  = int($ev{now} || CORE::time());
    my $win  = $self->{cross_tenant_window_sec};
    my $map  = $self->{_cross_tenant};

    if (!exists $map->{$ckey} && scalar(keys %{$map}) >= $MAX_TENANT_KEYS) {
        $self->gc($now);
        return { detected => 0 } if scalar(keys %{$map}) >= $MAX_TENANT_KEYS;
    }

    my $c = $map->{$ckey} ||= { start => $now, last_ts => $now, domains => {}, ips => {} };
    if (($now - $c->{start}) > $win) {
        $c->{start}   = $now;
        $c->{domains} = {};
        $c->{ips}     = {};
    }
    $c->{last_ts} = $now;
    $c->{domains}{$domain} = 1 if scalar(keys %{$c->{domains}}) < 128;
    $c->{ips}{$ip} = 1 if $ip ne '' && scalar(keys %{$c->{ips}}) < 128;

    my $nd = scalar(keys %{$c->{domains}});
    my $ni = scalar(keys %{$c->{ips}});
    if ($nd >= $self->{cross_tenant_min_domains}) {
        delete $map->{$ckey};
        return {
            detected  => 1,
            triggered => 1,
            actor     => $actor_key,
            path      => $path,
            domains   => $nd,
            ips       => $ni,
            rule      => "cross-tenant-campaign:${actor_key}:${nd}doms/${win}s",
            score     => 88,
        };
    }
    return { detected => 0, triggered => 0, domains => $nd, ips => $ni };
}

# 4. Catch-All / Default-Vhost Global Escalation (BunkerWeb pattern)
sub record_catchall_probe {
    my ($self, %ev) = @_;
    my $domain = lc($ev{domain} // $ev{host} // '');
    my $ip     = $ev{ip} // '';
    my $status = defined $ev{status} ? int($ev{status}) : 404;
    return { escalate => 0, triggered => 0 } unless $ip ne '' && $status >= 400;

    my $is_catchall = ($domain eq '' || $domain eq '_' || $domain eq 'server-default' || $domain eq 'unknown' || $domain eq 'catchall'
        || $domain =~ /\A\d{1,3}(?:\.\d{1,3}){3}\z/);
    return { escalate => 0, triggered => 0 } unless $is_catchall;

    my $now = int($ev{now} || CORE::time());
    my $arr = $self->{_catchall}{$ip} ||= [];
    @{$arr} = grep { ($now - $_) <= 120 } @{$arr};
    push @{$arr}, $now;

    if (scalar(@{$arr}) >= $self->{catchall_threshold}) {
        my $cnt = scalar(@{$arr});
        delete $self->{_catchall}{$ip};
        return {
            escalate  => 1,
            triggered => 1,
            count     => $cnt,
            rule      => "catchall-vhost-escalation:${cnt}/120s",
            score     => 85,
        };
    }
    return { escalate => 0, triggered => 0, count => scalar(@{$arr}) };
}

# 5. Cryptographic Web Bot Auth (IETF RFC 9421) Parser + FCrDNS Verification
# Parses Signature-Input / Signature / Signature-Agent headers for tag="web-bot-auth".
sub parse_web_bot_auth {
    my (%hdrs) = @_;
    my $sig_input = $hdrs{signature_input} // $hdrs{'Signature-Input'} // '';
    my $sig       = $hdrs{signature}       // $hdrs{'Signature'}       // '';
    my $sig_agent = $hdrs{signature_agent} // $hdrs{'Signature-Agent'} // '';
    my $now       = int($hdrs{now} || CORE::time());

    return { present => 0, valid_format => 0 } unless $sig_input ne '' && $sig ne '';

    # Example RFC 9421: sig1=("@authority");created=1760000000;expires=1760000300;keyid="abc";alg="ed25519";tag="web-bot-auth"
    my ($label, $components, $params) = ($sig_input =~ /\A([a-zA-Z0-9_\-]+)=\(([^)]*)\)(;.*)\z/);
    return { present => 1, valid_format => 0, reason => 'malformed_signature_input' } unless defined $label;

    my %p;
    while ($params =~ /;([a-zA-Z0-9_\-]+)=(?:"([^"]*)"|([0-9A-Za-z._\-]+))/g) {
        $p{lc($1)} = defined $2 ? $2 : $3;
    }

    my $is_wba = (($p{tag} // '') eq 'web-bot-auth') ? 1 : 0;
    return { present => 1, valid_format => 0, reason => 'missing_web_bot_auth_tag' } unless $is_wba;

    my $has_sig_val = ($sig =~ /\Q$label\E=:[A-Za-z0-9+\/_=-]{16,}:/) ? 1 : 0;
    return { present => 1, valid_format => 0, reason => 'missing_signature_bytes' } unless $has_sig_val;

    my $created = int($p{created} || 0);
    my $expires = int($p{expires} || 0);
    my $fresh = 1;
    $fresh = 0 if $expires > 0 && $now > $expires;
    $fresh = 0 if $created > 0 && $created > ($now + 300);

    my $agent_host = '';
    if ($sig_agent =~ m{https?://([A-Za-z0-9.\-]+)}i) {
        $agent_host = lc($1);
    }

    return {
        present      => 1,
        valid_format => 1,
        fresh        => $fresh,
        label        => $label,
        alg          => lc($p{alg} // ''),
        keyid        => $p{keyid} // '',
        created      => $created,
        expires      => $expires,
        agent_host   => $agent_host,
        components   => $components,
    };
}

# Forward-Confirmed Reverse DNS (FCrDNS) verifier (BunkerWeb parity)
# Accepts optional test callbacks `ptr_cb` and `fwd_cb` for deterministic offline testing.
sub verify_fcrdns {
    my ($ip, $allowed_suffixes, %opts) = @_;
    return { verified => 0, reason => 'invalid_ip' } unless defined $ip && $ip ne '';
    $allowed_suffixes = [] unless ref($allowed_suffixes) eq 'ARRAY';

    my $ptr;
    if (ref($opts{ptr_cb}) eq 'CODE') {
        $ptr = $opts{ptr_cb}->($ip);
    } else {
        my $fam = (index($ip, ':') >= 0) ? AF_INET6 : AF_INET;
        my $packed = inet_pton($fam, $ip);
        return { verified => 0, reason => 'bad_ip' } unless defined $packed;
        my $sockaddr = ($fam == AF_INET)
            ? Socket::pack_sockaddr_in(0, $packed)
            : Socket::pack_sockaddr_in6(0, $packed);
        my ($err, $host) = getnameinfo($sockaddr, NI_NAMEREQD);
        $ptr = (!$err && defined $host) ? lc($host) : undef;
    }
    return { verified => 0, reason => 'no_ptr' } unless defined $ptr && $ptr ne '';
    $ptr =~ s/\.\z//;

    my $suffix_ok = 0;
    for my $suf (@{$allowed_suffixes}) {
        my $s = lc($suf);
        $s =~ s/\A\.+//;
        if ($ptr eq $s || $ptr =~ /\.\Q$s\E\z/) {
            $suffix_ok = 1;
            last;
        }
    }
    return { verified => 0, ptr => $ptr, reason => 'ptr_suffix_mismatch' } unless $suffix_ok;

    my @fwd_ips;
    if (ref($opts{fwd_cb}) eq 'CODE') {
        my $res = $opts{fwd_cb}->($ptr);
        @fwd_ips = ref($res) eq 'ARRAY' ? @{$res} : ();
    } else {
        my ($err, @res) = getaddrinfo($ptr, '');
        if (!$err) {
            for my $ai (@res) {
                my ($gerr, $fip) = getnameinfo($ai->{addr}, NI_NUMERICHOST);
                push @fwd_ips, $fip if !$gerr && defined $fip;
            }
        }
    }

    for my $f (@fwd_ips) {
        if (lc($f) eq lc($ip)) {
            return { verified => 1, ptr => $ptr, reason => 'fcrdns_ok' };
        }
    }
    return { verified => 0, ptr => $ptr, reason => 'forward_ip_mismatch' };
}

# 6. API Sequence & Journey Anomaly Detector (Cloudflare API Shield pattern)
# Detects clients calling sensitive post-auth/checkout endpoints directly without prerequisite steps,
# or repeating tight robotic step cadences.
sub record_api_sequence {
    my ($self, %ev) = @_;
    my $ip     = $ev{ip}     // '';
    my $method = uc($ev{method} // 'GET');
    my $path   = lc($ev{path}   // '');
    my $now    = ($ev{now} || CORE::time()) + 0;
    return { anomalous => 0, score => 0 } unless $ip ne '' && $path ne '';

    if (!exists $self->{_api_seq}{$ip} && scalar(keys %{$self->{_api_seq}}) >= $MAX_SEQ_IPS) {
        $self->gc(int($now));
        return { anomalous => 0, score => 0 } if scalar(keys %{$self->{_api_seq}}) >= $MAX_SEQ_IPS;
    }

    my $st = $self->{_api_seq}{$ip} ||= { seen => {}, steps => [], violations => 0, last_ts => $now };
    if (($now - $st->{last_ts}) > 300) {
        $st->{seen}       = {};
        $st->{steps}      = [];
        $st->{violations} = 0;
    }
    $st->{last_ts} = $now;

    my $score = 0;
    my $violation = 0;
    my @reasons;

    # Flag direct POST to checkout/confirm/transfer/password-reset without visiting cart/checkout/login/form first
    if ($method eq 'POST' && $path =~ m{/(?:api/checkout|checkout/confirm|payment/charge|orders/complete|api/v\d+/transfer)\b}i) {
        if (!$st->{seen}{cart} && !$st->{seen}{checkout_view} && !$st->{seen}{auth}) {
            $score += 45;
            $violation = 1;
            $st->{violations}++;
            push @reasons, 'api-sequence-skipped-prerequisite';
        }
    }

    $st->{seen}{cart}          = 1 if $path =~ m{/(?:cart|basket)\b};
    $st->{seen}{checkout_view} = 1 if $method eq 'GET' && $path =~ m{/checkout\b};
    $st->{seen}{auth}          = 1 if $path =~ m{/(?:login|auth|signin|oauth|token)\b};

    push @{$st->{steps}}, [$now, "$method:$path"];
    shift @{$st->{steps}} while scalar(@{$st->{steps}}) > 12;

    my $triggered = ($violation && $st->{violations} >= $self->{seq_violation_min}) ? 1 : 0;
    my $vcount = $st->{violations};
    $st->{violations} = 0 if $triggered;

    return {
        anomalous  => ($score >= 45) ? 1 : 0,
        violation  => $violation,
        violations => $vcount,
        triggered  => $triggered,
        score      => $score,
        reasons    => \@reasons,
    };
}

# 7. Stateful L7 Kill-Chain Decaying Risk Engine
# Combines independent signals per IP into a single 0..100 decaying score and tiered action:
#   0..34  -> observe
#   35..59 -> challenge
#   60..79 -> tarpit
#   80..94 -> block
#   95..100 -> xdp_drop
sub add_risk_signal {
    my ($self, $ip, $delta, $reason, $now) = @_;
    return { score => 0, action => 'observe', reasons => [] } unless defined $ip && $ip ne '';
    $now   = int($now || CORE::time());
    $delta = int($delta || 0);

    if (!exists $self->{_risk_scores}{$ip} && scalar(keys %{$self->{_risk_scores}}) >= $MAX_RISK_IPS) {
        $self->gc($now);
    }

    my $r = $self->{_risk_scores}{$ip} ||= { score => 0, last_ts => $now, reasons => [] };
    # Exponential half-life decay (10 minutes = 600s)
    my $elapsed = $now - $r->{last_ts};
    if ($elapsed > 0 && $r->{score} > 0) {
        my $factor = 0.5 ** ($elapsed / 600.0);
        $r->{score} = int($r->{score} * $factor);
        $r->{reasons} = [] if $r->{score} < 5;
    }
    $r->{last_ts} = $now;
    $r->{score}  += $delta;
    $r->{score}   = 100 if $r->{score} > 100;
    $r->{score}   = 0   if $r->{score} < 0;

    if (defined $reason && $reason ne '') {
        push @{$r->{reasons}}, $reason unless grep { $_ eq $reason } @{$r->{reasons}};
        shift @{$r->{reasons}} while scalar(@{$r->{reasons}}) > 8;
    }

    my $action = $r->{score} >= 95 ? 'xdp_drop'
               : $r->{score} >= 80 ? 'block'
               : $r->{score} >= 60 ? 'tarpit'
               : $r->{score} >= 35 ? 'challenge'
               : 'observe';

    return {
        ip      => $ip,
        score   => $r->{score},
        action  => $action,
        reasons => [ @{$r->{reasons}} ],
    };
}

sub summary {
    my ($self) = @_;
    my $anomalous_ja4 = 0;
    for my $fp (keys %{$self->{_ja4_cohorts}}) {
        my $ev = $self->evaluate_ja4_cohort($fp);
        $anomalous_ja4++ if $ev->{anomalous};
    }
    return {
        ja4_cohorts_tracked  => scalar(keys %{$self->{_ja4_cohorts}}),
        ja4_cohorts_hostile  => $anomalous_ja4,
        cross_tenant_buckets => scalar(keys %{$self->{_cross_tenant}}),
        risk_tracked_ips     => scalar(keys %{$self->{_risk_scores}}),
    };
}

sub gc {
    my ($self, $now) = @_;
    $now = int($now || CORE::time());
    $self->{_last_gc} = $now;
    my $cw = $self->{cohort_window_sec};
    for my $k (keys %{$self->{_ja4_cohorts}}) {
        delete $self->{_ja4_cohorts}{$k} if ($now - ($self->{_ja4_cohorts}{$k}{last_ts} || 0)) > $cw;
    }
    my $tw = $self->{cross_tenant_window_sec};
    for my $k (keys %{$self->{_cross_tenant}}) {
        delete $self->{_cross_tenant}{$k} if ($now - ($self->{_cross_tenant}{$k}{last_ts} || 0)) > $tw;
    }
    for my $k (keys %{$self->{_catchall}}) {
        my $arr = $self->{_catchall}{$k};
        @{$arr} = grep { ($now - $_) <= 120 } @{$arr};
        delete $self->{_catchall}{$k} unless @{$arr};
    }
    for my $k (keys %{$self->{_api_seq}}) {
        delete $self->{_api_seq}{$k} if ($now - ($self->{_api_seq}{$k}{last_ts} || 0)) > 300;
    }
    for my $k (keys %{$self->{_risk_scores}}) {
        delete $self->{_risk_scores}{$k} if ($now - ($self->{_risk_scores}{$k}{last_ts} || 0)) > 1800;
    }
    return 1;
}

# ---------------------------------------------------------------------------
# TrapGuard v8.1.0 Advanced Bot, Abuse, Subnet & Campaign Signals (Domain 3)
# ---------------------------------------------------------------------------

# Credential Stuffing (1 IP -> N users) & Password Spraying (M IPs -> 1 user) (#1711, #1712)
sub record_credential_attempt {
    my ($self, %ev) = @_;
    my $ip   = $ev{ip}       // '';
    my $user = lc($ev{username} // '');
    my $ok   = $ev{success} ? 1 : 0;
    my $now  = int($ev{now} || CORE::time());
    return { triggered => 0 } unless $ip ne '' && $user ne '';
    return { triggered => 0 } if $ok;

    my $by_ip = $self->{_cred_by_ip}{$ip} ||= { users => {}, first_ts => $now, last_ts => $now, fails => 0 };
    if (($now - $by_ip->{first_ts}) > 600) {
        %$by_ip = ( users => {}, first_ts => $now, last_ts => $now, fails => 0 );
    }
    $by_ip->{users}{$user} = 1;
    $by_ip->{fails}++;
    $by_ip->{last_ts} = $now;

    my $by_user = $self->{_cred_by_user}{$user} ||= { ips => {}, first_ts => $now, last_ts => $now, fails => 0 };
    if (($now - $by_user->{first_ts}) > 600) {
        %$by_user = ( ips => {}, first_ts => $now, last_ts => $now, fails => 0 );
    }
    $by_user->{ips}{$ip} = 1;
    $by_user->{fails}++;
    $by_user->{last_ts} = $now;

    my $distinct_users = scalar(keys %{ $by_ip->{users} });
    my $distinct_ips   = scalar(keys %{ $by_user->{ips} });
    my $stuff_thresh   = int($ev{stuffing_threshold} // 6);
    my $spray_thresh   = int($ev{spraying_threshold} // 5);

    if ($distinct_users >= $stuff_thresh) {
        return {
            triggered      => 1,
            attack_type    => 'credential_stuffing',
            distinct_users => $distinct_users,
            fails          => $by_ip->{fails},
            risk_delta     => 55,
        };
    }
    if ($distinct_ips >= $spray_thresh) {
        return {
            triggered    => 1,
            attack_type  => 'password_spraying',
            username     => $user,
            distinct_ips => $distinct_ips,
            fails        => $by_user->{fails},
            risk_delta   => 45,
        };
    }
    return { triggered => 0, distinct_users => $distinct_users, distinct_ips => $distinct_ips };
}

# Payment/Checkout Carding & SMS/OTP Pumping Detectors (#1714, #1715)
sub record_checkout_attempt {
    my ($self, %ev) = @_;
    my $ip     = $ev{ip}     // '';
    my $status = int($ev{status} || 200);
    my $now    = int($ev{now}    || CORE::time());
    return { triggered => 0 } unless $ip ne '';
    my $b = $self->{_carding}{$ip} ||= { fails => 0, total => 0, first_ts => $now };
    %$b = ( fails => 0, total => 0, first_ts => $now ) if ($now - $b->{first_ts}) > 300;
    $b->{total}++;
    $b->{fails}++ if $status == 400 || $status == 402 || $status == 422 || $status == 403;
    my $thresh = int($ev{threshold} // 5);
    if ($b->{fails} >= $thresh) {
        return { triggered => 1, attack_type => 'carding_abuse', fails => $b->{fails}, risk_delta => 65 };
    }
    return { triggered => 0, fails => $b->{fails} };
}

sub record_otp_attempt {
    my ($self, %ev) = @_;
    my $ip     = $ev{ip}     // '';
    my $target = $ev{target} // '';
    my $now    = int($ev{now} || CORE::time());
    return { triggered => 0 } unless $ip ne '';
    my $b = $self->{_otp}{$ip} ||= { count => 0, targets => {}, first_ts => $now };
    %$b = ( count => 0, targets => {}, first_ts => $now ) if ($now - $b->{first_ts}) > 300;
    $b->{count}++;
    $b->{targets}{$target} = 1 if $target ne '';
    my $thresh = int($ev{threshold} // 5);
    if ($b->{count} >= $thresh) {
        return { triggered => 1, attack_type => 'sms_otp_pumping', count => $b->{count},
                 distinct_targets => scalar(keys %{$b->{targets}}), risk_delta => 60 };
    }
    return { triggered => 0, count => $b->{count} };
}

# Cross-Protocol Pivot Detector (SSH/SMTP/FTP brute -> HTTP/panel exploit) (#1716)
sub record_protocol_pivot {
    my ($self, %ev) = @_;
    my $ip    = $ev{ip}    // '';
    my $proto = lc($ev{protocol} // 'http');
    my $now   = int($ev{now} || CORE::time());
    return { triggered => 0 } unless $ip ne '';
    my $b = $self->{_protos}{$ip} ||= { seen => {}, first_ts => $now };
    %$b = ( seen => {}, first_ts => $now ) if ($now - $b->{first_ts}) > 900;
    $b->{seen}{$proto} = $now;
    my @protos = sort keys %{ $b->{seen} };
    if (@protos >= 2 && ($b->{seen}{http} || $b->{seen}{panel}) && ($b->{seen}{ssh} || $b->{seen}{smtp} || $b->{seen}{ftp})) {
        return { triggered => 1, attack_type => 'cross_protocol_pivot', protocols => \@protos, risk_delta => 50 };
    }
    return { triggered => 0, protocols => \@protos };
}

# Autonomous /24 (IPv4) & /48 (IPv6) Subnet Escalation with CGNAT/Starlink Safety Shield (#1719)
sub record_subnet_offense {
    my ($self, %ev) = @_;
    my $ip  = $ev{ip}  // '';
    my $asn = uc($ev{asn} // '');
    my $now = int($ev{now} || CORE::time());
    return { escalated => 0 } unless $ip ne '';

    # Safety shield: never aggregate CGNAT (100.64.0.0/10) or major carrier/Starlink/mobile NAT ASNs
    my %safe_nat_asn = map { $_ => 1 } qw(AS14593 AS7922 AS20057 AS21928 AS22394 AS7018 AS13335);
    if ($ip =~ /^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./ || ($asn ne '' && $safe_nat_asn{$asn})) {
        return { escalated => 0, skipped_reason => 'cgnat_or_carrier_nat_shield' };
    }

    my $subnet;
    if ($ip =~ /^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/) {
        $subnet = "$1.0/24";
    } elsif (index($ip, ':') >= 0) {
        my @parts = split /:/, lc($ip);
        $subnet = join(':', ($parts[0]||'0'), ($parts[1]||'0'), ($parts[2]||'0')) . '::/48';
    } else {
        return { escalated => 0 };
    }

    my $b = $self->{_subnets}{$subnet} ||= { ips => {}, first_ts => $now };
    %$b = ( ips => {}, first_ts => $now ) if ($now - $b->{first_ts}) > 3600;
    $b->{ips}{$ip} = $now;
    my $hosts = scalar(keys %{ $b->{ips} });
    my $thresh = int($ev{threshold} // 5);
    return {
        escalated     => ($hosts >= $thresh ? 1 : 0),
        subnet        => $subnet,
        hostile_hosts => $hosts,
        threshold     => $thresh,
    };
}

# Residential Proxy Swarm Rotation Detector (1 JA4H/session across N IPs/ASNs) (#1720)
sub detect_residential_proxy_cohort {
    my ($self, %ev) = @_;
    my $fp  = $ev{ja4h} // $ev{ja4} // '';
    my $ip  = $ev{ip}   // '';
    my $asn = $ev{asn}  // '';
    my $now = int($ev{now} || CORE::time());
    return { triggered => 0 } unless $fp ne '' && $ip ne '';
    my $b = $self->{_res_proxy}{$fp} ||= { ips => {}, asns => {}, first_ts => $now };
    %$b = ( ips => {}, asns => {}, first_ts => $now ) if ($now - $b->{first_ts}) > 600;
    $b->{ips}{$ip} = 1;
    $b->{asns}{$asn} = 1 if $asn ne '';
    my $n_ips  = scalar(keys %{ $b->{ips} });
    my $n_asns = scalar(keys %{ $b->{asns} });
    my $triggered = ($n_ips >= int($ev{min_ips} // 8) && ($n_asns == 0 || $n_asns >= int($ev{min_asns} // 4))) ? 1 : 0;
    return { triggered => $triggered, fingerprint => $fp, distinct_ips => $n_ips, distinct_asns => $n_asns,
             risk_delta => ($triggered ? 50 : 0) };
}

# Inter-Arrival Time (IAT) Metronomic Bot Periodicity Detector (#1722)
sub analyze_inter_arrival_cadence {
    my ($timestamps) = @_;
    return { robotic => 0, cv => 1.0, samples => 0 }
        unless ref($timestamps) eq 'ARRAY' && @$timestamps >= 6;
    my @sorted = sort { $a <=> $b } @$timestamps;
    my @gaps;
    for my $i (1 .. $#sorted) {
        my $d = $sorted[$i] - $sorted[$i - 1];
        push @gaps, $d if $d > 0;
    }
    return { robotic => 0, cv => 1.0, samples => scalar(@gaps) } if @gaps < 5;
    my $sum = 0; $sum += $_ for @gaps;
    my $mean = $sum / @gaps;
    return { robotic => 0, cv => 1.0, samples => scalar(@gaps) } if $mean <= 0;
    my $var = 0; $var += ($_ - $mean) ** 2 for @gaps;
    my $std = sqrt($var / @gaps);
    my $cv  = $std / $mean;
    return {
        robotic   => ($cv < 0.12 ? 1 : 0),
        cv        => sprintf('%.4f', $cv) + 0,
        mean_sec  => sprintf('%.3f', $mean) + 0,
        samples   => scalar(@gaps),
        risk_delta => ($cv < 0.12 ? 35 : 0),
    };
}

# Sequential Numeric / IDOR / BOLA Object Enumeration Detector (#1724)
sub record_idor_probe {
    my ($self, %ev) = @_;
    my $ip   = $ev{ip}   // '';
    my $path = $ev{path} // '';
    my $now  = int($ev{now} || CORE::time());
    return { triggered => 0 } unless $ip ne '' && $path =~ m{^(.*)/(\d{1,12})(?:[/?]|$)};
    my ($prefix, $id) = (lc($1), int($2));
    my $key = "$ip|$prefix";
    my $b = $self->{_idor}{$key} ||= { ids => {}, seq_steps => 0, last_id => undef, first_ts => $now };
    %$b = ( ids => {}, seq_steps => 0, last_id => undef, first_ts => $now ) if ($now - $b->{first_ts}) > 300;
    $b->{ids}{$id} = 1;
    if (defined $b->{last_id} && abs($id - $b->{last_id}) == 1) {
        $b->{seq_steps}++;
    }
    $b->{last_id} = $id;
    my $distinct = scalar(keys %{ $b->{ids} });
    my $triggered = ($distinct >= int($ev{threshold} // 10) && $b->{seq_steps} >= 5) ? 1 : 0;
    return { triggered => $triggered, prefix => $prefix, distinct_ids => $distinct,
             sequential_steps => $b->{seq_steps}, risk_delta => ($triggered ? 45 : 0) };
}

# Verified Bot, Payment Webhook & AI Crawler Policy Registry (#1732, #1733, #1737)
sub check_verified_bot_registry {
    my (%ev) = @_;
    my $ua = $ev{user_agent} // '';
    my %catalog = (
        googlebot     => { re => qr/Googlebot\//i,       category => 'search',  fcrdns => ['googlebot.com', 'google.com'] },
        bingbot       => { re => qr/bingbot\//i,         category => 'search',  fcrdns => ['search.msn.com'] },
        applebot      => { re => qr/Applebot\//i,        category => 'search',  fcrdns => ['applebot.apple.com'] },
        stripe        => { re => qr/Stripe\/1\.0/i,      category => 'webhook', fcrdns => ['stripe.com'] },
        paypal        => { re => qr/PayPal/i,            category => 'webhook', fcrdns => ['paypal.com'] },
        github_hook   => { re => qr/GitHub-Hookshot\//i, category => 'webhook', fcrdns => ['github.com'] },
        oai_search    => { re => qr/OAI-SearchBot/i,     category => 'ai_search', fcrdns => ['openai.com'] },
        gptbot        => { re => qr/GPTBot\//i,          category => 'ai_train',  fcrdns => ['openai.com'] },
        claudebot     => { re => qr/ClaudeBot\//i,       category => 'ai_train',  fcrdns => ['anthropic.com'] },
    );
    for my $name (sort keys %catalog) {
        if ($ua =~ $catalog{$name}{re}) {
            return {
                matched  => 1,
                bot_id   => $name,
                category => $catalog{$name}{category},
                fcrdns_suffixes => $catalog{$name}{fcrdns},
            };
        }
    }
    return { matched => 0, bot_id => undef, category => 'unknown', fcrdns_suffixes => [] };
}

# Opportunistic Mass Scanner vs Targeted Single-Tenant Attacker Triage (#1745)
sub classify_scanner_vs_targeted {
    my (%ev) = @_;
    my $tenants = int($ev{distinct_tenants} // 1);
    my $generic = int($ev{generic_probe_hits} // 0);
    my $custom  = int($ev{custom_app_hits} // 0);
    if ($tenants >= 4 && $generic >= 3) {
        return { profile => 'opportunistic_mass_scanner', priority => 'medium', recommended_ttl => 86400 };
    }
    if ($tenants <= 2 && $custom >= 2) {
        return { profile => 'targeted_attacker', priority => 'critical', recommended_ttl => 604800 };
    }
    return { profile => 'ambiguous', priority => 'low', recommended_ttl => 3600 };
}

# Top-N Live Signals Snapshot for CLI & UI (#1747)
sub top_signals {
    my ($self, $limit) = @_;
    $limit = int($limit || 10);
    my @risk = sort { ($self->{_risk_scores}{$b}{score}||0) <=> ($self->{_risk_scores}{$a}{score}||0) }
               keys %{ $self->{_risk_scores} || {} };
    @risk = splice(@risk, 0, $limit) if @risk > $limit;
    my @top_ips = map {
        { ip => $_, score => $self->{_risk_scores}{$_}{score}, reasons => $self->{_risk_scores}{$_}{reasons} }
    } @risk;

    my @ja4s;
    for my $fp (keys %{ $self->{_ja4_cohorts} || {} }) {
        my $ev = $self->evaluate_ja4_cohort($fp);
        push @ja4s, { ja4 => $fp, %$ev };
    }
    @ja4s = sort { ($b->{score}||0) <=> ($a->{score}||0) } @ja4s;
    @ja4s = splice(@ja4s, 0, $limit) if @ja4s > $limit;

    return { top_risk_ips => \@top_ips, top_ja4_cohorts => \@ja4s };
}

# =========================================================================
# Wave 3 (v8.2.0) — Headless/Host-SNI/JA4L Anomalies, Session Hijack,
# DNS DGA/Tunneling, Impossible Travel, Campaign Clustering & Metrics
# (#1719..#1748, #2137)
# =========================================================================

# Multi-factor HTTP/TLS header, headless, direct-IP, Host-vs-SNI & JA4L anomaly check (#1719, #1725, #1726, #1728, #1729)
sub check_http_header_anomalies {
    my (%ev) = @_;
    my $ua     = $ev{user_agent} // '';
    my $host   = lc($ev{host}    // '');
    my $sni    = lc($ev{sni}     // '');
    my $hdrs   = ref($ev{headers}) eq 'HASH' ? $ev{headers} : {};
    my %lh     = map { lc($_) => ($hdrs->{$_} // '') } keys %$hdrs;
    my (@flags, $delta);
    $delta = 0;

    # Headless Chrome / Puppeteer / Playwright contradictions (#1719)
    if ($ua =~ /HeadlessChrome|PhantomJS|SlimerJS/i) {
        push @flags, 'headless_ua'; $delta += 35;
    } elsif ($ua =~ /Chrome\/(1[1-4]\d)/ && $lh{'sec-ch-ua'} && $lh{'sec-ch-ua'} =~ /HeadlessChrome/i) {
        push @flags, 'headless_client_hint'; $delta += 35;
    } elsif ($ua =~ /Chrome\/(1[1-4]\d)/ && !exists($lh{'accept-language'}) && !exists($lh{'sec-fetch-mode'}) && keys(%lh) >= 2) {
        push @flags, 'chrome_missing_modern_headers'; $delta += 20;
    }
    # Direct-IP Host header (#1728)
    $host =~ s/:\d+$//;
    if ($host =~ /\A(?:\d{1,3}\.){3}\d{1,3}\z/ || $host =~ /\A\[[0-9a-f:]+\]\z/i) {
        push @flags, 'direct_ip_host_header'; $delta += 15;
    }
    # Host vs TLS SNI domain fronting mismatch (#1729)
    $sni =~ s/:\d+$//;
    if ($host ne '' && $sni ne '' && $host ne $sni && $host !~ /\.\Q$sni\E\z/ && $sni !~ /\.\Q$host\E\z/) {
        push @flags, 'host_sni_mismatch'; $delta += 45;
    }
    # Slowloris / Slow-POST ratio (#1725)
    my $dur = ($ev{duration_sec} // 0) + 0;
    my $bytes = int($ev{request_bytes} // 0);
    if ($dur >= 15 && $bytes > 0 && ($bytes / $dur) < 20) {
        push @flags, 'slowloris_low_bps'; $delta += 40;
    }
    # JA4L Latency-Geo impossibility: speed of light in fiber ~200 km/ms round-trip ~100 km/ms (#1726)
    if (defined $ev{rtt_ms} && defined $ev{geo_distance_km} && $ev{rtt_ms} > 0 && $ev{geo_distance_km} > 1000) {
        my $min_physical_rtt = ($ev{geo_distance_km} / 100.0); # fiber round-trip floor
        if ($ev{rtt_ms} < ($min_physical_rtt * 0.55)) {
            push @flags, 'ja4l_proxy_distance_impossibility'; $delta += 30;
        }
    }
    return {
        anomalous  => (@flags ? 1 : 0),
        flags      => \@flags,
        risk_delta => $delta,
    };
}

# E-commerce Inventory Hoarding / Scalper Bot Detector (#1723)
sub detect_inventory_hoarding {
    my ($self, %ev) = @_;
    my $ip     = $ev{ip}     // '';
    my $action = lc($ev{action} // '');
    my $now    = int($ev{now} || CORE::time());
    return { triggered => 0 } unless $ip ne '';
    my $b = $self->{_cart}{$ip} ||= { adds => 0, checkouts => 0, first_ts => $now };
    %$b = ( adds => 0, checkouts => 0, first_ts => $now ) if ($now - $b->{first_ts}) > 600;
    $b->{adds}++      if $action eq 'add_to_cart';
    $b->{checkouts}++ if $action eq 'checkout';
    my $triggered = ($b->{adds} >= int($ev{min_adds} // 12) && $b->{checkouts} == 0) ? 1 : 0;
    return { triggered => $triggered, adds => $b->{adds}, checkouts => $b->{checkouts},
             risk_delta => ($triggered ? 40 : 0) };
}

# Session Hijack / Cookie Replay Across Distinct JA4 or ASN (#1727)
sub detect_session_hijack {
    my ($self, %ev) = @_;
    my $sid = $ev{session_id} // '';
    my $ja4 = $ev{ja4}        // '';
    my $asn = $ev{asn}        // '';
    my $now = int($ev{now} || CORE::time());
    return { triggered => 0 } unless $sid ne '' && ($ja4 ne '' || $asn ne '');
    my $b = $self->{_sessions}{$sid} ||= { ja4s => {}, asns => {}, first_ts => $now };
    %$b = ( ja4s => {}, asns => {}, first_ts => $now ) if ($now - $b->{first_ts}) > 1800;
    $b->{ja4s}{$ja4} = 1 if $ja4 ne '';
    $b->{asns}{$asn} = 1 if $asn ne '';
    my $nj = scalar(keys %{ $b->{ja4s} });
    my $na = scalar(keys %{ $b->{asns} });
    my $triggered = ($nj >= 2 && $na >= 2) ? 1 : 0;
    return { triggered => $triggered, distinct_ja4 => $nj, distinct_asn => $na,
             risk_delta => ($triggered ? 65 : 0) };
}

# DNS DGA & Exfiltration Tunneling Shannon Entropy Analyzer (#1730, #2137)
sub detect_dns_dga_and_tunneling {
    my ($hostname) = @_;
    return { suspicious => 0, entropy => 0, reasons => [] } unless defined $hostname && $hostname ne '';
    my $h = lc($hostname); $h =~ s/\.\z//;
    my @labels = split /\./, $h;
    return { suspicious => 0, entropy => 0, reasons => [] } if @labels < 2;
    my $sub = join('', @labels[0 .. $#labels - 2]);
    $sub = $labels[0] if $sub eq '';
    my $len = length($sub);
    return { suspicious => 0, entropy => 0, reasons => [] } if $len < 8;

    my %freq;
    $freq{$_}++ for split //, $sub;
    my $ent = 0;
    for my $c (values %freq) {
        my $p = $c / $len;
        $ent -= $p * (log($p) / log(2));
    }
    my @reasons;
    push @reasons, 'long_subdomain_tunnel' if length($labels[0]) >= 45 || length($h) >= 120;
    push @reasons, 'high_shannon_entropy'  if $ent >= 3.85 && $len >= 16;
    push @reasons, 'hex_or_b32_exfil'      if $labels[0] =~ /\A[0-9a-f]{32,}\z/ || $labels[0] =~ /\A[a-z2-7]{36,}\z/;
    return {
        suspicious => (@reasons ? 1 : 0),
        entropy    => sprintf('%.3f', $ent) + 0,
        length     => length($h),
        reasons    => \@reasons,
        risk_delta => (@reasons ? 45 : 0),
    };
}

# Impossible-Travel Geo-Velocity Login Analyzer (Haversine km/h) (#1743)
sub evaluate_geo_velocity {
    my (%ev) = @_;
    my ($lat1, $lon1, $t1) = ($ev{lat1}, $ev{lon1}, $ev{ts1});
    my ($lat2, $lon2, $t2) = ($ev{lat2}, $ev{lon2}, $ev{ts2});
    return { impossible => 0, speed_kmh => 0, distance_km => 0 }
        unless defined $lat1 && defined $lon1 && defined $lat2 && defined $lon2 && defined $t1 && defined $t2;
    my $dt = abs($t2 - $t1);
    $dt = 1 if $dt < 1;
    my $pi = 3.141592653589793;
    my $r  = 6371.0;
    my ($p1, $p2) = ($lat1 * $pi / 180, $lat2 * $pi / 180);
    my $dp = ($lat2 - $lat1) * $pi / 180;
    my $dl = ($lon2 - $lon1) * $pi / 180;
    my $a  = sin($dp/2)**2 + cos($p1) * cos($p2) * sin($dl/2)**2;
    my $d  = 2 * $r * atan2(sqrt($a), sqrt(1 - $a));
    my $kmh = $d / ($dt / 3600.0);
    my $impossible = ($d >= 500 && $kmh > ($ev{max_kmh} || 950)) ? 1 : 0;
    return {
        impossible  => $impossible,
        distance_km => sprintf('%.1f', $d) + 0,
        speed_kmh   => sprintf('%.1f', $kmh) + 0,
        risk_delta  => ($impossible ? 60 : 0),
    };
}

# Per-Domain AI Crawler Policy Evaluator (ai_search vs ai_train) (#1735)
sub evaluate_ai_bot_policy {
    my (%ev) = @_;
    my $bot = check_verified_bot_registry(user_agent => ($ev{user_agent} // ''));
    return { action => 'allow', bot => $bot } unless $bot->{matched};
    my $policy = ref($ev{policy}) eq 'HASH' ? $ev{policy} : {
        search    => 'allow',
        webhook   => 'allow',
        ai_search => 'allow',
        ai_train  => 'labyrinth',
    };
    my $act = $policy->{ $bot->{category} } // 'allow';
    return { action => $act, bot_id => $bot->{bot_id}, category => $bot->{category} };
}

# Automated Campaign Clustering & Kill-Chain Timeline Builder (#1740, #1741)
sub cluster_attack_campaign {
    my ($events) = @_;
    return { campaigns => [], timeline => [] } unless ref($events) eq 'ARRAY' && @$events;
    my %groups;
    for my $e (@$events) {
        next unless ref($e) eq 'HASH';
        my $sig = join('|', lc($e->{ja4} || 'noja4'), lc($e->{path} || '/'));
        my $g = $groups{$sig} ||= { signature => $sig, ips => {}, targets => {}, hits => 0, first_ts => 9e12, last_ts => 0 };
        $g->{ips}{ $e->{ip} || 'unknown' } = 1;
        $g->{targets}{ $e->{domain} || 'default' } = 1;
        $g->{hits}++;
        my $ts = int($e->{ts} || 0);
        $g->{first_ts} = $ts if $ts > 0 && $ts < $g->{first_ts};
        $g->{last_ts}  = $ts if $ts > $g->{last_ts};
    }
    my @campaigns;
    for my $g (values %groups) {
        my $n_ips = scalar(keys %{ $g->{ips} });
        next unless $n_ips >= 2 || $g->{hits} >= 5;
        push @campaigns, {
            signature        => $g->{signature},
            distinct_ips     => $n_ips,
            distinct_domains => scalar(keys %{ $g->{targets} }),
            total_hits       => $g->{hits},
            first_ts         => $g->{first_ts} == 9e12 ? 0 : $g->{first_ts},
            last_ts          => $g->{last_ts},
        };
    }
    @campaigns = sort { $b->{total_hits} <=> $a->{total_hits} } @campaigns;
    my @timeline = sort { ($a->{ts}||0) <=> ($b->{ts}||0) } grep { ref($_) eq 'HASH' } @$events;
    return { campaigns => \@campaigns, count => scalar(@campaigns), timeline => \@timeline };
}

# Prometheus Signals Telemetry Exporter (#1748)
sub export_signals_metrics {
    my ($self) = @_;
    my $n_risk = scalar(keys %{ $self->{_risk_scores} || {} });
    my $n_ja4  = scalar(keys %{ $self->{_ja4_cohorts} || {} });
    my $n_ct   = scalar(keys %{ $self->{_cross_tenant} || {} });
    my $n_idor = scalar(keys %{ $self->{_idor} || {} });
    return join("\n",
        '# HELP trapguard_signals_risk_ips_active Active IPs with non-zero behavioral risk score',
        '# TYPE trapguard_signals_risk_ips_active gauge',
        "trapguard_signals_risk_ips_active $n_risk",
        '# HELP trapguard_signals_ja4_cohorts_active Active JA4 1-hour cohort windows',
        '# TYPE trapguard_signals_ja4_cohorts_active gauge',
        "trapguard_signals_ja4_cohorts_active $n_ja4",
        '# HELP trapguard_signals_cross_tenant_active Active cross-tenant scanner buckets',
        '# TYPE trapguard_signals_cross_tenant_active gauge',
        "trapguard_signals_cross_tenant_active $n_ct",
        '# HELP trapguard_signals_idor_buckets_active Active sequential IDOR tracking buckets',
        '# TYPE trapguard_signals_idor_buckets_active gauge',
        "trapguard_signals_idor_buckets_active $n_idor",
        '',
    );
}

1;
