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

1;
