package TrapGuard::Labyrinth;

use strict;
use warnings;
use Digest::SHA qw(sha256_hex hmac_sha256_hex);

# TrapGuard v8.0.0 Active Deception, AI Labyrinth, Canary Attribution & PoW/UAM Engine
#
# Inspired by Cloudflare AI Labyrinth + Iocaine/Nepenthes deterministic tarpits +
# SafeLine one-time anti-replay clearance cookies + BunkerWeb PoW + Imunify360 WebShield
# domain+path-scoped Under Attack Mode (with JSON/API-safe HTTP 429/415 responses).
#
# Zero external dependencies, O(1) memory deterministic labyrinth generation.

my @TOPICS = (
    'Distributed Consensus Telemetry', 'Adaptive Cache Coherency', 'Kernel Packet Scheduling',
    'Asynchronous Queue Partitioning', 'Deterministic State Snapshots', 'Vector Index Compaction',
    'TLS Session Resumption Metrics', 'Zero-Copy Ring Buffering', 'BGP Route Convergence Notes',
    'Multi-Region Failover Topology', 'Storage Write-Ahead Checksums', 'Immutable Artifact Attestation',
    'Ephemeral Container Isolation', 'Time-Series Downsampling Policy', 'Synthetic Load Calibration',
    'Memory Page Reclaim Heuristics',
);

my @SLUGS = qw(
    archive index node shard cluster ledger snapshot metric trace digest
    manifest catalog bulletin annex appendix protocol spec draft review audit
    epoch segment partition vector matrix relay gateway bridge proxy router
);

my @SENTENCES = (
    'Subsequent verification cycles confirm that bounded ring buffers maintain predictable tail latency under burst contention.',
    'Operators evaluating cross-region replication should validate monotonic sequence offsets before promoting standby replicas.',
    'Periodic compaction reduces fragmentation across hot index segments while preserving deterministic snapshot ordering.',
    'Telemetry aggregators normalize percentile windows using fixed-width histograms to avoid unbounded heap allocation.',
    'When transport congestion rises above nominal thresholds, backpressure signals throttle non-critical background drains.',
    'Each partition retains an independent checksum digest so corrupted frames can be isolated without halting peer shards.',
    'Configuration drift audits reconcile declarative manifests against runtime state every reconciliation interval.',
    'Read-only archival views expose historical reference identifiers strictly for internal diagnostics and regression baselines.',
    'Link-layer pacing policies smooth micro-bursts before queue depth impacts interactive control-plane endpoints.',
    'Canary validation pipelines replay synthetic traffic traces to detect behavioral regressions prior to rollout.',
);

# Deterministic seeded PRNG step (LCG over 32-bit state from SHA-256)
sub _seed_from {
    my ($secret, $path) = @_;
    my $hex = sha256_hex(($secret // 'tg-labyrinth') . '|' . ($path // '/'));
    return hex(substr($hex, 0, 8)) || 1;
}

sub _next_rand {
    my ($state_ref) = @_;
    $$state_ref = (1664525 * $$state_ref + 1013904223) & 0xFFFFFFFF;
    return $$state_ref;
}

# 1. Deterministic AI Labyrinth Page Generator (O(1) RAM, SEO-safe noindex/nofollow)
sub render_labyrinth_page {
    my (%opts) = @_;
    my $prefix = $opts{prefix} || '/tg-archive';
    $prefix =~ s{/\z}{};
    my $path   = $opts{path}   || "$prefix/index";
    my $secret = $opts{secret} || 'trapguard-labyrinth-v8';
    my $links_n = int($opts{link_count} || 8);
    $links_n = 4 if $links_n < 4;
    $links_n = 16 if $links_n > 16;

    my $st = _seed_from($secret, $path);
    my $title = $TOPICS[_next_rand(\$st) % scalar(@TOPICS)] . ' — Ref #' . sprintf('%06X', _next_rand(\$st) & 0xFFFFFF);

    my @paras;
    for (1 .. 4) {
        my @s;
        for (1 .. 3) {
            push @s, $SENTENCES[_next_rand(\$st) % scalar(@SENTENCES)];
        }
        push @paras, '<p>' . join(' ', @s) . '</p>';
    }

    my @links;
    for (1 .. $links_n) {
        my $a = $SLUGS[_next_rand(\$st) % scalar(@SLUGS)];
        my $b = $SLUGS[_next_rand(\$st) % scalar(@SLUGS)];
        my $id = sprintf('%08x', _next_rand(\$st));
        my $href = "$prefix/$a/$b-$id.html";
        my $lbl  = ucfirst($a) . ' ' . ucfirst($b) . " ($id)";
        push @links, qq{<li><a href="$href" rel="nofollow">$lbl</a></li>};
    }

    my $body_html = join("\n", @paras);
    my $link_html = join("\n", @links);

    return <<"HTML";
<!doctype html>
<!-- trapguard-labyrinth -->
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex, nofollow, noarchive, nosnippet">
<title>$title</title>
</head>
<body>
<article>
<h1>$title</h1>
$body_html
<nav aria-label="Related Technical Archives">
<ul>
$link_html
</ul>
</nav>
</article>
</body>
</html>
HTML
}

# 2. Invisible SEO-Safe Trap Link Snippet (humans/screen-readers never click; AI scrapers follow)
sub render_hidden_trap_snippet {
    my ($prefix, $seed) = @_;
    $prefix ||= '/tg-archive';
    $prefix =~ s{/\z}{};
    my $id = substr(sha256_hex(($seed // 'site') . '|trap'), 0, 12);
    return qq{<a href="$prefix/catalog/entry-$id.html" rel="nofollow" aria-hidden="true" tabindex="-1" style="position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden">Archive Reference</a>};
}

# 3. Canary Token Engine (embedded in fake .env / wp-config.php.bak / credentials.txt traps)
sub generate_canary_token {
    my ($secret, $domain, $kind) = @_;
    $secret ||= 'trapguard-canary-v8';
    $domain ||= 'default';
    $kind   ||= 'env';
    my $mac = hmac_sha256_hex("$domain|$kind", $secret);
    my $tag = uc(substr($mac, 0, 16));
    if ($kind eq 'aws') {
        return 'AKIATG' . substr($tag, 0, 14);
    }
    return 'TGCNRY_' . $tag;
}

sub render_canary_env {
    my ($secret, $domain, $labyrinth_prefix) = @_;
    $labyrinth_prefix ||= '/tg-archive';
    my $tok = generate_canary_token($secret, $domain, 'env');
    my $aws = generate_canary_token($secret, $domain, 'aws');
    return <<"ENV";
# trapguard-decoy
APP_ENV=staging
APP_DEBUG=false
APP_API_TOKEN=$tok
AWS_ACCESS_KEY_ID=$aws
DB_HOST=127.0.0.1
DIAGNOSTICS_INDEX=$labyrinth_prefix/canary/$tok
ENV
}

# Detect if any HTTP target/header/body carries a TrapGuard canary token -> 100% attacker attribution!
sub detect_canary_usage {
    my ($text, $secret, $domain) = @_;
    return { hit => 0, detected => 0 } unless defined $text && $text ne '';
    if ($text =~ /\b(TGCNRY_[0-9A-F]{16}|AKIATG[0-9A-F]{14})\b/) {
        my $found = $1;
        my $kind  = ($found =~ /\AAKIATG/) ? 'aws' : 'env';
        my $verified_domain = 0;
        if (defined $secret && defined $domain && $domain ne '') {
            my $exp_env = generate_canary_token($secret, $domain, 'env');
            my $exp_aws = generate_canary_token($secret, $domain, 'aws');
            $verified_domain = 1 if $found eq $exp_env || $found eq $exp_aws;
        }
        return {
            hit             => 1,
            detected        => 1,
            kind            => $kind,
            token           => $found,
            verified_domain => $verified_domain,
            rule            => 'canary-token-attribution',
        };
    }
    return { hit => 0, detected => 0 };
}

# 4. Bounded Slow-Drip Tarpit Planner (strict global & per-IP FD/memory protection)
sub plan_tarpit_response {
    my (%opts) = @_;
    my $active_global = int($opts{active_global} || 0);
    my $active_ip     = int($opts{active_ip}     || 0);
    my $max_global    = int($opts{max_global}    || 256);
    my $max_per_ip    = int($opts{max_per_ip}    || 4);
    my $risk_score    = int($opts{risk_score}    || 65);

    if ($active_global >= $max_global || $active_ip >= $max_per_ip) {
        return {
            mode       => 'drop_overflow',
            allow_drip => 0,
            reason     => ($active_global >= $max_global ? 'global_tarpit_cap_reached' : 'per_ip_tarpit_cap_reached'),
        };
    }

    my $drip_ms = $risk_score >= 85 ? 1200 : ($risk_score >= 70 ? 750 : 400);
    return {
        mode          => 'slow_drip_200',
        allow_drip    => 1,
        chunk_bytes   => 16,
        drip_ms       => $drip_ms,
        max_duration_sec => 30,
        status_code   => 200,
    };
}

# 5. Self-Hosted PoW (SHA-256 Hashcash) Challenge + Network/Fingerprint-Bound Clearance Cookie
# Prevents residential proxy farms from harvesting one clearance cookie and replaying it!
sub _ip_subnet_bind {
    my ($ip) = @_;
    $ip //= '';
    return "$1.0/24" if $ip =~ /\A(\d+\.\d+\.\d+)\.\d+\z/;
    return lc($1) . '::/56' if $ip =~ /\A([0-9a-fA-F:]{2,19}):/;
    return $ip;
}

sub _count_leading_zero_bits {
    my ($hex) = @_;
    my $bits = 0;
    for my $ch (split //, lc($hex)) {
        my $v = hex($ch);
        if ($v == 0) { $bits += 4; next; }
        $bits += ($v < 2 ? 3 : ($v < 4 ? 2 : ($v < 8 ? 1 : 0)));
        last;
    }
    return $bits;
}

sub issue_pow_challenge {
    my (%opts) = @_;
    my $secret     = $opts{secret}     || 'trapguard-pow-v8';
    my $ip         = $opts{ip}         || '';
    my $fp         = $opts{fingerprint}|| $opts{user_agent} || '';
    my $domain     = lc($opts{domain}  || 'default');
    my $difficulty = int($opts{difficulty} || 16);
    $difficulty = 8  if $difficulty < 8;
    $difficulty = 26 if $difficulty > 26;
    my $now = int($opts{now} || CORE::time());
    my $exp = $now + int($opts{ttl_sec} || 120);

    my $net  = _ip_subnet_bind($ip);
    my $fph  = substr(sha256_hex($fp), 0, 16);
    my $nonce = substr(hmac_sha256_hex("$domain|$net|$fph|$now|$exp", $secret), 0, 24);
    my $sig   = substr(hmac_sha256_hex("$nonce|$difficulty|$exp|$domain|$net|$fph", $secret), 0, 24);

    return {
        nonce      => $nonce,
        difficulty => $difficulty,
        expires    => $exp,
        domain     => $domain,
        net_bind   => $net,
        fp_hash    => $fph,
        sig        => $sig,
    };
}

sub verify_pow_solution {
    my (%opts) = @_;
    my $secret     = $opts{secret}     || 'trapguard-pow-v8';
    my $nonce      = $opts{nonce}      || '';
    my $solution   = defined $opts{solution} ? "$opts{solution}" : '';
    my $difficulty = int($opts{difficulty} || 16);
    my $exp        = int($opts{expires}    || 0);
    my $sig        = $opts{sig}        || '';
    my $ip         = $opts{ip}         || '';
    my $fp         = $opts{fingerprint}|| $opts{user_agent} || '';
    my $domain     = lc($opts{domain}  || 'default');
    my $now        = int($opts{now}    || CORE::time());
    my $used_map   = $opts{used_nonces};

    return { ok => 0, reason => 'expired' } if $exp <= $now;
    return { ok => 0, reason => 'missing_fields' } if $nonce eq '' || $solution eq '' || $sig eq '';

    my $net = _ip_subnet_bind($ip);
    my $fph = substr(sha256_hex($fp), 0, 16);
    my $exp_sig = substr(hmac_sha256_hex("$nonce|$difficulty|$exp|$domain|$net|$fph", $secret), 0, 24);
    return { ok => 0, reason => 'binding_mismatch' } unless $sig eq $exp_sig;

    if (ref($used_map) eq 'HASH' && exists $used_map->{$nonce}) {
        return { ok => 0, reason => 'replay_detected' };
    }

    my $digest = sha256_hex("$nonce:$solution");
    my $zbits  = _count_leading_zero_bits($digest);
    return { ok => 0, reason => 'insufficient_work', zero_bits => $zbits } if $zbits < $difficulty;

    $used_map->{$nonce} = $now if ref($used_map) eq 'HASH';
    return { ok => 1, zero_bits => $zbits, net_bind => $net, fp_hash => $fph };
}

sub issue_clearance_cookie {
    my (%opts) = @_;
    my $secret = $opts{secret}      || 'trapguard-pow-v8';
    my $ip     = $opts{ip}          || '';
    my $fp     = $opts{fingerprint} || $opts{user_agent} || '';
    my $domain = lc($opts{domain}   || 'default');
    my $now    = int($opts{now}     || CORE::time());
    my $exp    = $now + int($opts{ttl_sec} || 1800);
    my $net    = _ip_subnet_bind($ip);
    my $fph    = substr(sha256_hex($fp), 0, 16);
    my $mac    = substr(hmac_sha256_hex("clr|$domain|$net|$fph|$exp", $secret), 0, 32);
    return "tg_clr=$exp.$mac";
}

sub verify_clearance_cookie {
    my (%opts) = @_;
    my $cookie = $opts{cookie}      || '';
    my $secret = $opts{secret}      || 'trapguard-pow-v8';
    my $ip     = $opts{ip}          || '';
    my $fp     = $opts{fingerprint} || $opts{user_agent} || '';
    my $domain = lc($opts{domain}   || 'default');
    my $now    = int($opts{now}     || CORE::time());

    return { ok => 0, reason => 'missing_cookie' } unless $cookie =~ /\btg_clr=(\d+)\.([0-9a-f]{32})\b/;
    my ($exp, $mac) = (int($1), $2);
    return { ok => 0, reason => 'expired' } if $exp <= $now;

    my $net = _ip_subnet_bind($ip);
    my $fph = substr(sha256_hex($fp), 0, 16);
    my $expected = substr(hmac_sha256_hex("clr|$domain|$net|$fph|$exp", $secret), 0, 32);
    return { ok => 0, reason => 'fingerprint_or_subnet_mismatch' } unless $mac eq $expected;
    return { ok => 1, expires => $exp };
}

# 6. Domain + Path-Scoped Under Attack Mode (UAM) Evaluator (Imunify360 WebShield 1.45+ parity)
# Fail-open for ACME, healthchecks, excluded webhooks; returns JSON 429/415 for API clients
# instead of breaking non-HTML callers with HTML splash screens!
sub _path_matches_any {
    my ($path, $patterns) = @_;
    return 0 unless ref($patterns) eq 'ARRAY' && @{$patterns};
    for my $pat (@{$patterns}) {
        next unless defined $pat && $pat ne '';
        my $re = quotemeta($pat);
        $re =~ s/\\\*/.*/g;
        $re =~ s/\\\?/./g;
        return 1 if $path =~ /\A$re\z/i || $path =~ /\A$re/i;
    }
    return 0;
}

sub evaluate_uam {
    my (%opts) = @_;
    my $cfg = $opts{uam_config} || {
        enabled       => $opts{enabled} ? 1 : 0,
        domains       => ($opts{domains} || $opts{protected_domains} || []),
        include_paths => ($opts{include_paths} || $opts{protected_paths} || []),
        exclude_paths => ($opts{exclude_paths} || []),
        difficulty    => ($opts{difficulty} || 16),
    };
    my $domain = lc($opts{domain} || '');
    my $path   = $opts{path}      || '/';
    my $accept = lc($opts{accept} || '');
    my $ctype  = lc($opts{content_type} || '');

    return { active => 0, action => 'pass', status => 200, status_code => 200, reason => 'uam_disabled' }
        unless $cfg->{enabled};

    # Always fail-open for ACME SSL renewals & healthchecks
    if ($path =~ m{\A/\.well-known/acme-challenge/}i || $path =~ m{\A/(?:healthz|ping|api/health)\z}i) {
        return { active => 1, action => 'pass', status => 200, status_code => 200, reason => 'protected_endpoint' };
    }

    # Domain scoping (if domains list is non-empty, only apply to listed domains)
    if (ref($cfg->{domains}) eq 'ARRAY' && @{$cfg->{domains}}) {
        my %doms = map { lc($_) => 1 } @{$cfg->{domains}};
        return { active => 0, action => 'pass', status => 200, status_code => 200, reason => 'domain_not_in_uam_scope' }
            unless $doms{$domain} || $doms{'*'};
    }

    # Path exclusions (e.g. /wp-json/stripe/webhook, /api/webhook/*)
    if (_path_matches_any($path, $cfg->{exclude_paths})) {
        return { active => 1, action => 'pass', status => 200, status_code => 200, reason => 'excluded_path' };
    }

    # Path inclusions (if specified, only challenge matching paths)
    if (ref($cfg->{include_paths}) eq 'ARRAY' && @{$cfg->{include_paths}}) {
        return { active => 1, action => 'pass', status => 200, status_code => 200, reason => 'path_not_in_include_scope' }
            unless _path_matches_any($path, $cfg->{include_paths});
    }

    # Non-HTML API clients receive clean HTTP 415/429 JSON instead of HTML splash screen
    my $is_api = ($accept =~ m{application/json} && $accept !~ m{text/html})
        || ($ctype =~ m{application/json})
        || ($path =~ m{\A/api/}i && $accept !~ m{text/html});

    if ($is_api) {
        return {
            active       => 1,
            action       => 'api_throttle',
            status       => 429,
            status_code  => 429,
            content_type => 'application/json',
            reason       => 'uam_non_html_api_safe',
        };
    }

    return {
        active      => 1,
        action      => 'pow_challenge',
        status      => 429,
        status_code => 429,
        difficulty  => int($cfg->{difficulty} || 16),
        reason      => 'uam_browser_pow_challenge',
    };
}

1;
