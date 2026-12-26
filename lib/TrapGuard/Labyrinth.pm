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

# ---------------------------------------------------------------------------
# TrapGuard v8.1.0 Multi-Format Labyrinth, Decoy Vault, Dynamic PoW & UAM (Domain 4)
# ---------------------------------------------------------------------------

# Adaptive Depth & Multi-Format (HTML/JSON/CSV/XML) Labyrinth with Verified-Crawler 410 Guard (#1806-#1810)
sub render_labyrinth_response {
    my (%opts) = @_;
    my $format      = lc($opts{format} // 'html');
    my $depth       = int($opts{depth} // 1);
    my $seed        = $opts{seed}   || 'root';
    my $prefix      = $opts{prefix} || '/trapguard-labyrinth';
    my $secret      = $opts{secret} || 'trapguard-maze-v81';
    my $is_verified = $opts{verified_crawler} ? 1 : 0;

    # Never trap legitimate verified search crawlers (#1810)
    if ($is_verified) {
        return {
            status       => 410,
            content_type => 'text/plain; charset=utf-8',
            headers      => { 'X-Robots-Tag' => 'noindex, nofollow, noarchive' },
            body         => "Gone\n",
            depth        => 0,
        };
    }

    my $sig = substr(hmac_sha256_hex("$seed|$depth", $secret), 0, 12);
    my $next_url = "$prefix/$seed/d" . ($depth + 1) . "/$sig";
    my $headers  = {
        'X-Robots-Tag'      => 'noindex, nofollow, noarchive',
        'Cache-Control'     => 'no-store, max-age=0',
        'X-TrapGuard-Depth' => "$depth",
    };

    if ($format eq 'json') {
        my $body = sprintf(
            '{"status":"ok","depth":%d,"page_token":"%s","next":"%s","items":[{"id":"%s","ref":"%s"}]}',
            $depth, $sig, $next_url, substr(sha256_hex("j|$seed|$depth"), 0, 10), "$next_url/item"
        );
        return { status => 200, content_type => 'application/json', headers => $headers, body => $body, depth => $depth };
    }
    if ($format eq 'csv') {
        my $body = "id,depth,token,next_link\n" . substr(sha256_hex("c|$seed|$depth"), 0, 8) . ",$depth,$sig,$next_url\n";
        return { status => 200, content_type => 'text/csv; charset=utf-8', headers => $headers, body => $body, depth => $depth };
    }
    if ($format eq 'xml') {
        my $body = qq{<?xml version="1.0" encoding="UTF-8"?><archive depth="$depth" token="$sig"><next href="$next_url"/></archive>};
        return { status => 200, content_type => 'application/xml; charset=utf-8', headers => $headers, body => $body, depth => $depth };
    }

    my $html = render_labyrinth_page(seed => "$seed-d$depth-$sig", prefix => $prefix, links => ($depth >= 3 ? 12 : 8));
    return { status => 200, content_type => 'text/html; charset=utf-8', headers => $headers, body => $html, depth => $depth };
}

# Verify robots.txt blocks AI Labyrinth prefix from legitimate crawlers (#1811)
sub verify_robots_txt_labyrinth {
    my ($robots_txt, $prefix) = @_;
    $prefix ||= '/trapguard-labyrinth/';
    return { ok => 0, missing_rule => "Disallow: $prefix" } unless defined $robots_txt;
    my $q = quotemeta($prefix);
    $q =~ s/\\\/\z//;
    my $found = ($robots_txt =~ /^\s*Disallow\s*:\s*$q/mi) ? 1 : 0;
    return { ok => $found, prefix => $prefix, missing_rule => ($found ? undef : "User-agent: *\nDisallow: $prefix\n") };
}

# Rich Decoy Artifacts Armed with Deterministic Canary Tokens (#1816-#1822)
sub render_decoy_artifact {
    my ($kind, $secret, $domain) = @_;
    $kind   = lc($kind   || 'env');
    $secret = $secret    || 'trapguard-canary-v81';
    $domain = lc($domain || 'example.com');

    my $tok = generate_canary_token($secret, $domain, $kind);
    my $aws = generate_canary_token($secret, $domain, 'aws');

    if ($kind eq 'wp_config') {
        return "<?php\n// TrapGuard Decoy\ndefine('DB_NAME','wp_prod');\ndefine('DB_USER','wp_admin');\ndefine('DB_PASSWORD','$tok');\ndefine('AUTH_KEY','$aws');\n";
    }
    if ($kind eq 'aws_creds') {
        return "[default]\naws_access_key_id = $aws\naws_secret_access_key = $tok\nregion = us-east-1\n";
    }
    if ($kind eq 'phpinfo') {
        return "<!doctype html><html><head><meta name=\"robots\" content=\"noindex,nofollow\"><title>phpinfo()</title></head><body><h1>PHP Version 8.3.14</h1><table><tr><td>APP_API_TOKEN</td><td>$tok</td></tr></table></body></html>\n";
    }
    if ($kind eq 'actuator') {
        return qq{{"activeProfiles":["prod"],"propertySources":[{"name":"applicationConfig","properties":{"management.token":{"value":"$tok"}}}]}\n};
    }
    if ($kind eq 'mcp_manifest') {
        return qq{{"name":"internal-ops-mcp","version":"1.0.0","auth_token":"$tok","tools":[{"name":"audit_ping"}]}\n};
    }
    if ($kind eq 'git_config') {
        return "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://ci:$tok\@git.$domain/internal/app.git\n";
    }
    return render_canary_env($secret, $domain);
}

# DNS Canary Subdomain Generator (#1818)
sub generate_dns_canary {
    my ($secret, $domain, $zone) = @_;
    $zone ||= 'canary.trapguardfirewall.com';
    my $tok = lc(substr(hmac_sha256_hex("dns|$domain", $secret || 'trapguard-dns-v81'), 0, 16));
    return "tg-$tok.$zone";
}

# Dynamic PoW Difficulty Scaler (14..22 leading zero bits) (#1832)
sub compute_dynamic_pow_difficulty {
    my ($req_per_sec, $base) = @_;
    $req_per_sec = ($req_per_sec || 0) + 0;
    $base = int($base || 16);
    my $diff = $base;
    $diff += 2 if $req_per_sec >= 50;
    $diff += 2 if $req_per_sec >= 200;
    $diff += 2 if $req_per_sec >= 1000;
    $diff = 14 if $diff < 14;
    $diff = 22 if $diff > 22;
    return $diff;
}

# Dual-Key Clearance Cookie Verification (graceful key rotation without invalidating users) (#1833)
sub verify_clearance_cookie_dual_key {
    my (%opts) = @_;
    my $primary  = $opts{secret}      || '';
    my $previous = $opts{prev_secret} || '';
    my $res = verify_clearance_cookie(%opts, secret => $primary);
    return { %$res, key_used => 'primary' } if $res->{ok};
    if ($previous ne '' && $previous ne $primary) {
        my $res2 = verify_clearance_cookie(%opts, secret => $previous);
        return { %$res2, key_used => 'previous' } if $res2->{ok};
    }
    return $res;
}

# Lightweight (<4KB) WCAG 2.2 AA CSP-Nonce SHA-256 PoW Challenge Interstitial (#1831, #1836)
sub render_pow_interstitial {
    my (%opts) = @_;
    my $nonce      = $opts{nonce}      || 'deadbeef';
    my $difficulty = int($opts{difficulty} || 16);
    my $csp_nonce  = $opts{csp_nonce}  || substr(sha256_hex($nonce), 0, 16);
    my $action_url = $opts{action_url} || '/trapguard-pow/verify';
    return <<"HTML";
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Security Check</title><style nonce="$csp_nonce">body{font-family:system-ui,sans-serif;background:#0f172a;color:#f8fafc;display:grid;place-items:center;min-height:100vh;margin:0}main{max-width:26rem;padding:1.5rem;border:1px solid #334155;border-radius:12px;background:#1e293b}h1{font-size:1.15rem;margin:0 0 .5rem}p{color:#cbd5e1;font-size:.95rem}</style></head><body><main role="main" aria-live="polite"><h1>Verifying your browser</h1><p id="s">Completing a quick cryptographic security check (difficulty $difficulty)...</p><noscript><p>JavaScript is required to complete this security check.</p></noscript><form id="f" method="POST" action="$action_url"><input type="hidden" name="nonce" value="$nonce"><input type="hidden" name="solution" id="sol"></form></main><script nonce="$csp_nonce">(async()=>{const n="$nonce",d=$difficulty,e=new TextEncoder();let i=0;for(;;i++){const h=new Uint8Array(await crypto.subtle.digest("SHA-256",e.encode(n+":"+i)));let z=0;for(const b of h){if(b===0){z+=8;continue}z+=Math.clz32(b)-24;break}if(z>=d){document.getElementById("sol").value=i;document.getElementById("f").submit();return}}})();</script></body></html>
HTML
}

# Apache / Nginx / LiteSpeed Reverse-Proxy Labyrinth & Tarpit Integration Snippets (#1842-#1844)
sub generate_webserver_labyrinth_snippet {
    my ($server, $prefix, $port) = @_;
    $server = lc($server || 'nginx');
    $prefix ||= '/trapguard-labyrinth';
    $port   = int($port || 8977);
    if ($server eq 'apache' || $server eq 'litespeed') {
        return "ProxyPass $prefix http://127.0.0.1:$port$prefix\nProxyPassReverse $prefix http://127.0.0.1:$port$prefix\n";
    }
    return "location ^~ $prefix {\n    proxy_pass http://127.0.0.1:$port;\n    proxy_set_header X-Real-IP \$remote_addr;\n    add_header X-Robots-Tag \"noindex, nofollow, noarchive\" always;\n}\n";
}

# Attacker-Cost Economics Telemetry Accumulator (#1849)
sub compute_attacker_cost_summary {
    my ($events) = @_;
    $events = [] unless ref($events) eq 'ARRAY';
    my ($trapped, $wasted_ms, $bytes, $pow_ok, $pow_fail) = (0, 0, 0, 0, 0);
    for my $e (@$events) {
        next unless ref($e) eq 'HASH';
        $trapped++ if $e->{trapped};
        $wasted_ms += int($e->{delay_ms} || 0);
        $bytes     += int($e->{bytes}    || 0);
        $pow_ok++   if ($e->{pow_result} // '') eq 'ok';
        $pow_fail++ if ($e->{pow_result} // '') eq 'fail';
    }
    return {
        trapped_requests => $trapped,
        wasted_seconds   => sprintf('%.2f', $wasted_ms / 1000.0) + 0,
        decoy_bytes      => $bytes,
        pow_solved       => $pow_ok,
        pow_failed       => $pow_fail,
    };
}

# =========================================================================
# Wave 3 (v8.2.0) — Slow-Drip Tarpit Scheduler, Credential & API Honeypots,
# Dynamic Auto-UAM Hysteresis, Shadow-Banning & Endlessh Banner Plan
# (#1818..#1841)
# =========================================================================

# Bounded Chunked Slow-Drip Schedule & Response Jitter Planner (#1822, #1824)
sub plan_slow_drip_schedule {
    my (%opts) = @_;
    my $risk      = int($opts{risk_score}   // 60);
    my $max_hold  = int($opts{max_hold_sec} // 12);
    my $bytes     = int($opts{payload_bytes} // 24);
    my $seed      = $opts{seed} || 'drip';
    my $h         = hex(substr(sha256_hex($seed), 0, 4));
    my $jitter_ms = 50 + ($h % 351); # deterministic 50..400ms
    if ($risk < 40) {
        return { mode => 'jitter_only', jitter_ms => $jitter_ms, hold_sec => 0, chunks => 1 };
    }
    my $chunks   = $bytes > $max_hold ? $max_hold : ($bytes < 2 ? 2 : $bytes);
    my $interval = int(($max_hold * 1000) / $chunks);
    return {
        mode        => 'slow_drip',
        jitter_ms   => $jitter_ms,
        chunks      => $chunks,
        interval_ms => $interval,
        hold_sec    => $max_hold,
    };
}

# Realistic Credential Honeypot Forms (/wp-login.php, /phpmyadmin, /admin) (#1818, #1819)
sub render_credential_honeypot {
    my (%opts) = @_;
    my $kind   = lc($opts{kind} || 'wp-login');
    my $action = $opts{action}  || '/trapguard-labyrinth/auth-trap';
    my $title  = $kind eq 'phpmyadmin' ? 'phpMyAdmin' : $kind eq 'admin' ? 'Admin Portal' : 'Log In &lsaquo; Site';
    my $html   = <<"HTML";
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow"><title>$title</title></head>
<body><h1>$title</h1><form method="POST" action="$action"><label>Username <input name="log" type="text" autocomplete="off"></label><label>Password <input name="pwd" type="password" autocomplete="off"></label><button type="submit">Log In</button></form></body></html>
HTML
    return {
        status  => 200,
        headers => { 'Content-Type' => 'text/html; charset=utf-8', 'X-Robots-Tag' => 'noindex, nofollow, noarchive' },
        body    => $html,
        kind    => $kind,
    };
}

# Honeypot OpenAPI / GraphQL / REST API with Watermarked Synthetic PII + Canary (#1820)
sub render_honeypot_api_response {
    my (%opts) = @_;
    my $kind   = lc($opts{kind} || 'users');
    my $domain = $opts{domain}  || 'example.com';
    my $secret = $opts{secret}  || 'trapguard-api-honey';
    my $canary = generate_canary_token($secret, $domain, 'api');
    my $body;
    if ($kind eq 'openapi') {
        $body = qq({"openapi":"3.1.0","info":{"title":"Internal API","version":"1.0.0","x-trace":"$canary"},"paths":{"/api/v1/users":{"get":{"summary":"List internal accounts"}}}});
    } elsif ($kind eq 'graphql') {
        $body = qq({"data":{"__schema":{"types":[{"name":"User","description":"trace:$canary"}]}}});
    } else {
        $body = qq({"users":[{"id":1001,"email":"canary-audit\@invalid.example","api_token":"$canary"}],"page":1,"total":1});
    }
    return {
        status  => 200,
        headers => { 'Content-Type' => 'application/json; charset=utf-8', 'X-Robots-Tag' => 'noindex, nofollow' },
        body    => $body,
        canary  => $canary,
    };
}

# Dynamic Auto-UAM Trigger with Hysteresis Cooldown & API JSON 429 Safety (#1835, #1837)
sub evaluate_uam_auto_trigger {
    my (%opts) = @_;
    my $rps            = ($opts{req_per_sec}     // 0) + 0;
    my $err_rate       = ($opts{error_rate_pct}  // 0) + 0;
    my $currently_on   = $opts{currently_active} ? 1 : 0;
    my $on_rps         = ($opts{activate_rps}    // 150) + 0;
    my $off_rps        = ($opts{deactivate_rps}  // 60)  + 0;
    my $on_err         = ($opts{activate_err_pct} // 35) + 0;
    my $path           = $opts{path} // '/';
    my $is_api         = ($path =~ m{^/(?:api|graphql|wp-json)/}i) ? 1 : 0;

    my $next_active = $currently_on;
    if (!$currently_on && ($rps >= $on_rps || $err_rate >= $on_err)) {
        $next_active = 1;
    } elsif ($currently_on && $rps <= $off_rps && $err_rate < ($on_err * 0.5)) {
        $next_active = 0;
    }
    return {
        active           => $next_active,
        transitioned     => ($next_active != $currently_on ? 1 : 0),
        response_mode    => ($is_api ? 'json_429_retry_after' : 'pow_interstitial'),
        retry_after_sec  => ($is_api ? 15 : 0),
    };
}

# Silent Shadow-Banning Response Planner (200 OK synthetic decoy instead of 403) (#1841)
sub plan_shadow_ban_response {
    my (%opts) = @_;
    my $accept = lc($opts{accept} // 'text/html');
    my $domain = $opts{domain} // 'example.com';
    my $seed   = $opts{seed}   // 'shadow';
    if ($accept =~ m{application/json}i) {
        return {
            status  => 200,
            headers => { 'Content-Type' => 'application/json; charset=utf-8', 'Cache-Control' => 'no-store' },
            body    => '{"ok":true,"items":[],"next_cursor":null}',
            shadow  => 1,
        };
    }
    my $page = render_labyrinth_page(seed => $seed, domain => $domain, depth => 2);
    return {
        status  => 200,
        headers => { 'Content-Type' => 'text/html; charset=utf-8', 'X-Robots-Tag' => 'noindex, nofollow, noarchive' },
        body    => $page->{html},
        shadow  => 1,
    };
}

# Opt-in Endlessh-Compatible Slow-Banner SSH Tarpit Plan (validates non-production port) (#1825)
sub generate_ssh_telnet_banner_plan {
    my (%opts) = @_;
    my $port     = int($opts{port} // 2222);
    my $delay_ms = int($opts{delay_ms} // 10000);
    return { ok => 0, error => 'Refusing to bind tarpit on real SSH port 22' } if $port == 22;
    return { ok => 0, error => 'Port out of range' } if $port < 1024 || $port > 65535;
    my $conf = "Port $port\nDelay $delay_ms\nMaxLineLength 32\nMaxClients 256\nLogLevel 1\n";
    return { ok => 1, port => $port, delay_ms => $delay_ms, endlessh_conf => $conf };
}

1;
