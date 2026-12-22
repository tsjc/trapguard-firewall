#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Digest::SHA qw(sha256_hex);
use JSON::PP ();

use TrapGuard::Config ();
use TrapGuard::LogParser ();
use TrapGuard::SemanticWAF ();
use TrapGuard::Signals ();
use TrapGuard::Labyrinth ();
use TrapGuard::Blamer ();
use TrapGuard::Firewall ();
use TrapGuard::Daemon ();

# ============================================================================
# 1. TrapGuard::SemanticWAF — AST/Tokenizer & Dual Paranoia Level
# ============================================================================
{
    my $waf = TrapGuard::SemanticWAF->new(mode => 'balance', paranoia_level => 2, detection_paranoia_level => 3);

    my $sqli = $waf->analyze_request(method => 'GET', path => '/search', query => "q=1'%20OR%201=1--");
    ok($sqli->{blocked}, 'SemanticWAF blocks tautology SQLi');
    cmp_ok($sqli->{attack_score}, '>=', 60, 'SQLi attack score >= 60');

    my $union = $waf->analyze_request(method => 'GET', path => '/item', query => "id=1%20UNION%20ALL%20SELECT%20user,pass%20FROM%20users");
    ok($union->{blocked}, 'SemanticWAF blocks UNION SELECT SQLi');

    my $benign = $waf->analyze_request(method => 'GET', path => '/blog/oreilly-unions-and-selects', query => 'page=2&sort=newest');
    ok(!$benign->{blocked} && !$benign->{shadow}, 'SemanticWAF does not false-positive on benign English path with SQL words');

    my $shell = $waf->analyze_request(method => 'GET', path => '/ping', query => 'host=1.1.1.1;cat%20/etc/passwd');
    ok($shell->{blocked}, 'SemanticWAF blocks OS command injection');

    my $php = $waf->analyze_request(method => 'GET', path => '/load', query => 'file=php://filter/convert.base64-encode/resource=wp-config.php');
    ok($php->{blocked}, 'SemanticWAF blocks php://filter wrapper LFI');

    my $nosql = $waf->analyze_request(method => 'POST', path => '/api/login', query => 'user[$ne]=admin&pass[$gt]=');
    ok($nosql->{blocked}, 'SemanticWAF blocks NoSQL operator injection');

    my $xss = $waf->analyze_request(method => 'GET', path => '/comment', query => 'msg=<script>alert(1)</script>');
    ok($xss->{blocked}, 'SemanticWAF blocks script-tag XSS');

    my $ssti = $waf->analyze_request(method => 'GET', path => '/tpl', query => 'name={{7*7}}');
    ok($ssti->{blocked}, 'SemanticWAF blocks SSTI arithmetic probe');

    # Dual Paranoia Level: PL=1 blocking, DPL=3 shadow-only
    my $dual = TrapGuard::SemanticWAF->new(mode => 'balance', paranoia_level => 1, detection_paranoia_level => 3, block_score => 60);
    my $sh_only = $dual->analyze_request(method => 'GET', path => '/search', query => 'q=javascript:void(0)');
    ok(!$sh_only->{blocked}, 'PL=1 does not hard-block PL=2/3 finding');
    ok($sh_only->{shadow} || scalar(@{$sh_only->{shadow_hits}}) >= 1, 'DPL=3 logs shadow finding without blocking');

    # Polyglot upload inspection
    my $poly = TrapGuard::SemanticWAF::inspect_file_content('avatar.jpg', "GIF89a\x01\x00<?php system(\$_GET['c']); ?>");
    ok($poly->{malicious}, 'SemanticWAF catches GIF+PHP polyglot disguised as .jpg');
    my $clean_png = TrapGuard::SemanticWAF::inspect_file_content('logo.png', "\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR");
    ok(!$clean_png->{malicious}, 'SemanticWAF allows valid PNG binary');
}

# ============================================================================
# 2. TrapGuard::Signals — JA4 Cohort, Cross-Layer, Cross-Tenant, FCrDNS, API Seq
# ============================================================================
{
    my $sig = TrapGuard::Signals->new(
        ja4_min_reqs       => 10,
        ja4_4xx_pct        => 80,
        ja4_min_ips        => 2,
        tenant_domains_min => 4,
        catchall_threshold => 4,
        seq_violation_min  => 2,
    );

    my $now = time();
    my $ja4_bot = 't13d1516h2_8daaf6152771_b0da82dd1658';
    my $cohort_hit = 0;
    for my $i (1 .. 12) {
        my $r = $sig->record_ja4_signal(
            ja4    => $ja4_bot,
            ip     => ($i % 2 == 0 ? '198.51.100.10' : '198.51.100.11'),
            status => 404,
            path   => "/probe-$i",
            now    => $now,
        );
        $cohort_hit = 1 if $r->{bot_cohort};
    }
    ok($cohort_hit, 'JA4 Inter-Request Signals Intelligence detects distributed 4xx bot cohort');

    # Benign JA4 cohort (200 OK) does not trigger
    my $ja4_good = 't13d1516h2_000000000001_111111111111';
    my $good_hit = 0;
    for my $i (1 .. 15) {
        my $r = $sig->record_ja4_signal(ja4 => $ja4_good, ip => "203.0.113.$i", status => 200, path => '/', now => $now);
        $good_hit = 1 if $r->{bot_cohort};
    }
    ok(!$good_hit, 'Benign 200-OK JA4 cohort does not trigger bot flag');

    # Cross-layer consistency & RTT proxy ratio (weighted, non-blocking)
    my $fc = $sig->score_fingerprint_consistency(
        ja4        => 't13d090400_aabbccdd1122_334455667788', # h1 ALPN
        ja4h       => 'ge11nn030000_000000000000_000000000000_000000000000', # no cookies/referer
        ja4t       => '65535_2-4-8-1-3_1460_6',
        user_agent => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36',
        tcp_rtt_ms => 12,
        app_rtt_ms => 220,
    );
    ok($fc->{non_blocking_only}, 'Cross-layer fingerprint/RTT consistency is strictly weighted (non-blocking alone)');
    cmp_ok($fc->{risk_delta}, '>=', 35, 'Detects Chrome UA over H1 TLS + RTT proxy relay ratio');

    # Cross-tenant campaign correlator
    my $ct_hit = 0;
    for my $d (qw(alpha.example beta.example gamma.example delta.example)) {
        my $r = $sig->record_cross_tenant(ip => '198.51.100.44', domain => $d, path => '/wp-json/custom/v1/upload', now => $now);
        $ct_hit = 1 if $r->{triggered};
    }
    ok($ct_hit, 'Cross-tenant correlator detects 1-req/domain spray across 4 unrelated tenants');

    # Catch-all vhost escalation
    my $ca_hit = 0;
    for my $i (1 .. 4) {
        my $r = $sig->record_catchall_probe(ip => '198.51.100.55', host => '185.99.254.4', now => $now);
        $ca_hit = 1 if $r->{triggered};
    }
    ok($ca_hit, 'Catch-all vhost probe escalator triggers after threshold');

    # RFC 9421 Web Bot Auth parser
    my $wba = TrapGuard::Signals::parse_web_bot_auth(
        'Signature-Input' => 'sig1=("@authority" "signature-agent");created=1760000000;keyid="bot-key-1";alg="ed25519";tag="web-bot-auth"',
        'Signature'       => 'sig1=:dGVzdHNpZ25hdHVyZQ==:',
        'Signature-Agent' => '"https://crawler.example.com"',
    );
    ok($wba->{present} && $wba->{valid_format} && $wba->{keyid} eq 'bot-key-1', 'RFC 9421 Web Bot Auth headers parsed accurately');

    # FCrDNS two-way verification
    my $fcr_ok = TrapGuard::Signals::verify_fcrdns('66.249.66.1', ['googlebot.com'],
        ptr_cb => sub { return 'crawl-66-249-66-1.googlebot.com'; },
        fwd_cb => sub { return ['66.249.66.1']; },
    );
    ok($fcr_ok->{verified}, 'FCrDNS verifies authentic PTR->A round-trip crawler');
    my $fcr_spoof = TrapGuard::Signals::verify_fcrdns('198.51.100.99', ['googlebot.com'],
        ptr_cb => sub { return 'fake.googlebot.com'; },
        fwd_cb => sub { return ['66.249.66.1']; },
    );
    ok(!$fcr_spoof->{verified} && $fcr_spoof->{reason} eq 'forward_ip_mismatch', 'FCrDNS rejects spoofed PTR mismatch');

    # API Sequence Analytics
    my $s1 = $sig->record_api_sequence(ip => '198.51.100.70', method => 'POST', path => '/api/checkout', now => $now);
    ok($s1->{violation} && !$s1->{triggered}, 'First direct POST /api/checkout records sequence violation');
    my $s2 = $sig->record_api_sequence(ip => '198.51.100.70', method => 'POST', path => '/api/checkout', now => $now + 1);
    ok($s2->{triggered}, 'Repeated direct POST /api/checkout without cart/login triggers API sequence block');

    # Legitimate sequence: /cart then POST /api/checkout
    $sig->record_api_sequence(ip => '203.0.113.70', method => 'GET',  path => '/cart',         now => $now);
    my $legit = $sig->record_api_sequence(ip => '203.0.113.70', method => 'POST', path => '/api/checkout', now => $now + 2);
    ok(!$legit->{violation} && !$legit->{triggered}, 'Valid /cart -> POST /api/checkout sequence has zero violations');

    # Tiered escalation
    my $r1 = $sig->add_risk_signal('198.51.100.88', 25, 'sig1', $now);
    is($r1->{action}, 'observe', 'Risk score 25 => observe');
    my $r2 = $sig->add_risk_signal('198.51.100.88', 25, 'sig2', $now);
    is($r2->{action}, 'challenge', 'Risk score 50 => challenge');
    my $r3 = $sig->add_risk_signal('198.51.100.88', 35, 'sig3', $now);
    is($r3->{action}, 'block', 'Risk score 85 => block');
}

# ============================================================================
# 3. TrapGuard::Labyrinth — Maze, Canary Tokens, Tarpit, Anti-Replay PoW, UAM
# ============================================================================
{
    my $p1 = TrapGuard::Labyrinth::render_labyrinth_page(secret => 'abc123', path => '/tg-archive/n1', link_count => 6);
    my $p2 = TrapGuard::Labyrinth::render_labyrinth_page(secret => 'abc123', path => '/tg-archive/n1', link_count => 6);
    like($p1, qr/noindex,\s*nofollow/i, 'AI Labyrinth enforces SEO-safe noindex,nofollow');
    is($p1, $p2, 'AI Labyrinth is deterministic & stateless for same seed');

    my $env_trap = TrapGuard::Labyrinth::render_canary_env('my-secret-key', 'shop.example', '/_tg_lab');
    like($env_trap, qr/AWS_ACCESS_KEY_ID=AKIATG/, 'Canary .env contains trackable AWS honey key');
    my ($tok) = ($env_trap =~ /AWS_ACCESS_KEY_ID=(\S+)/);
    my $det = TrapGuard::Labyrinth::detect_canary_usage("Authorization: Bearer $tok", 'my-secret-key', 'shop.example');
    ok($det->{detected} && $det->{verified_domain} && $det->{kind} eq 'aws', 'Canary detector catches replayed honey token');

    my $tp = TrapGuard::Labyrinth::plan_tarpit_response(active_global => 2, active_ip => 0);
    ok($tp->{allow_drip} && $tp->{chunk_bytes} > 0, 'Bounded tarpit plans slow-drip chunks within FD cap');

    # Anti-replay PoW challenge + clearance cookie
    my $sec = 'unit-test-pow-secret';
    my $ch  = TrapGuard::Labyrinth::issue_pow_challenge(
        secret      => $sec,
        ip          => '198.51.100.15',
        fingerprint => 't13d1516h2_aa_bb',
        difficulty  => 8,
        now         => 1760000000,
    );
    my $sol = 0;
    while (1) {
        my $h = sha256_hex($ch->{nonce} . ':' . $sol);
        last if substr($h, 0, 2) eq '00';
        $sol++;
    }
    my %spent;
    my $v1 = TrapGuard::Labyrinth::verify_pow_solution(
        secret      => $sec,
        nonce       => $ch->{nonce},
        difficulty  => $ch->{difficulty},
        expires     => $ch->{expires},
        sig         => $ch->{sig},
        solution    => $sol,
        ip          => '198.51.100.200', # same /24
        fingerprint => 't13d1516h2_aa_bb',
        used_nonces => \%spent,
        now         => 1760000010,
    );
    ok($v1->{ok}, 'Valid PoW solution verified within same /24 + JA4 binding');

    my $v_replay = TrapGuard::Labyrinth::verify_pow_solution(
        secret      => $sec,
        nonce       => $ch->{nonce},
        difficulty  => $ch->{difficulty},
        expires     => $ch->{expires},
        sig         => $ch->{sig},
        solution    => $sol,
        ip          => '198.51.100.200',
        fingerprint => 't13d1516h2_aa_bb',
        used_nonces => \%spent,
        now         => 1760000011,
    );
    ok(!$v_replay->{ok} && $v_replay->{reason} eq 'replay_detected', 'One-time nonce blocks PoW replay attack');

    my $ck = TrapGuard::Labyrinth::issue_clearance_cookie(secret => $sec, ip => '198.51.100.15', fingerprint => 't13d1516h2_aa_bb', now => 1760000010);
    my $ck_ok = TrapGuard::Labyrinth::verify_clearance_cookie(secret => $sec, cookie => $ck, ip => '198.51.100.99', fingerprint => 't13d1516h2_aa_bb', now => 1760000050);
    ok($ck_ok->{ok}, 'Clearance cookie validates inside same /24');
    my $ck_bad = TrapGuard::Labyrinth::verify_clearance_cookie(secret => $sec, cookie => $ck, ip => '203.0.113.99', fingerprint => 't13d1516h2_aa_bb', now => 1760000050);
    ok(!$ck_bad->{ok} && $ck_bad->{reason} eq 'fingerprint_or_subnet_mismatch', 'Clearance cookie rejects cross-subnet replay');

    # Scoped Under Attack Mode (UAM)
    my $uam_acme = TrapGuard::Labyrinth::evaluate_uam(
        enabled => 1, protected_domains => ['shop.example'], domain => 'shop.example',
        path => '/.well-known/acme-challenge/xyz123', method => 'GET', accept => 'text/html',
    );
    is($uam_acme->{action}, 'pass', 'UAM always fails-open for ACME challenges');

    my $uam_api = TrapGuard::Labyrinth::evaluate_uam(
        enabled => 1, protected_domains => ['shop.example'], domain => 'shop.example',
        path => '/api/v1/orders', method => 'POST', accept => 'application/json',
    );
    is($uam_api->{action}, 'api_throttle', 'UAM returns structured JSON 429 (never HTML) for API clients');
    is($uam_api->{status}, 429, 'UAM JSON API challenge status is 429');

    my $uam_html = TrapGuard::Labyrinth::evaluate_uam(
        enabled => 1, protected_domains => ['shop.example'], domain => 'shop.example',
        path => '/wp-login.php', method => 'GET', accept => 'text/html',
    );
    is($uam_html->{action}, 'pow_challenge', 'UAM challenges unverified browser on protected domain');
}

# ============================================================================
# 4. TrapGuard::Blamer — Webshell, Forensic Blame, OSM, CMS Inventory
# ============================================================================
{
    my $tmp = tempdir(CLEANUP => 1);
    my $shell_file = File::Spec->catfile($tmp, 'drop.php');
    open my $fh, '>', $shell_file or die $!;
    print $fh '<?php @eval(base64_decode($_POST["x"])); ?>';
    close $fh;

    my $fa = TrapGuard::Blamer::analyze_file($shell_file);
    is($fa->{verdict}, 'malicious', 'Blamer flags obfuscated PHP eval/base64 webshell as malicious');

    # Forensic log correlation within 60s window
    my $mtime = (stat($shell_file))[9];
    my @gmt   = gmtime($mtime - 5);
    my @mon   = qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec);
    my $clf_ts = sprintf('%02d/%s/%04d:%02d:%02d:%02d +0000',
        $gmt[3], $mon[$gmt[4]], $gmt[5] + 1900, $gmt[2], $gmt[1], $gmt[0]);
    my $alog = File::Spec->catfile($tmp, 'access.log');
    open my $afh, '>', $alog or die $!;
    print $afh qq{198.51.100.222 - - [$clf_ts] "POST /wp-content/plugins/vuln/upload.php HTTP/1.1" 200 42 "-" "curl/8.5"\n};
    close $afh;

    my $blame = TrapGuard::Blamer::blame_file($shell_file, log_files => [$alog], window_sec => 60);
    ok($blame->{primary_suspect} && $blame->{primary_suspect}{ip} eq '198.51.100.222', 'Blamer correlates dropped webshell to uploader IP within 60s');
    like($blame->{virtual_patch}, qr{vuln/upload\.php}, 'Blamer emits virtual patch rule for exploited endpoint');

    # Outgoing Spam Monitor (Exim + Postfix)
    my @exim;
    for my $i (1 .. 15) {
        push @exim, "2026-12-22 10:15:01 1tAbCd-000123-45 <= spam\@victim.com U=victim P=local S=1234 cwd=/home/victim/public_html/wp-content/uploads";
    }
    push @exim, "2026-12-22 10:15:02 1tAbCd-000999-99 <= ok\@legit.com U=legit P=local S=500 cwd=/home/legit/newsletter";
    my $osm = TrapGuard::Blamer::evaluate_mail_log(\@exim,
        per_minute_limit   => 10,
        per_hour_limit     => 100,
        allow_cwd_prefixes => ['/home/legit/newsletter'],
    );
    is(scalar(@{$osm->{alerts}}), 1, 'OSM flags spamming CWD exceeding per-minute cap while honoring CWD allowlist');
    like($osm->{alerts}[0]{actor}, qr/victim/, 'OSM identifies offending local account/CWD');

    # CMS Auto-Inventory
    my $wp_dir = File::Spec->catdir($tmp, 'site1');
    my $wp_inc = File::Spec->catdir($wp_dir, 'wp-includes');
    make_path($wp_inc);
    open my $wfh, '>', File::Spec->catfile($wp_inc, 'version.php') or die $!;
    print $wfh "<?php \$wp_version = '6.7.2';\n";
    close $wfh;
    my $inv = TrapGuard::Blamer::inventory_webroot($wp_dir);
    ok($inv->{ok} && @{$inv->{cms}} >= 1 && $inv->{cms}[0]{name} eq 'WordPress' && $inv->{cms}[0]{version} eq '6.7.2', 'CMS auto-inventory discovers WordPress 6.7.2');
}

# ============================================================================
# 5. Daemon + Firewall Overflow + LogParser + CLI + eBPF Artifacts
# ============================================================================
{
    # LogParser extended JA4H/JA4T/RTT extraction
    my $scratch = {};
    my $ext_line = '198.51.100.5 - - [22/Dec/2026:12:00:00 +0000] "GET /login HTTP/1.1" 404 123 "-" "Mozilla/5.0" ja4=t13d1516h2_aa_bb ja4h=ge11nn030000_00_00_00 ja4t=65535_2-4-8_1460_6 tcp_rtt=15 app_rtt=180';
    my $p = TrapGuard::LogParser::parse_line_into($ext_line, '/etc/apache2/logs/domlogs/example.com', $scratch);
    is($p->{ja4h}, 'ge11nn030000_00_00_00', 'LogParser extracts ja4h');
    is($p->{ja4t}, '65535_2-4-8_1460_6', 'LogParser extracts ja4t');
    is($p->{tcp_rtt_ms}, 15, 'LogParser extracts tcp_rtt_ms');
    is($p->{app_rtt_ms}, 180, 'LogParser extracts app_rtt_ms');

    # Daemon end-to-end SemanticWAF + Canary Token block
    my $tmp = tempdir(CLEANUP => 1);
    my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
    my $data_dir = File::Spec->catdir($tmp, 'var');
    my $log_dir  = File::Spec->catdir($tmp, 'log');
    make_path($cfg_dir, $data_dir, $log_dir);
    my $paths = {
        config_dir      => $cfg_dir,
        data_dir        => $data_dir,
        log_dir         => $log_dir,
        config_file     => File::Spec->catfile($cfg_dir, 'config.json'),
        rules_file      => File::Spec->catfile($cfg_dir, 'rules.conf'),
        exclusions_file => File::Spec->catfile($cfg_dir, 'exclusions.conf'),
        allowlist_file  => File::Spec->catfile($cfg_dir, 'allowlist.conf'),
        cloudflare_file => File::Spec->catfile($data_dir, 'cloudflare_ips.conf'),
        history_file    => File::Spec->catfile($data_dir, 'blocks.jsonl'),
        status_file     => File::Spec->catfile($data_dir, 'status.json'),
        log_file        => File::Spec->catfile($log_dir, 'trapguard.log'),
        pid_file        => File::Spec->catfile($tmp, 'tg.pid'),
    };
    my $cfg = TrapGuard::Config::defaults();
    $cfg->{firewall_driver} = 'noop';
    $cfg->{dry_run}         = JSON::PP::true;
    $cfg->{canary_secret}   = 'daemon-canary-secret';
    TrapGuard::Config::save_config($cfg, $paths->{config_file});
    open my $rfh, '>', $paths->{rules_file} or die $!; print $rfh ".env\n"; close $rfh;
    open my $efh, '>', $paths->{exclusions_file} or die $!; print $efh ""; close $efh;
    open my $afh, '>', $paths->{allowlist_file} or die $!; print $afh ""; close $afh;

    my $d = TrapGuard::Daemon->new(paths => $paths, server_ip_files => []);
    my $r_sqli = $d->process_line(
        '198.51.100.77 - - [22/Dec/2026:12:00:01 +0000] "GET /products?id=1%27%20OR%201=1-- HTTP/1.1" 200 500 "-" "Mozilla/5.0"',
        '/etc/apache2/logs/domlogs/shop.example',
    );
    ok($r_sqli && $r_sqli->{ok}, 'Daemon process_line blocks SQLi via SemanticWAF even when static rules.conf has only .env');

    my $canary_tok = TrapGuard::Labyrinth::generate_canary_token('daemon-canary-secret', 'shop.example', 'env');
    my $r_can = $d->process_line(
        qq{198.51.100.78 - - [22/Dec/2026:12:00:02 +0000] "GET /api/pay?key=$canary_tok HTTP/1.1" 401 50 "-" "python-requests/2.31"},
        '/etc/apache2/logs/domlogs/shop.example',
    );
    ok($r_can && $r_can->{ok}, 'Daemon process_line triggers instant block on replayed TrapGuard canary token');

    # CSF DENY_IP_LIMIT overflow spill-over into nftables
    my $csf_deny = File::Spec->catfile($tmp, 'csf.deny');
    open my $dfh, '>', $csf_deny or die $!;
    print $dfh "198.51.100.$_\n" for 1 .. 5;
    close $dfh;
    my $mock_nft = File::Spec->catfile($tmp, 'mock-nft.sh');
    open my $nfh, '>', $mock_nft or die $!;
    print $nfh "#!/bin/sh\nexit 0\n";
    close $nfh;
    chmod 0755, $mock_nft;

    my $fw = TrapGuard::Firewall->new(
        driver        => 'csf',
        csf_deny_file => $csf_deny,
        data_dir      => $data_dir,
        history_file  => $paths->{history_file},
        config        => {
            firewall_driver               => 'csf',
            ban_mode                      => 'permanent',
            dry_run                       => JSON::PP::false,
            csf_overflow_nftables_enabled => JSON::PP::true,
            csf_deny_soft_limit           => 5,
            protect_cloudflare_ips        => JSON::PP::false,
            protect_search_crawlers       => JSON::PP::false,
        },
    );
    $fw->{nft_bin} = $mock_nft;
    is($fw->csf_deny_count(), 5, 'Firewall counts csf.deny entries accurately');
    my $spill = $fw->ban_ip(ip => '203.0.113.200', domain => 'shop.example', path => '/.env', rule => '.env');
    ok($spill->{ok} && ($spill->{message} // '') =~ /spilled to nftables/i, 'Firewall spills CSF overflow cleanly to native nftables');
    is($fw->overflow_spill_count(), 1, 'Firewall records overflow spill count');

    # Verify upgraded eBPF XDP + BPF LSM source artifacts exist & contain key maps/hooks
    my $xdp_src = TrapGuard::Config::read_text_file("$RealBin/../integrations/ebpf/trapguard_xdp.c");
    like($xdp_src, qr/trapguard_cidr_v6.*trapguard_syn_v4.*trapguard_ja4t_v4/s, 'trapguard_xdp.c includes IPv6 LPM Trie, SYN limiter & JA4T map');
    my $lsm_src = TrapGuard::Config::read_text_file("$RealBin/../integrations/ebpf/trapguard_lsm.c");
    like($lsm_src, qr/lsm\/socket_connect.*lsm\/bprm_check_security/s, 'trapguard_lsm.c includes BPF LSM SMTP egress & reverse-shell exec hooks');

    # CLI smoke checks (quote paths because workspace path may contain spaces)
    my $ctl_bin = "$RealBin/../bin/trapguard-ctl";
    my $dmn_bin = "$RealBin/../bin/trapguardd";
    my $waf_cli = `"$^X" "$ctl_bin" waf-test "/search?q=1'+OR+1=1--" --json 2>&1`;
    my $waf_obj = eval { JSON::PP::decode_json($waf_cli) };
    ok(ref($waf_obj) eq 'HASH' && $waf_obj->{blocked}, 'trapguard-ctl waf-test --json detects SQLi');

    my $uam_cli = `"$^X" "$ctl_bin" uam-check shop.example /.well-known/acme-challenge/abc --json 2>&1`;
    my $uam_obj = eval { JSON::PP::decode_json($uam_cli) };
    ok(ref($uam_obj) eq 'HASH' && $uam_obj->{action} eq 'pass', 'trapguard-ctl uam-check --json keeps ACME fail-open');

    my $sos_chk = `"$^X" "$dmn_bin" --sos --check --config-dir "$cfg_dir" --data-dir "$data_dir" --log-dir "$log_dir" 2>&1`;
    like($sos_chk, qr/^OK:/m, 'trapguardd --sos --check passes cleanly');
}

done_testing();
