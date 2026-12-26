package TrapGuard::Daemon;

use strict;
use warnings;
use POSIX qw(strftime);
use Time::HiRes qw(time sleep);
use Fcntl qw(:flock);
use Socket qw(AF_UNIX SOCK_DGRAM sockaddr_un);
use File::Basename qw(dirname);
use File::Path qw(make_path);
use JSON::PP ();

use TrapGuard::Config ();
use TrapGuard::IP ();
use TrapGuard::RuleEngine ();
use TrapGuard::LogParser ();
use TrapGuard::LogWatcher ();
use TrapGuard::CSF ();
use TrapGuard::Firewall ();
use TrapGuard::MasterClient ();
use TrapGuard::Honeypot ();
use TrapGuard::Privacy ();
use TrapGuard::BloomFilter ();
use TrapGuard::ShmRing ();
use TrapGuard::SemanticWAF ();
use TrapGuard::Signals ();
use TrapGuard::Labyrinth ();
use TrapGuard::Blamer ();
use TrapGuard::FalsePositiveShield ();

my %LOG_LEVELS = (
    debug => 10,
    info  => 20,
    warn  => 30,
    error => 40,
);

sub new {
    my ($class, %opts) = @_;
    my $paths = $opts{paths} || TrapGuard::Config::default_paths();

    my $self = bless {
        paths           => $paths,
        _banned_bloom   => TrapGuard::BloomFilter->new(bits => 131072, hashes => 4),
        foreground      => $opts{foreground} ? 1 : 0,
        sos_mode        => $opts{sos_mode} ? 1 : 0,
        server_ip_files => $opts{server_ip_files},
        started_at      => int(time()),
        running         => 0,
        reload_flag     => 0,
        processed_lines => 0,
        matched_lines   => 0,
        blocked_count   => 0,
        protected_skips => 0,
        disabled_skips  => 0,
        rate_limited    => 0,
        cooldown_skips  => 0,
        _disabled_domains => [],
        _disabled_users   => {},
        _domain_to_user   => {},
        subnet_bursts   => 0,
        login_brutes    => 0,
        auth_sprays     => 0,
        cross_dom_scans => 0,
        _hits           => {},
        _burst          => {},
        _subnet_burst   => {},
        _login_brute    => {},
        _auth_spray     => {},
        _cross_domain   => {},
        _error_ratio    => {},
        _entropy_fuzz   => {},
        _graphql_abuse  => {},
        _slowloris_408  => {},
        _nginx_499      => {},
        _wp_flood       => {},
        _idor_enum      => {},
        _wp_plugin_enum => {},
        _custom_log_re  => undef,
        _disk_full      => 0,
        _domain_counts  => {},
        _rule_counts    => {},
        _idle_streak    => 0,
        _last_sleep_ms  => 200,
        _last_dns_allow => 0,
        _last_chain_chk => 0,
        _last_hb_push   => 0,
        _recent_ip_win  => { start => 0, total => 0, counts => {} },
        _proxy_warn_ts  => 0,
        _dyn_allow_ips  => [],
        _ban_times      => [],
        _cb_active      => 0,
        _cb_last_warn   => 0,
        _ip_file_sigs   => {},
        _burst_status   => {},
        _ignore_status  => {},
        _last_rescan    => 0,
        _last_rot_check => 0,
        _last_status    => 0,
        _last_burst_gc  => 0,
        _last_sweep     => 0,
        _last_ip_watch  => 0,
        _last_watchdog  => 0,
        _last_master    => 0,
        _last_daily_chk => int(time()),
        _boot_checkedin => 0,
        _master_rule_mt => 0,
        _webhook_pids   => {},
        _last_autoreg   => 0,
    }, $class;

    $self->load_all(initial => 1);
    return $self;
}

my $MAX_LOG_BYTES = 20 * 1024 * 1024;    # Built-in 20 MiB safety cap on trapguard.log

sub syn_flood_stats {
    my ($tcp_file) = @_;
    $tcp_file ||= '/proc/net/tcp';
    return { syn_recv => 0, established => 0, total => 0 } unless -r $tcp_file && open(my $fh, '<', $tcp_file);
    my ($syn, $est, $tot) = (0, 0, 0);
    my $hdr = <$fh>;
    while (my $ln = <$fh>) {
        next unless $ln =~ /\A\s*\d+:\s+\S+\s+\S+\s+([0-9A-Fa-f]{2})\b/;
        $tot++;
        my $st = uc($1);
        $syn++ if $st eq '03';    # TCP_SYN_RECV
        $est++ if $st eq '01';    # TCP_ESTABLISHED
    }
    close $fh;
    return { syn_recv => $syn, established => $est, total => $tot };
}

sub format_leef {
    my (%ev) = @_;
    my $sig = $ev{rule} // $ev{event} // 'trapguard';
    $sig =~ s/[\t|\r\n]/ /g;
    my @kv;
    push @kv, "src=$ev{ip}"            if defined $ev{ip}     && $ev{ip} ne '';
    push @kv, "url=$ev{path}"          if defined $ev{path}   && $ev{path} ne '';
    push @kv, "method=$ev{method}"     if defined $ev{method} && $ev{method} ne '';
    push @kv, "action=$ev{action}"     if defined $ev{action} && $ev{action} ne '';
    push @kv, "mitre=$ev{mitre}"       if defined $ev{mitre}  && $ev{mitre} ne '';
    push @kv, "score=$ev{score}"       if defined $ev{score};
    return sprintf("LEEF:2.0|TrapGuard|Firewall|%s|%s|\t%s", $TrapGuard::Config::VERSION, $sig, join("\t", @kv));
}

# OpenTelemetry (OTLP) structured log record formatter (#807)
sub format_otlp {
    my (%ev) = @_;
    my $ts_ns = sprintf('%d000000000', int($ev{ts} || CORE::time()));
    return {
        resourceLogs => [{
            resource => { attributes => [{ key => 'service.name', value => { stringValue => 'trapguard-firewall' } }] },
            scopeLogs => [{
                logRecords => [{
                    timeUnixNano   => $ts_ns,
                    severityText   => 'WARN',
                    body           => { stringValue => ($ev{message} // 'TrapGuard block event') },
                    attributes     => [
                        { key => 'source.ip',   value => { stringValue => ($ev{ip}    // '') } },
                        { key => 'rule.name',   value => { stringValue => ($ev{rule}  // '') } },
                        { key => 'threat.mitre',value => { stringValue => ($ev{mitre} // '') } },
                    ],
                }],
            }],
        }],
    };
}

# Range-header DoS (CVE-2011-3192 style overlapping byte ranges) detector (#724)
sub is_range_dos_header {
    my ($hdr) = @_;
    return 0 unless defined $hdr && $hdr =~ /\Abytes=/i;
    my @parts = split /,/, $hdr;
    return scalar(@parts) >= 12 ? 1 : 0;
}

# Fixed-cadence automated vulnerability scanner detector (<5ms jitter across >=8 arrivals, #1184)
sub is_fixed_cadence {
    my ($timestamps) = @_;
    return 0 unless ref($timestamps) eq 'ARRAY' && @{$timestamps} >= 8;
    my @deltas;
    for my $i (1 .. $#{$timestamps}) {
        push @deltas, ($timestamps->[$i] - $timestamps->[$i - 1]);
    }
    my ($min, $max) = ($deltas[0], $deltas[0]);
    for my $d (@deltas) { $min = $d if $d < $min; $max = $d if $d > $max; }
    return ($min >= 0 && ($max - $min) <= 0.005) ? 1 : 0;
}

# Residential proxy / CGNAT confidence damping (#531, #747)
sub apply_confidence_damping {
    my ($score, $conn_type) = @_;
    my $ct = lc($conn_type // '');
    my $s  = int($score || 50);
    $s -= 15 if $ct eq 'isp' || $ct eq 'mobile' || $ct eq 'cgnat' || $ct eq 'residential';
    return $s < 10 ? 10 : $s;
}

# Scheduled maintenance window check (#399): temporarily runs in dry-run until maintenance_until expires
sub is_maintenance_active {
    my ($cfg, $now) = @_;
    return 0 unless ref($cfg) eq 'HASH';
    $now ||= CORE::time();
    my $until = int($cfg->{maintenance_until} || 0);
    return ($until > $now) ? 1 : 0;
}

# Fake-Cloudflare origin-bypass detector (#526): flags direct non-Cloudflare hits to CF-proxied domains
sub is_cloudflare_origin_bypass {
    my ($ip, $cf_domains, $domain) = @_;
    return 0 unless defined $ip && defined $domain && ref($cf_domains) eq 'ARRAY' && @{$cf_domains};
    my $dl = lc($domain);
    my $is_cf_dom = grep { lc($_) eq $dl } @{$cf_domains};
    return 0 unless $is_cf_dom;
    return (!TrapGuard::IP::is_cloudflare_ip($ip) && !TrapGuard::IP::is_bogon_ip($ip)) ? 1 : 0;
}

# Tarpit / rate-limit action tier before hard firewall drop (#150)
sub evaluate_tarpit_tier {
    my ($hits, $tarpit_threshold, $ban_threshold) = @_;
    my $h = int($hits || 0);
    my $t = int($tarpit_threshold || 0);
    my $b = int($ban_threshold || 1);
    return 'ban'    if $h >= $b;
    return 'tarpit' if $t > 0 && $h >= $t;
    return 'allow';
}

# Real-time bandwidth & CPU savings estimator (#392)
sub estimate_resource_savings {
    my ($blocked_count) = @_;
    my $b = int($blocked_count || 0);
    $b = 0 if $b < 0;
    # Conservative averages per prevented automated scanner session: 180 reqs, 1.4 MB, 0.9s PHP/worker CPU
    my $reqs = $b * 180;
    my $mb   = sprintf('%.1f', $b * 1.4) + 0;
    my $cpu  = sprintf('%.1f', $b * 0.9) + 0;
    return {
        estimated_requests_dropped   => $reqs,
        estimated_bandwidth_saved_mb => $mb,
        estimated_cpu_sec_saved      => $cpu,
    };
}

# Unit-level post-mortem crash/error ring buffer (keeps last 20 entries, #343)
sub record_crash_ring {
    my ($file, $error_msg, $now) = @_;
    return 0 unless defined $file && $file ne '';
    $now ||= CORE::time();
    my $ring = [];
    if (-f $file) {
        my $dec = TrapGuard::Config::decode_json_safe(TrapGuard::Config::read_text_file($file), []);
        $ring = $dec if ref($dec) eq 'ARRAY';
    }
    push @{$ring}, {
        ts       => $now,
        iso_time => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now)),
        error    => substr($error_msg // 'unknown', 0, 400),
    };
    splice(@{$ring}, 0, scalar(@{$ring}) - 20) if @{$ring} > 20;
    TrapGuard::Config::write_file_atomic($file, TrapGuard::Config::json_codec(1)->encode($ring), 0640);
    return scalar(@{$ring});
}

# Kernel nf_conntrack saturation early-warning probe (#676)
sub conntrack_health {
    my (%opts) = @_;
    my $cnt_f = defined $opts{count_file} ? $opts{count_file} : '/proc/sys/net/netfilter/nf_conntrack_count';
    my $max_f = defined $opts{max_file}   ? $opts{max_file}   : '/proc/sys/net/netfilter/nf_conntrack_max';
    return { available => 0, count => 0, max => 0, pct => 0, warning => 0 } unless -r $cnt_f && -r $max_f;
    my $cnt = TrapGuard::Config::read_text_file($cnt_f); $cnt =~ s/\D+//g; $cnt = int($cnt || 0);
    my $max = TrapGuard::Config::read_text_file($max_f); $max =~ s/\D+//g; $max = int($max || 0);
    my $pct = $max > 0 ? int(($cnt * 1000 / $max) + 0.5) / 10 : 0;
    return { available => 1, count => $cnt, max => $max, pct => $pct, warning => ($pct >= 85 ? 1 : 0) };
}

# Bandwidth-saved breakdown by category (Exploit Scanners vs AI Scrapers vs SEO Bots, #1335)
sub estimate_category_savings {
    my ($rule_counts) = @_;
    $rule_counts ||= {};
    my %cats = (exploit_scanners => 0, ai_scrapers => 0, seo_bots => 0, brute_force => 0);
    for my $r (keys %{$rule_counts}) {
        my $n = int($rule_counts->{$r} || 0);
        if    ($r =~ /ai-scraper|rag-html|gptbot|claudebot|bytespider|ccbot/i) { $cats{ai_scrapers} += $n; }
        elsif ($r =~ /ahrefs|semrush|mj12|dotbot|barkrowler|blexbot/i)         { $cats{seo_bots} += $n; }
        elsif ($r =~ /login|brute|auth|xmlrpc|graphql-mutation/i)              { $cats{brute_force} += $n; }
        else                                                                   { $cats{exploit_scanners} += $n; }
    }
    my %mb;
    for my $k (keys %cats) {
        $mb{$k} = sprintf('%.2f', ($cats{$k} * 180 * 4.5) / 1024) + 0;
    }
    return { counts => \%cats, estimated_mb_saved => \%mb };
}

# Honeypot robots.txt invisible trap-link correlation (#1191)
sub detect_robots_trap_hit {
    my ($path, $trap_path) = @_;
    return 0 unless defined $path && defined $trap_path && $trap_path ne '';
    my $np = lc($path);
    my $tp = lc($trap_path);
    return ($np eq $tp || index($np, $tp) == 0) ? 1 : 0;
}

# RFC 5424 structured syslog formatter for rsyslog/journald forwarding (#833)
sub format_syslog_rfc5424 {
    my (%ev) = @_;
    my $pri  = int($ev{pri} || 132);    # local0.warning
    my $ts   = $ev{iso_time} || strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($ev{ts} || CORE::time()));
    my $host = $ev{host}     || 'localhost';
    my $ip   = $ev{ip}       || '-';
    my $rule = $ev{rule}     || '-';
    my $dom  = $ev{domain}   || '-';
    return "<$pri>1 $ts $host trapguardd $$ BLOCK [trapguard\@32473 ip=\"$ip\" rule=\"$rule\" domain=\"$dom\"] Blocked $ip via $rule";
}

# Zero-write / immutable-root compatibility audit (#1088)
sub check_read_only_root {
    my ($paths) = @_;
    $paths ||= TrapGuard::Config::default_paths();
    my $data_dir = $paths->{data_dir} || '/var/lib/trapguard';
    my @mutable  = grep { defined $_ && $_ ne '' } (
        $paths->{history_file}, $paths->{status_file}, $paths->{master_queue_file},
        $paths->{master_rules_file}, $paths->{crawler_file}, $paths->{cloudflare_file},
    );
    my @outside = grep { index($_, $data_dir) != 0 } @mutable;
    return {
        immutable_root_ready => (@outside ? 0 : 1),
        data_dir             => $data_dir,
        outside_paths        => \@outside,
    };
}

# Packet-drop ROI metric ('GB of malicious bandwidth saved this month', #693)
sub compute_monthly_bandwidth_roi {
    my ($blocks_count, %opts) = @_;
    my $n        = int($blocks_count || 0);
    my $req_per  = $opts{requests_per_ip} || 180;
    my $kb_per   = $opts{kb_per_request}  || 4.5;
    my $gb_saved = sprintf('%.3f', ($n * $req_per * $kb_per) / (1024 * 1024)) + 0;
    return {
        blocks_count       => $n,
        estimated_requests => $n * $req_per,
        gb_saved_month     => $gb_saved,
    };
}

# Per-country safety override (#1226)
sub is_country_allowed {
    my ($country, $allowed_list) = @_;
    return 0 unless defined $country && $country ne '' && ref($allowed_list) eq 'ARRAY' && @{$allowed_list};
    my $cc = uc($country);
    return (grep { uc($_ // '') eq $cc } @{$allowed_list}) ? 1 : 0;
}

# Webhook routing per severity / category / server tag + Opsgenie/Pushover/Matrix formatters (#777, #1395)
sub route_webhook_targets {
    my ($event, $routes) = @_;
    return [] unless ref($event) eq 'HASH' && ref($routes) eq 'ARRAY';
    my $sev = lc($event->{severity} // 'medium');
    my $cat = lc($event->{category} // '');
    my $tag = lc($event->{tag}      // '');
    my @matched;
    for my $r (@{$routes}) {
        next unless ref($r) eq 'HASH' && ($r->{url} // '') ne '';
        next if ($r->{severity} // '') ne '' && lc($r->{severity}) ne $sev;
        next if ($r->{category} // '') ne '' && lc($r->{category}) ne $cat;
        next if ($r->{tag}      // '') ne '' && lc($r->{tag})      ne $tag;
        push @matched, $r->{url};
    }
    return \@matched;
}

sub format_opsgenie {
    my (%ev) = @_;
    return {
        message     => sprintf('TrapGuard blocked %s (%s)', $ev{ip} // 'unknown', $ev{rule} // 'rule'),
        alias       => 'tg-' . ($ev{ip} // 'unknown'),
        priority    => (lc($ev{severity} // '') eq 'critical' ? 'P1' : 'P3'),
        description => $ev{detail} // $ev{path} // '',
        tags        => ['trapguard', ($ev{category} // 'security')],
    };
}

sub format_pushover {
    my (%ev) = @_;
    return {
        title    => 'TrapGuard Firewall Alert',
        message  => sprintf('Blocked %s on %s (%s)', $ev{ip} // 'unknown', $ev{domain} // '-', $ev{rule} // 'rule'),
        priority => (lc($ev{severity} // '') eq 'critical' ? 1 : 0),
    };
}

sub format_matrix {
    my (%ev) = @_;
    return {
        msgtype => 'm.notice',
        body    => sprintf('[TrapGuard] Blocked %s on %s — rule=%s path=%s', $ev{ip} // '?', $ev{domain} // '-', $ev{rule} // '?', $ev{path} // '/'),
    };
}

# Similarity clustering fingerprint for obfuscated SQLi & XSS payloads (#738)
sub payload_similarity_fingerprint {
    my ($raw) = @_;
    return '' unless defined $raw && $raw ne '';
    my $s = lc($raw);
    $s =~ s/%([0-9a-f]{2})/chr(hex($1))/ge;
    $s =~ s{/\*.*?\*/}{ }gs;
    $s =~ s/\b\d+\b/N/g;
    $s =~ s/'[^']*'/S/g;
    $s =~ s/"[^"]*"/S/g;
    $s =~ s/\s+/ /g;
    $s =~ s/\A\s+|\s+\z//g;
    require Digest::SHA;
    return substr(Digest::SHA::sha256_hex($s), 0, 16);
}

# Kernel ring-buffer (dmesg) OOM & conntrack drop monitor (#692)
sub check_dmesg_conntrack_drops {
    my ($dmesg_text) = @_;
    $dmesg_text //= '';
    my $ct_drops = () = ($dmesg_text =~ /nf_conntrack:\s*table full/gi);
    my $oom_hits = () = ($dmesg_text =~ /Out of memory:\s*Killed process|oom-killer/gi);
    return {
        conntrack_drops => $ct_drops,
        oom_events      => $oom_hits,
        healthy         => ($ct_drops == 0 && $oom_hits == 0 ? 1 : 0),
    };
}

# IPv4-to-IPv6 dual-stack attacker correlation via shared ASN/JA4 fingerprint (#684)
sub correlate_dual_stack_attacker {
    my ($events) = @_;
    return [] unless ref($events) eq 'ARRAY';
    my %by_sig;
    for my $e (@{$events}) {
        next unless ref($e) eq 'HASH' && ($e->{ip} // '') ne '';
        my $sig = join('|', lc($e->{ja4} // $e->{ja3} // ''), uc($e->{asn} // ''));
        next if $sig eq '|';
        my $fam = ($e->{ip} =~ /:/) ? 'v6' : 'v4';
        $by_sig{$sig}{$fam}{$e->{ip}} = 1;
    }
    my @pairs;
    for my $sig (sort keys %by_sig) {
        next unless keys %{$by_sig{$sig}{v4} || {}} && keys %{$by_sig{$sig}{v6} || {}};
        push @pairs, {
            signature => $sig,
            ipv4      => [sort keys %{$by_sig{$sig}{v4}}],
            ipv6      => [sort keys %{$by_sig{$sig}{v6}}],
        };
    }
    return \@pairs;
}

# Outbound webshell C2 beacon correlation via ss/netstat socket audit (#727)
sub detect_outbound_c2_beacons {
    my ($ss_output, $bad_ips) = @_;
    return [] unless defined $ss_output && ref($bad_ips) eq 'ARRAY';
    my %bad = map { lc($_) => 1 } @{$bad_ips};
    my @hits;
    for my $line (split /\r?\n/, $ss_output) {
        next unless $line =~ /ESTAB|SYN-SENT/i;
        next unless $line =~ /\b(?:php|lsphp|httpd|apache2|nginx|www-data|nobody|node|python)\b/i;
        for my $tok (split /\s+/, $line) {
            my $ip = $tok;
            $ip =~ s/\A\[([^\]]+)\]:\d+\z/$1/ or $ip =~ s/:\d+\z//;
            if ($bad{lc($ip)}) {
                push @hits, { remote_ip => $ip, line => $line };
                last;
            }
        }
    }
    return \@hits;
}

# Detect when a single hosted domain absorbs >50% of server-wide exploit traffic (#1363)
sub detect_domain_dominance {
    my ($domain_counts, $min_total) = @_;
    $domain_counts ||= {};
    $min_total ||= 20;
    my $total = 0;
    $total += int($domain_counts->{$_} || 0) for keys %{$domain_counts};
    return { alert => 0, total => $total } if $total < $min_total;
    my ($top_dom, $top_cnt) = ('', 0);
    for my $d (keys %{$domain_counts}) {
        my $c = int($domain_counts->{$d} || 0);
        if ($c > $top_cnt) { $top_dom = $d; $top_cnt = $c; }
    }
    my $pct = int(($top_cnt * 1000 / $total) + 0.5) / 10;
    return { alert => ($pct > 50 ? 1 : 0), domain => $top_dom, count => $top_cnt, total => $total, pct => $pct };
}

# Weekly stale-cache & orphan-temp-file sweeper (#1498)
sub sweep_stale_temp_files {
    my ($dir, $max_age_sec, $now) = @_;
    return 0 unless defined $dir && -d $dir;
    $max_age_sec ||= 86400;
    $now ||= CORE::time();
    my $removed = 0;
    if (opendir(my $dh, $dir)) {
        for my $f (readdir($dh)) {
            next unless $f =~ /\.tmp(?:\.\d+)?\z/;
            my $p = File::Spec->catfile($dir, $f);
            next if -l $p || !-f $p;
            my @st = stat($p);
            if (@st && ($now - $st[9]) >= $max_age_sec) {
                $removed++ if unlink($p);
            }
        }
        closedir($dh);
    }
    return $removed;
}

# Adaptive per-server threshold auto-calibration from 7-day rolling normal traffic (#1193)
sub calibrate_thresholds {
    my ($daily_404_samples) = @_;
    return { burst_scan_threshold => 20, error_ratio_min_reqs => 25 }
        unless ref($daily_404_samples) eq 'ARRAY' && @{$daily_404_samples};
    my @sorted = sort { $a <=> $b } map { int($_ || 0) } @{$daily_404_samples};
    my $p95_idx = int($#sorted * 0.95);
    my $p95 = $sorted[$p95_idx] || 0;
    my $burst = $p95 > 10 ? int($p95 * 1.5) : 20;
    $burst = 20  if $burst < 20;
    $burst = 120 if $burst > 120;
    return {
        p95_baseline         => $p95,
        burst_scan_threshold => $burst,
        error_ratio_min_reqs => ($burst > 25 ? $burst : 25),
    };
}

# Detect systemd-journald rate limiting to prevent noisy journal floods (#1074)
sub detect_journald_ratelimit {
    my ($journald_conf_text) = @_;
    return { rate_limited => 0, burst => 0, interval => '' }
        unless defined $journald_conf_text && $journald_conf_text ne '';
    my ($burst, $interval) = (0, '');
    $burst    = int($1) if $journald_conf_text =~ /^\s*RateLimitBurst\s*=\s*(\d+)/mi;
    $interval = $1      if $journald_conf_text =~ /^\s*RateLimitIntervalSec\s*=\s*(\S+)/mi;
    return {
        rate_limited => ($burst > 0 && $burst <= 1000 ? 1 : 0),
        burst        => $burst,
        interval     => $interval,
    };
}

# Incremental blocks_summary.json index writer avoiding full blocks.jsonl scans in UI (#1039)
sub update_blocks_summary_index {
    my ($summary_file, $rec) = @_;
    return 0 unless defined $summary_file && $summary_file ne '' && ref($rec) eq 'HASH';
    my $idx = {};
    if (-f $summary_file) {
        my ($parsed) = TrapGuard::Config::decode_json_safe(TrapGuard::Config::read_text_file($summary_file));
        $idx = $parsed if ref($parsed) eq 'HASH';
    }
    $idx->{total_events} = int($idx->{total_events} || 0) + 1;
    $idx->{by_rule}   ||= {};
    $idx->{by_domain} ||= {};
    my $r = $rec->{rule}   // 'unknown';
    my $d = $rec->{domain} // 'unknown';
    $idx->{by_rule}{$r}   = int($idx->{by_rule}{$r}   || 0) + 1;
    $idx->{by_domain}{$d} = int($idx->{by_domain}{$d} || 0) + 1;
    $idx->{last_ts} = int($rec->{ts} || CORE::time());
    TrapGuard::Config::write_file_atomic($summary_file, TrapGuard::Config::json_codec(0)->encode($idx) . "\n", 0644);
    return $idx->{total_events};
}

# Bounded string interning helper for repeated domain/rule labels (#1022)
sub _intern_str {
    my ($self, $s) = @_;
    return '' unless defined $s;
    my $tbl = $self->{_intern_tbl} ||= {};
    return $tbl->{$s} if exists $tbl->{$s};
    $self->{_intern_tbl} = {} if scalar(keys %{$tbl}) >= 2000;
    $self->{_intern_tbl}{$s} = $s;
    return $s;
}

# Automatic RLIMIT_NOFILE check & advisory for 10,000+ vhost servers (#698)
sub check_nofile_limit {
    my ($wanted) = @_;
    $wanted ||= 16384;
    my $soft = 0;
    if (-r '/proc/self/limits') {
        my $txt = TrapGuard::Config::read_text_file('/proc/self/limits');
        if ($txt =~ /Max open files\s+(\d+|unlimited)/i) {
            $soft = ($1 eq 'unlimited') ? 1048576 : int($1);
        }
    }
    return {
        soft_limit => $soft,
        wanted     => $wanted,
        adequate   => ($soft == 0 || $soft >= $wanted) ? 1 : 0,
    };
}

# X-Forwarded-For spoofing / SQLi-header injection detector (#1181)
sub is_xff_injection {
    my ($xff) = @_;
    return 0 unless defined $xff && $xff ne '';
    return 1 if $xff =~ /(?:'\s*(?:or|and)\b|union\s+select|\$\{jndi:|<\s*script|;\s*(?:cat|curl|wget|sh)\b|\r|\n)/i;
    return 0;
}

# Dangling CNAME / subdomain-takeover scanner probe detector (#1331)
sub is_dangling_cname_probe {
    my ($host, $ua) = @_;
    return 1 if defined $ua && $ua =~ /\b(?:subzy|subjack|can-i-take-over-xyz|nuclei-takeover|tko-subs)\b/i;
    return 0;
}

# Automatic repeat-offender escalation from /32 to temporary /24 when >=N distinct IPs in same /24 are banned (#1199)
sub check_subnet_escalation {
    my ($self, $ip, $now) = @_;
    $now ||= CORE::time();
    return undef unless defined $ip && $ip =~ /\A(\d+\.\d+\.\d+)\.\d+\z/;
    my $net24 = "$1.0/24";
    my $thresh = int($self->{config}{subnet_escalation_threshold} || 8);
    return undef if $thresh < 3;
    my $rec = $self->{_subnet_esc}{$net24} ||= { ips => {}, last_ts => $now };
    $rec->{last_ts} = $now;
    $rec->{ips}{$ip} = $now;
    for my $k (keys %{$rec->{ips}}) { delete $rec->{ips}{$k} if ($now - $rec->{ips}{$k}) > 900; }
    if (scalar(keys %{$rec->{ips}}) >= $thresh) {
        my $cnt = scalar(keys %{$rec->{ips}});
        delete $self->{_subnet_esc}{$net24};
        return { cidr => $net24, distinct_ips => $cnt, rule => "subnet-escalation-24:${cnt}/15m" };
    }
    return undef;
}

sub format_udm {
    my (%ev) = @_;
    my $now_iso = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($ev{ts} || CORE::time()));
    return {
        metadata => {
            event_timestamp => $now_iso,
            event_type      => 'NETWORK_HTTP',
            vendor_name     => 'TrapGuard',
            product_name    => 'TrapGuard Firewall',
            product_version => $TrapGuard::Config::VERSION,
        },
        principal => { ip => [ ($ev{ip} // '') ] },
        target    => { url => ($ev{path} // '/'), hostname => ($ev{domain} // '') },
        security_result => [{
            action      => ['BLOCK'],
            rule_name   => ($ev{rule} // 'probe'),
            severity    => (($ev{score} || 80) >= 90 ? 'CRITICAL' : 'HIGH'),
            description => ($ev{message} // 'Blocked malicious web probe'),
        }],
    };
}

sub push_splunk_hec {
    my ($self, $ev) = @_;
    my $url = $self->{config}{splunk_hec_url}   // '';
    my $tok = $self->{config}{splunk_hec_token} // '';
    return 0 unless $url =~ m{\Ahttps?://\S+\z}i && $tok ne '';
    return 0 if scalar(keys %{$self->{_webhook_pids} || {}}) >= 4;
    my $body = TrapGuard::Config::json_codec(0)->encode({
        time       => ($ev->{ts} || CORE::time()),
        sourcetype => 'trapguard:json',
        event      => $ev,
    });
    my $pid = fork();
    return 0 unless defined $pid;
    if ($pid == 0) {
        eval {
            require HTTP::Tiny;
            HTTP::Tiny->new(timeout => 4, verify_SSL => 1)->post($url, {
                headers => { Authorization => "Splunk $tok", 'Content-Type' => 'application/json' },
                content => $body,
            });
        };
        POSIX::_exit(0);
    }
    $self->{_webhook_pids}{$pid} = CORE::time();
    return 1;
}

sub format_asff {
    my (%ev) = @_;
    my $now_iso = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($ev{ts} || CORE::time()));
    my $score   = defined $ev{score} ? int($ev{score}) : 80;
    my $sev_lbl = $score >= 90 ? 'CRITICAL' : ($score >= 70 ? 'HIGH' : 'MEDIUM');
    return {
        SchemaVersion => '2018-10-08',
        Id            => 'trapguard-' . ($ev{ip} // '0.0.0.0') . '-' . int($ev{ts} || CORE::time()),
        ProductArn    => 'arn:aws:securityhub:::product/trapguard/firewall',
        GeneratorId   => 'trapguard-firewall-' . $TrapGuard::Config::VERSION,
        CreatedAt     => $now_iso,
        UpdatedAt     => $now_iso,
        Title         => 'TrapGuard Blocked Attacker ' . ($ev{ip} // '') . ' (' . ($ev{rule} // 'probe') . ')',
        Description   => ($ev{message} // 'Blocked malicious web probe'),
        Severity      => { Label => $sev_lbl, Normalized => $score },
        Types         => ['Unauthorized Access Attempts/Web Exploit'],
        Network       => { SourceIpV4 => ($ev{ip} // '') },
    };
}

sub format_cef {
    my (%ev) = @_;
    my $sev  = defined $ev{severity_num} ? int($ev{severity_num}) : 7;
    my $sig  = $ev{rule} // $ev{event} // 'trapguard';
    my $name = $ev{title} // "TrapGuard $sig";
    for ($sig, $name) { s/([|\\])/\\$1/g; s/[\r\n]/ /g; }
    my @ext;
    push @ext, "src=$ev{ip}"            if defined $ev{ip}     && $ev{ip} ne '';
    push @ext, "request=$ev{path}"      if defined $ev{path}   && $ev{path} ne '';
    push @ext, "requestMethod=$ev{method}" if defined $ev{method} && $ev{method} ne '';
    push @ext, "act=$ev{action}"        if defined $ev{action} && $ev{action} ne '';
    push @ext, "cs1=$ev{rule} cs1Label=Rule" if defined $ev{rule} && $ev{rule} ne '';
    push @ext, "cs2=$ev{mitre} cs2Label=MITRE" if defined $ev{mitre} && $ev{mitre} ne '';
    push @ext, "cn1=$ev{score} cn1Label=ThreatScore" if defined $ev{score};
    push @ext, "msg=$ev{message}"       if defined $ev{message} && $ev{message} ne '';
    return sprintf("CEF:0|TrapGuard|Firewall|%s|%s|%s|%d|%s",
        $TrapGuard::Config::VERSION, $sig, $name, $sev, join(' ', @ext));
}

sub shannon_entropy {
    my ($str) = @_;
    return 0.0 unless defined $str && length($str) > 0;
    my $len = length($str);
    my %freq;
    $freq{substr($str, $_, 1)}++ for 0 .. $len - 1;
    my $ent = 0.0;
    for my $c (values %freq) {
        my $p = $c / $len;
        $ent -= $p * (log($p) / log(2));
    }
    return $ent;
}

sub mitre_for_rule {
    my ($rule, $type) = @_;
    my $r = lc($rule // '');
    my $t = lc($type // '');
    return 'T1110.004' if $t eq 'login_brute' || $t eq 'auth_spray' || $r =~ /login-brute|xmlrpc-brute|auth-spray/;
    return 'T1595.003' if $t eq 'burst_scan' || $t eq 'cross_domain_scan' || $t eq 'entropy_fuzz' || $t eq 'wp_plugin_enum' || $r =~ /burst-scan|entropy-fuzz/;
    return 'T1595.002' if $t eq 'user_agent' || $r =~ /\Aua:/;
    return 'T1190'     if $t eq 'query' || $t eq 'semantic_waf' || $t eq 'api_sequence' || $r =~ /query:|eval-stdin|_ignition|actuator|jndi|cve|semantic-/;
    return 'T1059'     if $r =~ /semantic-shell|semantic-php|webshell|blame-/;
    return 'T1552'     if $t eq 'canary_token' || $r =~ /canary-token/;
    return 'T1595.002' if $t eq 'ja4_cohort' || $t eq 'cross_tenant_campaign' || $t eq 'catchall_vhost';
    return 'T1552.001' if $r =~ /\.env|id_rsa|credentials|secret|kubeconfig|htpasswd|wp-config/;
    return 'T1498'     if $t eq 'slowloris_408' || $t eq 'wp_flood' || $r =~ /slowloris|wp-ajax-flood|wp-comment-flood/;
    return 'T1087'     if $t eq 'idor_enum' || $t eq 'graphql_abuse' || $r =~ /idor|graphql/;
    return 'T1036'     if $t eq 'fake_crawler' || $r =~ /fake-crawler/;
    return 'T1190';
}

sub score_event {
    my ($entry, $match) = @_;
    my $score = 50;
    my $type  = $match->{type} // '';
    my $rule  = $match->{rule} // '';
    my $sev   = lc($match->{severity} // '');
    $score = 98 if $type eq 'honeypot';
    $score = 95 if $type eq 'query' || $rule =~ /eval-stdin|_ignition|jndi|cve/i;
    $score = 92 if $type eq 'fake_crawler' || $type eq 'method_anomaly';
    $score = 88 if $type eq 'login_brute' || $type eq 'auth_spray' || $type eq 'cross_domain_scan';
    $score = 85 if $type eq 'user_agent' || $rule =~ /\.env|id_rsa|wp-config/i;
    $score = 80 if $type eq 'burst_scan' || $type eq 'subnet_burst' || $type eq 'entropy_fuzz' || $type eq 'error_ratio';
    $score = 78 if $type eq 'graphql_abuse' || $type eq 'idor_enum' || $type eq 'wp_plugin_enum' || $type eq 'slowloris_408' || $type eq 'wp_flood';
    $score = 96 if $sev eq 'critical';
    $score = 88 if $sev eq 'high' && $score < 88;
    $score += 5 if ($entry->{status} || 0) == 404 || ($entry->{status} || 0) == 403;
    $score = 100 if $score > 100;
    return $score;
}

sub log_msg {
    my ($self, $level, $msg, $extra) = @_;
    my $cfg_level = ($self->{config} && $self->{config}{log_level}) || 'info';
    return if ($LOG_LEVELS{$level} // 20) < ($LOG_LEVELS{$cfg_level} // 20);

    my $now  = CORE::time();
    my $ts   = strftime('%Y-%m-%d %H:%M:%S', gmtime($now));
    my $fmt  = lc(($self->{config} && $self->{config}{log_format}) || 'text');
    my $line;
    if ($fmt eq 'json') {
        my %obj = (
            '@timestamp' => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($now)),
            level        => lc($level),
            message      => $msg,
            service      => 'trapguardd',
            (ref($extra) eq 'HASH' ? %{$extra} : ()),
        );
        $line = JSON::PP->new->utf8->canonical->encode(\%obj) . "\n";
    }
    elsif ($fmt eq 'cef') {
        $line = format_cef(
            event   => lc($level),
            title   => "TrapGuard " . uc($level),
            message => $msg,
            (ref($extra) eq 'HASH' ? %{$extra} : ()),
        ) . "\n";
    }
    elsif ($fmt eq 'leef') {
        $line = format_leef(
            event   => lc($level),
            message => $msg,
            (ref($extra) eq 'HASH' ? %{$extra} : ()),
        ) . "\n";
    }
    else {
        $line = sprintf("[%s UTC] [%s] %s\n", $ts, uc($level), $msg);
    }

    if ($self->{foreground}) {
        print STDERR $line;
    }

    return if $self->{_disk_full} && $level ne 'error';

    my $log_file = $self->{paths}{log_file};
    if (defined $log_file && $log_file ne '') {
        # Self-rotate if logrotate isn't installed so /var/log can never fill up
        my @st = stat($log_file);
        if (@st && $st[7] >= $MAX_LOG_BYTES) {
            eval { rename($log_file, "$log_file.1"); };
        }
        eval { TrapGuard::Config::append_line_locked($log_file, $line, 0640); };
    }
}

sub sd_notify {
    my ($self, $msg) = @_;
    my $sock_path = $ENV{NOTIFY_SOCKET};
    return 0 unless defined $sock_path && $sock_path ne '';
    return 0 unless defined $msg && $msg ne '';

    # Handle Linux abstract namespace sockets (@...) as well as filesystem paths
    my $addr_path = $sock_path;
    $addr_path =~ s/\A\@/\0/;

    my $ok = eval {
        socket(my $sock, AF_UNIX, SOCK_DGRAM, 0) or return 0;
        my $sun = sockaddr_un($addr_path);
        my $sent = send($sock, $msg, 0, $sun);
        close($sock);
        return defined $sent ? 1 : 0;
    };
    return $ok ? 1 : 0;
}

sub load_all {
    my ($self, %opts) = @_;
    my $paths = $self->{paths};

    my $cfg = eval { TrapGuard::Config::load_config($paths->{config_file}) };
    if ($@) {
        my $err = $@;
        $err =~ s/\s+\z//;
        if ($opts{initial}) {
            # Disaster recovery on boot: never leave server unprotected due to a config typo!
            my $bak = "$paths->{config_file}.bak";
            if (-f $bak) {
                $cfg = eval { TrapGuard::Config::load_config($bak) };
                if (!$@ && ref($cfg) eq 'HASH') {
                    $self->log_msg('error', "Primary config failed ($err); booted using fallback backup $bak");
                }
            }
            if (!ref($cfg)) {
                $cfg = TrapGuard::Config::defaults();
                $self->log_msg('error', "Primary config failed ($err); booted using safe built-in defaults");
            }
        }
        else {
            die "$err\n";
        }
    }
    $self->{config} = $cfg;

    $self->{_ignore_status} = {
        map { int($_) => 1 } @{$cfg->{ignore_status_codes} || []}
    };
    $self->{_burst_status} = {
        map { int($_) => 1 } @{$cfg->{burst_scan_status_codes} || [400, 403, 404, 405]}
    };

    my $logger = sub { my ($lvl, $m) = @_; $self->log_msg($lvl, $m); };

    $self->{_dyn_allow_ips} = $self->_resolve_allow_hostnames($cfg->{allow_hostnames});
    $self->{_last_dns_allow} = CORE::time();

    $self->{_custom_log_re} = undef;
    if (defined $cfg->{custom_log_regex} && $cfg->{custom_log_regex} ne '' && $cfg->{custom_log_regex} !~ /\(\?\??\{/) {
        my $re = eval { qr/$cfg->{custom_log_regex}/ };
        $self->{_custom_log_re} = $re if defined $re;
    }

    # Build per-domain & per-cPanel/DirectAdmin-user opt-out index (bypasses ALL detection layers!)
    $self->_load_disabled_sites($cfg);

    $self->{ip_guard} = TrapGuard::IP->new(
        ignore_private_ips      => TrapGuard::Config::to_bool($cfg->{ignore_private_ips}),
        respect_csf_lists       => TrapGuard::Config::to_bool($cfg->{respect_csf_lists}),
        protect_cloudflare_ips  => TrapGuard::Config::to_bool($cfg->{protect_cloudflare_ips}),
        protect_search_crawlers => defined $cfg->{protect_search_crawlers} ? TrapGuard::Config::to_bool($cfg->{protect_search_crawlers}) : 1,
        protect_cdn_webhooks    => defined $cfg->{protect_cdn_webhooks} ? TrapGuard::Config::to_bool($cfg->{protect_cdn_webhooks}) : 1,
        cloudflare_file         => $paths->{cloudflare_file},
        crawler_file            => File::Spec->catfile($paths->{data_dir}, 'crawler_ips.conf'),
        csf_list_files          => $cfg->{csf_list_files},
        allowlist_file          => $paths->{allowlist_file},
        allowlist_dir           => $paths->{allowlist_dir},
        extra_allowlist         => $self->{_dyn_allow_ips},
        (defined $self->{server_ip_files} ? (server_ip_files => $self->{server_ip_files}) : ()),
    );
    $self->{_ip_file_sigs} = $self->_snapshot_ip_files();

    $self->{rules} = TrapGuard::RuleEngine->new(
        case_insensitive    => TrapGuard::Config::to_bool($cfg->{case_insensitive}),
        rules_file          => $paths->{rules_file},
        rules_dir           => $paths->{rules_dir},
        master_rules_file   => TrapGuard::Config::to_bool($cfg->{master_rules_sync}) ? $paths->{master_rules_file} : undef,
        master_shadow_file  => File::Spec->catfile($paths->{data_dir}, 'master_shadow_rules.json'),
        exclusions_file     => $paths->{exclusions_file},
        exclusions_dir      => $paths->{exclusions_dir},
        disabled_categories => $cfg->{disabled_categories},
        enabled_categories  => $cfg->{enabled_categories},
        shadow_categories   => $cfg->{shadow_categories},
        domain_categories   => $cfg->{domain_categories},
        ignore_paths        => $cfg->{ignore_paths},
        ignore_user_agents  => $cfg->{ignore_user_agents},
    );
    my @mst = ($paths->{master_rules_file} && -f $paths->{master_rules_file}) ? stat($paths->{master_rules_file}) : ();
    $self->{_master_rule_mt} = @mst ? $mst[9] : 0;

    for my $err (@{$self->{rules}->errors()}) {
        $self->log_msg('warn', "Rule warning: $err");
    }

    my $sos_active = ($self->{sos_mode} || TrapGuard::Config::to_bool($cfg->{sos_mode})) ? 1 : 0;
    $self->{_sos_active} = $sos_active;
    $self->{semantic_waf} = TrapGuard::SemanticWAF->new(
        mode                     => $sos_active ? 'strict' : ($cfg->{semantic_waf_mode} || 'balance'),
        paranoia_level           => $sos_active ? 3 : int($cfg->{semantic_paranoia_level} || 2),
        detection_paranoia_level => int($cfg->{semantic_detection_paranoia_level} || 3),
        block_score              => $sos_active ? 45 : int($cfg->{semantic_block_score} || 60),
    );
    $self->{signals} ||= TrapGuard::Signals->new(
        ja4_min_reqs       => int($cfg->{ja4_cohort_min_reqs} || 30),
        ja4_4xx_pct        => int($cfg->{ja4_cohort_4xx_pct} || 85),
        ja4_min_ips        => int($cfg->{ja4_cohort_min_ips} || 2),
        tenant_domains_min => int($cfg->{cross_tenant_domain_threshold} || 5),
        tenant_window_sec  => int($cfg->{cross_tenant_window_sec} || 60),
        catchall_threshold => int($cfg->{catchall_probe_threshold} || 6),
        catchall_window    => int($cfg->{catchall_window_sec} || 60),
        seq_window_sec     => int($cfg->{api_sequence_window_sec} || 300),
        seq_violation_min  => int($cfg->{api_sequence_violation_threshold} || 3),
    );
    $self->{fp_shield} ||= TrapGuard::FalsePositiveShield->new(
        enabled                => TrapGuard::Config::to_bool($cfg->{fp_shield_enabled} // 1),
        auto_mute_enabled      => TrapGuard::Config::to_bool($cfg->{fp_auto_mute_enabled} // 1),
        auto_mute_window_sec   => int($cfg->{fp_auto_mute_window_sec} || 300),
        auto_mute_unique_ips   => int($cfg->{fp_auto_mute_unique_ips} || 25),
        auto_mute_ratio        => defined $cfg->{fp_auto_mute_ratio} ? ($cfg->{fp_auto_mute_ratio} + 0) : 0.15,
        auto_mute_ttl_sec      => int($cfg->{fp_auto_mute_ttl_sec} || 3600),
        known_good_enabled     => TrapGuard::Config::to_bool($cfg->{fp_known_good_enabled} // 1),
        known_good_threshold   => defined $cfg->{fp_known_good_threshold} ? ($cfg->{fp_known_good_threshold} + 0) : 10.0,
        known_good_half_life   => int($cfg->{fp_known_good_half_life} || 1800),
        same_origin_404_exempt => TrapGuard::Config::to_bool($cfg->{fp_same_origin_404_exempt} // 1),
        staging_audit_mode     => TrapGuard::Config::to_bool($cfg->{fp_staging_audit_mode} // 1),
        office_nat_exempt      => TrapGuard::Config::to_bool($cfg->{fp_office_nat_exempt} // 1),
        ledger_file            => File::Spec->catfile($paths->{data_dir}, 'fp-ledger.json'),
        maintenance_file       => File::Spec->catfile($paths->{data_dir}, 'maintenance.json'),
    );

    my $prev_cooldown = ($self->{fw} && ref($self->{fw}{_cooldown}) eq 'HASH')
        ? $self->{fw}{_cooldown}
        : {};

    $self->{fw} = TrapGuard::Firewall->new(
        config       => $cfg,
        data_dir     => $paths->{data_dir},
        history_file => $paths->{history_file},
        logger       => $logger,
    );
    # Preserve cooldown entries across hot reloads (and load persisted cooldowns on initial boot)
    if (%{$prev_cooldown}) {
        $self->{fw}{_cooldown} = $prev_cooldown;
    }
    elsif ($opts{initial}) {
        $self->{fw}->load_cooldowns(File::Spec->catfile($paths->{data_dir}, 'cooldowns.json'));
    }

    $self->{master} = TrapGuard::MasterClient->new(
        config            => $cfg,
        queue_file        => $paths->{master_queue_file},
        master_rules_file => $paths->{master_rules_file},
        meta_file         => $paths->{master_meta_file},
        logger            => $logger,
    );

    if (!$self->{fw}->is_available()) {
        $self->log_msg('warn', sprintf(
            'Firewall driver "%s" unavailable; falling back to implicit dry-run. ' .
            'Detected backends on this server: %s',
            $self->{fw}->driver(),
            (join(', ', TrapGuard::Firewall::available_drivers()) || 'none'),
        ));
    }
    else {
        $self->log_msg('info', "Ban backend: " . $self->{fw}->driver());
    }

    if (!$self->{watcher}) {
        $self->{watcher} = TrapGuard::LogWatcher->new(
            watch_dirs     => $cfg->{watch_dirs},
            watch_files    => $cfg->{watch_files},
            max_open_files => $cfg->{max_open_files},
            offsets_file   => $paths->{offsets_file},
            logger         => $logger,
        );
        if (TrapGuard::Config::to_bool($cfg->{persist_offsets})) {
            $self->{watcher}->load_offsets($paths->{offsets_file});
        }
        $self->{watcher}->discover(seek_eof => 1);
    }
    else {
        # Update watched directories/files without resetting existing offsets;
        # prune any files whose parent directories were removed from config.
        $self->{watcher}{watch_dirs}     = $cfg->{watch_dirs};
        $self->{watcher}{watch_files}    = $cfg->{watch_files};
        $self->{watcher}{max_open_files} = $cfg->{max_open_files};
        $self->{watcher}->discover(seek_eof => 0, prune => 1);
    }

    my $mode = TrapGuard::Config::to_bool($cfg->{dry_run})
        ? 'DRY-RUN'
        : ('ACTIVE/' . uc($cfg->{ban_mode}));

    $self->log_msg('info', sprintf(
        'Configuration loaded (mode=%s, enabled=%s, rules=%d, exclusions=%d, watched_logs=%d)',
        $mode,
        TrapGuard::Config::to_bool($cfg->{enabled}) ? 'yes' : 'no',
        $self->{rules}->rule_count(),
        $self->{rules}->exclusion_count(),
        $self->{watcher}->watched_count(),
    ));

    $self->write_status(force => 1);
    return 1;
}

sub process_line {
    my ($self, $line, $source_path, $now) = @_;
    $self->{processed_lines}++;

    return undef unless TrapGuard::Config::to_bool($self->{config}{enabled});

    $now //= CORE::time();

    # Timed Maintenance Pause: automatically resumes once paused_until expires!
    my $paused_until = int($self->{config}{paused_until} || 0);
    if ($paused_until > $now) {
        return { ok => 1, status => 'paused', remaining_sec => ($paused_until - $now) };
    }

    my $entry = TrapGuard::LogParser::parse_line_into($line, $source_path, ($self->{_parse_scratch} ||= {}), $self->{_custom_log_re});
    if (!$entry && TrapGuard::Config::to_bool($self->{config}{auth_log_enabled})) {
        my $aev = TrapGuard::LogParser::parse_auth_line($line, $source_path);
        if ($aev) {
            my $akey = "$aev->{proto}:$aev->{ip}";
            my $arr  = $self->{_auth_log_hits}{$akey} ||= [];
            @{$arr} = grep { ($now - $_) <= 120 } @{$arr};
            push @{$arr}, $now;
            my $lim = int($self->{config}{auth_log_threshold} || 10);
            if (scalar(@{$arr}) >= $lim) {
                my $cnt = scalar(@{$arr});
                delete $self->{_auth_log_hits}{$akey};
                $self->{matched_lines}++;
                return $self->_dispatch_block(
                    { ip => $aev->{ip}, domain => 'auth-' . $aev->{proto}, method => uc($aev->{proto}), target => "/$aev->{proto}-auth", status => 401, user_agent => '' },
                    { rule => "auth-log-brute:$aev->{proto}:${cnt}/120s", type => 'auth_spray', path => "/$aev->{proto}-auth" },
                    bypass_threshold => 1, raw_line => $line, source_path => $source_path,
                );
            }
        }
        return undef;
    }
    return undef unless $entry;

    # Per-Domain & Per-cPanel-User Opt-Out: completely bypass TrapGuard (static rules,
    # honeypot, method anomaly, fake-crawler & all behavioral detectors) for disabled sites/accounts!
    if (my $dis_reason = $self->is_site_disabled($entry, $source_path)) {
        $self->{disabled_skips}++;
        return { ok => 1, status => 'disabled_site', domain => ($entry->{domain} // ''), reason => $dis_reason };
    }

    # Track per-minute IP share for Reverse-Proxy Collapse Guard
    if (TrapGuard::Config::to_bool($self->{config}{proxy_collapse_guard})) {
        my $rw = $self->{_recent_ip_win};
        if (($now - ($rw->{start} || 0)) >= 60) {
            $rw->{start}  = $now;
            $rw->{total}  = 0;
            $rw->{counts} = {};
        }
        $rw->{total}++;
        if (scalar(keys %{$rw->{counts}}) < 500 || exists $rw->{counts}{$entry->{ip}}) {
            $rw->{counts}{$entry->{ip}}++;
        }
    }

    if ($entry->{status} && $self->{_ignore_status}{$entry->{status}}) {
        return undef;
    }

    # Fast static-extension short-circuit (70%+ of legitimate traffic):
    # Skip 200/304 GET/HEAD requests for static media/fonts with no query string & standard Mozilla UA
    # when no JA3/JA4 rules are configured.
    if (TrapGuard::Config::to_bool($self->{config}{fast_static_skip})
        && (($entry->{status} || 0) == 200 || ($entry->{status} || 0) == 304)
        && (($entry->{method} // '') eq 'GET' || ($entry->{method} // '') eq 'HEAD')
        && index($entry->{target}, '?') < 0
        && $entry->{target} =~ /\.(?:webp|woff2?|png|jpe?g|gif|svg|ico|mp4|webm|avif|css)\z/i
        && ($entry->{user_agent} // '') =~ /\AMozilla\/5\.0\b/
        && !%{$self->{rules}{_ja3_map} || {}} && !%{$self->{rules}{_ja4_map} || {}})
    {
        # Record real browser static-asset fetch so zero-asset/RAG detectors never flag real browsers
        $self->{_asset_seen}{$entry->{ip}} = $now if scalar(keys %{$self->{_asset_seen} || {}}) < 8000 || exists $self->{_asset_seen}{$entry->{ip}};
        return undef;
    }

    # Auto-ignore cPanel whostmgrd/cpsrvd localhost health probes & WP Toolkit/Softaculous/Installatron traffic (#1383, #1384)
    if (($entry->{ip} eq '127.0.0.1' || $entry->{ip} eq '::1')
        && (($entry->{user_agent} // '') =~ /\b(?:whostmgrd|cpsrvd|chkservd|cPanel-HTTP-Client)\b/i
            || ($entry->{target} // '') =~ m{\A/(?:whm-server-status|server-status|cpanel-health)\b}i))
    {
        return undef;
    }
    if (($entry->{user_agent} // '') =~ /\b(?:WordPress-Toolkit|WP-Toolkit|Softaculous|Installatron)\b/i
        && ($entry->{ip} eq '127.0.0.1' || $entry->{ip} eq '::1' || TrapGuard::IP::is_local_server_ip($entry->{ip}, $self->{ip_guard}{server_ip_files})))
    {
        return undef;
    }

    # O(1) Bloom-filter + Already-In-Cooldown Fast-Path (#675): if this IP was just banned & is in
    # cooldown, skip all regex/rule/burst work in <1us to stay impervious to floods!
    if ($self->{_banned_bloom} && $self->{_banned_bloom}->might_contain($entry->{ip})
        && $self->{fw} && $self->{fw}->in_cooldown($entry->{ip}, $now))
    {
        $self->{cooldown_skips}++;
        return { ok => 1, status => 'cooldown', ip => $entry->{ip}, message => 'Fast-path skipped (Bloom+cooldown)' };
    }
    if ($self->{fw} && $self->{fw}->in_cooldown($entry->{ip}, $now)) {
        $self->{cooldown_skips}++;
        return { ok => 1, status => 'cooldown', ip => $entry->{ip}, message => 'Fast-path skipped (already in cooldown)' };
    }

    my ($norm_path_pre, $basename_pre) = TrapGuard::RuleEngine::normalize_url_path($entry->{target});

    # Track per-domain rolling 1-min traffic baseline (detects >5x surge above EMA, min 500 req/min)
    if (defined $entry->{domain} && $entry->{domain} ne '' && $entry->{domain} ne 'unknown' && $entry->{domain} ne 'server-default') {
        my $dom_b = $self->{_dom_vol}{$entry->{domain}} ||= { win_start => $now, cur => 0, ema => 0, last_alert => 0 };
        if (($now - $dom_b->{win_start}) >= 60) {
            my $prev = $dom_b->{cur};
            if ($dom_b->{ema} > 0 && $prev >= 500 && $prev > ($dom_b->{ema} * 5) && ($now - $dom_b->{last_alert}) >= 300) {
                $dom_b->{last_alert} = $now;
                $self->log_msg('warn', sprintf('DOMAIN TRAFFIC ANOMALY: %s spiked to %d req/min (baseline EMA %.0f req/min)', $entry->{domain}, $prev, $dom_b->{ema}));
            }
            $dom_b->{ema}       = $dom_b->{ema} > 0 ? ($dom_b->{ema} * 0.8 + $prev * 0.2) : $prev;
            $dom_b->{win_start} = $now;
            $dom_b->{cur}       = 0;
        }
        $dom_b->{cur}++;
    }

    # 0c. TLS JA3 vs Modern Browser UA Mismatch Detector (known Python/Go/curl JA3 spoofing Chrome/Safari/Firefox)
    my %NON_BROWSER_JA3 = (
        'b32309a26951912be7dba376398abc3b' => 'python-requests',
        '3b5074b1b5d032e5620f69f9f700ff0e' => 'go-http',
        '456523fc94726331a4d5a2e1d40b2cd7' => 'curl',
    );
    if (TrapGuard::Config::to_bool($self->{config}{ja3_mismatch_enabled})
        && defined $entry->{ja3} && exists $NON_BROWSER_JA3{$entry->{ja3}}
        && ($entry->{user_agent} // '') =~ /\b(?:Chrome|Firefox|Safari)\/\d+/i)
    {
        $self->{matched_lines}++;
        return $self->_dispatch_block(
            $entry,
            { rule => 'ja3-ua-mismatch:' . $NON_BROWSER_JA3{$entry->{ja3}}, type => 'fake_crawler', path => $norm_path_pre },
            bypass_threshold => 1, raw_line => $line, source_path => $source_path,
        );
    }

    # 0. HTTP Method Anomaly Detection (unsolicited TRACE / TRACK / CONNECT proxy abuse)
    if (TrapGuard::Config::to_bool($self->{config}{method_anomaly_enabled})
        && ($entry->{method} // '') =~ /\A(?:TRACE|TRACK|CONNECT)\z/)
    {
        $self->{matched_lines}++;
        return $self->_dispatch_block(
            $entry,
            { rule => 'method-anomaly:' . $entry->{method}, type => 'method_anomaly', path => $norm_path_pre },
            bypass_threshold => 1,
            raw_line         => $line,
            source_path      => $source_path,
        );
    }

    # Standard search-engine & AI crawler discovery files (/robots.txt, /sitemap*.xml, /llms.txt, /ads.txt, /favicon.ico, etc.)
    # must never trigger fake-crawler or behavioral scan blocks.
    my $is_discovery_path = TrapGuard::RuleEngine::is_search_discovery_path($norm_path_pre);

    # 0b. Fake-Googlebot / Fake-Bingbot / Fake-YandexBot Spoofing Detector:
    #     If a client claims Googlebot, bingbot, or YandexBot in its User-Agent, verify its IP
    #     against our official Googlebot (59), Bingbot (29), and YandexBot (16) CIDRs. Impostors get banned!
    if (!$is_discovery_path
        && TrapGuard::Config::to_bool($self->{config}{detect_fake_crawler_spoofing})
        && defined $entry->{user_agent} && $entry->{user_agent} ne '')
    {
        my $claimed = '';
        $claimed = 'Googlebot' if $entry->{user_agent} =~ /\bGooglebot\b/i && $entry->{user_agent} !~ /Googlebot-Image|AdsBot/i;
        $claimed = 'Bingbot'   if !$claimed && $entry->{user_agent} =~ /\bbingbot\b/i;
        $claimed = 'YandexBot' if !$claimed && $entry->{user_agent} =~ /\bYandexBot\b/i;
        $claimed = 'Applebot'  if !$claimed && $entry->{user_agent} =~ /\bApplebot\b/i;
        $claimed = 'GPTBot'    if !$claimed && $entry->{user_agent} =~ /\bGPTBot\b/i;
        $claimed = 'ClaudeBot' if !$claimed && $entry->{user_agent} =~ /\bClaudeBot\b/i;
        if ($claimed ne '' && !TrapGuard::IP::is_search_crawler_ip($entry->{ip}, $self->{ip_guard}{crawler_file})) {
            $self->{matched_lines}++;
            return $self->_dispatch_block(
                $entry,
                { rule => "fake-crawler-spoof:$claimed", type => 'fake_crawler', path => $norm_path_pre },
                bypass_threshold => 1,
                raw_line         => $line,
                source_path      => $source_path,
            );
        }
    }

    # 1. DECOY LOGIN HONEYPOT: checks current marker + grace-window previous marker (#168)
    if (TrapGuard::Config::to_bool($self->{config}{honeypot_enabled}) && $self->{config}{honeypot_marker}) {
        my $cur_m  = $self->{config}{honeypot_marker};
        my $prev_m = ($self->{config}{honeypot_prev_marker} // '');
        my $prev_u = int($self->{config}{honeypot_prev_until} || 0);
        my $hp_hit = TrapGuard::Honeypot::is_marker_hit($cur_m, $norm_path_pre)
            || ($prev_m ne '' && $prev_u > $now && TrapGuard::Honeypot::is_marker_hit($prev_m, $norm_path_pre));
        if ($hp_hit) {
            $self->{matched_lines}++;
            $self->log_msg('info', sprintf(
                'HONEYPOT HIT: IP %s submitted decoy login (domain=%s, path=%s)',
                $entry->{ip}, $entry->{domain}, $norm_path_pre,
            ));
            return $self->_dispatch_block(
                $entry,
                { rule => 'honeypot-decoy-login', type => 'honeypot', path => $norm_path_pre },
                bypass_threshold => 1,
                raw_line         => $line,
                source_path      => $source_path,
            );
        }
    }

    # 1b. Open-Proxy Absolute-URI Relay Abuse Detector (http://external-host/... proxy probes, #1166)
    if (TrapGuard::Config::to_bool($self->{config}{open_proxy_relay_enabled})
        && ($entry->{target} // '') =~ m{\Ahttps?://([A-Za-z0-9.\-]+)(?::(\d+))?/}i)
    {
        my ($req_host, $req_port) = (lc($1), $2 // '');
        my $dom_lc = lc($entry->{domain} // '');
        if ($req_host ne $dom_lc && $req_host ne "www.$dom_lc" && ($req_port eq '' || $req_port !~ /\A(?:80|443)\z/ || $req_host !~ /\Q$dom_lc\E\z/)) {
            $self->{matched_lines}++;
            return $self->_dispatch_block(
                $entry,
                { rule => 'open-proxy-relay', type => 'open_proxy', path => $norm_path_pre },
                bypass_threshold => 1, raw_line => $line, source_path => $source_path,
            );
        }
    }

    # 1c. Direct-to-IP Raw-Scanner Detection (opt-in: hitting bare server IP without valid Host, #1179)
    if (TrapGuard::Config::to_bool($self->{config}{direct_ip_scan_enabled})
        && defined $entry->{domain} && defined TrapGuard::IP::ipv4_to_u32($entry->{domain})
        && ($entry->{status} || 0) >= 400)
    {
        $self->{matched_lines}++;
        return $self->_dispatch_block(
            $entry,
            { rule => 'direct-ip-raw-scan', type => 'direct_ip_scan', path => $norm_path_pre },
            bypass_threshold => 0, raw_line => $line, source_path => $source_path,
        );
    }

    # Fast path: check rules (path, query-string, JA3/JA4, method/status scopes, and scanner User-Agent) reusing pre-normalized path!
    my $match = $self->{rules}->match_fast($entry->{target}, $entry->{domain}, $entry->{user_agent}, $norm_path_pre, $basename_pre, $entry->{method}, $entry->{status}, $entry->{ja3}, $entry->{ja4});

    # Shadow category mode: log match cleanly without banning!
    if ($match && $match->{shadow}) {
        $self->{matched_lines}++;
        $self->log_msg('info', sprintf(
            'SHADOW MATCH (category=%s) IP %s (domain=%s, path=%s, rule=%s) — logged only',
            ($match->{category} // 'custom'), $entry->{ip}, $entry->{domain}, $match->{path}, $match->{rule},
        ), { ip => $entry->{ip}, rule => $match->{rule}, action => 'shadow', path => $match->{path} });
        return { ok => 1, status => 'shadow', ip => $entry->{ip}, rule => $match->{rule}, category => $match->{category} };
    }

    # Behavioral zero-false-positive detectors (only evaluated when no static rule matched)
    my $is_burst = 0;
    if (!$match) {
        # v8.3.0 Zero-FP Shield: record Known-Good positive reputation for clean GET/HEAD 200/304 hits (#88)
        # Anti-gaming: credit immediately on browser static assets (CSS/JS/img/font) or rate-limited
        # to 1 credit per 30s for HTML GET/HEAD so POST flooders & zero-asset scrapers cannot spoof trust.
        my $kg_method = uc($entry->{method} // 'GET');
        if ($self->{fp_shield} && $entry->{status} && ($entry->{status} == 200 || $entry->{status} == 304)
            && ($kg_method eq 'GET' || $kg_method eq 'HEAD'))
        {
            my $is_kg_asset = ($norm_path_pre =~ /\.(?:css|js|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot)\z/i) ? 1 : 0;
            my $last_kg     = $self->{_fp_clean_last}{$entry->{ip}} || 0;
            if ($is_kg_asset || ($now - $last_kg) >= 30) {
                $self->{_fp_clean_last}{$entry->{ip}} = $now;
                $self->{fp_shield}->record_clean_hit(
                    $entry->{ip},
                    status => $entry->{status},
                    path   => $norm_path_pre,
                    now    => $now,
                );
                if (scalar(keys %{$self->{_fp_clean_last}}) > 4_000) {
                    $self->{_fp_clean_last} = {};
                }
            }
            $self->{fp_shield}->observe_visitor($entry->{domain}, $entry->{ip}, $now);
        }

        # Track 4xx-to-2xx error ratio anomaly (flags IPs with >=90% 4xx across >=25 unique non-asset paths in 120s)
        if (!$is_discovery_path && TrapGuard::Config::to_bool($self->{config}{error_ratio_enabled}) && $entry->{status}) {
            my $is_static_asset = ($norm_path_pre =~ /\.(?:css|js|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|mp4|webm)\z/i) ? 1 : 0;
            # v8.3.0 Zero-FP Shield: subtract same-origin Referer broken-link 404s (#48)
            my $is_same_origin_404 = 0;
            if (!$is_static_asset && $entry->{status} == 404 && $self->{fp_shield} && defined $entry->{referer}) {
                my $so = $self->{fp_shield}->is_benign_same_origin_404(
                    status  => $entry->{status},
                    domain  => ($entry->{domain} // ''),
                    referer => $entry->{referer},
                    path    => $norm_path_pre,
                );
                $is_same_origin_404 = 1 if $so->{suppress_404_score};
            }
            my $er = $self->{_error_ratio}{$entry->{ip}} ||= { err => {}, ok => 0, last_ts => $now };
            if (($now - ($er->{last_ts} || 0)) > 120) {
                $er->{err} = {};
                $er->{ok}  = 0;
            }
            $er->{last_ts} = $now;
            if (!$is_static_asset && !$is_same_origin_404 && $entry->{status} >= 400 && $entry->{status} < 500) {
                $er->{err}{$norm_path_pre} = $now if scalar(keys %{$er->{err}}) < 100 || exists $er->{err}{$norm_path_pre};
            }
            elsif ($entry->{status} >= 200 && $entry->{status} < 400) {
                $er->{ok}++;
            }
            my $min_p = int($self->{config}{error_ratio_min_paths} || 25);
            my $err_n = scalar(keys %{$er->{err}});
            if ($err_n >= $min_p) {
                my $tot = $err_n + $er->{ok};
                my $pct = $tot > 0 ? int(($err_n * 100) / $tot) : 0;
                my $req_pct = int($self->{config}{error_ratio_threshold} || 90);
                if ($pct >= $req_pct) {
                    delete $self->{_error_ratio}{$entry->{ip}};
                    $is_burst = 1;
                    $match = {
                        rule => "error-ratio:${pct}pct-over-${err_n}-paths",
                        type => 'error_ratio',
                        path => $norm_path_pre,
                    };
                }
            }
        }

        # 2a. Credential-Stuffing / Login & XML-RPC POST Brute-Force Detector
        if (!$match && TrapGuard::Config::to_bool($self->{config}{login_brute_enabled})
            && ($entry->{method} // '') eq 'POST'
            && $norm_path_pre =~ m{\A(?:/[A-Za-z0-9._\-]+)?/(wp-login\.php|xmlrpc\.php|administrator/index\.php|user/login|login)\z}i)
        {
            my $kind  = lc($1) eq 'xmlrpc.php' ? 'xmlrpc' : 'login';
            my $win   = int($self->{config}{login_brute_window_sec} || 60);
            my $limit = $kind eq 'xmlrpc'
                ? int($self->{config}{xmlrpc_brute_threshold} || 8)
                : int($self->{config}{login_brute_threshold}  || 12);
            my $bkey  = "$kind:$entry->{ip}";
            my $arr   = $self->{_login_brute}{$bkey} ||= [];
            @{$arr} = grep { ($now - $_) <= $win } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= $limit) {
                my $cnt = scalar(@{$arr});
                delete $self->{_login_brute}{$bkey};
                $self->{login_brutes}++;
                $is_burst = 1;
                $match = {
                    rule => ($kind eq 'xmlrpc' ? "xmlrpc-brute:${cnt}-posts/${win}s" : "login-brute:${cnt}-posts/${win}s"),
                    type => 'login_brute',
                    path => $norm_path_pre,
                };
            }
            # Low-and-slow 30-minute credential-stuffing tracker
            if (!$match && TrapGuard::Config::to_bool($self->{config}{slow_login_enabled})) {
                my $sarr = $self->{_slow_login}{$entry->{ip}} ||= [];
                @{$sarr} = grep { ($now - $_) <= 1800 } @{$sarr};
                push @{$sarr}, $now;
                my $slim = int($self->{config}{slow_login_threshold} || 30);
                if (scalar(@{$sarr}) >= $slim) {
                    my $cnt = scalar(@{$sarr});
                    delete $self->{_slow_login}{$entry->{ip}};
                    $is_burst = 1;
                    $match = { rule => "slow-login-brute:${cnt}-posts/30m", type => 'login_brute', path => $norm_path_pre };
                }
            }
            # Distributed /24 & IPv6 /48 coordinated login-brute correlation
            if (!$match && TrapGuard::Config::to_bool($self->{config}{subnet_login_brute_enabled})) {
                my $snet = ($entry->{ip} =~ /\A(\d+\.\d+\.\d+)\.\d+\z/) ? "$1.0/24" : TrapGuard::IP::ipv6_prefix64($entry->{ip});
                if (defined $snet) {
                    my $sl = $self->{_subnet_login}{$snet} ||= { ips => {}, last_ts => $now };
                    $sl->{last_ts} = $now;
                    $sl->{ips}{$entry->{ip}} = $now;
                    for my $k (keys %{$sl->{ips}}) { delete $sl->{ips}{$k} if ($now - $sl->{ips}{$k}) > 300; }
                    if (scalar(keys %{$sl->{ips}}) >= 5) {
                        my $cnt = scalar(keys %{$sl->{ips}});
                        $is_burst = 1;
                        $match = { rule => "subnet-login-brute:${cnt}-ips/5m", type => 'login_brute', path => $norm_path_pre };
                    }
                }
            }
        }

        # 2o. PHP File-Upload Probe Correlation (POST upload endpoint -> GET /uploads/*.php within 30s)
        if (!$match && TrapGuard::Config::to_bool($self->{config}{upload_probe_enabled})) {
            if (($entry->{method} // '') eq 'POST' && $norm_path_pre =~ m{/(?:upload|async-upload\.php|filemanager|media-new\.php)\b}i) {
                $self->{_recent_upload}{$entry->{ip}} = $now;
            }
            elsif (($entry->{method} // '') eq 'GET' && $norm_path_pre =~ m{/uploads/[^/]+\.php\z}i
                   && ($now - ($self->{_recent_upload}{$entry->{ip}} || 0)) <= 30)
            {
                delete $self->{_recent_upload}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => 'upload-webshell-probe', type => 'upload_probe', path => $norm_path_pre };
            }
        }

        # 2p. REST API 429 Repeat-Offender Auto-Escalation
        if (!$match && TrapGuard::Config::to_bool($self->{config}{api_429_enabled}) && ($entry->{status} || 0) == 429) {
            my $arr = $self->{_api_429}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            my $lim = int($self->{config}{api_429_threshold} || 20);
            if (scalar(@{$arr}) >= $lim) {
                my $cnt = scalar(@{$arr});
                delete $self->{_api_429}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "api-429-abuse:${cnt}/60s", type => 'api_429', path => $norm_path_pre };
            }
        }

        # 2q. WebDAV Verb Abuse Detector (PROPFIND/MKCOL/MOVE/COPY/LOCK/SEARCH)
        if (!$match && TrapGuard::Config::to_bool($self->{config}{webdav_abuse_enabled})
            && ($entry->{method} // '') =~ /\A(?:PROPFIND|PROPPATCH|MKCOL|MOVE|COPY|LOCK|UNLOCK|SEARCH)\z/)
        {
            my $arr = $self->{_webdav_verb}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= 5) {
                my $cnt = scalar(@{$arr});
                delete $self->{_webdav_verb}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "webdav-verb-abuse:${cnt}/60s", type => 'webdav_abuse', path => $norm_path_pre };
            }
        }

        # 2r. Repeated 500/502/503 Crash-Inducing Fuzzing Correlation
        if (!$match && TrapGuard::Config::to_bool($self->{config}{crash_fuzz_enabled})
            && (($entry->{status} || 0) == 500 || ($entry->{status} || 0) == 502 || ($entry->{status} || 0) == 503))
        {
            my $cf = $self->{_crash_fuzz}{$entry->{ip}} ||= { paths => {}, last_ts => $now };
            $cf->{last_ts} = $now;
            $cf->{paths}{$norm_path_pre} = $now;
            for my $p (keys %{$cf->{paths}}) { delete $cf->{paths}{$p} if ($now - $cf->{paths}{$p}) > 60; }
            my $lim = int($self->{config}{crash_fuzz_threshold} || 15);
            if (scalar(keys %{$cf->{paths}}) >= $lim) {
                my $cnt = scalar(keys %{$cf->{paths}});
                delete $self->{_crash_fuzz}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "crash-fuzz-burst:${cnt}-paths/60s", type => 'crash_fuzz', path => $norm_path_pre };
            }
        }

        # 2s. WebSocket Handshake Flood Detector (101/400 storms on /ws or /socket.io) (#721, #1195)
        if (!$match && TrapGuard::Config::to_bool($self->{config}{ws_flood_enabled})
            && (($entry->{status} || 0) == 101 || ($entry->{status} || 0) == 400)
            && $norm_path_pre =~ m{\A(?:/ws|/websocket|/socket\.io)\b}i)
        {
            my $arr = $self->{_ws_flood}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            my $lim = int($self->{config}{ws_flood_threshold} || 25);
            if (scalar(@{$arr}) >= $lim) {
                my $cnt = scalar(@{$arr});
                delete $self->{_ws_flood}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "ws-flood:${cnt}/60s", type => 'ws_flood', path => $norm_path_pre };
            }
        }

        # 2t. Headless-Scraper Sequential Pagination Velocity Detector (?page=N > 60/min) (#1163)
        if (!$match && TrapGuard::Config::to_bool($self->{config}{pagination_scrape_enabled})
            && ($entry->{target} // '') =~ /[?&](?:page|paged|p)=(\d{1,6})\b/i)
        {
            my $pg = int($1);
            my $ps = $self->{_page_scrape}{$entry->{ip}} ||= { pages => {}, last_ts => $now };
            $ps->{last_ts} = $now;
            $ps->{pages}{$pg} = $now;
            for my $k (keys %{$ps->{pages}}) { delete $ps->{pages}{$k} if ($now - $ps->{pages}{$k}) > 60; }
            my $lim = int($self->{config}{pagination_scrape_threshold} || 60);
            if (scalar(keys %{$ps->{pages}}) >= $lim) {
                my $cnt = scalar(keys %{$ps->{pages}});
                delete $self->{_page_scrape}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "pagination-scrape:${cnt}-pages/60s", type => 'pagination_scrape', path => $norm_path_pre };
            }
        }

        # 2b. HTTP 401 Basic/Bearer Auth-Spray Detector
        if (!$match && TrapGuard::Config::to_bool($self->{config}{auth_spray_enabled})
            && ($entry->{status} || 0) == 401)
        {
            my $win   = 60;
            my $limit = int($self->{config}{auth_spray_threshold} || 20);
            my $arr   = $self->{_auth_spray}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= $win } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= $limit) {
                my $cnt = scalar(@{$arr});
                delete $self->{_auth_spray}{$entry->{ip}};
                $self->{auth_sprays}++;
                $is_burst = 1;
                $match = {
                    rule => "auth-spray:${cnt}-401s/${win}s",
                    type => 'auth_spray',
                    path => $norm_path_pre,
                };
            }
        }

        # 2c. Per-IP 404/403 Burst Scan + Cross-Domain Scanner + Distributed /24 Subnet Burst
        if (!$match && !$is_discovery_path && TrapGuard::Config::to_bool($self->{config}{burst_scan_enabled})
            && $entry->{status}
            && $self->{_burst_status}{$entry->{status}})
        {
            my $norm_path = $norm_path_pre;
            my $burst_hits = $self->_record_burst_error($entry->{ip}, $norm_path, $now);
            my $burst_limit = int($self->{config}{burst_scan_threshold} || 30);
            if ($burst_hits >= $burst_limit) {
                $is_burst = 1;
                my $win = int($self->{config}{burst_scan_window_sec} || 30);
                delete $self->{_burst}{$entry->{ip}};
                $match = {
                    rule => "burst-scan:${burst_hits}-errors/${win}s",
                    type => 'burst_scan',
                    path => $norm_path,
                };
            }
            # Cross-domain scanner correlation: same IP throwing 404/403 across >= 4 distinct hosted domains in 60s!
            elsif (TrapGuard::Config::to_bool($self->{config}{cross_domain_scan_enabled})
                   && defined $entry->{domain} && $entry->{domain} ne ''
                   && $entry->{domain} ne 'unknown' && $entry->{domain} ne 'server-default')
            {
                my $cd_win   = 60;
                my $cd_limit = int($self->{config}{cross_domain_scan_threshold} || 4);
                my $cd = $self->{_cross_domain}{$entry->{ip}} ||= { doms => {}, last_ts => $now };
                $cd->{last_ts} = $now;
                $cd->{doms}{$entry->{domain}} = $now;
                my $cd_cut = $now - $cd_win;
                for my $d (keys %{$cd->{doms}}) { delete $cd->{doms}{$d} if $cd->{doms}{$d} < $cd_cut; }
                if (scalar(keys %{$cd->{doms}}) >= $cd_limit) {
                    my $dcnt = scalar(keys %{$cd->{doms}});
                    delete $self->{_cross_domain}{$entry->{ip}};
                    $self->{cross_dom_scans}++;
                    $is_burst = 1;
                    $match = {
                        rule => "cross-domain-scan:${dcnt}-domains/${cd_win}s",
                        type => 'cross_domain_scan',
                        path => $norm_path,
                    };
                }
            }
            my $is_static_asset_404 = ($norm_path =~ /\.(?:css|js|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|mp4|webm|pdf)\z/i) ? 1 : 0;
            if (!$match && !$is_static_asset_404 && TrapGuard::Config::to_bool($self->{config}{subnet_burst_enabled})
                   && $entry->{ip} =~ /\A(\d+\.\d+\.\d+)\.\d+\z/)
            {
                my $sub_key = "$1.0/24";
                my $swin    = int($self->{config}{subnet_burst_window_sec} || 60);
                my $sthresh = int($self->{config}{subnet_burst_threshold}  || 6);
                my $sb = $self->{_subnet_burst}{$sub_key} ||= { ips => {}, last_ts => $now };
                $sb->{last_ts} = $now;
                $sb->{ips}{$entry->{ip}} = $now;
                my $scut = $now - $swin;
                for my $k (keys %{$sb->{ips}}) { delete $sb->{ips}{$k} if $sb->{ips}{$k} < $scut; }
                if (scalar(keys %{$sb->{ips}}) >= $sthresh) {
                    my $cnt = scalar(keys %{$sb->{ips}});
                    $self->{subnet_bursts}++;
                    $is_burst = 1;
                    $match = {
                        rule => "burst-scan:subnet-${cnt}-ips/${swin}s",
                        type => 'subnet_burst',
                        path => $norm_path,
                    };
                }
            }

            # IPv6 /64 prefix-level coordinated burst detector (stops IPv6 rotation floods)
            if (!$match && !$is_static_asset_404 && TrapGuard::Config::to_bool($self->{config}{ipv6_subnet_burst_enabled})
                && index($entry->{ip}, ':') >= 0)
            {
                my $p64 = TrapGuard::IP::ipv6_prefix64($entry->{ip});
                if (defined $p64) {
                    my $swin    = int($self->{config}{subnet_burst_window_sec} || 60);
                    my $sthresh = int($self->{config}{subnet_burst_threshold}  || 6);
                    my $sb = $self->{_subnet_burst}{$p64} ||= { ips => {}, last_ts => $now };
                    $sb->{last_ts} = $now;
                    $sb->{ips}{$entry->{ip}} = $now;
                    my $scut = $now - $swin;
                    for my $k (keys %{$sb->{ips}}) { delete $sb->{ips}{$k} if $sb->{ips}{$k} < $scut; }
                    if (scalar(keys %{$sb->{ips}}) >= $sthresh) {
                        my $cnt = scalar(keys %{$sb->{ips}});
                        $self->{subnet_bursts}++;
                        $is_burst = 1;
                        $match = {
                            rule => "burst-scan:ipv6-64-${cnt}-ips/${swin}s",
                            type => 'subnet_burst',
                            path => $norm_path,
                        };
                    }
                }
            }

            # 2d. URL Path Shannon Entropy Fuzzing Detector (high-entropy randomized 404 wordlists; skips static hashed assets)
            if (!$match && TrapGuard::Config::to_bool($self->{config}{entropy_fuzz_enabled})
                && ($entry->{status} || 0) == 404
                && length($basename_pre) >= 12
                && $basename_pre !~ /\.(?:css|js|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|mp4|webm)\z/i
                && shannon_entropy($basename_pre) >= 3.8)
            {
                my $ef = $self->{_entropy_fuzz}{$entry->{ip}} ||= { paths => {}, last_ts => $now };
                $ef->{last_ts} = $now;
                $ef->{paths}{$norm_path_pre} = $now;
                my $cut = $now - 60;
                for my $p (keys %{$ef->{paths}}) { delete $ef->{paths}{$p} if $ef->{paths}{$p} < $cut; }
                my $eth = int($self->{config}{entropy_fuzz_threshold} || 10);
                if (scalar(keys %{$ef->{paths}}) >= $eth) {
                    my $cnt = scalar(keys %{$ef->{paths}});
                    delete $self->{_entropy_fuzz}{$entry->{ip}};
                    $is_burst = 1;
                    $match = {
                        rule => "entropy-fuzz:${cnt}-paths/60s",
                        type => 'entropy_fuzz',
                        path => $norm_path_pre,
                    };
                }
            }
        }

        # 2e. GraphQL Introspection & Batching Abuse Detector
        if (!$match && TrapGuard::Config::to_bool($self->{config}{graphql_abuse_enabled})
            && $norm_path_pre =~ m{/(?:graphql|api/graphql|v\d+/graphql)\z}i
            && (($entry->{target} // '') =~ /__schema|__type|IntrospectionQuery/i || (($entry->{method} // '') eq 'POST' && ($entry->{status} || 0) == 400)))
        {
            my $arr = $self->{_graphql_abuse}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            my $lim = int($self->{config}{graphql_abuse_threshold} || 6);
            if (scalar(@{$arr}) >= $lim) {
                my $cnt = scalar(@{$arr});
                delete $self->{_graphql_abuse}{$entry->{ip}};
                $is_burst = 1;
                $match = {
                    rule => "graphql-abuse:${cnt}-probes/60s",
                    type => 'graphql_abuse',
                    path => $norm_path_pre,
                };
            }
        }

        # 2f. Slowloris HTTP 408 Request Timeout Flood & NGINX 499 Client-Closed-Early Scanner Burst
        if (!$match && TrapGuard::Config::to_bool($self->{config}{slowloris_408_enabled})
            && ($entry->{status} || 0) == 408)
        {
            my $arr = $self->{_slowloris_408}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            my $lim = int($self->{config}{slowloris_408_threshold} || 15);
            if (scalar(@{$arr}) >= $lim) {
                my $cnt = scalar(@{$arr});
                delete $self->{_slowloris_408}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "slowloris-408:${cnt}/60s", type => 'slowloris_408', path => $norm_path_pre };
            }
        }
        if (!$match && TrapGuard::Config::to_bool($self->{config}{nginx_499_enabled})
            && ($entry->{status} || 0) == 499)
        {
            my $arr = $self->{_nginx_499}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            my $lim = int($self->{config}{nginx_499_threshold} || 25);
            if (scalar(@{$arr}) >= $lim) {
                my $cnt = scalar(@{$arr});
                delete $self->{_nginx_499}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "nginx-499-burst:${cnt}/60s", type => 'nginx_499', path => $norm_path_pre };
            }
        }

        # 2g. WordPress Comment-Spam POST Burst & Admin-Ajax/WP-Cron DoS Flood
        if (!$match && TrapGuard::Config::to_bool($self->{config}{wp_flood_enabled})) {
            if (($entry->{method} // '') eq 'POST' && $norm_path_pre =~ m{/wp-comments-post\.php\z}i) {
                my $arr = $self->{_wp_flood}{"c:$entry->{ip}"} ||= [];
                @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
                push @{$arr}, $now;
                my $lim = int($self->{config}{wp_comment_threshold} || 10);
                if (scalar(@{$arr}) >= $lim) {
                    my $cnt = scalar(@{$arr});
                    delete $self->{_wp_flood}{"c:$entry->{ip}"};
                    $is_burst = 1;
                    $match = { rule => "wp-comment-flood:${cnt}/60s", type => 'wp_flood', path => $norm_path_pre };
                }
            }
            elsif ($norm_path_pre =~ m{/(?:wp-admin/admin-ajax\.php|wp-cron\.php)\z}i) {
                my $arr = $self->{_wp_flood}{"a:$entry->{ip}"} ||= [];
                @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
                push @{$arr}, $now;
                my $lim = int($self->{config}{wp_ajax_threshold} || 60);
                if (scalar(@{$arr}) >= $lim) {
                    my $cnt = scalar(@{$arr});
                    delete $self->{_wp_flood}{"a:$entry->{ip}"};
                    $is_burst = 1;
                    $match = { rule => "wp-ajax-flood:${cnt}/60s", type => 'wp_flood', path => $norm_path_pre };
                }
            }
        }

        # 2h. WordPress Plugin-Slug Enumeration Burst (/wp-content/plugins/<slug>/readme.txt)
        if (!$match && TrapGuard::Config::to_bool($self->{config}{wp_plugin_enum_enabled})
            && $norm_path_pre =~ m{/wp-content/plugins/([A-Za-z0-9._\-]+)/readme\.txt\z}i)
        {
            my $slug = lc($1);
            my $pe = $self->{_wp_plugin_enum}{$entry->{ip}} ||= { slugs => {}, last_ts => $now };
            $pe->{last_ts} = $now;
            $pe->{slugs}{$slug} = $now;
            my $cut = $now - 60;
            for my $s (keys %{$pe->{slugs}}) { delete $pe->{slugs}{$s} if $pe->{slugs}{$s} < $cut; }
            my $lim = int($self->{config}{wp_plugin_enum_threshold} || 8);
            if (scalar(keys %{$pe->{slugs}}) >= $lim) {
                my $cnt = scalar(keys %{$pe->{slugs}});
                delete $self->{_wp_plugin_enum}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "wp-plugin-enum:${cnt}-plugins/60s", type => 'wp_plugin_enum', path => $norm_path_pre };
            }
        }

        # 2i. Sequential Numeric ID Scraping / IDOR Enumeration Velocity Detector (skips normal pagination prefixes)
        if (!$match && TrapGuard::Config::to_bool($self->{config}{idor_enum_enabled})
            && $norm_path_pre =~ m{\A(/[A-Za-z0-9._/\-]+)/(\d{2,10})\z}
            && lc($1) !~ m{(?:\A|/)(?:page|pages|p)\z})
        {
            my ($prefix, $num) = (lc($1), int($2));
            my $id = $self->{_idor_enum}{$entry->{ip}} ||= { prefix => $prefix, last_num => $num, seq => 1, last_ts => $now };
            if (($now - ($id->{last_ts} || 0)) > 60 || $id->{prefix} ne $prefix) {
                $id->{prefix} = $prefix; $id->{last_num} = $num; $id->{seq} = 1;
            }
            elsif ($num == $id->{last_num} + 1 || $num == $id->{last_num} - 1) {
                $id->{last_num} = $num;
                $id->{seq}++;
            }
            else {
                $id->{last_num} = $num;
            }
            $id->{last_ts} = $now;
            my $lim = int($self->{config}{idor_enum_threshold} || 25);
            if ($id->{seq} >= $lim) {
                my $cnt = $id->{seq};
                delete $self->{_idor_enum}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "idor-enum:${cnt}-ids/60s", type => 'idor_enum', path => $norm_path_pre };
            }
        }

        # 2j. HTTP/1.0-only modern-browser UA mismatch detector (automated bots claiming Chrome 100+ over HTTP/1.0)
        if (!$match && TrapGuard::Config::to_bool($self->{config}{http10_mismatch_enabled})
            && ($entry->{protocol} // '') eq 'HTTP/1.0'
            && ($entry->{user_agent} // '') =~ /(?:Chrome|Firefox)\/1\d{2}\./)
        {
            my $arr = $self->{_http10_bot}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= 10) {
                my $cnt = scalar(@{$arr});
                delete $self->{_http10_bot}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "http10-bot-mismatch:${cnt}/60s", type => 'http10_bot', path => $norm_path_pre };
            }
        }

        # 2k. HTTP 400 Bad Request / Malformed-Framing Burst Detector
        if (!$match && TrapGuard::Config::to_bool($self->{config}{http400_burst_enabled})
            && ($entry->{status} || 0) == 400)
        {
            my $arr = $self->{_http400}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            my $lim = int($self->{config}{http400_burst_threshold} || 20);
            if (scalar(@{$arr}) >= $lim) {
                my $cnt = scalar(@{$arr});
                delete $self->{_http400}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "http-400-burst:${cnt}/60s", type => 'http400_burst', path => $norm_path_pre };
            }
        }

        # 2l. WooCommerce / Magento Checkout Card-Testing Velocity & Registration Flood Detectors
        if (!$match && ($entry->{method} // '') eq 'POST') {
            if (TrapGuard::Config::to_bool($self->{config}{checkout_abuse_enabled})
                && (($entry->{target} // '') =~ /wc-ajax=checkout/i || $norm_path_pre =~ m{/(?:checkout|rest/default/V1/guest-carts)\b}i))
            {
                my $arr = $self->{_checkout_abuse}{$entry->{ip}} ||= [];
                @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
                push @{$arr}, $now;
                my $lim = int($self->{config}{checkout_abuse_threshold} || 15);
                if (scalar(@{$arr}) >= $lim) {
                    my $cnt = scalar(@{$arr});
                    delete $self->{_checkout_abuse}{$entry->{ip}};
                    $is_burst = 1;
                    $match = { rule => "checkout-abuse:${cnt}-posts/60s", type => 'checkout_abuse', path => $norm_path_pre };
                }
            }
            elsif (TrapGuard::Config::to_bool($self->{config}{signup_flood_enabled})
                   && $norm_path_pre =~ m{/(?:wp-signup\.php|register|signup)\z}i)
            {
                my $arr = $self->{_signup_flood}{$entry->{ip}} ||= [];
                @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
                push @{$arr}, $now;
                my $lim = int($self->{config}{signup_flood_threshold} || 12);
                if (scalar(@{$arr}) >= $lim) {
                    my $cnt = scalar(@{$arr});
                    delete $self->{_signup_flood}{$entry->{ip}};
                    $is_burst = 1;
                    $match = { rule => "signup-flood:${cnt}-posts/60s", type => 'signup_flood', path => $norm_path_pre };
                }
            }
        }

        # 2m. Cache-Busting Query-String DoS Detector (same path hit >=40x/10s with randomized ?cb=/?_=/?v=)
        if (!$match && TrapGuard::Config::to_bool($self->{config}{cache_bust_enabled})
            && ($entry->{target} // '') =~ /\?(?:[^&]*&)*(?:cb|_|nocache|rand|t|v)=([A-Za-z0-9._\-]{4,})/i)
        {
            my $qval = $1;
            my $cbk  = "$entry->{ip}\0$norm_path_pre";
            my $cb   = $self->{_cache_bust}{$cbk} ||= { vals => {}, last_ts => $now };
            $cb->{last_ts} = $now;
            $cb->{vals}{$qval} = $now;
            my $cut = $now - 10;
            for my $k (keys %{$cb->{vals}}) { delete $cb->{vals}{$k} if $cb->{vals}{$k} < $cut; }
            my $lim = int($self->{config}{cache_bust_threshold} || 40);
            if (scalar(keys %{$cb->{vals}}) >= $lim) {
                my $cnt = scalar(keys %{$cb->{vals}});
                delete $self->{_cache_bust}{$cbk};
                $is_burst = 1;
                $match = { rule => "cache-bust-dos:${cnt}/10s", type => 'cache_bust', path => $norm_path_pre };
            }
        }

        # 2n. Behavioral AI-Agent Recon Sequence Fingerprint (probing >=3 of robots.txt/sitemap.xml/openapi.json/swagger.json/graphql in 15s)
        if (!$match && TrapGuard::Config::to_bool($self->{config}{ai_recon_enabled})
            && $norm_path_pre =~ m{\A/(robots\.txt|sitemap\.xml|openapi\.json|swagger\.json|graphql|api-docs)\z}i)
        {
            my $step = lc($1);
            my $ar = $self->{_ai_recon}{$entry->{ip}} ||= { steps => {}, last_ts => $now };
            $ar->{last_ts} = $now;
            $ar->{steps}{$step} = $now;
            my $cut = $now - 15;
            for my $s (keys %{$ar->{steps}}) { delete $ar->{steps}{$s} if $ar->{steps}{$s} < $cut; }
            if (!$is_discovery_path && scalar(keys %{$ar->{steps}}) >= 4) {
                my $cnt = scalar(keys %{$ar->{steps}});
                delete $self->{_ai_recon}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "ai-agent-recon:${cnt}-endpoints/15s", type => 'ai_agent', path => $norm_path_pre };
            }
        }

        # 2u. Swagger/OpenAPI Schema-Harvesting Burst (#717), Sourcemap Mass-Harvest (#1329),
        #     Multi-Turn Verb Fuzzer (#1341), Path-Confusion Bypass Counter (#740) & Session Fixation (#1183)
        if (!$match && ($entry->{target} // '') =~ /[?&](?:PHPSESSID|JSESSIONID|ASPSESSIONID)=[A-Za-z0-9\-]{8,}/i) {
            $is_burst = 1;
            $match = { rule => 'session-fixation-query', type => 'session_fixation', path => $norm_path_pre, verdict_detail => 'Session ID injected via query parameter' };
        }
        if (!$match && $norm_path_pre =~ m{\A/(?:swagger(?:\.json|\.yaml)?|openapi(?:\.json|\.yaml)?|api-docs|v[23]/api-docs)\z}i) {
            my $sw = $self->{_swagger_hits}{$entry->{ip}} ||= { paths => {}, last_ts => $now };
            $sw->{last_ts} = $now; $sw->{paths}{$norm_path_pre} = $now;
            for my $k (keys %{$sw->{paths}}) { delete $sw->{paths}{$k} if ($now - $sw->{paths}{$k}) > 60; }
            if (scalar(keys %{$sw->{paths}}) >= 3) {
                my $cnt = scalar(keys %{$sw->{paths}});
                delete $self->{_swagger_hits}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "swagger-harvest:${cnt}/60s", type => 'swagger_harvest', path => $norm_path_pre, verdict_detail => "Probed $cnt OpenAPI/Swagger endpoints in 60s" };
            }
        }
        if (!$match && $norm_path_pre =~ /\.js\.map\z/i) {
            my $sm = $self->{_sourcemap_hits}{$entry->{ip}} ||= { paths => {}, last_ts => $now };
            $sm->{last_ts} = $now; $sm->{paths}{$norm_path_pre} = $now;
            for my $k (keys %{$sm->{paths}}) { delete $sm->{paths}{$k} if ($now - $sm->{paths}{$k}) > 60; }
            if (scalar(keys %{$sm->{paths}}) >= 8) {
                my $cnt = scalar(keys %{$sm->{paths}});
                delete $self->{_sourcemap_hits}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "sourcemap-harvest:${cnt}/60s", type => 'sourcemap_harvest', path => $norm_path_pre, verdict_detail => "Harvested $cnt .js.map sourcemaps in 60s" };
            }
        }
        if (!$match && ($entry->{target} // '') =~ /(?:%252e|\/\.\.;\/|\/\/\/|\\\.\\)/i) {
            my $arr = $self->{_path_confuse}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= 10) {
                my $cnt = scalar(@{$arr});
                delete $self->{_path_confuse}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "path-confusion-burst:${cnt}/60s", type => 'path_confusion', path => $norm_path_pre, verdict_detail => "$cnt path-evasion probes in 60s" };
            }
        }
        if (!$match && !$is_discovery_path && ($entry->{method} // '') =~ /\A(?:GET|POST|OPTIONS|HEAD|PUT|DELETE)\z/
            && $norm_path_pre !~ /\.(?:css|js|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|mp4|webm|pdf)\z/i)
        {
            my $vk = "$entry->{ip}\0$norm_path_pre";
            if (!exists $self->{_verb_fuzz}{$vk} && scalar(keys %{$self->{_verb_fuzz} || {}}) >= 4000) {
                # Hard ceiling prevents unbounded memory growth on high-traffic shared hosts
                $self->{_verb_fuzz} = {};
            }
            my $vf = $self->{_verb_fuzz}{$vk} ||= { verbs => {}, last_ts => $now };
            if (($now - ($vf->{last_ts} || 0)) > 15) { $vf->{verbs} = {}; }
            $vf->{last_ts} = $now; $vf->{verbs}{$entry->{method}} = 1;
            if (scalar(keys %{$vf->{verbs}}) >= 4) {
                my $cnt = scalar(keys %{$vf->{verbs}});
                delete $self->{_verb_fuzz}{$vk};
                $is_burst = 1;
                $match = { rule => "verb-fuzzer:${cnt}-methods/15s", type => 'verb_fuzzer', path => $norm_path_pre, verdict_detail => "Alternated $cnt HTTP verbs on $norm_path_pre within 15s" };
            }
        }
        if (!$match && ($entry->{method} // '') eq 'POST' && (($entry->{referer} // '') eq '' || ($entry->{referer} // '') eq '-')
            && $norm_path_pre =~ m{/(?:contact|feedback|inquiry|submit-form)\b}i)
        {
            my $arr = $self->{_form_spam}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= 10) {
                my $cnt = scalar(@{$arr});
                delete $self->{_form_spam}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "form-spam-burst:${cnt}/60s", type => 'form_spam', path => $norm_path_pre, verdict_detail => "$cnt empty-referer POSTs to $norm_path_pre in 60s" };
            }
        }

        # 2v. v6.9 AI/Cloud/DevOps Behavioral Suite (#1308, #1309, #1319, #1326, #1327, #1328, #1330, #1332, #1342, #1343, #1347)
        if (!$match && ($entry->{user_agent} // '') =~ /\b(?:HeadlessChrome|Playwright|Puppeteer|Selenium\/|webdriver)\b/i
            && ($entry->{status} || 0) >= 400)
        {
            my $arr = $self->{_headless_bot}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= 5) {
                my $cnt = scalar(@{$arr});
                delete $self->{_headless_bot}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "headless-browser-leak:${cnt}/60s", type => 'headless_bot', path => $norm_path_pre };
            }
        }
        if (!$match && $norm_path_pre =~ m{\A/(?:\.aws/credentials|s3\.json|r2-config\.json|gcs-key\.json|google-credentials\.json)\z}i) {
            $is_burst = 1;
            $match = { rule => 'cloud-key-harvest', type => 'cloud_key_harvest', path => $norm_path_pre };
        }
        if (!$match && $norm_path_pre =~ m{\A/\.git/(?:HEAD|index|config|objects/)}i) {
            my $gd = $self->{_git_dump}{$entry->{ip}} ||= { paths => {}, last_ts => $now };
            $gd->{last_ts} = $now; $gd->{paths}{$norm_path_pre} = $now;
            for my $k (keys %{$gd->{paths}}) { delete $gd->{paths}{$k} if ($now - $gd->{paths}{$k}) > 60; }
            if (scalar(keys %{$gd->{paths}}) >= 2) {
                my $cnt = scalar(keys %{$gd->{paths}});
                delete $self->{_git_dump}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "git-repo-dump:${cnt}/60s", type => 'git_dump', path => $norm_path_pre };
            }
        }
        if (!$match) {
            if (($entry->{method} // '') eq 'GET' && $norm_path_pre =~ m{/wp-content/plugins/[^/]+/readme\.txt\z}i) {
                $self->{_wp_readme_probe}{$entry->{ip}} = $now;
            }
            elsif (($entry->{method} // '') eq 'POST'
                   && $norm_path_pre =~ m{/(?:wp-content/plugins/|wp-admin/admin-ajax\.php)}i
                   && ($now - ($self->{_wp_readme_probe}{$entry->{ip}} || 0)) <= 30)
            {
                delete $self->{_wp_readme_probe}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => 'wp-plugin-cve-chain', type => 'wp_plugin_chain', path => $norm_path_pre };
            }
        }
        if (!$match && (($entry->{status} || 0) == 401 || ($entry->{status} || 0) == 403)
            && $norm_path_pre =~ m{\A/(?:api/v\d+/auth|oauth/token|api/token)\b}i)
        {
            my $arr = $self->{_api_auth_brute}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= 15) {
                my $cnt = scalar(@{$arr});
                delete $self->{_api_auth_brute}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "api-auth-brute:${cnt}/60s", type => 'api_auth_brute', path => $norm_path_pre };
            }
        }
        if (!$match && ($entry->{method} // '') eq 'POST' && $norm_path_pre =~ m{\A/(?:api/)?graphql\b}i) {
            my $arr = $self->{_gql_mut}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 30 } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= 20) {
                my $cnt = scalar(@{$arr});
                delete $self->{_gql_mut}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "graphql-mutation-brute:${cnt}/30s", type => 'graphql_brute', path => $norm_path_pre };
            }
        }
        if (!$match && (($entry->{target} // '') =~ /[?&]_rsc=/i || $norm_path_pre =~ m{\A/_next/(?:data|server)/}i)
            && ($entry->{status} || 0) >= 400)
        {
            my $arr = $self->{_rsc_probe}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= 10) {
                my $cnt = scalar(@{$arr});
                delete $self->{_rsc_probe}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "nextjs-rsc-probe:${cnt}/60s", type => 'nextjs_rsc', path => $norm_path_pre };
            }
        }
        if (!$match && $norm_path_pre =~ m{\A/(?:metrics|_cat/indices|api/datasources|kibana|solr/admin)\b}i) {
            my $ipr = $self->{_infra_probe}{$entry->{ip}} ||= { paths => {}, last_ts => $now };
            $ipr->{last_ts} = $now; $ipr->{paths}{$norm_path_pre} = $now;
            for my $k (keys %{$ipr->{paths}}) { delete $ipr->{paths}{$k} if ($now - $ipr->{paths}{$k}) > 60; }
            if (scalar(keys %{$ipr->{paths}}) >= 3) {
                my $cnt = scalar(keys %{$ipr->{paths}});
                delete $self->{_infra_probe}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "infra-panel-probe:${cnt}/60s", type => 'infra_probe', path => $norm_path_pre };
            }
        }
        if (!$match && ($entry->{status} || 0) == 404
            && $norm_path_pre =~ m{/(?:cgi-bin/|actuator/|jmx-console|geoserver|autodiscover|ecp/|solr/|console/|phpunit|eval-stdin)}i)
        {
            my $np = $self->{_nuclei_burst}{$entry->{ip}} ||= { paths => {}, last_ts => $now };
            $np->{last_ts} = $now; $np->{paths}{$norm_path_pre} = $now;
            for my $k (keys %{$np->{paths}}) { delete $np->{paths}{$k} if ($now - $np->{paths}{$k}) > 15; }
            if (scalar(keys %{$np->{paths}}) >= 5) {
                my $cnt = scalar(keys %{$np->{paths}});
                delete $self->{_nuclei_burst}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "nuclei-template-burst:${cnt}/15s", type => 'nuclei_burst', path => $norm_path_pre };
            }
        }
        # Zero-asset HTML-only RAG/LLM bulk scraper velocity detector (#1309, #1319; never blocks Googlebot/Bingbot/Applebot #1338)
        if (!$match && !$is_discovery_path && ($entry->{method} // '') eq 'GET' && ($entry->{status} || 0) == 200
            && TrapGuard::RuleEngine::classify_ai_crawler($entry->{user_agent}) ne 'search_index')
        {
            my $rag = $self->{_rag_scrape}{$entry->{ip}} ||= { html => 0, assets => 0, start_ts => $now, last_ts => $now };
            if (($now - $rag->{start_ts}) > 60) {
                $rag->{html} = 0; $rag->{assets} = 0; $rag->{start_ts} = $now;
            }
            $rag->{last_ts} = $now;
            if ($norm_path_pre =~ /\.(?:css|js|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf)\z/i) {
                $rag->{assets}++;
            } else {
                $rag->{html}++;
                my $saw_fast_asset = ($self->{_asset_seen}{$entry->{ip}} || 0) >= ($now - 120);
                if ($rag->{html} >= 100 && $rag->{assets} == 0 && !$saw_fast_asset) {
                    my $cnt = $rag->{html};
                    delete $self->{_rag_scrape}{$entry->{ip}};
                    $is_burst = 1;
                    $match = { rule => "rag-html-scrape:${cnt}/60s", type => 'rag_scrape', path => $norm_path_pre };
                }
            }
        }

        # 2w. v7.0 Behavioral Detectors: Host-header poisoning (#723), HTTP smuggling (#722),
        #     Cloud-bucket/S3 scanner (#718), gRPC reflection enum (#1196),
        #     AI-bot residential-proxy swarm (#1318), and Huge-POST body flood (#1194)
        if (!$match && defined $entry->{domain} && $entry->{domain} =~ /(?:\s|\@|\r|\n|%0[ad]|\\|;)/i) {
            $is_burst = 1;
            $match = { rule => 'host-header-poison', type => 'host_poison', path => $norm_path_pre };
        }
        if (!$match && (($entry->{protocol} // '') =~ /\AHTTP\/0\.9\z/i
            || ($entry->{target} // '') =~ /(?:Transfer-Encoding:|Content-Length:)/i))
        {
            $is_burst = 1;
            $match = { rule => 'http-smuggling-desync', type => 'http_smuggling', path => $norm_path_pre };
        }
        if (!$match && (($norm_path_pre =~ m{\A/(?:\.s3cfg|\.aws/config|s3/|minio/|storage/buckets)}i)
            || (($entry->{target} // '') =~ /[?&]list-type=2\b/i)))
        {
            my $cb = $self->{_cloud_bucket}{$entry->{ip}} ||= { paths => {}, last_ts => $now };
            $cb->{last_ts} = $now; $cb->{paths}{$entry->{target} // $norm_path_pre} = $now;
            for my $k (keys %{$cb->{paths}}) { delete $cb->{paths}{$k} if ($now - $cb->{paths}{$k}) > 60; }
            if (scalar(keys %{$cb->{paths}}) >= 3) {
                my $cnt = scalar(keys %{$cb->{paths}});
                delete $self->{_cloud_bucket}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "cloud-bucket-scan:${cnt}/60s", type => 'cloud_bucket_scan', path => $norm_path_pre };
            }
        }
        if (!$match && $norm_path_pre =~ m{\A/grpc\.(?:reflection|health)\.}i) {
            my $arr = $self->{_grpc_enum}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= 5) {
                my $cnt = scalar(@{$arr});
                delete $self->{_grpc_enum}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "grpc-enum-probe:${cnt}/60s", type => 'grpc_enum', path => $norm_path_pre };
            }
        }
        if (!$match && ($entry->{method} // '') eq 'POST' && defined $entry->{bytes} && $entry->{bytes} >= 5242880
            && $norm_path_pre !~ m{/(?:upload|media|files|backup|import|chunk)}i)
        {
            my $arr = $self->{_huge_post}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= 5) {
                my $cnt = scalar(@{$arr});
                delete $self->{_huge_post}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "huge-post-flood:${cnt}/60s", type => 'huge_post_flood', path => $norm_path_pre };
            }
        }
        if (!$match && $norm_path_pre ne '/' && length($norm_path_pre) > 6
            && $norm_path_pre !~ /\.(?:css|js|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|xml|txt)\z/i
            && $entry->{ip} =~ /\A(\d+\.\d+\.\d+)\.\d+\z/)
        {
            my $sub24 = $1;
            my $sw = $self->{_ai_swarm}{$norm_path_pre} ||= { subs => {}, last_ts => $now };
            if (($now - $sw->{last_ts}) > 30) { $sw->{subs} = {}; }
            $sw->{last_ts} = $now;
            $sw->{subs}{$sub24} = $now;
            if (scalar(keys %{$sw->{subs}}) >= 10) {
                my $cnt = scalar(keys %{$sw->{subs}});
                delete $self->{_ai_swarm}{$norm_path_pre};
                $is_burst = 1;
                $match = { rule => "ai-proxy-swarm:${cnt}-subnets/30s", type => 'ai_proxy_swarm', path => $norm_path_pre };
            }
        }

        # 2x. v7.1 Behavioral Detectors: SQLi timing-probe (#1176), auth retry lockout (#1180), XML-RPC pingback burst (#1182)
        if (!$match && ($entry->{target} // '') =~ /(?:SLEEP\s*\(|BENCHMARK\s*\(|WAITFOR\s+DELAY|pg_sleep\s*\()/i
            && (!defined($entry->{duration_sec}) || $entry->{duration_sec} >= 4.0))
        {
            $is_burst = 1;
            $match = { rule => 'sqli-timing-probe', type => 'sqli_timing', path => $norm_path_pre, verdict_detail => 'Time-based SQLi probe payload detected' };
        }
        if (!$match && (($entry->{status} || 0) == 401 || ($entry->{status} || 0) == 403)
            && $norm_path_pre =~ m{/(?:login|auth|token|admin|wp-login|oauth|api/v\d+/auth)}i)
        {
            my $arr = $self->{_auth_retry}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= 15) {
                my $cnt = scalar(@{$arr});
                delete $self->{_auth_retry}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "auth-retry-lockout:${cnt}/60s", type => 'auth_retry_lockout', path => $norm_path_pre };
            }
        }
        if (!$match && ($entry->{method} // '') eq 'POST'
            && ($norm_path_pre =~ m{/wp-trackback\.php\z}i
                || (($norm_path_pre =~ m{/xmlrpc\.php\z}i) && ($entry->{target} // '') =~ /pingback/i)))
        {
            my $arr = $self->{_xmlrpc_post}{$entry->{ip}} ||= [];
            @{$arr} = grep { ($now - $_) <= 60 } @{$arr};
            push @{$arr}, $now;
            if (scalar(@{$arr}) >= 6) {
                my $cnt = scalar(@{$arr});
                delete $self->{_xmlrpc_post}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "xmlrpc-pingback-ddos:${cnt}/60s", type => 'xmlrpc_pingback', path => $norm_path_pre };
            }
        }
        # 2x. Multi-Stage Attack Chain Correlation (#1190): recon probe + CVE/exploit path from same /24 within 120s
        if (!$match && !$is_discovery_path && ($entry->{ip} // '') =~ /\A(\d+\.\d+\.\d+)\.\d+\z/) {
            my $s24 = "$1.0/24";
            my $ms  = $self->{_multistage}{$s24} ||= { recon => 0, exploit => 0, ips => {}, last_ts => $now };
            if (($now - ($ms->{last_ts} || 0)) > 120) {
                $ms->{recon} = 0; $ms->{exploit} = 0; $ms->{ips} = {};
            }
            $ms->{last_ts} = $now;
            if ($norm_path_pre =~ m{\A/(?:server-status|server-info|phpinfo|info\.php|actuator|metrics|debug/pprof)\b}i) {
                $ms->{recon} = 1; $ms->{ips}{$entry->{ip}} = 1;
            } elsif ($ms->{recon} && $norm_path_pre =~ m{(?:cve-|/cgi-bin/|/vendor/phpunit/|/wp-admin/install\.php|/solr/admin/)}i) {
                $ms->{exploit} = 1; $ms->{ips}{$entry->{ip}} = 1;
            }
            if ($ms->{recon} && $ms->{exploit} && scalar(keys %{$ms->{ips}}) >= 2) {
                my $ic = scalar(keys %{$ms->{ips}});
                delete $self->{_multistage}{$s24};
                $is_burst = 1;
                $match = { rule => "multistage-chain-24:${ic}-ips/120s", type => 'multistage_chain', path => $norm_path_pre, verdict_detail => "Coordinated recon + exploit chain across $ic IPs in $s24" };
            }
        }
        # 2y. Zero-Asset HTML-Only Stealth Scraper Ratio Tracker (#1319: masquerading as Chrome/Safari)
        if (!$match && !$is_discovery_path && ($entry->{method} // '') eq 'GET'
            && ($entry->{user_agent} // '') =~ /\b(?:Chrome|Safari)\/\d+/i
            && !TrapGuard::RuleEngine::is_search_discovery_path($norm_path_pre))
        {
            my $za = $self->{_zero_asset}{$entry->{ip}} ||= { html => 0, assets => 0, last_ts => $now };
            if (($now - ($za->{last_ts} || 0)) > 60) {
                $za->{html} = 0; $za->{assets} = 0;
            }
            $za->{last_ts} = $now;
            if ($norm_path_pre =~ /\.(?:css|js|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|map)\z/i) {
                $za->{assets}++;
            } elsif (($entry->{status} || 0) == 200 && $norm_path_pre !~ m{\A/api/}i) {
                $za->{html}++;
                my $saw_fast_asset = ($self->{_asset_seen}{$entry->{ip}} || 0) >= ($now - 120);
                if ($za->{html} >= 30 && $za->{assets} == 0 && !$saw_fast_asset) {
                    my $hc = $za->{html};
                    delete $self->{_zero_asset}{$entry->{ip}};
                    $is_burst = 1;
                    $match = { rule => "zero-asset-scraper:${hc}-html/60s", type => 'zero_asset_scraper', path => $norm_path_pre, verdict_detail => "Fetched $hc HTML pages in 60s with 0 CSS/JS/image asset requests" };
                }
            }
        }

        # 2z. Next.js / Nuxt / SvelteKit SSR payload smuggling & middleware-bypass probes (#1189)
        if (!$match && !$is_discovery_path
            && (($entry->{target} // '') =~ m{(?:x-middleware-subrequest|/_nuxt/\.\.|/__sveltekit/.*\.\.|/_next/image\?url=https?://(?:169\.254\.169\.254|127\.0\.0\.1))}i))
        {
            $is_burst = 1;
            $match = { rule => 'ssr-middleware-bypass', type => 'ssr_bypass', path => $norm_path_pre, verdict_detail => 'SSR middleware-bypass / SSRF smuggling probe' };
        }
        # 2aa. AI offensive agent retry-loop fingerprinting (#714)
        if (!$match && !$is_discovery_path
            && ($entry->{user_agent} // '') =~ /(?:LangChain|CrewAI|AutoGPT|python-requests|python-httpx|aiohttp)/i
            && ($entry->{status} || 0) >= 400)
        {
            my $al = $self->{_ai_retry_loop}{$entry->{ip}} ||= { paths => {}, last_ts => $now };
            if (($now - ($al->{last_ts} || 0)) > 45) { $al->{paths} = {}; }
            $al->{last_ts} = $now;
            $al->{paths}{$norm_path_pre} = 1;
            if (scalar(keys %{$al->{paths}}) >= 6) {
                my $cnt = scalar(keys %{$al->{paths}});
                delete $self->{_ai_retry_loop}{$entry->{ip}};
                $is_burst = 1;
                $match = { rule => "ai-agent-retry-loop:${cnt}/45s", type => 'ai_agent_retry', path => $norm_path_pre, verdict_detail => "AI agent automation client hit $cnt failing paths in 45s" };
            }
        }

        # 2ab. v8.0.0 Semantic AST/Tokenizer WAF with dual blocking vs shadow Paranoia Levels (#1601-#1620)
        if (!$match && !$is_discovery_path && $self->{semantic_waf}
            && TrapGuard::Config::to_bool($self->{config}{semantic_waf_enabled}))
        {
            my $raw_t = $entry->{target} // '';
            my $q_idx = index($raw_t, '?');
            my $q_str = $q_idx >= 0 ? substr($raw_t, $q_idx + 1) : '';
            # Fast prefilter: only invoke semantic parser when query/path/UA contains attack syntax characters
            if ($q_str ne '' || $raw_t =~ /[%'"<>;|&`\$()\{\}]/ || ($entry->{user_agent} // '') =~ /[\$\{\}<>'";|`]/) {
                my $wres = $self->{semantic_waf}->analyze_request(
                    method     => ($entry->{method} // 'GET'),
                    path       => $norm_path_pre,
                    query      => $q_str,
                    user_agent => ($entry->{user_agent} // ''),
                );
                if ($wres->{blocked}) {
                    $is_burst = 1;
                    $match = {
                        rule           => $wres->{top_rule} || 'semantic-waf-block',
                        type           => 'semantic_waf',
                        path           => $norm_path_pre,
                        score          => $wres->{attack_score},
                        verdict_detail => "Semantic WAF score=$wres->{attack_score} ($wres->{top_category})",
                    };
                } elsif ($wres->{shadow}) {
                    $self->{semantic_shadow_hits} = int($self->{semantic_shadow_hits} || 0) + 1;
                    $self->log_msg('debug', sprintf('SEMANTIC-SHADOW ip=%s score=%d rule=%s path=%s',
                        $entry->{ip}, $wres->{attack_score}, ($wres->{top_rule} // 'shadow'), $norm_path_pre));
                }
            }
        }

        # 2ac. v8.0.0 Canary Token Exfiltration Tripwire (#1810)
        if (!$match && TrapGuard::Config::to_bool($self->{config}{canary_tokens_enabled})) {
            my $c_sec = $self->{config}{canary_secret} || $self->{config}{hmac_secret} || 'trapguard-default-canary';
            my $probe = ($entry->{target} // '') . ' ' . ($entry->{user_agent} // '');
            if (index($probe, 'TGCNRY_') >= 0 || index($probe, 'AKIATG') >= 0) {
                my $chk = TrapGuard::Labyrinth::detect_canary_usage($probe, $c_sec, $entry->{domain} // 'default');
                if ($chk->{detected}) {
                    $is_burst = 1;
                    $match = {
                        rule           => 'canary-token-exfil:' . ($chk->{kind} // 'generic'),
                        type           => 'canary_token',
                        path           => $norm_path_pre,
                        score          => 99,
                        verdict_detail => 'Attacker replayed TrapGuard honey-canary credential token',
                    };
                }
            }
        }

        # 2ad. v8.0.0 JA4 Inter-Request Signals Intelligence, Cross-Layer Consistency, Cross-Tenant, Catch-All & API Sequence (#1701-#1750)
        if (!$match && !$is_discovery_path && $self->{signals}) {
            if (TrapGuard::Config::to_bool($self->{config}{ja4_signals_enabled}) && ($entry->{ja4} // '') ne '') {
                my $ja4_res = $self->{signals}->record_ja4_signal(
                    ja4    => $entry->{ja4},
                    ip     => $entry->{ip},
                    status => ($entry->{status} || 0),
                    path   => $norm_path_pre,
                    now    => $now,
                );
                if ($ja4_res->{bot_cohort}) {
                    $is_burst = 1;
                    $match = {
                        rule           => "ja4-bot-cohort:$ja4_res->{ja4}",
                        type           => 'ja4_cohort',
                        path           => $norm_path_pre,
                        score          => 90,
                        verdict_detail => "JA4 cohort $ja4_res->{ja4}: $ja4_res->{ratio_4xx_pct}% 4xx across $ja4_res->{reqs} reqs / $ja4_res->{ips} IPs",
                    };
                }
            }
            if (!$match && TrapGuard::Config::to_bool($self->{config}{fingerprint_consistency_enabled})
                && (($entry->{ja4} // '') ne '' || ($entry->{ja4h} // '') ne '' || ($entry->{ja4t} // '') ne '' || defined $entry->{tcp_rtt_ms}))
            {
                my $fc = $self->{signals}->score_fingerprint_consistency(
                    ja4        => $entry->{ja4},
                    ja4h       => $entry->{ja4h},
                    ja4t       => $entry->{ja4t},
                    user_agent => $entry->{user_agent},
                    tcp_rtt_ms => $entry->{tcp_rtt_ms},
                    app_rtt_ms => $entry->{app_rtt_ms},
                );
                if ($fc->{risk_delta} > 0) {
                    # Weighted non-blocking risk signal (never hard-blocks on JA4T/RTT alone to avoid NAT/VPN FPs)
                    my $r = $self->{signals}->add_risk_signal($entry->{ip}, $fc->{risk_delta}, join(',', @{$fc->{reasons}}), $now);
                    if ($r->{score} >= 85 && ($entry->{status} || 0) >= 400) {
                        $is_burst = 1;
                        $match = {
                            rule           => "fp-consistency-risk:$r->{score}",
                            type           => 'fp_consistency',
                            path           => $norm_path_pre,
                            score          => $r->{score},
                            verdict_detail => 'Cumulative fingerprint/RTT risk score=' . $r->{score},
                        };
                    }
                }
            }
            if (!$match && TrapGuard::Config::to_bool($self->{config}{cross_tenant_campaign_enabled})
                && defined $entry->{domain} && $entry->{domain} ne '' && $entry->{domain} ne 'unknown'
                && ($entry->{status} || 0) >= 400)
            {
                my $ct = $self->{signals}->record_cross_tenant(
                    ip     => $entry->{ip},
                    domain => $entry->{domain},
                    path   => $norm_path_pre,
                    now    => $now,
                );
                if ($ct->{triggered}) {
                    $is_burst = 1;
                    $match = {
                        rule           => "cross-tenant-campaign:$ct->{domains}-domains",
                        type           => 'cross_tenant_campaign',
                        path           => $norm_path_pre,
                        score          => 92,
                        verdict_detail => "Probed $norm_path_pre across $ct->{domains} unrelated tenant domains",
                    };
                }
            }
            if (!$match && TrapGuard::Config::to_bool($self->{config}{catchall_vhost_escalation_enabled})
                && $entry->{vhost_catchall})
            {
                my $ca = $self->{signals}->record_catchall_probe(
                    ip   => $entry->{ip},
                    host => ($entry->{domain} // 'catchall'),
                    now  => $now,
                );
                if ($ca->{triggered}) {
                    $is_burst = 1;
                    $match = {
                        rule           => "catchall-vhost-probe:$ca->{count}/60s",
                        type           => 'catchall_vhost',
                        path           => $norm_path_pre,
                        score          => 88,
                        verdict_detail => "Raw-IP / unknown-Host catch-all probing ($ca->{count} hits)",
                    };
                }
            }
            if (!$match && TrapGuard::Config::to_bool($self->{config}{api_sequence_analytics_enabled})) {
                my $sq = $self->{signals}->record_api_sequence(
                    ip     => $entry->{ip},
                    method => ($entry->{method} // 'GET'),
                    path   => $norm_path_pre,
                    now    => $now,
                );
                if ($sq->{triggered}) {
                    $is_burst = 1;
                    $match = {
                        rule           => "api-sequence-bypass:$sq->{violations}",
                        type           => 'api_sequence',
                        path           => $norm_path_pre,
                        score          => 86,
                        verdict_detail => "Stateful API flow bypass ($sq->{violations} direct step skips)",
                    };
                }
            }
        }

        return undef unless $match;
    }

    $self->{matched_lines}++;
    return $self->_dispatch_block(
        $entry,
        $match,
        bypass_threshold => $is_burst,
        raw_line         => $line,
        source_path      => $source_path,
    );
}

sub _dispatch_block {
    my ($self, $entry, $match, %opts) = @_;
    my $now = CORE::time();

    # v8.3.0 Zero-FP Shield pre-ban gate: maintenance window, rule hit-rate auto-mute,
    # staging/dev auto-audit, and Known-Good trusted-visitor protection (#29, #63, #86, #88, #89)
    if ($self->{fp_shield} && $self->{fp_shield}{enabled}) {
        my $rh = $self->{fp_shield}->record_rule_hit($match->{rule}, $entry->{ip}, $entry->{domain}, $now);
        if ($rh->{just_muted}) {
            $self->log_msg('warn', "FP-SHIELD AUTO-MUTE: rule='$match->{rule}' $rh->{info}{reason}");
        }
        my $safety = $self->{fp_shield}->evaluate_block_safety(
            ip           => $entry->{ip},
            rule         => ($match->{rule}   // ''),
            type         => ($match->{type}   // ''),
            domain       => ($entry->{domain} // ''),
            path         => ($match->{path}   // $entry->{target} // ''),
            method       => ($entry->{method} // 'GET'),
            attack_score => int($match->{score} || 0),
            now          => $now,
        );
        if ($safety->{trusted_visitor_alert}) {
            $self->log_msg('warn', sprintf('FP-SHIELD TRUSTED-VISITOR: ip=%s action=%s rule=%s kg_score=%.1f',
                $entry->{ip}, $safety->{action}, ($match->{rule} // ''), ($safety->{known_good_score} || 0)));
        }
        if (!$safety->{allow_block}) {
            $self->{protected_skips}++;
            return {
                ok     => 1,
                status => $safety->{action},
                reason => $safety->{reason},
                rule   => $match->{rule},
                ip     => $entry->{ip},
            };
        }
        $self->{fp_shield}->record_ban($match->{rule}, $now);
    }

    # Auto-quarantine guard: if a static rule triggers >5% of >=200 total requests in 5 min, quarantine it (#1146)
    if (TrapGuard::Config::to_bool($self->{config}{auto_quarantine_rules}) && defined $match->{rule} && !$opts{bypass_threshold}) {
        my $rq = $self->{_rule_quarantine}{$match->{rule}};
        if (defined $rq && $rq > $now) {
            return { ok => 1, status => 'quarantined_rule', rule => $match->{rule} };
        }
        my $qw = $self->{_quar_win} ||= { start => $now, total => 0, by_rule => {} };
        if (($now - $qw->{start}) > 300) {
            $qw->{start} = $now; $qw->{total} = 0; $qw->{by_rule} = {};
        }
        $qw->{by_rule}{$match->{rule}}++;
        my $tot_seen = $self->{processed_lines} - ($self->{_quar_base_lines} // 0);
        if ($tot_seen >= 200 && ($qw->{by_rule}{$match->{rule}} / $tot_seen) > 0.05) {
            $self->{_rule_quarantine}{$match->{rule}} = $now + 3600;
            $self->log_msg('warn', "AUTO-QUARANTINE: rule '$match->{rule}' exceeded 5% traffic rate; quarantined for 1h");
            return { ok => 1, status => 'quarantined_rule', rule => $match->{rule} };
        }
    }

    # Pre-ban sanity check: refuse to ban >max_domain_ban_pct% of unique hourly visitors on a single domain (#1235)
    my $max_dom_pct = int($self->{config}{max_domain_ban_pct} || 0);
    if ($max_dom_pct > 0 && defined $entry->{domain} && $entry->{domain} ne '' && $entry->{domain} ne 'unknown') {
        my $dv = $self->{_dom_visitors}{$entry->{domain}} ||= { start => $now, seen => {}, banned => {} };
        if (($now - $dv->{start}) >= 3600) { $dv->{start} = $now; $dv->{seen} = {}; $dv->{banned} = {}; }
        $dv->{seen}{$entry->{ip}} = 1;
        my $tot_v = scalar(keys %{$dv->{seen}});
        my $ban_v = scalar(keys %{$dv->{banned}});
        if ($tot_v >= 20 && (($ban_v + 1) * 100 / $tot_v) > $max_dom_pct) {
            $self->{protected_skips}++;
            return { ok => 1, status => 'protected', reason => 'domain_ban_pct_guard', ip => $entry->{ip} };
        }
        $dv->{banned}{$entry->{ip}} = 1;
    }

    # Ban-rate anomaly auto-brake: if hourly bans jump >= 10x above rolling baseline (min 100), auto-switch to dry-run (#1082)
    if (TrapGuard::Config::to_bool($self->{config}{anomaly_autobrake_enabled}) && !TrapGuard::Config::to_bool($self->{config}{dry_run})) {
        my $ab = $self->{_autobrake} ||= { hour_start => $now, count => 0, baseline => 10 };
        if (($now - $ab->{hour_start}) >= 3600) {
            $ab->{baseline}   = $ab->{count} > 0 ? ($ab->{baseline} * 0.7 + $ab->{count} * 0.3) : $ab->{baseline};
            $ab->{hour_start} = $now;
            $ab->{count}      = 0;
        }
        $ab->{count}++;
        if ($ab->{count} >= 100 && $ab->{baseline} > 0 && $ab->{count} >= ($ab->{baseline} * 10)) {
            $self->{config}{dry_run} = JSON::PP::true;
            $self->log_msg('error', "ANOMALY AUTO-BRAKE TRIPPED: $ab->{count} bans this hour (>=10x baseline); switched to DRY-RUN automatically");
            $self->_send_webhook_async('circuit_breaker', {
                title   => 'TrapGuard Anomaly Auto-Brake Tripped',
                message => "Switched to DRY-RUN after $ab->{count} bans/hour (>=10x baseline).",
            });
            return { ok => 1, status => 'autobrake_dry_run', ip => $entry->{ip} };
        }
    }

    # Check IP protections (loopback, private, server IPs, allowlist, per-domain allowlist, CSF lists, Cloudflare, CDN/webhooks)
    my ($protected, $reason) = $self->{ip_guard}->is_protected($entry->{ip}, $entry->{domain});
    if ($protected) {
        $self->{protected_skips}++;
        $self->log_msg('info', sprintf(
            'Protected IP %s skipped (X-TrapGuard-Reason=%s, domain=%s, path=%s, rule=%s)',
            $entry->{ip}, $reason, $entry->{domain}, $match->{path}, $match->{rule},
        ), { ip => $entry->{ip}, action => 'protected_skip', 'X-TrapGuard-Reason' => $reason });
        return { status => 'protected', reason => $reason, 'X-TrapGuard-Reason' => $reason, ip => $entry->{ip} };
    }

    # Reverse-Proxy Collapse Safety Guard: if a single public IP accounts for >=80%
    # of >=100 requests in the last 60s, warn loudly (almost certainly an unconfigured
    # reverse proxy / CDN missing CF-Connecting-IP / X-Real-IP!) and protect from lockout!
    if (TrapGuard::Config::to_bool($self->{config}{proxy_collapse_guard})
        && !TrapGuard::Config::to_bool($self->{config}{dry_run}))
    {
        my $rw = $self->{_recent_ip_win};
        if (($rw->{total} || 0) >= 100) {
            my $share = ($rw->{counts}{$entry->{ip}} || 0) / $rw->{total};
            if ($share >= 0.80) {
                $self->{protected_skips}++;
                if (($now - ($self->{_proxy_warn_ts} || 0)) >= 300) {
                    $self->{_proxy_warn_ts} = $now;
                    $self->log_msg('warn', sprintf(
                        'PROXY COLLAPSE GUARD: skipped banning %s because it represents %.0f%% of recent traffic (%d/%d reqs). '
                        . 'Check Cloudflare Real-IP / X-Real-IP configuration (trapguard-ctl cloudflare-realip status)!',
                        $entry->{ip}, $share * 100, ($rw->{counts}{$entry->{ip}} || 0), $rw->{total},
                    ));
                }
                return { ok => 1, status => 'protected', reason => 'proxy_collapse_guard', ip => $entry->{ip} };
            }
        }
    }

    # Hit threshold handling (supports per-category threshold override via category_threshold)
    my $threshold = int($self->{config}{hit_threshold} || 1);
    if (defined $match->{category}
        && ref($self->{config}{category_threshold}) eq 'HASH'
        && defined $self->{config}{category_threshold}{$match->{category}})
    {
        my $ct = int($self->{config}{category_threshold}{$match->{category}});
        $threshold = $ct if $ct >= 1 && $ct <= 100;
    }
    if (!$opts{bypass_threshold} && $threshold > 1) {
        my $window = int($self->{config}{hit_window_sec} || 60);
        my $list = $self->{_hits}{$entry->{ip}} ||= [];
        @{$list} = grep { ($now - $_) <= $window } @{$list};
        push @{$list}, $now;

        if (scalar(@{$list}) < $threshold) {
            $self->log_msg('debug', sprintf(
                'Threshold hit %d/%d for %s (domain=%s, path=%s, rule=%s)',
                scalar(@{$list}), $threshold, $entry->{ip}, $entry->{domain}, $match->{path}, $match->{rule},
            ));
            return { status => 'below_threshold', hits => scalar(@{$list}), threshold => $threshold };
        }
        delete $self->{_hits}{$entry->{ip}};
    }

    # Circuit breaker: prevent CSF/kernel firewall lock storms or misconfigured
    # catch-all rules from banning unbounded IPs per minute (shift ring prune #1023).
    my $max_bpm = defined $self->{config}{max_bans_per_minute} ? int($self->{config}{max_bans_per_minute}) : 60;
    if ($max_bpm > 0 && !TrapGuard::Config::to_bool($self->{config}{dry_run})) {
        my $bt = $self->{_ban_times};
        shift @{$bt} while @{$bt} && ($now - $bt->[0]) >= 60;
        if (scalar(@{$bt}) >= $max_bpm) {
            $self->{rate_limited}++;
            $self->{_cb_active} = 1;
            if (($now - $self->{_cb_last_warn}) >= 60) {
                $self->{_cb_last_warn} = $now;
                $self->log_msg('warn', "Ban rate circuit breaker tripped ($max_bpm bans/min reached); throttling new bans until window clears");
                $self->write_status();
                $self->_send_webhook_async('circuit_breaker', {
                    title   => 'TrapGuard Circuit Breaker Tripped',
                    message => "Reached $max_bpm bans/min; temporarily throttling new firewall inserts.",
                }) if TrapGuard::Config::to_bool($self->{config}{webhook_on_circuit_breaker});
            }
            return { ok => 1, status => 'rate_limited', ip => $entry->{ip}, message => "Throttled by max_bans_per_minute ($max_bpm)" };
        }
        $self->{_cb_active} = 0;
    }

    # Progressive Ban Escalation: when running in temporary mode, automatically
    # upgrade repeat offenders (>= escalation_threshold bans in window) to permanent!
    my $mode_override;
    if (($self->{config}{ban_mode} // '') eq 'temporary' && TrapGuard::Config::to_bool($self->{config}{progressive_escalation})) {
        my $esc_thresh = int($self->{config}{escalation_threshold} || 3);
        my $esc_win    = int($self->{config}{escalation_window_days} || 30) * 86400;
        my $hist       = $self->{_offense_hist}{$entry->{ip}} ||= [];
        @{$hist} = grep { ($now - $_) <= $esc_win } @{$hist};
        if (scalar(@{$hist}) + 1 >= $esc_thresh) {
            $mode_override = 'permanent';
            $self->log_msg('info', "Progressive escalation: upgrading repeat offender $entry->{ip} to PERMANENT ban (offense #" . (scalar(@{$hist}) + 1) . ")");
        }
        push @{$hist}, $now unless $self->{fw}->in_cooldown($entry->{ip}, $now);
    }

    # Resolve per-rule or per-category TTL override if configured
    my $ttl_override = $match->{ttl};
    if (!defined $ttl_override && defined $match->{category}
        && ref($self->{config}{category_ttl}) eq 'HASH'
        && defined $self->{config}{category_ttl}{$match->{category}})
    {
        $ttl_override = int($self->{config}{category_ttl}{$match->{category}});
    }

    my $threat_score = score_event($entry, $match);
    my $mitre_id     = $match->{mitre} || mitre_for_rule($match->{rule}, $match->{type});

    # Scheduled maintenance window: transparently switch to dry-run until maintenance_until expires (#399)
    local $self->{fw}{dry_run} = 1 if is_maintenance_active($self->{config}, $now);

    my $res = $self->{fw}->ban_ip(
        ip         => $entry->{ip},
        domain     => $entry->{domain},
        path       => $match->{path},
        rule       => $match->{rule},
        method     => $entry->{method},
        status     => $entry->{status},
        user_agent => $entry->{user_agent},
        now        => $now,
        (defined $mode_override ? (ban_mode_override => $mode_override) : ()),
        (defined $ttl_override  ? (ttl_override      => $ttl_override)  : ()),
    );
    $res->{threat_score} = $threat_score;
    $res->{mitre}        = $mitre_id;

    if ($res->{status} eq 'blocked' || $res->{status} eq 'dry_run') {
        if ($res->{status} eq 'blocked') {
            $self->{blocked_count}++;
            $self->{_banned_bloom}->add($entry->{ip}) if $self->{_banned_bloom};
            if (!defined $self->{config}{shm_ipc_enabled} || TrapGuard::Config::to_bool($self->{config}{shm_ipc_enabled})) {
                $self->{_shm_ring} ||= TrapGuard::ShmRing->new(data_dir => $self->{paths}{data_dir});
                eval {
                    $self->{_shm_ring}->push_event(
                        type   => 'block',
                        ts     => int($now),
                        ip     => $entry->{ip},
                        rule   => $match->{rule} // '',
                        domain => $entry->{domain} // '',
                    );
                };
            }
            push @{$self->{_ban_times}}, $now;
            if (defined $entry->{domain} && $entry->{domain} ne '') {
                $self->{_domain_counts}{$entry->{domain}}++;
            }
            if (defined $match->{rule} && $match->{rule} ne '') {
                $self->{_rule_counts}{$match->{rule}}++;
            }
            # CIDR /24 auto-promotion when >= N distinct IPs in same /24 are banned within 1 hour
            if (TrapGuard::Config::to_bool($self->{config}{subnet_autopromote_enabled})
                && $entry->{ip} =~ /\A(\d+\.\d+\.\d+)\.\d+\z/)
            {
                my $net24 = "$1.0/24";
                my $ap = $self->{_subnet_bans}{$net24} ||= { ips => {}, promoted_at => 0 };
                $ap->{ips}{$entry->{ip}} = $now;
                for my $k (keys %{$ap->{ips}}) { delete $ap->{ips}{$k} if ($now - $ap->{ips}{$k}) > 3600; }
                my $ap_thresh = int($self->{config}{subnet_autopromote_threshold} || 5);
                if (scalar(keys %{$ap->{ips}}) >= $ap_thresh && ($now - ($ap->{promoted_at} || 0)) >= 3600) {
                    # Safety guard: refuse /24 promotion if any protected/CDN/crawler/server IP lives in the /24
                    my ($prot_net) = $self->{ip_guard}->is_protected("$1.1");
                    if (!$prot_net) {
                        $ap->{promoted_at} = $now;
                        my $ap_ttl = int($self->{config}{subnet_autopromote_ttl} || 3600);
                        $self->{fw}->ban_cidr($net24, ttl => $ap_ttl, rule => "subnet-autopromote:$net24");
                        $self->log_msg('warn', "CIDR /24 Auto-Promotion: blocked $net24 for ${ap_ttl}s (" . scalar(keys %{$ap->{ips}}) . " distinct attackers in 1h)");
                    }
                }
            }
            $self->_run_hooks('on-ban', {
                TG_IP     => $entry->{ip},
                TG_RULE   => $match->{rule},
                TG_PATH   => $match->{path},
                TG_DRIVER => $self->{fw}->driver(),
                TG_ACTION => $res->{action} // 'permanent',
                TG_MITRE  => $mitre_id,
                TG_SCORE  => $threat_score,
            });
            if (TrapGuard::Config::to_bool($self->{config}{webhook_on_critical})
                && ($match->{rule} =~ /honeypot|^query:|eval-stdin|_ignition|ai-agent|artex|norma|hexstrike|pentestgpt|strix/i))
            {
                my $is_ai = ($match->{type} eq 'ai_agent' || $match->{rule} =~ /ai-agent|artex|norma|hexstrike|pentestgpt|strix|cai-agent/i) ? 1 : 0;
                $self->_send_webhook_async('critical_block', {
                    title   => ($is_ai ? "[AI-AGENT] TrapGuard Block: $entry->{ip}" : "TrapGuard Critical Block: $entry->{ip}"),
                    ip      => $entry->{ip},
                    domain  => $entry->{domain},
                    path    => $match->{path},
                    rule    => $match->{rule},
                    driver  => $self->{fw}->driver(),
                    mitre   => $mitre_id,
                    score   => $threat_score,
                });
            }
        }
        $self->log_msg('info', sprintf(
            '%s IP %s (domain=%s, method=%s, status=%d, path=%s, rule=%s, score=%d, mitre=%s) -> %s',
            $res->{status} eq 'dry_run' ? 'DRY-RUN MATCH' : 'BLOCKED',
            $entry->{ip}, $entry->{domain}, $entry->{method}, $entry->{status},
            $match->{path}, $match->{rule}, $threat_score, $mitre_id, $res->{message},
        ), {
            ip     => $entry->{ip},
            path   => $match->{path},
            method => $entry->{method},
            rule   => $match->{rule},
            action => $res->{status},
            mitre  => $mitre_id,
            score  => $threat_score,
        });
        $self->write_status();
    }
    elsif ($res->{status} eq 'already_blocked') {
        $self->log_msg('debug', "IP $entry->{ip} already blocked in CSF (path=$match->{path})");
    }
    elsif ($res->{status} eq 'csf_allowed') {
        $self->log_msg('info', "IP $entry->{ip} allowed by CSF csf.allow (path=$match->{path})");
    }

    # Forward every block / dry-run event asynchronously to Master server with
    # genuine LogWatcher proof (log_source_hash + privacy-sanitized log_excerpt).
    # Customer domain names and usernames are omitted/redacted locally BEFORE leaving the server.
    if ($self->{master} && $self->{master}->is_enabled() && ref($res->{record}) eq 'HASH'
        && ($res->{status} eq 'blocked' || $res->{status} eq 'already_blocked' || $res->{status} eq 'dry_run'))
    {
        require Digest::SHA;
        my $raw_domain = $entry->{domain} // '';
        my $sp = (defined $opts{source_path} && $opts{source_path} ne '')
            ? $opts{source_path}
            : ($entry->{source_path} // 'trapguard-logwatcher');
        my $raw_user = TrapGuard::Privacy::extract_username_from_log_path($sp);
        my $src_hash = Digest::SHA::sha256_hex($sp);

        my $excerpt = defined $opts{raw_line} ? $opts{raw_line} : ($entry->{raw} // '');
        $excerpt = TrapGuard::Privacy::sanitize_log_excerpt($excerpt, $raw_domain, $raw_user);

        # Preserve query string on query-rule hits so Master can verify SQLi/JNDI/SSRF evidence!
        my $report_path = $res->{record}{path};
        if (($match->{type} // '') eq 'query' || ($match->{rule} // '') =~ /\Aquery:/i) {
            $report_path = defined $entry->{target} ? $entry->{target} : $report_path;
        }
        $report_path = substr(TrapGuard::Privacy::sanitize_public_path($report_path, $raw_domain, $raw_user), 0, 300);

        my $report_msg = TrapGuard::Privacy::sanitize_outbound_message($res->{record}{message}, $raw_domain, $raw_user);

        my %ev_out = %{$res->{record}};
        delete $ev_out{domain};

        $self->{master}->enqueue({
            %ev_out,
            path            => $report_path,
            message         => $report_msg,
            source          => 'logwatcher',
            source_domain   => $raw_domain,
            source_user     => $raw_user,
            log_source_hash => $src_hash,
            log_excerpt     => $excerpt,
        });
        $self->{master}->flush_async();
    }

    return $res;
}

sub _gc_behavioral_maps {
    my ($self, $now) = @_;
    $now ||= CORE::time();
    my $window = int($self->{config}{burst_scan_window_sec} || 30);

    for my $k (keys %{$self->{_burst} || {}}) {
        my $b = $self->{_burst}{$k};
        delete $self->{_burst}{$k} if !defined $b->{last_ts} || ($now - $b->{last_ts}) > $window;
    }
    if (scalar(keys %{$self->{_burst} || {}}) > 10000) {
        my @by_age = sort { ($self->{_burst}{$a}{last_ts} // 0) <=> ($self->{_burst}{$b}{last_ts} // 0) } keys %{$self->{_burst}};
        delete $self->{_burst}{$_} for @by_age[0 .. (@by_age - 5001)];
    }

    my $hit_win = int($self->{config}{hit_window_sec} || 60);
    for my $k (keys %{$self->{_hits} || {}}) {
        my @fresh = grep { ($now - $_) <= $hit_win } @{$self->{_hits}{$k} || []};
        if (@fresh) { $self->{_hits}{$k} = \@fresh; }
        else        { delete $self->{_hits}{$k}; }
    }
    if (scalar(keys %{$self->{_hits} || {}}) > 10000) {
        my @ks = keys %{$self->{_hits}};
        delete $self->{_hits}{$_} for @ks[0 .. (@ks - 5001)];
    }

    # Prune all hash-of-buckets behavioral maps (including v6.3–v6.7 detectors!)
    for my $spec (
        ['_verb_fuzz',       20,  4000],
        ['_cross_domain',   120,  5000],
        ['_subnet_burst',   120,  5000],
        ['_error_ratio',    180,  5000],
        ['_entropy_fuzz',   180,  5000],
        ['_wp_plugin_enum', 180,  5000],
        ['_idor_enum',      180,  5000],
        ['_cache_bust',     180,  5000],
        ['_ai_recon',       180,  5000],
        ['_ai_retry_loop',   90,  3000],
        ['_swagger_hits',   120,  3000],
        ['_sourcemap_hits', 120,  3000],
        ['_paginate',       180,  3000],
        ['_direct_ip',      180,  3000],
        ['_subnet_login',   600,  3000],
        ['_upload_shell',   600,  3000],
        ['_domain_ema',     600,  2000],
        ['_subnet_bans',   3600,  2000],
        ['_git_dump',       120,  3000],
        ['_wp_readme_probe',120,  3000],
        ['_infra_probe',    120,  3000],
        ['_nuclei_burst',   120,  3000],
        ['_rag_scrape',     120,  4000],
        ['_cloud_bucket',   120,  3000],
        ['_ai_swarm',        60,  3000],
        ['_auth_retry',      90,  4000],
        ['_xmlrpc_post',     90,  4000],
        ['_subnet_esc',     900,  2000],
        ['_multistage',     180,  3000],
        ['_zero_asset',      90,  4000],
        ['_asset_seen',     180,  8000],
    ) {
        my ($map_name, $ttl, $cap) = @{$spec};
        my $m = $self->{$map_name};
        next unless ref($m) eq 'HASH' && %{$m};
        for my $k (keys %{$m}) {
            my $v = $m->{$k};
            my $ts = ref($v) eq 'HASH' ? ($v->{last_ts} || $v->{promoted_at} || $v->{ts} || 0) : (int($v || 0));
            delete $m->{$k} if ($now - $ts) > $ttl;
        }
        if (scalar(keys %{$m}) > $cap) {
            my @ks = keys %{$m};
            delete $m->{$_} for @ks[0 .. (@ks - int($cap / 2) - 1)];
        }
    }

    # Prune all array-of-timestamps behavioral maps (including v6.3–v6.7 detectors!)
    for my $spec (
        ['_login_brute',   120, 4000],
        ['_auth_spray',    120, 4000],
        ['_graphql_abuse', 120, 4000],
        ['_slowloris_408', 120, 4000],
        ['_nginx_499',     120, 4000],
        ['_wp_flood',      120, 4000],
        ['_auth_log_hits', 180, 4000],
        ['_grpc_enum',     120, 3000],
        ['_huge_post',     120, 3000],
        ['_http10_bot',    120, 4000],
        ['_http400',       120, 4000],
        ['_checkout_abuse',120, 4000],
        ['_signup_flood',  120, 4000],
        ['_path_confuse',  120, 4000],
        ['_form_spam',     120, 4000],
        ['_ws_flood',      120, 4000],
        ['_open_proxy',    120, 4000],
        ['_slow_login',   1800, 4000],
        ['_api_429',       180, 4000],
        ['_webdav',        180, 4000],
        ['_crash_5xx',     180, 4000],
        ['_ua_burst',      120, 4000],
        ['_domain_ban_ts', 120, 2000],
        ['_headless_bot',  120, 4000],
        ['_api_auth_brute',120, 4000],
        ['_gql_mut',       120, 4000],
        ['_rsc_probe',     120, 4000],
    ) {
        my ($arr_map, $ttl, $cap) = @{$spec};
        my $m = $self->{$arr_map};
        next unless ref($m) eq 'HASH' && %{$m};
        for my $k (keys %{$m}) {
            my $a = $m->{$k};
            delete $m->{$k} if ref($a) ne 'ARRAY' || !@{$a} || ($now - $a->[-1]) > $ttl;
        }
        if (scalar(keys %{$m}) > $cap) {
            my @ks = keys %{$m};
            delete $m->{$_} for @ks[0 .. (@ks - int($cap / 2) - 1)];
        }
    }

    # Cap telemetry counter maps so unique dynamic rule names never grow unbounded over weeks
    for my $cmap (qw(_domain_counts _rule_counts)) {
        my $m = $self->{$cmap};
        next unless ref($m) eq 'HASH' && scalar(keys %{$m}) > 2000;
        my @sorted = sort { ($m->{$b} || 0) <=> ($m->{$a} || 0) } keys %{$m};
        delete $m->{$_} for @sorted[1000 .. $#sorted];
    }
    return 1;
}

sub _record_burst_error {
    my ($self, $ip, $norm_path, $now) = @_;
    my $window = int($self->{config}{burst_scan_window_sec} || 30);

    # Periodic GC so memory stays bounded under distributed botnets
    if (($now - $self->{_last_burst_gc}) >= 60 || scalar(keys %{$self->{_burst}}) > 5000 || scalar(keys %{$self->{_hits}}) > 5000) {
        $self->{_last_burst_gc} = $now;
        $self->_gc_behavioral_maps($now);
    }

    my $bucket = $self->{_burst}{$ip} ||= { paths => {}, last_ts => $now };
    $bucket->{last_ts} = $now;
    $bucket->{paths}{$norm_path} = $now;

    # Prune expired paths for this IP
    my $cutoff = $now - $window;
    for my $p (keys %{$bucket->{paths}}) {
        delete $bucket->{paths}{$p} if $bucket->{paths}{$p} < $cutoff;
    }

    return scalar keys %{$bucket->{paths}};
}

sub acquire_lock {
    my ($self) = @_;
    my $pid_file = $self->{paths}{pid_file};
    return 1 unless defined $pid_file && $pid_file ne '';

    my $lock_file = "$pid_file.lock";
    my $dir = dirname($lock_file);
    make_path($dir, { mode => 0755 }) unless -d $dir;

    open my $lfh, '+>>', $lock_file or die "Cannot open lock file $lock_file: $!\n";
    if (!flock($lfh, LOCK_EX | LOCK_NB)) {
        close $lfh;
        my $other = (-f $pid_file) ? TrapGuard::Config::read_text_file($pid_file) : '';
        $other =~ s/\s+//g;
        die "Another TrapGuard daemon instance is already running" . ($other ? " (PID $other)" : '') . "\n";
    }
    $self->{_lock_fh}   = $lfh;
    $self->{_lock_file} = $lock_file;
    # Automatic stale PID cleanup after hard power loss once exclusive flock is acquired
    if (-f $pid_file) {
        my $old_pid = TrapGuard::Config::read_text_file($pid_file);
        $old_pid =~ s/\D+//g;
        unlink $pid_file if !$old_pid || ($old_pid != $$ && !kill(0, $old_pid));
    }
    return 1;
}

sub release_lock {
    my ($self) = @_;
    if (my $lfh = delete $self->{_lock_fh}) {
        flock($lfh, LOCK_UN);
        close $lfh;
    }
}

sub write_pid {
    my ($self) = @_;
    my $pid_file = $self->{paths}{pid_file};
    return unless defined $pid_file && $pid_file ne '';
    eval { TrapGuard::Config::write_file_atomic($pid_file, "$$\n", 0644); };
    $self->log_msg('warn', "Could not write PID file $pid_file: $@") if $@;
}

sub remove_pid {
    my ($self) = @_;
    my $pid_file = $self->{paths}{pid_file};
    return unless defined $pid_file && -f $pid_file;
    unlink $pid_file;
}

sub write_status {
    my ($self, %opts) = @_;
    my $status_file = $self->{paths}{status_file};
    return unless defined $status_file && $status_file ne '';

    # Dirty-flag writer: skip redundant disk writes when counters haven't changed and last write < 30s ago
    my $now_w = CORE::time();
    my $sig   = join(':', $self->{processed_lines}, $self->{matched_lines}, $self->{blocked_count}, $self->{protected_skips}, $self->{disabled_skips}, $self->{cooldown_skips});
    if (!$opts{force} && defined $self->{_last_status_sig} && $self->{_last_status_sig} eq $sig && ($now_w - ($self->{_last_status_write} || 0)) < 30) {
        return 0;
    }
    $self->{_last_status_sig}   = $sig;
    $self->{_last_status_write} = $now_w;

    my $cfg = $self->{config} || {};
    my $rss_mib = 0;
    if (-r '/proc/self/statm' && open(my $mfh, '<', '/proc/self/statm')) {
        my $ml = <$mfh>;
        close $mfh;
        if (defined $ml && $ml =~ /\A\d+\s+(\d+)/) {
            $rss_mib = sprintf('%.1f', ($1 * 4096) / 1048576) + 0;
        }
    }
    my %dc = %{$self->{_domain_counts} || {}};
    my @top_doms = map { { domain => $_, blocks => $dc{$_} } }
                   (sort { $dc{$b} <=> $dc{$a} } keys %dc)[0 .. (keys(%dc) > 10 ? 9 : keys(%dc) - 1)];
    my %rc = %{$self->{_rule_counts} || {}};
    my @top_rules = map { { rule => $_, blocks => $rc{$_} } }
                    (sort { $rc{$b} <=> $rc{$a} } keys %rc)[0 .. (keys(%rc) > 15 ? 14 : keys(%rc) - 1)];
    my $cats = $self->{rules} ? $self->{rules}->list_categories() : [];
    my $active_cats = scalar(grep { $_->{enabled} } @{$cats});

    my $w_stats = $self->{watcher} ? $self->{watcher}->stats() : {};
    my $savings = estimate_resource_savings($self->{blocked_count});
    my $cat_sav = estimate_category_savings(\%rc);
    my $dom_dom = detect_domain_dominance($self->{_domain_counts});
    my $ct_hlth = conntrack_health();
    my $maint_on = is_maintenance_active($cfg, CORE::time());
    my $payload = {
        pid             => $$,
        version         => $TrapGuard::Config::VERSION,
        started_at      => $self->{started_at},
        uptime_sec      => int(CORE::time() - ($self->{started_at} || CORE::time())),
        last_heartbeat  => CORE::time(),
        watcher_last_poll => int($w_stats->{last_poll_ts} || 0),
        log_sources     => $w_stats->{top_sources} || [],
        rss_mib         => $rss_mib,
        disk_guard_tripped => $self->{_disk_full} ? JSON::PP::true : JSON::PP::false,
        maintenance_active => $maint_on ? JSON::PP::true : JSON::PP::false,
        maintenance_until  => int($cfg->{maintenance_until} || 0),
        conntrack          => $ct_hlth,
        category_savings   => $cat_sav,
        domain_dominance   => $dom_dom,
        estimated_requests_dropped   => $savings->{estimated_requests_dropped},
        estimated_bandwidth_saved_mb => $savings->{estimated_bandwidth_saved_mb},
        estimated_cpu_sec_saved      => $savings->{estimated_cpu_sec_saved},
        enabled         => TrapGuard::Config::to_bool($cfg->{enabled}) ? JSON::PP::true : JSON::PP::false,
        dry_run         => TrapGuard::Config::to_bool($cfg->{dry_run}) ? JSON::PP::true : JSON::PP::false,
        paused_until    => int($cfg->{paused_until} || 0),
        paused_remaining_sec => (int($cfg->{paused_until} || 0) > CORE::time() ? (int($cfg->{paused_until}) - CORE::time()) : 0),
        ban_mode        => $cfg->{ban_mode} || 'permanent',
        driver          => $self->{fw} ? $self->{fw}->driver() : 'unknown',
        watched_files   => $self->{watcher} ? $self->{watcher}->watched_count() : 0,
        rule_count      => $self->{rules}   ? $self->{rules}->rule_count()      : 0,
        exclusion_count => $self->{rules}   ? $self->{rules}->exclusion_count() : 0,
        active_categories      => $active_cats,
        total_categories       => scalar(@{$cats}),
        processed_lines        => $self->{processed_lines},
        matched_lines          => $self->{matched_lines},
        blocked_count          => $self->{blocked_count},
        protected_skips        => $self->{protected_skips},
        disabled_skips         => $self->{disabled_skips} || 0,
        disabled_domains_count => scalar(@{$cfg->{disabled_domains} || []}),
        disabled_users_count   => scalar(@{$cfg->{disabled_users}   || []}),
        disabled_resellers_count => scalar(@{$cfg->{disabled_resellers} || []}),
        cooldown_skips         => $self->{cooldown_skips} || 0,
        subnet_bursts          => $self->{subnet_bursts}  || 0,
        login_brutes           => $self->{login_brutes}   || 0,
        auth_sprays            => $self->{auth_sprays}    || 0,
        cross_domain_scans     => $self->{cross_dom_scans}|| 0,
        adaptive_sleep_ms      => int($self->{_last_sleep_ms} || ($cfg->{poll_interval_ms} || 200)),
        rate_limited           => $self->{rate_limited},
        top_domains            => \@top_doms,
        top_rules              => \@top_rules,
        circuit_breaker_active => $self->{_cb_active} ? JSON::PP::true : JSON::PP::false,
        ip_protections         => $self->{ip_guard} ? $self->{ip_guard}->summary() : {},
    };

    eval {
        my $json = JSON::PP->new->utf8->canonical->pretty->encode($payload);
        TrapGuard::Config::write_file_atomic($status_file, $json, 0644);
    };
}

sub step {
    my ($self) = @_;
    my $now = time();

    if ($self->{reload_flag} && ($now - ($self->{_last_reload_ts} || 0)) >= 2) {
        $self->{reload_flag} = 0;
        $self->{_last_reload_ts} = $now;
        $self->sd_notify("RELOADING=1\nSTATUS=Reloading TrapGuard configuration");
        $self->log_msg('info', 'Received SIGHUP; reloading configuration, rules, and allowlists');
        eval { $self->load_all(); };
        $self->log_msg('error', "Reload failed (continuing with previous state): $@") if $@;
        $self->_run_hooks('on-reload', { TG_EVENT => 'reload', TG_RULES => ($self->{rules} ? $self->{rules}->rule_count() : 0) });
        $self->sd_notify("READY=1\nSTATUS=Protecting (" . $self->{watcher}->watched_count() . " watched logs)");
    }

    my $cb = sub {
        my ($line, $path) = @_;
        $self->process_line($line, $path);
        my $t_now = CORE::time();
        if (($t_now - ($self->{_last_watchdog} || 0)) >= 15) {
            $self->{_last_watchdog} = $t_now;
            $self->sd_notify("WATCHDOG=1");
        }
    };

    my $rescan_every = $self->{config}{rescan_interval_sec} || 5;
    $rescan_every *= 3 if (-f '/var/cpanel/backups/backup.pid' || -f '/var/run/pkgacct.pid');
    if (($now - $self->{_last_rescan}) >= $rescan_every) {
        $self->{_last_rescan}    = $now;
        $self->{_last_rot_check} = $now;
        my $added = $self->{watcher}->discover(seek_eof => 0, callback => $cb);
        if ($added > 0) {
            $self->log_msg('debug', "Discovered $added new log file(s); total watched=" . $self->{watcher}->watched_count());
        }
    }
    elsif (($now - $self->{_last_rot_check}) >= 1.0) {
        $self->{_last_rot_check} = $now;
        $self->{watcher}->check_rotations($cb);
    }

    my $lines = $self->{watcher}->poll($cb);

    # Reaper for firewall backends with in-process expiry (iptables driver)
    if (($now - $self->{_last_sweep}) >= 30) {
        $self->{_last_sweep} = $now;
        my $removed = $self->{fw}->sweep_expired(int($now));
        $self->log_msg('debug', "Expired $removed temporary iptables ban(s)") if $removed;
    }

    # Auto-reload IP protections when CSF csf.allow/csf.ignore, allowlist.conf,
    # or cloudflare_ips.conf change on disk (e.g. WHM CSF Quick Allow).
    if (($now - $self->{_last_ip_watch}) >= 15) {
        $self->{_last_ip_watch} = $now;
        $self->_check_ip_file_changes();
    }

    # Refresh Dynamic DNS allow_hostnames every 10 minutes
    if (ref($self->{config}{allow_hostnames}) eq 'ARRAY' && @{$self->{config}{allow_hostnames}}
        && ($now - ($self->{_last_dns_allow} || 0)) >= 600)
    {
        $self->{_last_dns_allow} = $now;
        my $new_ips = $self->_resolve_allow_hostnames($self->{config}{allow_hostnames});
        if (join(',', @{$new_ips}) ne join(',', @{$self->{_dyn_allow_ips} || []})) {
            $self->{_dyn_allow_ips} = $new_ips;
            $self->{ip_guard}{extra_allowlist} = $new_ips;
            $self->{ip_guard}->reload();
            $self->log_msg('info', 'Refreshed Dynamic DNS allow_hostnames (' . scalar(@{$new_ips}) . ' IP(s))');
        }
    }

    # Self-healing firewall chain check every 5 minutes (recovers if Docker/UFW flushed chains)
    if ($self->{fw} && ($now - ($self->{_last_chain_chk} || 0)) >= 300) {
        $self->{_last_chain_chk} = $now;
        eval { $self->{fw}->verify_chains(); };
    }

    # Optional external heartbeat push (Uptime Kuma / Healthchecks.io) every 5 minutes
    if (($self->{config}{heartbeat_url} // '') ne '' && ($now - ($self->{_last_hb_push} || 0)) >= 300) {
        $self->{_last_hb_push} = $now;
        $self->_push_heartbeat_async($self->{config}{heartbeat_url});
    }

    if (($now - $self->{_last_status}) >= 10) {
        $self->{_last_status} = $now;
        $self->write_status();
    }

    # Periodic behavioral-map garbage collection every 30s (prevents RSS growth on high-traffic hosts)
    if (($now - ($self->{_last_burst_gc} || 0)) >= 30) {
        $self->{_last_burst_gc} = $now;
        $self->_gc_behavioral_maps($now);
    }

    # Periodic system health guards (disk-space watermark, soft RSS memory watchdog, load-average governor)
    if (($now - ($self->{_last_sys_guard} || 0)) >= 60) {
        $self->{_last_sys_guard} = $now;
        $self->_check_system_guards();
    }

    # Pet systemd hardware/software watchdog every 15s (WatchdogSec=60s)
    if (($now - $self->{_last_watchdog}) >= 15) {
        $self->{_last_watchdog} = $now;
        $self->sd_notify("WATCHDOG=1");
    }

    # Periodically checkpoint cooldowns and log offsets every 60s so restarts preserve state
    if (($now - ($self->{_last_checkpoint} || 0)) >= 60) {
        $self->{_last_checkpoint} = $now;
        eval {
            if ($self->{fw} && $self->{paths}{data_dir}) {
                $self->{fw}->save_cooldowns(File::Spec->catfile($self->{paths}{data_dir}, 'cooldowns.json'));
            }
            if ($self->{watcher} && $self->{paths}{offsets_file}) {
                $self->{watcher}->save_offsets($self->{paths}{offsets_file});
            }
        };
    }

    # Periodically drain Master server offline retry queue & reap finished background children
    if ($self->{master} && $self->{master}->is_enabled() && ($now - $self->{_last_master}) >= 10) {
        $self->{_last_master} = $now;
        $self->{master}->flush_async();
    }
    $self->{master}->reap() if $self->{master};

    # Reap forked webhook alert children so zero <defunct> zombies ever accumulate
    if (ref($self->{_webhook_pids}) eq 'HASH' && %{$self->{_webhook_pids}}) {
        require POSIX;
        for my $wpid (keys %{$self->{_webhook_pids}}) {
            delete $self->{_webhook_pids}{$wpid} if waitpid($wpid, POSIX::WNOHANG()) != 0;
        }
    }

    # Deferred auto-registration: if server was installed offline with master_auto_register=true
    # and has no master_api_key yet, retry registration every hour once uptime >= 15s.
    if ($self->{master}
        && TrapGuard::Config::to_bool($self->{config}{master_auto_register})
        && ($self->{config}{master_url} // '') ne ''
        && ($self->{config}{master_api_key} // '') eq ''
        && ($now - $self->{started_at}) >= 15
        && ($now - ($self->{_last_autoreg} || 0)) >= 3600)
    {
        $self->{_last_autoreg} = $now;
        my ($rok, $rmsg, $resp) = $self->{master}->register_server(
            driver => $self->{fw} ? $self->{fw}->driver() : 'auto',
        );
        if ($rok && ref($resp) eq 'HASH' && ($resp->{token} // '') ne '') {
            my $cfg = $self->{config};
            $cfg->{master_enabled}        = JSON::PP::true;
            $cfg->{master_api_key}        = $resp->{token};
            $cfg->{master_signing_secret} = $resp->{signing_secret} // '';
            $cfg->{master_token_id}       = $resp->{token_id}       // '';
            $cfg->{master_trust_tier}     = $resp->{trust_tier}     // 'probation';
            $cfg->{master_node_name}      = $resp->{node}           if ($resp->{node} // '') ne '';
            eval {
                TrapGuard::Config::save_config($cfg, $self->{paths}{config_file});
                chmod 0600, $self->{paths}{config_file};
            };
            $self->log_msg('info', "Deferred auto-registration succeeded: $rmsg");
        }
        else {
            $self->log_msg('debug', "Deferred auto-registration pending: $rmsg");
        }
    }

    # Auto-reload RuleEngine if background sync updated master_rules.conf on disk
    if (TrapGuard::Config::to_bool($self->{config}{master_rules_sync})
        && defined $self->{paths}{master_rules_file}
        && -f $self->{paths}{master_rules_file})
    {
        my @mst = stat($self->{paths}{master_rules_file});
        if (@mst && $mst[9] != $self->{_master_rule_mt}) {
            $self->{_master_rule_mt} = $mst[9];
            eval { $self->{rules}->reload(); };
            $self->log_msg('info', 'Reloaded updated Master rules list (' . $self->{rules}->rule_count() . ' active rules)');
        }
    }

    # Daily midnight UTC server registration / check-in & Master Rules sync
    # (also performs one initial check-in ~10s after daemon startup so newly
    # installed servers appear in the Master Admin Panel immediately!)
    if ($self->{master} && ($self->{master}->is_enabled() || $self->{master}->rules_sync_enabled())) {
        my $uptime = $now - $self->{started_at};
        my $want_boot = (!$self->{_boot_checkedin} && $uptime >= 10) ? 1 : 0;
        my $want_daily = (($now - $self->{_last_daily_chk}) >= 300 && $self->{master}->is_daily_window_due(int($now))) ? 1 : 0;
        if ($want_boot || $want_daily) {
            $self->{_boot_checkedin} = 1;
            $self->{_last_daily_chk} = $now;
            $self->_run_daily_master_sync_async();
        }
    }

    return $lines;
}

sub _system_overloaded {
    my ($self) = @_;
    return 0 unless TrapGuard::Config::to_bool($self->{config}{load_governor_enabled});
    return 0 unless -r '/proc/loadavg';
    open my $lfh, '<', '/proc/loadavg' or return 0;
    my $line = <$lfh>;
    close $lfh;
    return 0 unless defined $line && $line =~ /\A(\d+(?:\.\d+)?)/;
    my $load1 = $1 + 0;
    my $cpus  = 2;
    if (-r '/proc/cpuinfo' && open(my $cfh, '<', '/proc/cpuinfo')) {
        my $n = scalar grep { /\Aprocessor\s*:/ } <$cfh>;
        close $cfh;
        $cpus = $n if $n >= 1;
    }
    return ($load1 > ($cpus * 2)) ? 1 : 0;
}

sub _run_daily_master_sync_async {
    my ($self) = @_;
    return unless $self->{master};
    if ($self->_system_overloaded()) {
        $self->log_msg('info', 'Load-average governor: deferring background Master sync while server load is elevated');
        return 0;
    }

    my $stats = TrapGuard::CSF::compute_stats($self->{paths}{history_file});
    my $hp    = TrapGuard::Honeypot::status(config => $self->{config}, paths => TrapGuard::Honeypot::default_paths());
    my %tel   = (
        driver         => $self->{fw} ? $self->{fw}->driver() : 'auto',
        rules_count    => $self->{rules} ? $self->{rules}->rule_count() : 0,
        watched_logs   => $self->{watcher} ? $self->{watcher}->watched_count() : 0,
        blocked_24h    => $stats->{blocked_24h}   || 0,
        total_blocked  => $stats->{total_blocked} || 0,
        honeypot_sites => $hp->{deployed_sites}   || 0,
        dry_run        => TrapGuard::Config::to_bool($self->{config}{dry_run}),
        enabled        => TrapGuard::Config::to_bool($self->{config}{enabled}),
    );

    my $pid = fork();
    return unless defined $pid;
    if ($pid == 0) {
        eval {
            if ($self->{master}->is_enabled()) {
                my ($cok, $cmsg) = $self->{master}->checkin(%tel);
                $self->log_msg($cok ? 'info' : 'warn', $cmsg);
            }
            if ($self->{master}->rules_sync_enabled()) {
                my ($rok, $changed, $rmsg) = $self->{master}->sync_rules();
                $self->log_msg($rok ? 'info' : 'warn', $rmsg);
                if ($rok && !$self->{master}->is_enabled()) {
                    my $meta = $self->{master}->read_meta();
                    $meta->{last_daily_date} = strftime('%Y-%m-%d', gmtime());
                    $self->{master}->write_meta($meta);
                }
            }
        };
        POSIX::_exit(0);
    }
    # Reaped passively via non-blocking waitpid or SIGCHLD; track on master client
    $self->{master}{_sync_pid} = $pid;
    return 1;
}

# Non-blocking, rate-limited multi-platform webhook alert
# Auto-detects Discord, Slack, Microsoft Teams, Telegram, or Generic JSON!
sub _in_quiet_hours {
    my ($spec, $now) = @_;
    return 0 unless defined $spec && $spec =~ /\A(\d{2}):(\d{2})-(\d{2}):(\d{2})\z/;
    my ($sh, $sm, $eh, $em) = ($1, $2, $3, $4);
    my $start = $sh * 60 + $sm;
    my $end   = $eh * 60 + $em;
    my @g = gmtime($now || CORE::time());
    my $cur = $g[2] * 60 + $g[1];
    return ($start <= $end) ? ($cur >= $start && $cur < $end ? 1 : 0) : ($cur >= $start || $cur < $end ? 1 : 0);
}

sub _send_webhook_async {
    my ($self, $event_type, $data) = @_;
    my $url = $self->{config}{webhook_url} // '';
    return 0 unless $url =~ m{\Ahttps?://\S+\z}i;
    if ($event_type ne 'circuit_breaker' && _in_quiet_hours($self->{config}{webhook_quiet_hours}, CORE::time())) {
        return 0;
    }

    my $now = CORE::time();
    return 0 if ($now - ($self->{_last_webhook_ts}{$event_type} || 0)) < 15;
    $self->{_last_webhook_ts}{$event_type} = $now;

    my $title = $data->{title} || "TrapGuard Alert ($event_type)";
    my $text  = $title;
    $text .= " — $data->{message}" if $data->{message};
    $text .= " ($data->{ip} hit $data->{path} via $data->{rule} on $data->{domain})" if $data->{ip};

    my $body_obj;
    if ($url =~ m{discord(?:app)?\.com/api/webhooks/}i) {
        my @fields;
        push @fields, { name => 'IP Address', value => "`$data->{ip}`",     inline => JSON::PP::true } if $data->{ip};
        push @fields, { name => 'Rule',       value => "`$data->{rule}`",   inline => JSON::PP::true } if $data->{rule};
        push @fields, { name => 'Domain',     value => "$data->{domain}",   inline => JSON::PP::true } if $data->{domain};
        push @fields, { name => 'Path',       value => "`$data->{path}`",   inline => JSON::PP::false } if $data->{path};
        $body_obj = {
            username => 'TrapGuard Firewall',
            embeds   => [{
                title       => $title,
                description => $data->{message} || "Blocked attacker via TrapGuard Firewall.",
                color       => ($event_type eq 'circuit_breaker' ? 15105570 : 14423100),
                fields      => \@fields,
                footer      => { text => 'TrapGuard Firewall' },
            }],
        };
    }
    elsif ($url =~ m{webhook\.office\.com|logic\.azure\.com}i) {
        $body_obj = {
            '@type'    => 'MessageCard',
            '@context' => 'http://schema.org/extensions',
            themeColor => 'DC2626',
            summary    => $title,
            sections   => [{ activityTitle => $title, text => $text }],
        };
    }
    elsif ($url =~ m{events\.pagerduty\.com}i) {
        $body_obj = {
            routing_key  => ($self->{config}{pagerduty_routing_key} || ''),
            event_action => 'trigger',
            payload      => {
                summary  => $title,
                severity => ($event_type eq 'circuit_breaker' ? 'critical' : 'error'),
                source   => 'trapguard-firewall',
                custom_details => $data,
            },
        };
    }
    elsif ($url =~ m{ntfy\.sh/|/message\?token=}i) {
        $body_obj = { title => $title, message => $text, priority => 4 };
    }
    elsif ($url =~ m{api\.telegram\.org/bot}i) {
        $body_obj = { text => $text };
    }
    else {
        # Slack + Generic JSON compatible
        $body_obj = {
            event   => $event_type,
            text    => $text,
            content => $text,
            ts      => $now,
            details => $data,
        };
    }

    my $payload = JSON::PP->new->utf8->canonical->encode($body_obj);

    # Cap concurrent forked webhook processes to prevent fork storms
    return 0 if scalar(keys %{$self->{_webhook_pids} || {}}) >= 4;

    my $pid = fork();
    return 0 unless defined $pid;
    if ($pid == 0) {
        eval {
            require HTTP::Tiny;
            my $http = HTTP::Tiny->new(timeout => 4, verify_SSL => 1);
            $http->post($url, {
                headers => { 'Content-Type' => 'application/json', 'User-Agent' => "TrapGuard/$TrapGuard::Config::VERSION" },
                content => $payload,
            });
        };
        POSIX::_exit(0);
    }
    $self->{_webhook_pids}{$pid} = $now;
    return 1;
}

sub _push_heartbeat_async {
    my ($self, $url) = @_;
    return 0 unless defined $url && $url =~ m{\Ahttps?://\S+\z}i;
    return 0 if scalar(keys %{$self->{_webhook_pids} || {}}) >= 4;
    my $pid = fork();
    return 0 unless defined $pid;
    if ($pid == 0) {
        eval {
            require HTTP::Tiny;
            HTTP::Tiny->new(timeout => 4, verify_SSL => 1)->get($url);
        };
        POSIX::_exit(0);
    }
    $self->{_webhook_pids}{$pid} = CORE::time();
    return 1;
}

sub _resolve_allow_hostnames {
    my ($self, $hosts) = @_;
    return [] unless ref($hosts) eq 'ARRAY' && @{$hosts};
    require Socket;
    my (@ips, %seen);
    for my $h (@{$hosts}) {
        next unless defined $h && $h =~ /\A[A-Za-z0-9.\-]{2,253}\z/;
        my ($err, @res) = eval { Socket::getaddrinfo($h, '', { socktype => Socket::SOCK_STREAM() }) };
        next if $@ || $err;
        for my $ai (@res) {
            my ($gerr, $ip) = Socket::getnameinfo($ai->{addr}, Socket::NI_NUMERICHOST());
            next if $gerr || !defined $ip;
            my $norm = TrapGuard::IP::normalize_ip($ip) or next;
            push @ips, $norm unless $seen{$norm}++;
        }
    }
    return \@ips;
}

sub _snapshot_ip_files {
    my ($self) = @_;
    my %sigs;
    my @files = (
        $self->{paths}{allowlist_file},
        $self->{paths}{cloudflare_file},
        @{$self->{config}{csf_list_files} || []},
    );
    my $al_dir = $self->{paths}{allowlist_dir};
    if (defined $al_dir && -d $al_dir && opendir(my $adh, $al_dir)) {
        for my $f (grep { /\.conf\z/i } readdir($adh)) {
            push @files, File::Spec->catfile($al_dir, $f);
        }
        closedir $adh;
    }
    my $im_dir = $ENV{TRAPGUARD_IMUNIFY_WHITELIST_DIR} || '/etc/imunify360/whitelist';
    if (-d $im_dir && opendir(my $dh, $im_dir)) {
        for my $f (grep { /\.txt\z/i } readdir($dh)) {
            push @files, File::Spec->catfile($im_dir, $f);
        }
        closedir $dh;
    }
    for my $f (@files) {
        next unless defined $f && $f ne '';
        my @st = stat($f);
        $sigs{$f} = @st ? "$st[9]:$st[7]" : 'missing';
    }
    return \%sigs;
}

sub _check_ip_file_changes {
    my ($self) = @_;
    my $cur  = $self->_snapshot_ip_files();
    my $prev = $self->{_ip_file_sigs} || {};
    my $changed = 0;

    for my $k (keys %{$cur}) {
        if (!exists $prev->{$k} || $prev->{$k} ne $cur->{$k}) {
            $changed = 1;
            last;
        }
    }
    return 0 unless $changed;

    $self->{_ip_file_sigs} = $cur;
    $self->{ip_guard}->reload();
    $self->log_msg('info', 'Detected change in allowlist/CSF/Cloudflare IP files; reloaded IP protections automatically');
    return 1;
}

sub _load_disabled_sites {
    my ($self, $cfg) = @_;
    my %users = map { lc($_) => 1 } grep { defined && length } @{$cfg->{disabled_users} || []};
    my @doms  = map { lc($_) } grep { defined && length } @{$cfg->{disabled_domains} || []};
    my %seen_d = map { $_ => 1 } @doms;

    # Also treat "domain:<host>:*" wildcard lines in exclusions.conf as full domain opt-outs
    if (defined $self->{paths}{exclusions_file} && -f $self->{paths}{exclusions_file}) {
        my $etxt = TrapGuard::Config::read_text_file($self->{paths}{exclusions_file});
        for my $ln (split /\r?\n/, $etxt) {
            $ln =~ s/#.*\z//;
            $ln =~ s/\A\s+|\s+\z//g;
            if ($ln =~ /\Adomain:([^:\s]+):\*\z/i) {
                my $d = lc($1);
                push @doms, $d unless $seen_d{$d}++;
            }
        }
    }

    my $panel = TrapGuard::Config::discover_panel_user_domains();
    my $by_dom = $panel->{by_domain}   || {};
    my $by_usr = $panel->{by_user}     || {};
    my $by_res = $panel->{by_reseller} || {};

    # Expand disabled cPanel/WHM resellers -> every cPanel account owned by that reseller
    for my $res (map { lc($_) } grep { defined && length } @{$cfg->{disabled_resellers} || []}) {
        $users{$res} = 1;
        for my $acct (@{$by_res->{$res} || []}) {
            $users{lc($acct)} = 1;
        }
    }

    # Optional cPanel/DirectAdmin user self-service marker file (.trapguard-disable in /home/<user>/)
    if (TrapGuard::Config::to_bool($cfg->{allow_user_optout_file})) {
        my $home_prefix = $ENV{TRAPGUARD_HOME_PREFIX} || '/home';
        for my $u (keys %{$by_usr}) {
            my $mf = File::Spec->catfile($home_prefix, $u, '.trapguard-disable');
            if (-f $mf && !-l $mf) {
                $users{$u} = 1;
            }
        }
        my $vhosts = TrapGuard::Honeypot::discover_vhosts(TrapGuard::Honeypot::default_paths(), web_roots => ($cfg->{web_roots} || []));
        for my $v (@{$vhosts}) {
            next unless defined $v->{docroot} && defined $v->{domain};
            my $df = File::Spec->catfile($v->{docroot}, '.trapguard-disable');
            if (-f $df && !-l $df) {
                my $d = lc($v->{domain});
                push @doms, $d unless $seen_d{$d}++;
            }
        }
    }

    # Expand disabled cPanel/DirectAdmin users -> every domain owned by those users
    for my $u (keys %users) {
        for my $d (@{$by_usr->{$u} || []}) {
            push @doms, $d unless $seen_d{$d}++;
        }
    }

    $self->{_disabled_domains} = \@doms;
    $self->{_disabled_users}   = \%users;
    $self->{_domain_to_user}   = $by_dom;
    return 1;
}

sub is_site_disabled {
    my ($self, $entry, $source_path) = @_;
    my $dis_users = $self->{_disabled_users}   || {};
    my $dis_doms  = $self->{_disabled_domains} || [];
    return undef unless %{$dis_users} || @{$dis_doms};

    my $dom = lc($entry->{domain} // '');
    $dom =~ s/:\d+\z//;

    # 1. Check cPanel/DirectAdmin user extracted directly from log path (e.g. domlogs/<user>/site.com)
    if (%{$dis_users} && defined $source_path && $source_path ne '') {
        my $u = lc(TrapGuard::Privacy::extract_username_from_log_path($source_path) // '');
        return "disabled_user:$u" if $u ne '' && $dis_users->{$u};
    }

    # 2. Check domain owner from cPanel /etc/userdomains or DirectAdmin domains.list
    if (%{$dis_users} && $dom ne '' && $dom ne 'unknown' && $dom ne 'server-default') {
        my $owner = $self->{_domain_to_user}{$dom};
        if (!defined $owner && $dom =~ /\Awww\.(.+)\z/) {
            $owner = $self->{_domain_to_user}{$1};
        }
        return "disabled_user:$owner" if defined $owner && $dis_users->{$owner};
    }

    # 3. Check explicit disabled_domains (exact, www.-insensitive, or *.wildcard)
    if (@{$dis_doms} && $dom ne '' && $dom ne 'unknown' && $dom ne 'server-default') {
        for my $pat (@{$dis_doms}) {
            if (TrapGuard::Config::domain_matches_pattern($dom, $pat)) {
                return "disabled_domain:$pat";
            }
        }
    }

    return undef;
}

sub _run_hooks {
    my ($self, $event, $env_vars) = @_;
    return 0 unless TrapGuard::Config::to_bool($self->{config}{hooks_enabled});
    my $hdir = $self->{paths}{hooks_dir};
    return 0 unless defined $hdir && $hdir ne '' && -d $hdir;
    my $hook = File::Spec->catfile($hdir, $event);
    return 0 unless -f $hook && -x $hook && !-l $hook;
    return 0 if scalar(keys %{$self->{_webhook_pids} || {}}) >= 6;

    my $pid = fork();
    return 0 unless defined $pid;
    if ($pid == 0) {
        local %ENV = (
            PATH => '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
            (ref($env_vars) eq 'HASH' ? map { $_ => (defined $env_vars->{$_} ? "$env_vars->{$_}" : '') } keys %{$env_vars} : ()),
        );
        open(STDIN,  '<', '/dev/null');
        open(STDOUT, '>', '/dev/null');
        open(STDERR, '>', '/dev/null');
        { no warnings 'exec'; exec { $hook } ($hook); }
        POSIX::_exit(127);
    }
    $self->{_webhook_pids}{$pid} = CORE::time();
    return 1;
}

sub _check_system_guards {
    my ($self) = @_;
    my $cfg = $self->{config} || {};

    # 1. Disk-space low-watermark guard on log_dir / data_dir
    my $max_pct = int($cfg->{disk_space_guard_pct} || 0);
    if ($max_pct >= 50 && $max_pct <= 99) {
        my $dir = $self->{paths}{log_dir} || '/var/log';
        if (-d $dir && open(my $df, '-|', 'df', '-P', $dir)) {
            my @lines = <$df>;
            close $df;
            if (@lines >= 2 && $lines[1] =~ /\s(\d{1,3})%\s/) {
                my $used = int($1);
                if ($used >= $max_pct) {
                    if (!$self->{_disk_full}) {
                        $self->{_disk_full} = 1;
                        $self->log_msg('error', "Disk-space guard tripped ($dir is ${used}% full >= ${max_pct}%); pausing non-critical logs");
                    }
                }
                elsif ($self->{_disk_full}) {
                    $self->{_disk_full} = 0;
                    $self->log_msg('info', "Disk-space guard cleared ($dir is ${used}% full)");
                }
            }
        }
    }

    # 2. Soft RSS memory watchdog: flush transient behavioral maps before OOM/MemoryMax
    my $max_rss = int($cfg->{max_rss_mib} || 0);
    if ($max_rss >= 32 && -r '/proc/self/statm' && open(my $mfh, '<', '/proc/self/statm')) {
        my $ml = <$mfh>;
        close $mfh;
        if (defined $ml && $ml =~ /\A\d+\s+(\d+)/) {
            my $rss_mib = ($1 * 4096) / 1048576;
            if ($rss_mib >= $max_rss) {
                my $now_ts   = CORE::time();
                my $last_ts  = $self->{_rss_guard_last_ts}  || 0;
                my $last_mib = $self->{_rss_guard_last_mib} || 0;
                if (($now_ts - $last_ts) >= 1800 || ($rss_mib - $last_mib) >= 32) {
                    $self->{$_} = {} for qw(
                        _burst _hits _error_ratio _entropy_fuzz _idor_enum _wp_plugin_enum _cross_domain
                        _subnet_burst _cache_bust _ai_recon _login_brute _auth_spray _graphql_abuse
                        _slowloris_408 _nginx_499 _wp_flood _auth_log_hits _http10_bot _http400
                        _checkout_abuse _signup_flood _verb_fuzz _swagger_hits _sourcemap_hits
                        _path_confuse _form_spam _ws_flood _paginate _direct_ip _open_proxy
                        _slow_login _subnet_login _upload_shell _api_429 _webdav _crash_5xx
                        _ua_burst _domain_ema _domain_ban_ts
                    );
                    $self->{_rss_guard_last_ts}  = $now_ts;
                    $self->{_rss_guard_last_mib} = $rss_mib;
                    $self->log_msg('warn', sprintf('RSS memory watchdog triggered (%.1f MiB >= %d MiB); flushed transient tracking caches', $rss_mib, $max_rss));
                }
            }
        }
    }
    return 1;
}

sub run {
    my ($self) = @_;
    $self->acquire_lock();
    $self->{running} = 1;
    $self->write_pid();

    local $SIG{TERM} = sub { $self->{running} = 0; };
    local $SIG{INT}  = sub { $self->{running} = 0; };
    local $SIG{HUP}  = sub { $self->{reload_flag} = 1; };
    local $SIG{PIPE} = 'IGNORE';

    # Non-invasive CPU courtesy: lower scheduling priority slightly so TrapGuard
    # never competes with Apache, LiteSpeed, NGINX, PHP-FPM, or MySQL under load.
    my $nice_inc = defined $self->{config}{daemon_nice} ? int($self->{config}{daemon_nice}) : 5;
    if ($nice_inc > 0 && $nice_inc <= 19) {
        eval { POSIX::nice($nice_inc); };
    }

    # Restore any unexpired persisted iptables bans on startup (survives server reboots!)
    if ($self->{fw} && $self->{fw}->driver() eq 'iptables') {
        my $restored = eval { $self->{fw}->restore_persisted_bans(); } || 0;
        $self->log_msg('info', "Restored $restored persisted iptables ban(s) after boot") if $restored > 0;
    }

    $self->log_msg('info', "TrapGuard daemon started (PID=$$, nice=+$nice_inc)");
    $self->sd_notify("READY=1\nSTATUS=Protecting (" . ($self->{watcher} ? $self->{watcher}->watched_count() : 0) . " watched logs)");

    while ($self->{running}) {
        my $lines = 0;
        eval { $lines = $self->step() || 0; 1 };
        if ($@) {
            my $err = $@;
            $err =~ s/\s+\z//;
            $self->log_msg('error', "Recovered from transient loop error: $err");
        }
        last unless $self->{running};

        my $base_ms = int($self->{config}{poll_interval_ms} || 200);
        $base_ms = 50 if $base_ms < 50;
        my $sleep_ms = $base_ms;
        if (TrapGuard::Config::to_bool($self->{config}{adaptive_polling})) {
            my $max_ms = int($self->{config}{idle_poll_max_ms} || 1000);
            $max_ms = $base_ms if $max_ms < $base_ms;
            if ($lines > 0) {
                $self->{_idle_streak} = 0;
                $sleep_ms = $base_ms;
            }
            else {
                $self->{_idle_streak}++;
                # Gently step up sleep interval during quiet periods (cuts idle syscalls by ~75%)
                my $extra = int($self->{_idle_streak} / 4) * 100;
                $sleep_ms = $base_ms + $extra;
                $sleep_ms = $max_ms if $sleep_ms > $max_ms;
            }
        }
        $self->{_last_sleep_ms} = $sleep_ms;
        sleep($sleep_ms / 1000.0);
    }

    $self->sd_notify("STOPPING=1\nSTATUS=Stopping cleanly");
    $self->log_msg('info', "TrapGuard daemon stopping cleanly (PID=$$)");
    if ($self->{fw}) {
        $self->{fw}->save_cooldowns(File::Spec->catfile($self->{paths}{data_dir}, 'cooldowns.json'));
    }
    if ($self->{watcher}) {
        if (TrapGuard::Config::to_bool($self->{config}{persist_offsets})) {
            $self->{watcher}->save_offsets($self->{paths}{offsets_file});
        }
        $self->{watcher}->close_all();
    }
    $self->write_status();
    $self->remove_pid();
    $self->release_lock();
    return 0;
}

# Headless browser / missing Accept-Language + Accept-Encoding composite bot scorer (#705, #708)
sub detect_headless_header_anomaly {
    my ($headers) = @_;
    return { score => 0, reasons => [] } unless ref($headers) eq 'HASH';
    my ($score, @reasons) = (0);
    my $ua   = $headers->{'user-agent'}      // $headers->{user_agent}      // '';
    my $lang = $headers->{'accept-language'} // $headers->{accept_language} // '';
    my $enc  = $headers->{'accept-encoding'} // $headers->{accept_encoding} // '';
    if ($ua =~ /Mozilla\/5\.0/i && $lang eq '') { $score += 35; push @reasons, 'missing_accept_language'; }
    if ($ua =~ /Mozilla\/5\.0/i && $enc  eq '') { $score += 30; push @reasons, 'missing_accept_encoding'; }
    if ($headers->{rapid_crawl})                { $score += 35; push @reasons, 'rapid_crawl'; }
    return { score => ($score > 100 ? 100 : $score), suspicious => ($score >= 65 ? 1 : 0), reasons => \@reasons };
}

# Predictive kill-chain Markov transition risk scorer (#731)
sub markov_risk_score {
    my ($stages) = @_;
    return 0 unless ref($stages) eq 'ARRAY' && @{$stages};
    my %weights = (
        'recon->probe'      => 25,
        'probe->exploit'    => 45,
        'exploit->webshell' => 60,
        'recon->exploit'    => 40,
        'probe->webshell'   => 55,
    );
    my $score = 10;
    for my $i (1 .. $#{$stages}) {
        my $k = lc(($stages->[$i - 1] // '') . '->' . ($stages->[$i] // ''));
        $score += ($weights{$k} || 5);
    }
    return $score > 100 ? 100 : $score;
}

# Time-of-day attack anomaly detector flagging unusual midnight/off-peak spikes (#735)
sub is_out_of_hours_spike {
    my ($hour_utc, $current_rate, $baseline_rate) = @_;
    $hour_utc      = int($hour_utc || 0);
    $current_rate  = $current_rate  || 0;
    $baseline_rate = $baseline_rate || 1;
    my $off_peak = ($hour_utc >= 0 && $hour_utc <= 5) ? 1 : 0;
    my $ratio = $current_rate / ($baseline_rate > 0 ? $baseline_rate : 1);
    return ($off_peak && $current_rate >= 20 && $ratio >= 3.0) ? 1 : 0;
}

# Verify HMAC-SHA256 signed Master payload (rules or emergency allowlist, #880)
sub verify_master_hmac_signature {
    my ($payload, $sig_hex, $secret) = @_;
    return 0 unless defined $payload && defined $sig_hex && defined $secret && $secret ne '';
    require Digest::SHA;
    my $exp = lc(Digest::SHA::hmac_sha256_hex($payload, $secret));
    my $got = lc($sig_hex);
    return 0 unless length($exp) == length($got);
    my $diff = 0;
    for my $i (0 .. length($exp) - 1) {
        $diff |= ord(substr($exp, $i, 1)) ^ ord(substr($got, $i, 1));
    }
    return $diff == 0 ? 1 : 0;
}

# Decoy submission rate spike alert helper (>=$threshold hits within $window_sec, #193)
sub check_decoy_spike {
    my ($timestamps, $now, $window_sec, $threshold) = @_;
    return { spiked => 0, count => 0 } unless ref($timestamps) eq 'ARRAY';
    $now        ||= CORE::time();
    $window_sec ||= 300;
    $threshold  ||= 25;
    my $cnt = scalar grep { ($now - $_) <= $window_sec } @{$timestamps};
    return { spiked => ($cnt >= $threshold ? 1 : 0), count => $cnt, threshold => $threshold };
}

# Buffered single-writer blocks.jsonl flush helper (#1030)
sub flush_block_buffer {
    my ($file, $buf_ref) = @_;
    return 0 unless defined $file && $file ne '' && ref($buf_ref) eq 'ARRAY' && @{$buf_ref};
    my $chunk = join('', @{$buf_ref});
    @{$buf_ref} = ();
    TrapGuard::Config::append_line_locked($file, $chunk, 0640);
    return length($chunk);
}

# Compact 1-second resolution telemetry ring buffer for CPU/RAM/EPS sparklines (#1041)
sub record_telemetry_sample {
    my ($ring_ref, $sample, $max_len) = @_;
    return 0 unless ref($ring_ref) eq 'ARRAY' && ref($sample) eq 'HASH';
    $max_len ||= 300;
    push @{$ring_ref}, [
        int($sample->{ts} || CORE::time()),
        int($sample->{rss_kb} || 0),
        int($sample->{eps} || 0),
    ];
    shift @{$ring_ref} while @{$ring_ref} > $max_len;
    return scalar(@{$ring_ref});
}

# Post-install 24h auto-shadow window check (#1062)
sub is_auto_shadow_active {
    my ($cfg, $now) = @_;
    return 0 unless ref($cfg) eq 'HASH';
    my $until = int($cfg->{auto_shadow_until} || 0);
    return ($until > 0 && ($now || CORE::time()) < $until) ? 1 : 0;
}

# Dynamic per-vhost decoy endpoint rotation slug (#1192)
sub vhost_decoy_slug {
    my ($domain, $secret, $week_num) = @_;
    require Digest::SHA;
    $domain   = lc($domain // 'default');
    $secret ||= 'trapguard';
    $week_num = int(CORE::time() / 604800) unless defined $week_num;
    my $h = substr(Digest::SHA::hmac_sha256_hex("$domain|$week_num", $secret), 0, 10);
    return "/portal-auth-$h.html";
}

# Periodic hash-bucket shrink check after DDoS bursts subside (#1032)
sub shrink_behavioral_hashes {
    my ($self) = @_;
    my $reclaimed = 0;
    for my $k (qw(_burst_errors _burst_404 _subnet_burst _verb_fuzz _rag_scrape _zero_asset _multistage _ai_retry)) {
        next unless ref($self->{$k}) eq 'HASH';
        if (scalar(keys %{$self->{$k}}) == 0) {
            $self->{$k} = {};
            $reclaimed++;
        }
    }
    return $reclaimed;
}

# Non-blocking Unix-socket webhook dispatcher avoiding fork() COW spikes (#1029)
sub dispatch_webhook_unix_socket {
    my ($sock_path, $payload_json) = @_;
    return (0, 'missing socket path') unless defined $sock_path && $sock_path ne '';
    return (0, 'socket not found') unless -S $sock_path;
    require IO::Socket::UNIX;
    my $sock = IO::Socket::UNIX->new(
        Type    => IO::Socket::UNIX::SOCK_STREAM(),
        Peer    => $sock_path,
        Timeout => 1,
    );
    return (0, "connect failed: $!") unless $sock;
    my $raw = ref($payload_json) ? JSON::PP->new->utf8->canonical->encode($payload_json) : ($payload_json // '{}');
    my $msg = $raw . "\n";
    my $ok = print {$sock} $msg;
    close $sock;
    return ($ok ? 1 : 0, $ok ? 'dispatched' : "write failed: $!");
}

1;
