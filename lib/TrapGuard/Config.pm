package TrapGuard::Config;

use strict;
use warnings;
use File::Spec ();
use File::Basename qw(dirname);
use File::Path qw(make_path);
use File::Temp qw(tempfile);
use Fcntl qw(:flock);
use JSON::PP ();

our $VERSION = '8.3.0';

# Strict JSON decode guard enforcing max payload size, control-char hygiene & max nesting depth (#873, #888)
sub decode_json_safe {
    my ($raw, %opts) = @_;
    my $max_bytes = int($opts{max_bytes} || 262144);
    my $max_depth = int($opts{max_depth} || 32);
    return (undef, 'Empty JSON payload') unless defined $raw && $raw ne '';
    return (undef, "Payload exceeds ${max_bytes}-byte limit") if length($raw) > $max_bytes;
    return (undef, 'Payload contains forbidden NUL control byte') if index($raw, "\x00") >= 0;
    my $codec = JSON::PP->new->utf8->max_depth($max_depth);
    my $obj = eval { $codec->decode($raw) };
    return (undef, "Invalid JSON: $@") if $@ || !defined $obj;
    return ($obj, undef);
}

my $_JSON_FAST;
my $_JSON_PRETTY;
sub json_codec {
    my ($pretty) = @_;
    if (!defined $_JSON_FAST) {
        my $cls = eval { require Cpanel::JSON::XS; 'Cpanel::JSON::XS' } || 'JSON::PP';
        $_JSON_FAST   = $cls->new->utf8->canonical;
        $_JSON_PRETTY = $cls->new->utf8->canonical->pretty;
    }
    return $pretty ? $_JSON_PRETTY : $_JSON_FAST;
}

sub default_paths {
    my $config_dir = $ENV{TRAPGUARD_CONFIG_DIR} || '/etc/trapguard';
    my $data_dir   = $ENV{TRAPGUARD_DATA_DIR}   || '/var/lib/trapguard';
    my $log_dir    = $ENV{TRAPGUARD_LOG_DIR}    || '/var/log/trapguard';
    my $pid_file   = $ENV{TRAPGUARD_PID_FILE}   || '/run/trapguard.pid';

    # Read-only /etc container fallback: if default /etc/trapguard is read-only and missing config,
    # fall back cleanly to /var/lib/trapguard when writable.
    if (!$ENV{TRAPGUARD_CONFIG_DIR} && !-w '/etc' && !-f '/etc/trapguard/config.json' && -d $data_dir && -w $data_dir) {
        $config_dir = $data_dir;
    }

    return {
        config_dir        => $config_dir,
        data_dir          => $data_dir,
        log_dir           => $log_dir,
        pid_file          => $pid_file,
        config_file       => File::Spec->catfile($config_dir, 'config.json'),
        rules_file        => File::Spec->catfile($config_dir, 'rules.conf'),
        rules_dir         => File::Spec->catdir($config_dir,  'rules.d'),
        allowlist_file    => File::Spec->catfile($config_dir, 'allowlist.conf'),
        allowlist_dir     => File::Spec->catdir($config_dir,  'allowlist.d'),
        exclusions_file   => File::Spec->catfile($config_dir, 'exclusions.conf'),
        exclusions_dir    => File::Spec->catdir($config_dir,  'exclusions.d'),
        hooks_dir         => File::Spec->catdir($config_dir,  'hooks.d'),
        history_file      => File::Spec->catfile($data_dir,   'blocks.jsonl'),
        status_file       => File::Spec->catfile($data_dir,   'status.json'),
        offsets_file      => File::Spec->catfile($data_dir,   'offsets.json'),
        secret_file       => File::Spec->catfile($data_dir,   'ui_secret'),
        cloudflare_file   => File::Spec->catfile($data_dir,   'cloudflare_ips.conf'),
        master_queue_file => File::Spec->catfile($data_dir,   'master_queue.jsonl'),
        master_rules_file => File::Spec->catfile($data_dir,   'master_rules.conf'),
        master_meta_file  => File::Spec->catfile($data_dir,   'master_sync.json'),
        log_file          => File::Spec->catfile($log_dir,    'trapguard.log'),
    };
}

sub defaults {
    return {
        enabled                => JSON::PP::true,
        dry_run                => JSON::PP::false,
        ban_mode               => 'permanent',
        temp_ban_ttl           => 86400,
        driver                 => 'auto',
        f2b_jail               => 'trapguard',
        web_roots              => [],
        ui_host                => '127.0.0.1',
        ui_port                => 8282,
        master_enabled         => JSON::PP::false,
        master_auto_register   => JSON::PP::true,
        master_url             => 'https://trapguardfirewall.com',
        master_api_key         => '',
        master_signing_secret  => '',
        master_token_id        => '',
        master_trust_tier      => '',
        master_node_name       => '',
        server_install_id      => '',
        master_timeout_sec     => 6,
        master_rules_sync      => JSON::PP::true,
        master_rules_url       => 'https://trapguardfirewall.com/feeds/rules.txt',
        master_checkin_hour_utc => 0,
        hit_threshold          => 1,
        hit_window_sec         => 60,
        cooldown_sec           => 3600,
        max_bans_per_minute    => 60,
        case_insensitive       => JSON::PP::true,
        csf_bin                => '/usr/sbin/csf',
        csf_timeout_sec        => 15,
        poll_interval_ms       => 200,
        rescan_interval_sec    => 5,
        max_open_files         => 4096,
        ignore_private_ips     => JSON::PP::true,
        respect_csf_lists      => JSON::PP::true,
        protect_cloudflare_ips     => JSON::PP::true,
        protect_search_crawlers    => JSON::PP::true,
        progressive_escalation     => JSON::PP::true,
        escalation_threshold       => 3,
        escalation_window_days     => 30,
        master_blocklist_sync      => JSON::PP::false,
        webhook_url                => '',
        webhook_on_critical        => JSON::PP::true,
        webhook_on_circuit_breaker => JSON::PP::true,
        burst_scan_enabled     => JSON::PP::true,
        burst_scan_threshold   => 30,
        burst_scan_window_sec  => 30,
        burst_scan_status_codes => [400, 403, 404, 405],
        subnet_burst_enabled         => JSON::PP::true,
        subnet_burst_threshold       => 6,
        subnet_burst_window_sec      => 60,
        method_anomaly_enabled       => JSON::PP::true,
        detect_fake_crawler_spoofing => JSON::PP::true,
        login_brute_enabled          => JSON::PP::true,
        login_brute_threshold        => 12,
        login_brute_window_sec       => 60,
        xmlrpc_brute_threshold       => 8,
        auth_spray_enabled           => JSON::PP::true,
        auth_spray_threshold         => 20,
        cross_domain_scan_enabled    => JSON::PP::true,
        cross_domain_scan_threshold  => 4,
        adaptive_polling             => JSON::PP::true,
        idle_poll_max_ms             => 1000,
        daemon_nice                  => 5,
        auto_update                  => JSON::PP::true,
        paused_until                 => 0,
        proxy_collapse_guard         => JSON::PP::true,
        kill_conntrack_on_ban        => JSON::PP::false,
        allow_hostnames              => [],
        allowed_countries            => [],
        webhook_routes               => [],
        mtls_ca_file                 => '',
        mtls_cert_file               => '',
        mtls_key_file                => '',
        syslog_forward               => JSON::PP::false,
        heartbeat_url                => '',
        disabled_categories          => [],
        enabled_categories           => [],
        shadow_categories            => [],
        disabled_domains             => [],
        disabled_users               => [],
        disabled_resellers           => [],
        allow_user_optout_file       => JSON::PP::false,
        honeypot_exclude_domains     => [],
        category_ttl                 => {},
        category_threshold           => {},
        domain_categories            => {},
        master_rules_shadow_sec      => 0,
        master_rules_pin_sha256      => '',
        fast_static_skip             => JSON::PP::true,
        subnet_autopromote_enabled   => JSON::PP::false,
        subnet_autopromote_threshold => 5,
        subnet_autopromote_ttl       => 3600,
        webhook_quiet_hours          => '',
        cloudflare_api_token         => '',
        cloudflare_zone_id           => '',
        auth_log_enabled             => JSON::PP::false,
        auth_log_threshold           => 10,
        http10_mismatch_enabled      => JSON::PP::true,
        http400_burst_enabled        => JSON::PP::true,
        http400_burst_threshold      => 20,
        checkout_abuse_enabled       => JSON::PP::true,
        checkout_abuse_threshold     => 15,
        signup_flood_enabled         => JSON::PP::true,
        signup_flood_threshold       => 12,
        cache_bust_enabled           => JSON::PP::true,
        cache_bust_threshold         => 40,
        ai_recon_enabled             => JSON::PP::true,
        ja3_mismatch_enabled         => JSON::PP::true,
        slow_login_enabled           => JSON::PP::true,
        slow_login_threshold         => 30,
        subnet_login_brute_enabled   => JSON::PP::true,
        upload_probe_enabled         => JSON::PP::true,
        api_429_enabled              => JSON::PP::true,
        api_429_threshold            => 20,
        webdav_abuse_enabled         => JSON::PP::true,
        crash_fuzz_enabled           => JSON::PP::true,
        crash_fuzz_threshold         => 15,
        auto_quarantine_rules        => JSON::PP::true,
        protect_admin_sessions       => JSON::PP::true,
        splunk_hec_url               => '',
        splunk_hec_token             => '',
        ui_locale                    => 'en',
        brand_name                   => 'TrapGuard Firewall',
        brand_logo_url               => '',
        maintenance_until            => 0,
        protected_asns               => [],
        tarpit_threshold             => 0,
        upgrade_channel              => 'stable',
        ai_bot_policy                => 'allow_search_block_training',
        domain_ai_scrapers           => {},
        ban_ports                    => '',
        multi_drivers                => [],
        cloud_waf_sync               => JSON::PP::false,
        master_tls_pin_sha256        => '',
        master_verify_tls            => JSON::PP::true,
        subnet_escalation_threshold  => 8,
        auto_shadow_hours            => 0,
        allow_asns                   => [],
        backup_allowlist_files       => [],
        ws_flood_enabled             => JSON::PP::true,
        ws_flood_threshold           => 25,
        pagination_scrape_enabled    => JSON::PP::true,
        pagination_scrape_threshold  => 60,
        max_domain_ban_pct           => 0,
        gdpr_retention_days          => 0,
        zero_knowledge_nodes         => JSON::PP::false,
        anomaly_autobrake_enabled    => JSON::PP::false,
        max_active_firewall_rules    => 0,
        ignore_paths                 => [],
        ignore_user_agents           => [],
        ban_action                   => 'drop',
        ban_ttl_jitter_pct           => 0,
        nft_interval_sets            => JSON::PP::false,
        log_format                   => 'text',
        custom_log_regex             => '',
        persist_offsets              => JSON::PP::true,
        protect_cdn_webhooks         => JSON::PP::true,
        error_ratio_enabled          => JSON::PP::true,
        error_ratio_min_paths        => 25,
        error_ratio_threshold        => 90,
        entropy_fuzz_enabled         => JSON::PP::true,
        entropy_fuzz_threshold       => 10,
        graphql_abuse_enabled        => JSON::PP::true,
        graphql_abuse_threshold      => 6,
        slowloris_408_enabled        => JSON::PP::true,
        slowloris_408_threshold      => 15,
        nginx_499_enabled            => JSON::PP::true,
        nginx_499_threshold          => 25,
        wp_flood_enabled             => JSON::PP::true,
        wp_comment_threshold         => 10,
        wp_ajax_threshold            => 60,
        idor_enum_enabled            => JSON::PP::true,
        idor_enum_threshold          => 25,
        wp_plugin_enum_enabled       => JSON::PP::true,
        wp_plugin_enum_threshold     => 8,
        ipv6_subnet_burst_enabled    => JSON::PP::true,
        disk_space_guard_pct         => 95,
        max_rss_mib                  => 256,
        load_governor_enabled        => JSON::PP::true,
        mmap_log_reader              => JSON::PP::false,
        shm_ipc_enabled              => JSON::PP::true,
        anonymous_telemetry_opt_in   => JSON::PP::false,
        hooks_enabled                => JSON::PP::true,
        honeypot_enabled        => JSON::PP::true,
        honeypot_marker         => '',
        honeypot_prev_marker    => '',
        honeypot_prev_until     => 0,
        honeypot_decoy_packs    => [],
        ban_ports               => '',
        open_proxy_relay_enabled => JSON::PP::true,
        direct_ip_scan_enabled   => JSON::PP::false,
        ignore_status_codes     => [],
        watch_dirs             => [
            '/etc/apache2/logs/domlogs',
            '/var/log/nginx/domains',
        ],
        watch_files            => [
            '/etc/apache2/logs/access_log',
            '/var/log/nginx/access.log',
        ],
        csf_list_files         => [
            '/etc/csf/csf.allow',
            '/etc/csf/csf.ignore',
            '/etc/csf/cpanel.allow',
            '/etc/csf/cpanel.ignore',
            '/etc/csf/cpanel.comodo.allow',
            '/etc/csf/cpanel.comodo.ignore',
        ],
        max_history_entries    => 5000,
        log_level              => 'info',
        # v8.0.0 Apex Active-Defense Edition settings
        semantic_waf_enabled               => JSON::PP::true,
        semantic_waf_mode                  => 'balance',
        semantic_paranoia_level            => 2,
        semantic_detection_paranoia_level  => 3,
        semantic_block_score               => 60,
        ja4_signals_enabled                => JSON::PP::true,
        ja4_cohort_min_reqs                => 30,
        ja4_cohort_4xx_pct                 => 85,
        ja4_cohort_min_ips                 => 2,
        cross_tenant_campaign_enabled      => JSON::PP::true,
        cross_tenant_domain_threshold      => 5,
        cross_tenant_window_sec            => 60,
        catchall_vhost_escalation_enabled  => JSON::PP::true,
        catchall_probe_threshold           => 6,
        catchall_window_sec                => 60,
        api_sequence_analytics_enabled     => JSON::PP::true,
        api_sequence_window_sec            => 300,
        api_sequence_violation_threshold   => 3,
        fingerprint_consistency_enabled    => JSON::PP::true,
        labyrinth_enabled                  => JSON::PP::true,
        labyrinth_prefix                   => '/_tg_lab',
        canary_tokens_enabled              => JSON::PP::true,
        canary_secret                      => '',
        tarpit_enabled                     => JSON::PP::false,
        uam_enabled                        => JSON::PP::false,
        uam_protected_domains              => [],
        uam_protected_paths                => [],
        uam_difficulty_bits                => 18,
        blamer_enabled                     => JSON::PP::true,
        blamer_window_sec                  => 60,
        osm_enabled                        => JSON::PP::true,
        osm_per_minute_limit               => 60,
        osm_per_hour_limit                 => 500,
        osm_allow_cwd_prefixes             => [],
        sos_mode                           => JSON::PP::false,
        # v8.3.0 Zero-False-Positive Shield settings
        fp_shield_enabled                  => JSON::PP::true,
        fp_auto_mute_enabled               => JSON::PP::true,
        fp_auto_mute_window_sec            => 300,
        fp_auto_mute_unique_ips            => 25,
        fp_auto_mute_ratio                 => 0.15,
        fp_auto_mute_ttl_sec               => 3600,
        fp_known_good_enabled              => JSON::PP::true,
        fp_known_good_threshold            => 10.0,
        fp_known_good_half_life            => 1800,
        fp_same_origin_404_exempt          => JSON::PP::true,
        fp_staging_audit_mode              => JSON::PP::true,
        fp_office_nat_exempt               => JSON::PP::true,
        csf_overflow_nftables_enabled      => JSON::PP::true,
        csf_deny_soft_limit                => 4800,
        self_compromise_canary_enabled     => JSON::PP::true,
    };
}

sub _json {
    return json_codec(1);
}

sub config_warnings {
    my ($cfg) = @_;
    return [] unless ref($cfg) eq 'HASH';
    my $defs = defaults();
    my @known = sort keys %{$defs};
    my @warns;
    for my $k (sort keys %{$cfg}) {
        next if exists $defs->{$k};
        my ($best, $best_d) = ('', 999);
        for my $cand (@known) {
            my $d = _edit_distance(lc($k), lc($cand));
            if ($d < $best_d) { $best_d = $d; $best = $cand; }
        }
        my $hint = ($best_d <= 3 && $best ne '') ? " (did you mean '$best'?)" : '';
        push @warns, "Unknown config key '$k'$hint";
    }
    return \@warns;
}

sub _edit_distance {
    my ($a, $b) = @_;
    my ($la, $lb) = (length($a), length($b));
    return $lb if $la == 0;
    return $la if $lb == 0;
    my @prev = (0 .. $lb);
    for my $i (1 .. $la) {
        my @cur = ($i);
        my $ca = substr($a, $i - 1, 1);
        for my $j (1 .. $lb) {
            my $cost = ($ca eq substr($b, $j - 1, 1)) ? 0 : 1;
            my $m = $prev[$j] + 1;
            $m = $cur[$j - 1] + 1 if $cur[$j - 1] + 1 < $m;
            $m = $prev[$j - 1] + $cost if $prev[$j - 1] + $cost < $m;
            push @cur, $m;
        }
        @prev = @cur;
    }
    return $prev[$lb];
}

sub load_config {
    my ($file) = @_;
    $file ||= default_paths()->{config_file};

    my $cfg = defaults();
    if (-f $file) {
        my $raw = read_text_file($file);
        my $parsed = eval { JSON::PP->new->utf8->decode($raw) };
        die "Invalid JSON in $file: $@\n" if $@ || ref($parsed) ne 'HASH';

        for my $k (keys %{$parsed}) {
            $cfg->{$k} = $parsed->{$k};
        }
    }

    my ($ok, $errors) = validate_config($cfg);
    die "Invalid configuration in $file: " . join('; ', @{$errors}) . "\n" unless $ok;
    return $cfg;
}

sub validate_config {
    my ($cfg) = @_;
    my @errors;

    if (ref($cfg) ne 'HASH') {
        return (0, ['Configuration must be a JSON object']);
    }

    my $ban_mode = defined $cfg->{ban_mode} ? $cfg->{ban_mode} : '';
    if ($ban_mode ne 'permanent' && $ban_mode ne 'temporary') {
        push @errors, "ban_mode must be 'permanent' or 'temporary'";
    }

    _check_int(\@errors, $cfg, 'temp_ban_ttl',        60,    31536000);
    _check_int(\@errors, $cfg, 'hit_threshold',       1,     100);
    _check_int(\@errors, $cfg, 'hit_window_sec',      5,     86400);
    _check_int(\@errors, $cfg, 'cooldown_sec',        0,     604800);
    _check_int(\@errors, $cfg, 'max_bans_per_minute', 0,     10000);
    _check_int(\@errors, $cfg, 'csf_timeout_sec',     3,     120);
    _check_int(\@errors, $cfg, 'poll_interval_ms',    50,    10000);
    _check_int(\@errors, $cfg, 'rescan_interval_sec', 1,     300);
    _check_int(\@errors, $cfg, 'max_open_files',      32,    65535);
    _check_int(\@errors, $cfg, 'max_history_entries', 100,   100000);
    _check_int(\@errors, $cfg, 'burst_scan_threshold', 5,    5000);
    _check_int(\@errors, $cfg, 'burst_scan_window_sec', 5,   3600);

    if (!defined $cfg->{csf_bin} || $cfg->{csf_bin} !~ m{\A/[A-Za-z0-9._/\-]+\z}) {
        push @errors, 'csf_bin must be a valid absolute path';
    }

    for my $arr_key (qw(watch_dirs watch_files csf_list_files ignore_status_codes burst_scan_status_codes disabled_categories enabled_categories shadow_categories disabled_domains disabled_users disabled_resellers allow_hostnames ignore_paths ignore_user_agents)) {
        if (defined $cfg->{$arr_key} && ref($cfg->{$arr_key}) ne 'ARRAY') {
            push @errors, "$arr_key must be an array";
        }
    }
    if (ref($cfg->{disabled_domains}) eq 'ARRAY') {
        for my $d (@{$cfg->{disabled_domains}}) {
            if (!defined normalize_domain_pattern($d)) {
                push @errors, "Invalid domain pattern in disabled_domains: " . (defined $d ? $d : 'undef');
                last;
            }
        }
    }
    for my $ukey (qw(disabled_users disabled_resellers)) {
        if (ref($cfg->{$ukey}) eq 'ARRAY') {
            for my $u (@{$cfg->{$ukey}}) {
                if (!defined normalize_username($u)) {
                    push @errors, "Invalid username in $ukey: " . (defined $u ? $u : 'undef');
                    last;
                }
            }
        }
    }

    for my $hash_key (qw(category_ttl category_threshold domain_categories)) {
        if (defined $cfg->{$hash_key} && ref($cfg->{$hash_key}) ne 'HASH') {
            push @errors, "$hash_key must be a JSON object";
        }
    }
    _check_int(\@errors, $cfg, 'master_rules_shadow_sec', 0, 604800) if defined $cfg->{master_rules_shadow_sec};
    _check_int(\@errors, $cfg, 'subnet_autopromote_threshold', 2, 100) if defined $cfg->{subnet_autopromote_threshold};
    _check_int(\@errors, $cfg, 'subnet_autopromote_ttl', 60, 604800) if defined $cfg->{subnet_autopromote_ttl};
    if (defined $cfg->{master_rules_pin_sha256} && $cfg->{master_rules_pin_sha256} ne ''
        && $cfg->{master_rules_pin_sha256} !~ /\A[0-9a-f]{64}\z/i) {
        push @errors, 'master_rules_pin_sha256 must be a 64-character hex SHA-256 hash (or empty)';
    }
    if (defined $cfg->{webhook_quiet_hours} && $cfg->{webhook_quiet_hours} ne ''
        && $cfg->{webhook_quiet_hours} !~ /\A\d{2}:\d{2}-\d{2}:\d{2}\z/) {
        push @errors, 'webhook_quiet_hours must be HH:MM-HH:MM UTC (e.g. 00:00-06:00) or empty';
    }

    my $ban_action = defined $cfg->{ban_action} ? lc($cfg->{ban_action}) : 'drop';
    if ($ban_action ne 'drop' && $ban_action ne 'reject') {
        push @errors, "ban_action must be 'drop' or 'reject'";
    }
    _check_int(\@errors, $cfg, 'ban_ttl_jitter_pct', 0, 50) if defined $cfg->{ban_ttl_jitter_pct};
    _check_int(\@errors, $cfg, 'disk_space_guard_pct', 0, 99) if defined $cfg->{disk_space_guard_pct};
    _check_int(\@errors, $cfg, 'max_rss_mib', 0, 16384) if defined $cfg->{max_rss_mib};

    my $log_format = defined $cfg->{log_format} ? lc($cfg->{log_format}) : 'text';
    if ($log_format !~ /\A(?:text|json|cef|leef)\z/) {
        push @errors, "log_format must be 'text', 'json', 'cef', or 'leef'";
    }

    if (defined $cfg->{custom_log_regex} && $cfg->{custom_log_regex} ne '') {
        if ($cfg->{custom_log_regex} =~ /\(\?\??\{/) {
            push @errors, 'custom_log_regex must not contain embedded Perl code blocks';
        }
        else {
            eval { qr/$cfg->{custom_log_regex}/ };
            push @errors, "custom_log_regex is not a valid regex: $@" if $@;
        }
    }

    for my $path_arr (qw(watch_dirs watch_files csf_list_files)) {
        if (ref($cfg->{$path_arr}) eq 'ARRAY') {
            for my $p (@{$cfg->{$path_arr}}) {
                if (!defined $p || ref($p) ne '' || $p !~ m{\A/[^\r\n\x00]+\z}) {
                    push @errors, "$path_arr entries must be valid absolute paths";
                    last;
                }
            }
        }
    }

    if (defined $cfg->{honeypot_marker} && $cfg->{honeypot_marker} ne ''
        && $cfg->{honeypot_marker} !~ /\A[a-z0-9_]{4,64}\z/) {
        push @errors, 'honeypot_marker must be 4-64 lowercase alphanumeric/underscore chars';
    }

    my $driver = defined $cfg->{driver} ? $cfg->{driver} : 'auto';
    if ($driver !~ /\A(?:auto|csf|imunify360|fail2ban|nftables|ipset|ufw|firewalld|pf|iptables|noop)\z/) {
        push @errors, "driver must be one of: auto, csf, imunify360, fail2ban, nftables, ipset, ufw, firewalld, pf, iptables, noop";
    }

    if ($driver eq 'fail2ban' && (!defined $cfg->{f2b_jail} || $cfg->{f2b_jail} eq '')) {
        push @errors, 'f2b_jail is required when driver is fail2ban';
    }
    if (defined $cfg->{f2b_jail} && $cfg->{f2b_jail} ne ''
        && $cfg->{f2b_jail} !~ /\A[A-Za-z0-9._\-]{1,64}\z/) {
        push @errors, 'f2b_jail must be 1-64 chars of letters, digits, dots, dashes, or underscores';
    }

    if (ref($cfg->{web_roots}) eq 'ARRAY') {
        for my $wr (@{$cfg->{web_roots}}) {
            if (ref($wr) eq 'HASH') {
                if (!defined $wr->{docroot} || $wr->{docroot} !~ m{\A/[^\r\n\x00]+\z}) {
                    push @errors, 'web_roots object docroot must be a valid absolute path';
                }
            }
            elsif (!defined $wr || ref($wr) ne '' || $wr !~ m{\A/[^\r\n\x00]+\z}) {
                push @errors, 'web_roots entries must be absolute path strings or {docroot,domain} objects';
            }
        }
    }
    elsif (defined $cfg->{web_roots}) {
        push @errors, 'web_roots must be an array';
    }

    if (!defined $cfg->{ui_host} || $cfg->{ui_host} !~ /\A[A-Za-z0-9.:\-]+\z/) {
        push @errors, 'ui_host must be a valid IP address or hostname (e.g. 127.0.0.1 or 0.0.0.0)';
    }
    _check_int(\@errors, $cfg, 'ui_port', 1, 65535);
    _check_int(\@errors, $cfg, 'master_timeout_sec', 1, 30);
    _check_int(\@errors, $cfg, 'master_checkin_hour_utc', 0, 23);

    if (defined $cfg->{master_rules_url} && $cfg->{master_rules_url} ne '' && $cfg->{master_rules_url} !~ m{\Ahttps?://[^\s]+\z}i) {
        push @errors, 'master_rules_url must start with http:// or https://';
    }

    if (to_bool($cfg->{master_enabled})) {
        if (!defined $cfg->{master_url} || $cfg->{master_url} !~ m{\Ahttps?://[^\s/\$.?#].[^\s]*\z}i) {
            push @errors, 'master_url must be a valid http:// or https:// URL when master_enabled is true';
        }
        if (!defined $cfg->{master_api_key} || length($cfg->{master_api_key}) < 16) {
            push @errors, 'master_api_key must be at least 16 characters when master_enabled is true';
        }
    }
    elsif (defined $cfg->{master_url} && $cfg->{master_url} ne '' && $cfg->{master_url} !~ m{\Ahttps?://[^\s]+\z}i) {
        push @errors, 'master_url must start with http:// or https://';
    }
    if (defined $cfg->{master_node_name} && $cfg->{master_node_name} ne '' && $cfg->{master_node_name} !~ /\A[A-Za-z0-9._\-]{1,64}\z/) {
        push @errors, 'master_node_name may only contain letters, numbers, dots, dashes, and underscores (max 64 chars)';
    }

    if (defined $cfg->{webhook_url} && $cfg->{webhook_url} ne '' && $cfg->{webhook_url} !~ m{\Ahttps?://[^\s]+\z}i) {
        push @errors, 'webhook_url must start with http:// or https:// (or be empty)';
    }
    if (defined $cfg->{heartbeat_url} && $cfg->{heartbeat_url} ne '' && $cfg->{heartbeat_url} !~ m{\Ahttps?://[^\s]+\z}i) {
        push @errors, 'heartbeat_url must start with http:// or https:// (or be empty)';
    }
    _check_int(\@errors, $cfg, 'escalation_threshold',   2, 50);
    _check_int(\@errors, $cfg, 'escalation_window_days', 1, 365);

    for my $code_key (qw(ignore_status_codes burst_scan_status_codes)) {
        if (ref($cfg->{$code_key}) eq 'ARRAY') {
            for my $code (@{$cfg->{$code_key}}) {
                if (!defined $code || $code !~ /\A[1-5][0-9]{2}\z/) {
                    push @errors, "Invalid HTTP status code in $code_key: " . (defined $code ? $code : 'undef');
                }
            }
        }
    }

    my $log_level = defined $cfg->{log_level} ? $cfg->{log_level} : 'info';
    if ($log_level !~ /\A(?:debug|info|warn|error)\z/) {
        push @errors, "log_level must be debug, info, warn, or error";
    }

    return (@errors == 0 ? 1 : 0, \@errors);
}

sub _check_int {
    my ($errors, $cfg, $key, $min, $max) = @_;
    my $val = $cfg->{$key};
    if (!defined $val || $val !~ /\A\d+\z/ || $val < $min || $val > $max) {
        push @{$errors}, "$key must be an integer between $min and $max";
    }
}

sub save_config {
    my ($cfg, $file) = @_;
    $file ||= default_paths()->{config_file};

    my ($ok, $errors) = validate_config($cfg);
    die "Cannot save invalid config: " . join('; ', @{$errors}) . "\n" unless $ok;

    # Normalize booleans for clean JSON serialization
    my %out = %{$cfg};
    for my $b (qw(enabled dry_run case_insensitive ignore_private_ips respect_csf_lists protect_cloudflare_ips protect_search_crawlers progressive_escalation burst_scan_enabled honeypot_enabled master_enabled master_auto_register master_rules_sync master_blocklist_sync webhook_on_critical webhook_on_circuit_breaker)) {
        $out{$b} = $out{$b} ? JSON::PP::true : JSON::PP::false;
    }
    for my $i (qw(temp_ban_ttl hit_threshold hit_window_sec cooldown_sec max_bans_per_minute csf_timeout_sec poll_interval_ms rescan_interval_sec max_open_files max_history_entries burst_scan_threshold burst_scan_window_sec ui_port master_timeout_sec master_checkin_hour_utc)) {
        $out{$i} = int($out{$i});
    }
    for my $code_key (qw(burst_scan_status_codes ignore_status_codes)) {
        if (ref($out{$code_key}) eq 'ARRAY') {
            $out{$code_key} = [ map { int($_) } @{$out{$code_key}} ];
        }
    }

    # Keep last known-good backup before overwriting config.json
    if (-f $file) {
        eval {
            my $prev = read_text_file($file);
            write_file_atomic("$file.bak", $prev, 0640) if defined $prev && $prev ne '';
        };
    }

    my $json = _json()->encode(\%out);
    write_file_atomic($file, $json, 0640);
    return 1;
}

sub read_text_file {
    my ($file) = @_;
    return '' unless defined $file && -f $file;
    open my $fh, '<', $file or die "Cannot read $file: $!\n";
    local $/;
    my $content = <$fh>;
    close $fh;
    return defined $content ? $content : '';
}

sub write_file_atomic {
    my ($path, $content, $mode) = @_;
    $mode = 0644 unless defined $mode;

    my $dir = dirname($path);
    make_path($dir, { mode => 0755 }) unless -d $dir;

    my ($fh, $tmp) = tempfile('.trapguard_tmp_XXXXXX', DIR => $dir, UNLINK => 0);
    binmode($fh);
    print {$fh} $content or do {
        close $fh;
        unlink $tmp;
        die "Failed writing temporary file $tmp: $!\n";
    };
    close $fh or do {
        unlink $tmp;
        die "Failed closing temporary file $tmp: $!\n";
    };

    chmod($mode, $tmp);
    rename($tmp, $path) or do {
        unlink $tmp;
        die "Failed replacing $path: $!\n";
    };
    return 1;
}

sub append_line_locked {
    my ($path, $line, $mode) = @_;
    $mode = 0640 unless defined $mode;

    my $dir = dirname($path);
    make_path($dir, { mode => 0755 }) unless -d $dir;

    # Refuse writing through a symlink (O_NOFOLLOW safety, #895)
    die "Refusing to append to symlink $path\n" if -l $path;
    open my $fh, '>>', $path or die "Cannot append to $path: $!\n";
    flock($fh, LOCK_EX) or die "Cannot lock $path: $!\n";
    print {$fh} $line;
    $fh->flush if $fh->can('flush');
    flock($fh, LOCK_UN);
    close $fh;
    chmod($mode, $path);
    return 1;
}

# Optional non-root privilege drop helper for portal/master daemons (#349)
sub drop_privileges {
    my ($user) = @_;
    return (1, 'already non-root') if $> != 0;
    return (0, 'Username required') unless defined $user && $user =~ /\A[a-z_][a-z0-9._\-]{0,31}\z/;
    my ($name, undef, $uid, $gid) = getpwnam($user);
    return (0, "User '$user' not found") unless defined $uid;
    $) = "$gid $gid";
    $( = $gid;
    $> = $uid;
    $< = $uid;
    return ($> == $uid && $< == $uid) ? (1, "Dropped privileges to $name ($uid:$gid)") : (0, "Failed dropping privileges to $user");
}

# Git-backed local /etc/trapguard audit trail recording UI/CLI edits with operator & timestamp (#1143)
sub commit_config_audit {
    my ($config_dir, $message, $actor) = @_;
    return (0, 'config_dir missing') unless defined $config_dir && -d $config_dir;
    return (0, 'git repo not initialized') unless -d File::Spec->catdir($config_dir, '.git');
    $actor ||= $ENV{SUDO_USER} || $ENV{USER} || 'root';
    $actor =~ s/[^A-Za-z0-9._\-]//g;
    $actor ||= 'root';
    $message ||= 'TrapGuard config update';
    $message =~ s/[\r\n]+/ /g;
    my $git_ok = 0;
    for my $d (qw(/usr/bin /usr/local/bin /bin)) {
        if (-x "$d/git") { $git_ok = "$d/git"; last; }
    }
    return (0, 'git binary not found') unless $git_ok;
    system($git_ok, '-C', $config_dir, 'add', '-A') == 0 or return (0, 'git add failed');
    my $rc = system(
        $git_ok, '-C', $config_dir,
        '-c', "user.name=$actor",
        '-c', "user.email=$actor\@localhost",
        'commit', '-q', '-m', "$message [by $actor]"
    );
    return ($rc == 0 ? (1, 'committed') : (1, 'no changes'));
}

sub normalize_domain_pattern {
    my ($raw) = @_;
    return undef unless defined $raw && !ref($raw);
    my $d = lc($raw);
    $d =~ s/\A\s+|\s+\z//g;
    $d =~ s/\Ahttps?:\/\///;
    $d =~ s/[\/?#].*\z//;
    $d =~ s/:\d+\z//;
    $d =~ s/\.\z//;
    return undef if $d eq '' || length($d) > 253;
    return $d if $d =~ /\A(?:\*\.)?[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+\z/;
    return undef;
}

sub normalize_username {
    my ($raw) = @_;
    return undef unless defined $raw && !ref($raw);
    my $u = lc($raw);
    $u =~ s/\A\s+|\s+\z//g;
    return $u if $u =~ /\A[a-z_][a-z0-9._\-]{0,63}\z/;
    return undef;
}

sub domain_matches_pattern {
    my ($domain, $pattern) = @_;
    return 0 unless defined $domain && defined $pattern && $domain ne '' && $pattern ne '';
    my $d = lc($domain);
    $d =~ s/:\d+\z//;
    $d =~ s/\.\z//;
    my $p = lc($pattern);
    $p =~ s/\.\z//;

    if ($p =~ /\A\*\.(.+)\z/) {
        my $base = $1;
        return ($d eq $base || substr($d, -length(".$base")) eq ".$base") ? 1 : 0;
    }
    return 1 if $d eq $p;
    # Treat www.example.com and example.com symmetrically when disabling a domain
    my $d_bare = $d; $d_bare =~ s/\Awww\.//;
    my $p_bare = $p; $p_bare =~ s/\Awww\.//;
    return ($d_bare ne '' && $d_bare eq $p_bare) ? 1 : 0;
}

# Discovers cPanel & DirectAdmin accounts and their owned domains.
# Hermetic env overrides: TRAPGUARD_USERDOMAINS_FILE, TRAPGUARD_USERDATA_DIR, TRAPGUARD_DA_USERS_DIR
sub discover_panel_user_domains {
    my (%opts) = @_;
    my %by_user;
    my %by_domain;

    # 1. cPanel /etc/userdomains (authoritative map of primary, addon, parked & subdomains -> cPanel user)
    my $udoms_file = defined $opts{userdomains_file}
        ? $opts{userdomains_file}
        : (defined $ENV{TRAPGUARD_USERDOMAINS_FILE} ? $ENV{TRAPGUARD_USERDOMAINS_FILE} : '/etc/userdomains');
    if (defined $udoms_file && $udoms_file ne '' && -f $udoms_file && open(my $ufh, '<', $udoms_file)) {
        while (my $line = <$ufh>) {
            $line =~ s/\r?\n\z//;
            next if $line eq '' || substr($line, 0, 1) eq '#' || substr($line, 0, 1) eq '*';
            if ($line =~ /\A([^:\s]+):\s*([A-Za-z0-9._\-]+)\s*\z/) {
                my ($dom, $usr) = (lc($1), lc($2));
                next if $usr eq 'nobody' || $usr eq 'root';
                $by_domain{$dom} ||= $usr;
                $by_user{$usr}{$dom} = 1;
            }
        }
        close $ufh;
    }

    # 2. cPanel /var/cpanel/userdata/<user>/*
    my $ud_dir = defined $opts{userdata_dir}
        ? $opts{userdata_dir}
        : (defined $ENV{TRAPGUARD_USERDATA_DIR} ? $ENV{TRAPGUARD_USERDATA_DIR} : '/var/cpanel/userdata');
    if (defined $ud_dir && $ud_dir ne '' && -d $ud_dir && opendir(my $dh, $ud_dir)) {
        for my $usr (sort grep { !/^\./ && $_ ne 'nobody' && -d File::Spec->catdir($ud_dir, $_) } readdir($dh)) {
            my $u = lc($usr);
            $by_user{$u} ||= {};
            my $pdir = File::Spec->catdir($ud_dir, $usr);
            if (opendir my $udh, $pdir) {
                for my $ent (readdir($udh)) {
                    next if $ent =~ /\A\./ || $ent eq 'main' || $ent =~ /\.cache\z/ || $ent =~ /_SSL\z/;
                    my $f = File::Spec->catfile($pdir, $ent);
                    next unless -f $f;
                    my $dom = lc($ent);
                    if ($dom =~ /\./) {
                        $by_domain{$dom} ||= $u;
                        $by_user{$u}{$dom} = 1;
                    }
                }
                closedir $udh;
            }
        }
        closedir $dh;
    }

    # 3. DirectAdmin /usr/local/directadmin/data/users/<user>/domains.list
    my $da_dir = defined $opts{da_users_dir}
        ? $opts{da_users_dir}
        : (defined $ENV{TRAPGUARD_DA_USERS_DIR} ? $ENV{TRAPGUARD_DA_USERS_DIR} : '/usr/local/directadmin/data/users');
    if (defined $da_dir && $da_dir ne '' && -d $da_dir && opendir(my $ddh, $da_dir)) {
        for my $usr (sort grep { !/^\./ && -d File::Spec->catdir($da_dir, $_) } readdir($ddh)) {
            my $u = lc($usr);
            my $dlist = File::Spec->catfile($da_dir, $usr, 'domains.list');
            next unless -f $dlist;
            $by_user{$u} ||= {};
            if (open my $lfh, '<', $dlist) {
                while (my $dom = <$lfh>) {
                    $dom =~ s/\A\s+|\s+\z//g;
                    next if $dom eq '' || $dom =~ m{[/\\]};
                    $dom = lc($dom);
                    $by_domain{$dom} ||= $u;
                    $by_user{$u}{$dom} = 1;
                }
                close $lfh;
            }
        }
        closedir $ddh;
    }

    # 4. cPanel /etc/trueuserowners (maps every cPanel account -> WHM Reseller owner!)
    #    Format: "accountuser: resellername" (also includes reseller's own account)
    my %by_reseller;
    my %user_owner;
    my $owners_file = defined $opts{userowners_file}
        ? $opts{userowners_file}
        : (defined $ENV{TRAPGUARD_USEROWNERS_FILE} ? $ENV{TRAPGUARD_USEROWNERS_FILE} : '/etc/trueuserowners');
    if (defined $owners_file && $owners_file ne '' && -f $owners_file && open(my $ofh, '<', $owners_file)) {
        while (my $line = <$ofh>) {
            $line =~ s/\r?\n\z//;
            next if $line eq '' || substr($line, 0, 1) eq '#';
            if ($line =~ /\A([A-Za-z0-9._\-]+):\s*([A-Za-z0-9._\-]+)\s*\z/) {
                my ($acct, $owner) = (lc($1), lc($2));
                next if $acct eq 'nobody';
                $user_owner{$acct} = $owner;
                $by_reseller{$owner}{$acct} = 1;
                # Also treat a reseller's own account as owned by itself if it exists in by_user
                $by_reseller{$acct}{$acct} = 1 if exists $by_reseller{$acct};
            }
        }
        close $ofh;
    }
    # Ensure every reseller also includes its own account username
    for my $res (keys %by_reseller) {
        $by_reseller{$res}{$res} = 1 if exists $by_user{$res} || exists $user_owner{$res};
    }

    my %users_out     = map { $_ => [ sort keys %{$by_user{$_}} ] } keys %by_user;
    my %resellers_out = map { $_ => [ sort keys %{$by_reseller{$_}} ] } keys %by_reseller;
    return {
        by_user     => \%users_out,
        by_domain   => \%by_domain,
        by_reseller => \%resellers_out,
        user_owner  => \%user_owner,
        users       => [ sort keys %users_out ],
        domains     => [ sort keys %by_domain ],
        resellers   => [ sort grep { $_ ne 'root' } keys %resellers_out ],
    };
}

sub to_bool {
    my ($val) = @_;
    return 0 unless defined $val;
    return 1 if JSON::PP::is_bool($val) && $val;
    return 0 if JSON::PP::is_bool($val) && !$val;
    return 1 if $val =~ /\A(?:1|true|yes|on)\z/i;
    return 0;
}

# Resolve systemd LoadCredential= (cred:<name>) or environment (env:<VAR>) secret references (#866)
sub resolve_secret_value {
    my ($raw, %opts) = @_;
    return '' unless defined $raw && !ref($raw);
    if ($raw =~ /\Acred:([A-Za-z0-9._\-]{1,64})\z/) {
        my $name = $1;
        my $dir  = $opts{credentials_dir} // $ENV{CREDENTIALS_DIRECTORY} // '';
        return '' if $dir eq '' || !-d $dir;
        my $p = File::Spec->catfile($dir, $name);
        return '' unless -f $p && !-l $p;
        my $v = read_text_file($p);
        $v =~ s/\r?\n\z//;
        return $v;
    }
    if ($raw =~ /\Aenv:([A-Za-z_][A-Za-z0-9_]{0,63})\z/) {
        return defined $ENV{$1} ? $ENV{$1} : '';
    }
    return $raw;
}

# Authenticated encryption-at-rest helper (SHA-256 stream + HMAC-SHA256 tag, zero external XS deps, #865)
sub encrypt_at_rest {
    my ($plaintext, $key_material) = @_;
    return undef unless defined $plaintext && defined $key_material && $key_material ne '';
    require Digest::SHA;
    my $nonce = '';
    if (open my $ur, '<', '/dev/urandom') {
        binmode($ur);
        read($ur, $nonce, 16);
        close $ur;
    }
    $nonce = substr(Digest::SHA::sha256($$ . time() . rand()), 0, 16) if length($nonce) < 16;
    my $enc_key = Digest::SHA::sha256("tg-enc-v1\0" . $key_material);
    my $mac_key = Digest::SHA::sha256("tg-mac-v1\0" . $key_material);
    my $len = length($plaintext);
    my $ct  = '';
    my $ctr = 0;
    while (length($ct) < $len) {
        my $ks = Digest::SHA::sha256($enc_key . $nonce . pack('N', $ctr++));
        my $chunk = substr($plaintext, length($ct), 32);
        $ct .= ($chunk ^ substr($ks, 0, length($chunk)));
    }
    my $tag = Digest::SHA::hmac_sha256($nonce . $ct, $mac_key);
    return 'TGENC1:' . unpack('H*', $nonce) . ':' . unpack('H*', $tag) . ':' . unpack('H*', $ct);
}

sub decrypt_at_rest {
    my ($blob, $key_material) = @_;
    return undef unless defined $blob && defined $key_material && $key_material ne '';
    return undef unless $blob =~ /\ATGENC1:([0-9a-f]{32}):([0-9a-f]{64}):([0-9a-f]*)\z/i;
    require Digest::SHA;
    my ($nonce, $tag_hex, $ct) = (pack('H*', $1), lc($2), pack('H*', $3));
    my $enc_key  = Digest::SHA::sha256("tg-enc-v1\0" . $key_material);
    my $mac_key  = Digest::SHA::sha256("tg-mac-v1\0" . $key_material);
    my $expected = lc(Digest::SHA::hmac_sha256_hex($nonce . $ct, $mac_key));
    # Constant-time tag compare
    my $diff = 0;
    for my $i (0 .. 63) {
        $diff |= ord(substr($tag_hex, $i, 1)) ^ ord(substr($expected, $i, 1));
    }
    return undef if $diff != 0;
    my $pt  = '';
    my $ctr = 0;
    while (length($pt) < length($ct)) {
        my $ks = Digest::SHA::sha256($enc_key . $nonce . pack('N', $ctr++));
        my $chunk = substr($ct, length($pt), 32);
        $pt .= ($chunk ^ substr($ks, 0, length($chunk)));
    }
    return $pt;
}

# Safe symlink-jail path resolver (RESOLVE_BENEATH semantics preventing docroot escape, #894)
sub resolve_safe_beneath {
    my ($base_dir, $rel_path) = @_;
    return (0, undef, 'Missing base_dir or rel_path')
        unless defined $base_dir && $base_dir ne '' && defined $rel_path && $rel_path ne '';
    require Cwd;
    my $real_base = eval { Cwd::realpath($base_dir) };
    return (0, undef, 'Base directory does not exist') unless defined $real_base && -d $real_base;
    return (0, undef, 'Absolute path rejected') if $rel_path =~ m{\A/};
    return (0, undef, 'Null byte rejected') if index($rel_path, "\0") >= 0;
    my @parts = grep { $_ ne '' && $_ ne '.' } split m{/+}, $rel_path;
    return (0, undef, 'Empty relative path') unless @parts;
    my $cur = $real_base;
    for my $part (@parts) {
        return (0, undef, 'Parent traversal rejected') if $part eq '..';
        $cur = File::Spec->catfile($cur, $part);
        return (0, undef, "Symlink rejected at $part") if -l $cur;
    }
    my $parent = dirname($cur);
    if (-d $parent) {
        my $real_parent = eval { Cwd::realpath($parent) };
        my $prefix = $real_base eq '/' ? '/' : "$real_base/";
        if (!defined $real_parent || ($real_parent ne $real_base && index($real_parent, $prefix) != 0)) {
            return (0, undef, 'Resolved path escapes base_dir');
        }
    }
    return (1, $cur, 'ok');
}

1;
