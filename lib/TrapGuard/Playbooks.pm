package TrapGuard::Playbooks;

use strict;
use warnings;
use POSIX qw(strftime);

# ---------------------------------------------------------------------------
# TrapGuard v8.1.0 Autonomous Incident Playbooks Engine (#2422, #2423, #2424)
# Chains deterministic, safety-checked responses to high-severity detections.
# Zero external CPAN dependencies.
# ---------------------------------------------------------------------------

sub default_playbooks {
    return [
        {
            id          => 'zero_day_cms_surge',
            name        => 'Zero-Day CMS Surge',
            enabled     => 1,
            trigger     => { event_type => 'webshell_blamed', min_severity => 'high' },
            actions     => [
                { step => 1, type => 'quarantine_file',      params => { mode => '0000' } },
                { step => 2, type => 'ban_ip',               params => { ttl => 604800, reason => 'playbook:zero_day_cms_surge' } },
                { step => 3, type => 'emit_virtual_patch',   params => { auto_review_hours => 24 } },
                { step => 4, type => 'notify_webhook',       params => { severity => 'critical' } },
            ],
        },
        {
            id          => 'credential_stuffing_storm',
            name        => 'Credential Stuffing Storm',
            enabled     => 1,
            trigger     => { event_type => 'credential_stuffing', min_distinct_users => 8 },
            actions     => [
                { step => 1, type => 'enable_domain_uam',    params => { path_scope => '/wp-login.php,/login,/api/login', difficulty => 20 } },
                { step => 2, type => 'ban_ja4_cohort',       params => { ttl => 21600 } },
                { step => 3, type => 'ban_ip',               params => { ttl => 86400, reason => 'playbook:credential_stuffing_storm' } },
                { step => 4, type => 'notify_webhook',       params => { severity => 'high' } },
            ],
        },
        {
            id          => 'outbound_spam_breakout',
            name        => 'Outbound Spam Breakout (OSM)',
            enabled     => 1,
            trigger     => { event_type => 'osm_threshold_exceeded', min_per_minute => 30 },
            actions     => [
                { step => 1, type => 'freeze_mail_cwd',      params => { alert_owner => 1 } },
                { step => 2, type => 'run_blamer_on_cwd',    params => { window_sec => 300 } },
                { step => 3, type => 'notify_webhook',       params => { severity => 'critical' } },
            ],
        },
        {
            id          => 'l4_syn_flood_sos',
            name        => 'L4 SYN Flood SOS Shield',
            enabled     => 1,
            trigger     => { event_type => 'syn_flood_detected', min_pps => 5000 },
            actions     => [
                { step => 1, type => 'activate_sos_mode',    params => { duration_sec => 900 } },
                { step => 2, type => 'apply_nftables_sos',   params => { syn_rate => '50/second' } },
                { step => 3, type => 'notify_webhook',       params => { severity => 'critical' } },
            ],
        },
        {
            id          => 'canary_token_exfiltration',
            name        => 'Canary Token Exfiltration',
            enabled     => 1,
            trigger     => { event_type => 'canary_token_used', min_severity => 'critical' },
            actions     => [
                { step => 1, type => 'ban_ip',               params => { ttl => 0, permanent => 1, reason => 'playbook:canary_exfil' } },
                { step => 2, type => 'kill_active_sockets',  params => {} },
                { step => 3, type => 'report_to_master',     params => { priority => 'immediate' } },
                { step => 4, type => 'notify_webhook',       params => { severity => 'critical' } },
            ],
        },
        {
            id          => 'crypto_miner_kill_chain',
            name        => 'Crypto-Miner & Fileless Process Containment',
            enabled     => 1,
            trigger     => { event_type => 'crypto_miner', min_severity => 'critical' },
            actions     => [
                { step => 1, type => 'quarantine_file',      params => { chmod => '0000' } },
                { step => 2, type => 'ban_ip',               params => { ttl => 0, permanent => 1, reason => 'playbook:crypto_miner' } },
                { step => 3, type => 'notify_webhook',       params => { severity => 'critical' } },
            ],
        },
        {
            id          => 'sql_injection_virtual_patch',
            name        => 'High-Confidence Semantic SQLi Instant Virtual-Patch',
            enabled     => 1,
            trigger     => { event_type => 'semantic_sqli', min_severity => 'high' },
            actions     => [
                { step => 1, type => 'ban_ip',               params => { ttl => 86400, reason => 'playbook:semantic_sqli' } },
                { step => 2, type => 'emit_virtual_patch',   params => { scope => 'path' } },
            ],
        },
        {
            id          => 'ai_scraper_labyrinth_divert',
            name        => 'AI Dataset Scraper Labyrinth Diversion',
            enabled     => 1,
            trigger     => { event_type => 'ai_scraper_surge', min_severity => 'medium' },
            actions     => [
                { step => 1, type => 'divert_labyrinth',     params => { depth_cap => 64 } },
                { step => 2, type => 'notify_webhook',       params => { severity => 'medium' } },
            ],
        },
    ];
}

# Validate & compile operator custom playbook against strict action allowlist (#2414)
sub compile_custom_playbook {
    my ($spec) = @_;
    return { ok => 0, error => 'Playbook spec must be a hash' } unless ref($spec) eq 'HASH';
    my $id = $spec->{id} // '';
    return { ok => 0, error => 'Invalid playbook id' } unless $id =~ /\A[a-z0-9][a-z0-9_\-]{2,48}\z/;
    return { ok => 0, error => 'Missing trigger hash' } unless ref($spec->{trigger}) eq 'HASH';
    return { ok => 0, error => 'Missing actions array' } unless ref($spec->{actions}) eq 'ARRAY' && @{ $spec->{actions} };

    my %allowed_actions = map { $_ => 1 } qw(
        ban_ip kill_active_sockets quarantine_file emit_virtual_patch activate_uam
        activate_sos_mode apply_nftables_sos throttle_cwd_mail divert_labyrinth
        report_to_master notify_webhook
    );
    for my $a (@{ $spec->{actions} }) {
        return { ok => 0, error => 'Each action must be a hash' } unless ref($a) eq 'HASH';
        my $t = $a->{type} // '';
        return { ok => 0, error => "Disallowed playbook action: $t" } unless $allowed_actions{$t};
    }
    return {
        ok       => 1,
        playbook => {
            id      => $id,
            name    => ($spec->{name} || $id),
            enabled => (defined $spec->{enabled} ? ($spec->{enabled} ? 1 : 0) : 1),
            trigger => $spec->{trigger},
            actions => $spec->{actions},
        },
    };
}

sub _sev_rank {
    my ($s) = @_;
    my %r = ( info => 1, low => 2, medium => 3, high => 4, critical => 5 );
    return $r{ lc($s // 'medium') } // 3;
}

sub matches_trigger {
    my ($pb, $event) = @_;
    return 0 unless ref($pb) eq 'HASH' && ref($event) eq 'HASH';
    return 0 unless $pb->{enabled};
    my $t = $pb->{trigger} || {};
    return 0 if defined $t->{event_type} && ($event->{event_type} // '') ne $t->{event_type};
    if (defined $t->{min_severity}) {
        return 0 if _sev_rank($event->{severity}) < _sev_rank($t->{min_severity});
    }
    if (defined $t->{min_distinct_users}) {
        return 0 if int($event->{distinct_users} // 0) < int($t->{min_distinct_users});
    }
    if (defined $t->{min_per_minute}) {
        return 0 if int($event->{per_minute} // 0) < int($t->{min_per_minute});
    }
    if (defined $t->{min_pps}) {
        return 0 if int($event->{pps} // 0) < int($t->{min_pps});
    }
    return 1;
}

# Evaluate & optionally execute (or dry-run simulate) matching playbooks (#2422, #2424)
sub evaluate_event {
    my ($event, %opts) = @_;
    my $playbooks = $opts{playbooks} || default_playbooks();
    my $dry_run   = exists $opts{dry_run} ? ($opts{dry_run} ? 1 : 0) : 1;
    my $handlers  = $opts{handlers} || {};
    my $protected = $opts{is_protected_cb};

    # Safety shield: never execute destructive actions against protected/own/disabled targets
    if (ref($protected) eq 'CODE' && $protected->($event)) {
        return {
            matched => 0,
            skipped => 1,
            reason  => 'Target protected by own-IP / allowlist / disabled-reseller shield',
            runs    => [],
        };
    }

    my @runs;
    for my $pb (@$playbooks) {
        next unless matches_trigger($pb, $event);
        my @steps;
        for my $act (@{ $pb->{actions} || [] }) {
            my $type   = $act->{type} // 'noop';
            my $params = $act->{params} || {};
            my $status = $dry_run ? 'simulated' : 'executed';
            my $detail = '';
            if (!$dry_run && ref($handlers->{$type}) eq 'CODE') {
                my $res = eval { $handlers->{$type}->($event, $params) };
                if ($@) {
                    $status = 'error';
                    $detail = "$@";
                } else {
                    $detail = ref($res) eq 'HASH' ? ($res->{detail} // 'ok') : ($res // 'ok');
                }
            } elsif (!$dry_run) {
                $status = 'no_handler';
                $detail = "No runtime handler registered for action '$type'";
            }
            push @steps, {
                step   => $act->{step},
                type   => $type,
                params => $params,
                status => $status,
                detail => $detail,
            };
        }
        push @runs, {
            playbook_id   => $pb->{id},
            playbook_name => $pb->{name},
            dry_run       => $dry_run,
            ts            => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime()),
            steps         => \@steps,
        };
    }

    return {
        matched => scalar(@runs),
        skipped => 0,
        dry_run => $dry_run,
        runs    => \@runs,
    };
}

sub simulate_playbook {
    my ($playbook_id, $event, %opts) = @_;
    my $all = $opts{playbooks} || default_playbooks();
    my ($pb) = grep { ($_->{id} // '') eq ($playbook_id // '') } @$all;
    return { ok => 0, error => "Unknown playbook: $playbook_id" } unless $pb;
    $event ||= {
        event_type     => $pb->{trigger}{event_type},
        severity       => $pb->{trigger}{min_severity} || 'critical',
        distinct_users => $pb->{trigger}{min_distinct_users} || 12,
        per_minute     => $pb->{trigger}{min_per_minute} || 60,
        pps            => $pb->{trigger}{min_pps} || 12000,
        ip             => '198.51.100.77',
        domain         => 'example.com',
        file           => '/home/user/public_html/uploads/shell.php',
    };
    my $res = evaluate_event($event, playbooks => [$pb], dry_run => 1);
    return { ok => 1, %$res };
}

1;
