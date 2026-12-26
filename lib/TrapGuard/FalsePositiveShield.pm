package TrapGuard::FalsePositiveShield;

use strict;
use warnings;
use File::Spec;
use JSON::PP ();
use TrapGuard::Config;

# ===========================================================================
# TrapGuard::FalsePositiveShield (v8.3.0)
# Dedicated Zero-False-Positive Defense Engine:
#   - Rule hit-rate anomaly auto-mute (rolling 5-min spike auto-demotes rule)
#   - Decaying "Known Good" visitor positive-reputation cache + Trusted-Visitor alert
#   - Same-origin Referer broken-link 404 subtraction
#   - Per-rule FP telemetry ledger (unbans/bans ratio) + "Top Noisiest Rules"
#   - Scoped exclusion generator for one-click `unban-fp`
#   - Staging/Dev/QA, Webmail, DAV, Payment/SaaS webhook & Monitor safe context
#   - Shared-office NAT login burst disambiguator
#   - Time-bounded Maintenance/Deploy audit-only window
#   - Hard False-Positive SLO (<0.01% = <100 per million requests) tracker
#   - Differential SemanticWAF upgrade replay (`diff_waf_replay`)
# Zero external CPAN dependencies.
# ===========================================================================

my %CRITICAL_ZERO_AMBIGUITY_TYPES = map { $_ => 1 } qw(
    canary_exfil webshell_drop rce_confirmed honeypot lsm_reverse_shell
    malware_quarantine open_proxy_confirmed
);

my %SAFE_DAV_METHODS = map { $_ => 1 } qw(
    OPTIONS PROPFIND PROPPATCH MKCOL REPORT LOCK UNLOCK
);

my %SAAS_WEBHOOK_HEADERS = map { lc($_) => 1 } qw(
    stripe-signature
    x-hub-signature-256
    x-hub-signature
    x-shopify-hmac-sha256
    x-twilio-signature
    x-slack-signature
    paypal-transmission-sig
    x-gitlab-token
    x-mailgun-signature
    x-sendgrid-eventwebhook-signature
    x-linear-signature
    x-vercel-signature
);

sub new {
    my ($class, %opts) = @_;
    my $self = bless {
        enabled                => defined $opts{enabled}                ? ($opts{enabled} ? 1 : 0) : 1,
        auto_mute_enabled      => defined $opts{auto_mute_enabled}      ? ($opts{auto_mute_enabled} ? 1 : 0) : 1,
        auto_mute_window_sec   => int($opts{auto_mute_window_sec}       || 300),
        auto_mute_unique_ips   => int($opts{auto_mute_unique_ips}       || 25),
        auto_mute_ratio        => defined $opts{auto_mute_ratio}        ? ($opts{auto_mute_ratio} + 0) : 0.15,
        auto_mute_ttl_sec      => int($opts{auto_mute_ttl_sec}          || 3600),
        known_good_enabled     => defined $opts{known_good_enabled}     ? ($opts{known_good_enabled} ? 1 : 0) : 1,
        known_good_threshold   => defined $opts{known_good_threshold}   ? ($opts{known_good_threshold} + 0) : 10.0,
        known_good_half_life   => int($opts{known_good_half_life}       || 1800),
        known_good_max_entries => int($opts{known_good_max_entries}     || 4000),
        same_origin_404_exempt => defined $opts{same_origin_404_exempt} ? ($opts{same_origin_404_exempt} ? 1 : 0) : 1,
        office_nat_exempt      => defined $opts{office_nat_exempt}      ? ($opts{office_nat_exempt} ? 1 : 0) : 1,
        staging_audit_mode     => defined $opts{staging_audit_mode}     ? ($opts{staging_audit_mode} ? 1 : 0) : 1,
        ledger_file            => $opts{ledger_file},
        maintenance_file       => $opts{maintenance_file},
        _rule_hits             => {},   # rule => { start => ts, ips => { ip => 1 }, domains => { dom => 1 } }
        _domain_ips            => {},   # domain => { start => ts, ips => { ip => 1 } }
        _muted_rules           => {},   # rule => { muted_at => ts, until => ts, reason => str, unique_ips => n }
        _known_good            => {},   # ip => { score => num, last_ts => ts, html => n, assets => n }
        _ledger                => {},   # rule => { bans => n, unbans => n, fp_reports => n, shadow_hits => n, last_ts => ts }
        _trusted_alerts        => [],   # bounded ring of recent trusted-visitor alerts
        _total_requests        => 0,
        _verified_fps          => 0,
    }, $class;

    $self->load_ledger() if defined $self->{ledger_file} && -f $self->{ledger_file};
    return $self;
}

# ---------------------------------------------------------------------------
# 1. Domain Visitor Tracking & Rule Hit-Rate Anomaly Auto-Mute (#29)
# ---------------------------------------------------------------------------
sub observe_visitor {
    my ($self, $domain, $ip, $now) = @_;
    $self->{_total_requests}++;
    return unless defined $domain && $domain ne '' && defined $ip && $ip ne '';
    $now //= CORE::time();
    my $win = $self->{auto_mute_window_sec};
    if (scalar(keys %{$self->{_domain_ips}}) >= 500 && !exists $self->{_domain_ips}{$domain}) {
        $self->{_domain_ips} = {};
    }
    my $dv  = $self->{_domain_ips}{$domain} ||= { start => $now, ips => {} };
    if (($now - $dv->{start}) > $win) {
        $dv->{start} = $now;
        $dv->{ips}   = {};
    }
    if (scalar(keys %{$dv->{ips}}) < 2000 || exists $dv->{ips}{$ip}) {
        $dv->{ips}{$ip} = 1;
    }
}

sub is_rule_muted {
    my ($self, $rule, $now) = @_;
    return 0 unless $self->{enabled} && $self->{auto_mute_enabled} && defined $rule && $rule ne '';
    my $m = $self->{_muted_rules}{$rule};
    return 0 unless ref($m) eq 'HASH';
    $now //= CORE::time();
    if (($m->{until} || 0) > 0 && $now >= $m->{until}) {
        delete $self->{_muted_rules}{$rule};
        return 0;
    }
    return 1;
}

sub record_rule_hit {
    my ($self, $rule, $ip, $domain, $now) = @_;
    return { muted => 0, just_muted => 0 }
        unless $self->{enabled} && $self->{auto_mute_enabled} && defined $rule && $rule ne '';
    $now //= CORE::time();
    return { muted => 1, just_muted => 0, info => $self->{_muted_rules}{$rule} }
        if $self->is_rule_muted($rule, $now);

    $domain ||= 'global';
    $self->observe_visitor($domain, $ip, $now) if defined $ip && $ip ne '';

    my $win = $self->{auto_mute_window_sec};
    if (scalar(keys %{$self->{_rule_hits}}) >= 500 && !exists $self->{_rule_hits}{$rule}) {
        $self->{_rule_hits} = {};
    }
    my $rh  = $self->{_rule_hits}{$rule} ||= { start => $now, ips => {}, domains => {} };
    if (($now - $rh->{start}) > $win) {
        $rh->{start}   = $now;
        $rh->{ips}     = {};
        $rh->{domains} = {};
    }
    $rh->{ips}{$ip} = 1 if defined $ip && $ip ne '' && (scalar(keys %{$rh->{ips}}) < 500 || exists $rh->{ips}{$ip});
    $rh->{domains}{$domain} = 1 if scalar(keys %{$rh->{domains}}) < 200 || exists $rh->{domains}{$domain};

    my $uniq_ips = scalar(keys %{$rh->{ips}});
    my $dom_ips  = scalar(keys %{$self->{_domain_ips}{$domain}{ips} || {}}) || $uniq_ips;
    my $ratio    = $dom_ips > 0 ? ($uniq_ips / $dom_ips) : 0;

    if ($uniq_ips >= $self->{auto_mute_unique_ips} && $ratio >= $self->{auto_mute_ratio}) {
        my $info = {
            rule       => $rule,
            muted_at   => $now,
            until      => $now + $self->{auto_mute_ttl_sec},
            unique_ips => $uniq_ips,
            domain_ips => $dom_ips,
            ratio      => sprintf('%.3f', $ratio) + 0,
            domain     => $domain,
            reason     => sprintf('Hit-rate anomaly: %d unique IPs (%.1f%% of %s visitors) in %ds',
                                  $uniq_ips, $ratio * 100, $domain, $win),
        };
        $self->{_muted_rules}{$rule} = $info;
        $self->{_ledger}{$rule}{shadow_hits} = ($self->{_ledger}{$rule}{shadow_hits} || 0) + 1;
        return { muted => 1, just_muted => 1, info => $info };
    }
    return { muted => 0, just_muted => 0, unique_ips => $uniq_ips, ratio => $ratio };
}

sub unmute_rule {
    my ($self, $rule) = @_;
    return 0 unless defined $rule && exists $self->{_muted_rules}{$rule};
    delete $self->{_muted_rules}{$rule};
    delete $self->{_rule_hits}{$rule};
    return 1;
}

sub list_muted_rules {
    my ($self, $now) = @_;
    $now //= CORE::time();
    my @out;
    for my $r (sort keys %{$self->{_muted_rules}}) {
        next unless $self->is_rule_muted($r, $now);
        push @out, { %{$self->{_muted_rules}{$r}} };
    }
    return \@out;
}

# ---------------------------------------------------------------------------
# 2. "Known Good" Decaying Positive-Reputation Cache & Trusted-Visitor Guard (#88, #89)
# ---------------------------------------------------------------------------
sub _decay_score {
    my ($score, $elapsed, $half_life) = @_;
    return $score if !$score || $elapsed <= 0 || !$half_life;
    return $score * (0.5 ** ($elapsed / $half_life));
}

sub record_clean_hit {
    my ($self, $ip, %opts) = @_;
    return 0 unless $self->{enabled} && $self->{known_good_enabled} && defined $ip && $ip ne '';
    my $status = int($opts{status} || 0);
    return 0 unless $status == 200 || $status == 304;
    my $now  = $opts{now} // CORE::time();
    my $path = $opts{path} // '/';
    my $is_asset = ($path =~ /\.(?:css|js|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|mp4)\z/i) ? 1 : 0;

    if (!exists $self->{_known_good}{$ip} && scalar(keys %{$self->{_known_good}}) >= $self->{known_good_max_entries}) {
        # Bound memory strictly by evicting oldest 10%
        my @oldest = sort { ($self->{_known_good}{$a}{last_ts} || 0) <=> ($self->{_known_good}{$b}{last_ts} || 0) }
                          keys %{$self->{_known_good}};
        my $evict = int($self->{known_good_max_entries} * 0.1) || 1;
        delete $self->{_known_good}{$_} for @oldest[0 .. ($evict - 1)];
    }

    my $rec = $self->{_known_good}{$ip} ||= { score => 0.0, last_ts => $now, html => 0, assets => 0 };
    my $decayed = _decay_score($rec->{score}, $now - $rec->{last_ts}, $self->{known_good_half_life});
    my $inc = $is_asset ? 0.6 : 1.0;
    # Bonus when an IP fetches both HTML and static assets (strong human browser signal)
    $rec->{html}++   unless $is_asset;
    $rec->{assets}++ if $is_asset;
    $inc += 0.5 if $rec->{html} >= 1 && $rec->{assets} >= 2;
    $inc += 1.5 if $opts{authenticated};

    $rec->{score}   = $decayed + $inc;
    $rec->{score}   = 100.0 if $rec->{score} > 100.0;
    $rec->{last_ts} = $now;
    return $rec->{score};
}

sub get_known_good_score {
    my ($self, $ip, $now) = @_;
    return 0.0 unless defined $ip && exists $self->{_known_good}{$ip};
    $now //= CORE::time();
    my $rec = $self->{_known_good}{$ip};
    my $s = _decay_score($rec->{score}, $now - $rec->{last_ts}, $self->{known_good_half_life});
    if ($s < 0.05) {
        delete $self->{_known_good}{$ip};
        return 0.0;
    }
    return sprintf('%.2f', $s) + 0;
}

sub is_known_good {
    my ($self, $ip, $now) = @_;
    return 0 unless $self->{enabled} && $self->{known_good_enabled};
    my $s = $self->get_known_good_score($ip, $now);
    return ($s >= $self->{known_good_threshold}) ? 1 : 0;
}

# Pre-ban safety gate for Known Good visitors:
# - Critical zero-ambiguity attacks (canary exfil, webshell, confirmed RCE) ALWAYS block
#   (but still emit a `trusted_visitor_alert` for immediate SOC review).
# - Ambiguous/low-confidence behavioral triggers against Known Good visitors are demoted
#   to `shadow_trusted_visitor` instead of locking out a loyal user!
sub evaluate_block_safety {
    my ($self, %ev) = @_;
    my $ip         = $ev{ip}         // '';
    my $rule       = $ev{rule}       // '';
    my $type       = lc($ev{type}    // '');
    my $confidence = lc($ev{confidence} // '');
    my $score      = int($ev{attack_score} || 0);
    my $now        = $ev{now}        // CORE::time();

    # Check active maintenance window (#86)
    my $maint = $self->is_maintenance_active($now);
    if ($maint->{active}) {
        return {
            allow_block           => 0,
            action                => 'maintenance_audit',
            reason                => 'maintenance_window_active',
            remaining_sec         => $maint->{remaining_sec},
            trusted_visitor_alert => 0,
        };
    }

    # Check rule auto-mute (#29)
    if ($rule ne '' && $self->is_rule_muted($rule, $now)) {
        return {
            allow_block           => 0,
            action                => 'rule_auto_muted',
            reason                => 'rule_hit_rate_auto_muted',
            trusted_visitor_alert => 0,
        };
    }

    # Staging/dev domain auto-audit (#63)
    if ($self->{staging_audit_mode} && defined $ev{domain} && $ev{domain} ne '') {
        my $ctx = detect_safe_context(domain => $ev{domain}, path => ($ev{path} // ''), method => ($ev{method} // ''));
        if ($ctx->{context} eq 'staging_dev' && !$CRITICAL_ZERO_AMBIGUITY_TYPES{$type}) {
            return {
                allow_block           => 0,
                action                => 'staging_audit',
                reason                => 'staging_dev_domain_audit_mode',
                trusted_visitor_alert => 0,
            };
        }
    }

    # Known-Good visitor check (#88, #89)
    my $kg_score = $self->get_known_good_score($ip, $now);
    if ($self->{known_good_enabled} && $kg_score >= $self->{known_good_threshold}) {
        my $is_critical = ($CRITICAL_ZERO_AMBIGUITY_TYPES{$type} || $confidence eq 'critical' || $score >= 92) ? 1 : 0;
        my $alert = {
            ts            => $now,
            ip            => $ip,
            rule          => $rule,
            type          => $type,
            domain        => ($ev{domain} // ''),
            known_good_score => $kg_score,
            critical      => $is_critical,
            action        => $is_critical ? 'block_with_alert' : 'demote_to_shadow',
        };
        push @{$self->{_trusted_alerts}}, $alert;
        shift @{$self->{_trusted_alerts}} while @{$self->{_trusted_alerts}} > 200;

        if (!$is_critical) {
            return {
                allow_block           => 0,
                action                => 'shadow_trusted_visitor',
                reason                => sprintf('Known-Good visitor (score=%.1f) shielded from non-critical trigger %s', $kg_score, $rule),
                known_good_score      => $kg_score,
                trusted_visitor_alert => 1,
                alert                 => $alert,
            };
        }
        return {
            allow_block           => 1,
            action                => 'block_with_trusted_alert',
            reason                => 'critical_override_on_known_good',
            known_good_score      => $kg_score,
            trusted_visitor_alert => 1,
            alert                 => $alert,
        };
    }

    return {
        allow_block           => 1,
        action                => 'allow_block',
        reason                => 'ok',
        known_good_score      => $kg_score,
        trusted_visitor_alert => 0,
    };
}

sub recent_trusted_alerts {
    my ($self) = @_;
    return [ @{$self->{_trusted_alerts}} ];
}

# ---------------------------------------------------------------------------
# 3. Same-Origin Referer Broken-Link 404 Filter (#48)
# ---------------------------------------------------------------------------
sub is_benign_same_origin_404 {
    my @args = @_;
    my $self = (defined $args[0] && ref($args[0]) eq __PACKAGE__) ? shift @args : undef;
    my %opts = @args;
    my $enabled = $self ? ($self->{enabled} && $self->{same_origin_404_exempt}) : 1;
    return { suppress_404_score => 0, reason => 'disabled' } unless $enabled;

    my $status  = int($opts{status} || 0);
    my $domain  = lc($opts{domain}  // '');
    my $referer = $opts{referer}    // '';
    my $path    = $opts{path}       // '';
    return { suppress_404_score => 0, reason => 'not_404' } unless $status == 404;
    return { suppress_404_score => 0, reason => 'no_referer' } unless defined $referer && $referer ne '' && $referer ne '-';

    # Never suppress obvious exploit/sensitive secret probing even with forged Referer
    if ($path =~ m{(?:\.env\b|wp-config|phpmyadmin|/\.git/|/etc/passwd|\.\./|eval-stdin|xmlrpc\.php)}i) {
        return { suppress_404_score => 0, reason => 'sensitive_probe_not_exempt' };
    }

    $domain =~ s/:\d+\z//;
    $domain =~ s/\Awww\.//;
    return { suppress_404_score => 0, reason => 'no_domain' } if $domain eq '' || $domain eq 'unknown';

    if ($referer =~ m{\Ahttps?://([^/:?#]+)}i) {
        my $ref_host = lc($1);
        $ref_host =~ s/\Awww\.//;
        if ($ref_host eq $domain || $ref_host =~ /\.\Q$domain\E\z/) {
            return {
                suppress_404_score => 1,
                reason             => 'same_origin_broken_link',
                referer_host       => $ref_host,
                domain             => $domain,
            };
        }
    }
    return { suppress_404_score => 0, reason => 'cross_origin_referer' };
}

# ---------------------------------------------------------------------------
# 4. Safe Context Auto-Detector: Staging/Dev, Webmail, DAV, Webhooks, Monitors
#    (#14, #15, #16, #19, #63, #65, #69, #70)
# ---------------------------------------------------------------------------
sub detect_safe_context {
    my (%ev) = @_;
    my $domain  = lc($ev{domain}  // '');
    my $path    = $ev{path}       // '';
    my $method  = uc($ev{method}  // 'GET');
    my $ua      = $ev{user_agent} // '';
    my $headers = ref($ev{headers}) eq 'HASH' ? $ev{headers} : {};

    # 1. ACME / security.txt unconditional fail-open (#16)
    if ($path =~ m{\A/\.well-known/(?:acme-challenge|pki-validation|security\.txt|openid-configuration)(?:/|\z)}i) {
        return { safe => 1, context => 'well_known_fail_open', action => 'allow' };
    }

    # 2. Signed SaaS & payment webhooks (#14)
    for my $hk (keys %$headers) {
        my $lhk = lc($hk);
        if ($SAAS_WEBHOOK_HEADERS{$lhk} && defined $headers->{$hk} && $headers->{$hk} ne '') {
            return { safe => 1, context => 'signed_saas_webhook', header => $lhk, action => 'allow' };
        }
    }

    # 3. Legitimate RSS / Sitemap / wp-cron (#19, #69)
    if ($path =~ m{\A/(?:robots\.txt|sitemap(?:[_-][a-z0-9-]+)?\.xml|feed/?|rss(?:\.xml)?|atom\.xml|wp-cron\.php)\z}i) {
        return { safe => 1, context => 'feed_or_cron', action => 'allow_non_challenge' };
    }

    # 4. Webmail / Control Panel / File Manager paths (#65)
    if ($path =~ m{\A/(?:webmail|roundcube|cpanel|whm|cpsess\d+/|3rdparty/roundcube|horde)(?:/|\z)}i) {
        return { safe => 1, context => 'panel_webmail', action => 'scoped_exempt' };
    }

    # 5. WebDAV / CalDAV / CardDAV methods (#70)
    if ($SAFE_DAV_METHODS{$method} && $path =~ m{(?:/remote\.php/dav/|/dav/|/caldav/|/carddav/|/webdav/|\A/\.well-known/(?:caldav|carddav))}i) {
        return { safe => 1, context => 'webdav_caldav', action => 'scoped_exempt' };
    }

    # 6. Staging / Dev / QA vhosts (#63)
    if ($domain =~ /\A(?:staging|stage|dev|qa|sandbox|preview|local)[.-]/i
        || $domain =~ /\.(?:local|localhost|internal|lan)\z/i)
    {
        return { safe => 1, context => 'staging_dev', action => 'audit_only' };
    }

    # 7. Uptime / synthetic monitors (#15)
    if ($ua =~ /(?:UptimeRobot|Pingdom\.com_bot|StatusCake|BetterStack|Datadog\/Synthetics|Cloudflare-Healthchecks|cPanel-chkservd)/i) {
        return { safe => 1, context => 'uptime_monitor', action => 'allow_non_challenge' };
    }

    return { safe => 0, context => 'standard', action => 'enforce' };
}

# ---------------------------------------------------------------------------
# 5. Shared-Office NAT Burst Disambiguator (#50)
# ---------------------------------------------------------------------------
sub is_office_nat_burst {
    my ($self_or_events, $maybe_events) = @_;
    my $events = (ref($self_or_events) eq __PACKAGE__) ? $maybe_events : $self_or_events;
    return { office_nat => 0, reason => 'insufficient_events' }
        unless ref($events) eq 'ARRAY' && scalar(@$events) >= 6;

    my (%uas, %users);
    my ($ok_cnt, $fail_cnt, $total) = (0, 0, 0);
    for my $ev (@$events) {
        next unless ref($ev) eq 'HASH';
        $total++;
        my $st = int($ev->{status} || 0);
        if ($st == 200 || $st == 302 || $st == 303) { $ok_cnt++; }
        elsif ($st == 401 || $st == 403 || $st == 422) { $fail_cnt++; }
        $uas{$ev->{user_agent}} = 1 if defined $ev->{user_agent} && $ev->{user_agent} ne '';
        $users{$ev->{username}} = 1 if defined $ev->{username}   && $ev->{username} ne '';
    }
    return { office_nat => 0, reason => 'no_valid_events' } unless $total >= 6;

    my $ok_ratio = $ok_cnt / $total;
    my $ua_cnt   = scalar(keys %uas);
    # Office NAT signature: >=3 distinct browser UAs AND >=40% successful logins
    if ($ua_cnt >= 3 && $ok_ratio >= 0.40) {
        return {
            office_nat   => 1,
            reason       => sprintf('Office NAT pattern (%d distinct UAs, %.0f%% login success)', $ua_cnt, $ok_ratio * 100),
            distinct_uas => $ua_cnt,
            ok_ratio     => sprintf('%.3f', $ok_ratio) + 0,
            total        => $total,
        };
    }
    return {
        office_nat   => 0,
        reason       => sprintf('Likely automated burst (%d distinct UAs, %.0f%% login success)', $ua_cnt, $ok_ratio * 100),
        distinct_uas => $ua_cnt,
        ok_ratio     => sprintf('%.3f', $ok_ratio) + 0,
        total        => $total,
    };
}

# ---------------------------------------------------------------------------
# 6. Per-Rule FP Telemetry Ledger (unbans/bans) & Top Noisiest Rules (#84)
# ---------------------------------------------------------------------------
sub record_ban {
    my ($self, $rule, $now) = @_;
    return unless defined $rule && $rule ne '';
    $now //= CORE::time();
    my $rec = $self->{_ledger}{$rule} ||= { bans => 0, unbans => 0, fp_reports => 0, shadow_hits => 0, last_ts => $now };
    $rec->{bans}++;
    $rec->{last_ts} = $now;
}

sub record_unban_fp {
    my ($self, $rule, %opts) = @_;
    $rule = 'unknown' unless defined $rule && $rule ne '';
    my $now = $opts{now} // CORE::time();
    my $rec = $self->{_ledger}{$rule} ||= { bans => 0, unbans => 0, fp_reports => 0, shadow_hits => 0, last_ts => $now };
    $rec->{unbans}++;
    $rec->{fp_reports}++;
    $rec->{last_ts} = $now;
    $self->{_verified_fps}++;
    $self->save_ledger() if defined $self->{ledger_file};
    return { %$rec };
}

sub noisy_rules_report {
    my ($self, %opts) = @_;
    my $min_bans = int($opts{min_bans} || 1);
    my $limit    = int($opts{limit}    || 25);
    my @rows;
    for my $rule (keys %{$self->{_ledger}}) {
        my $r = $self->{_ledger}{$rule};
        my $bans   = int($r->{bans} || 0);
        my $unbans = int($r->{unbans} || 0);
        next if ($bans + $unbans) < $min_bans;
        my $denom   = $bans > 0 ? $bans : $unbans;
        my $fp_rate = $denom > 0 ? ($unbans / $denom) : 0;
        my $rec_act = $fp_rate >= 0.25 && $unbans >= 3 ? 'demote_to_shadow'
                    : $fp_rate >= 0.10 && $unbans >= 2 ? 'review'
                    : 'keep';
        push @rows, {
            rule             => $rule,
            bans             => $bans,
            unbans           => $unbans,
            fp_reports       => int($r->{fp_reports} || 0),
            shadow_hits      => int($r->{shadow_hits} || 0),
            fp_rate          => sprintf('%.4f', $fp_rate) + 0,
            recommend_action => $rec_act,
            muted            => $self->is_rule_muted($rule) ? 1 : 0,
        };
    }
    @rows = sort { $b->{fp_rate} <=> $a->{fp_rate} || $b->{unbans} <=> $a->{unbans} || $a->{rule} cmp $b->{rule} } @rows;
    splice(@rows, $limit) if @rows > $limit;
    return \@rows;
}

sub load_ledger {
    my ($self, $file) = @_;
    $file //= $self->{ledger_file};
    return 0 unless defined $file && -f $file;
    my $raw = eval { TrapGuard::Config::read_text_file($file) };
    return 0 unless defined $raw && $raw ne '';
    my $data = eval { JSON::PP->new->utf8->decode($raw) };
    return 0 unless ref($data) eq 'HASH';
    $self->{_ledger}         = ref($data->{rules}) eq 'HASH' ? $data->{rules} : {};
    $self->{_verified_fps}   = int($data->{verified_fps}   || 0);
    $self->{_total_requests} = int($data->{total_requests} || 0);
    return scalar(keys %{$self->{_ledger}});
}

sub save_ledger {
    my ($self, $file) = @_;
    $file //= $self->{ledger_file};
    return 0 unless defined $file && $file ne '';
    my $payload = {
        version        => $TrapGuard::Config::VERSION,
        updated_at     => CORE::time(),
        total_requests => int($self->{_total_requests} || 0),
        verified_fps   => int($self->{_verified_fps}   || 0),
        rules          => $self->{_ledger},
    };
    my $json = JSON::PP->new->utf8->canonical->pretty->encode($payload);
    eval { TrapGuard::Config::write_file_atomic($file, $json, 0640); };
    return $@ ? 0 : 1;
}

# ---------------------------------------------------------------------------
# 7. Scoped Exclusion Generator (#82)
# ---------------------------------------------------------------------------
sub build_scoped_exclusion {
    my (%opts) = @_;
    my $path   = $opts{path}   // '';
    my $domain = $opts{domain} // '';
    my $rule   = $opts{rule}   // '';
    my $ip     = $opts{ip}     // '';

    $path =~ s/\?.*\z//; # strip volatile query parameters
    $path =~ s/[\r\n\t]+//g;
    $domain =~ s/[^a-zA-Z0-9.\-]//g;

    return { ok => 0, error => 'Path must start with / and be at least 3 chars to avoid over-broad exclusion' }
        unless $path =~ m{\A/\S{2,}};

    # Refuse overly broad root or single-segment generic exclusions
    if ($path eq '/' || $path =~ m{\A/(?:wp-admin|admin|api|login)/?\z}i) {
        return { ok => 0, error => "Refusing over-broad exclusion for '$path'; supply a specific sub-path" };
    }

    my $entry = $domain ne '' ? "$domain:$path" : $path;
    my $comment = sprintf('# unban-fp %s ip=%s rule=%s',
        scalar(gmtime()), ($ip || 'n/a'), ($rule || 'n/a'));
    return {
        ok      => 1,
        entry   => $entry,
        line    => "$comment\n$entry\n",
        scoped  => ($domain ne '' ? 'domain+path' : 'path'),
    };
}

# ---------------------------------------------------------------------------
# 8. Time-Bounded Maintenance / Deploy Audit-Only Window (#86)
# ---------------------------------------------------------------------------
sub set_maintenance_window {
    my ($self, $minutes, %opts) = @_;
    my $file = $opts{file} // $self->{maintenance_file};
    return { ok => 0, error => 'maintenance_file not configured' } unless defined $file && $file ne '';
    $minutes = int($minutes || 0);
    if ($minutes <= 0) {
        unlink($file) if -f $file;
        return { ok => 1, active => 0, until => 0 };
    }
    $minutes = 240 if $minutes > 240; # hard safety ceiling: max 4h
    my $now   = $opts{now} // CORE::time();
    my $until = $now + ($minutes * 60);
    my $data  = {
        active     => JSON::PP::true,
        started_at => $now,
        until      => $until,
        minutes    => $minutes,
        reason     => ($opts{reason} // 'scheduled_maintenance'),
    };
    TrapGuard::Config::write_file_atomic($file, JSON::PP->new->utf8->canonical->encode($data) . "\n", 0640);
    return { ok => 1, active => 1, until => $until, remaining_sec => ($until - $now), reason => $data->{reason} };
}

sub is_maintenance_active {
    my ($self, $now, $file) = @_;
    $file //= $self->{maintenance_file};
    return { active => 0, remaining_sec => 0 } unless defined $file && -f $file;
    $now //= CORE::time();
    my $raw  = eval { TrapGuard::Config::read_text_file($file) };
    my $data = eval { JSON::PP->new->utf8->decode($raw // '') };
    return { active => 0, remaining_sec => 0 } unless ref($data) eq 'HASH';
    my $until = int($data->{until} || 0);
    if ($until > $now) {
        return {
            active        => 1,
            until         => $until,
            remaining_sec => ($until - $now),
            reason        => ($data->{reason} // 'maintenance'),
        };
    }
    unlink($file);
    return { active => 0, remaining_sec => 0 };
}

# ---------------------------------------------------------------------------
# 9. Hard False-Positive SLO Calculator (<0.01% = <100 per million) (#100)
# ---------------------------------------------------------------------------
sub compute_fp_slo {
    my @args = @_;
    my $self = (defined $args[0] && ref($args[0]) eq __PACKAGE__) ? shift @args : undef;
    my %opts = @args;
    if ($self) {
        $opts{total_requests} //= $self->{_total_requests};
        $opts{verified_fps}   //= $self->{_verified_fps};
    }
    my $total = int($opts{total_requests} || 0);
    my $fps   = int($opts{verified_fps}   || 0);
    my $target_pct = defined $opts{slo_pct} ? ($opts{slo_pct} + 0) : 0.01; # 0.01%

    my $rate_pct = $total > 0 ? (($fps * 100.0) / $total) : 0.0;
    my $per_mil  = $total > 0 ? (($fps * 1_000_000.0) / $total) : 0.0;
    my $met      = ($rate_pct <= $target_pct) ? 1 : 0;
    my $grade    = $per_mil <= 10   ? 'A+'
                 : $per_mil <= 50   ? 'A'
                 : $per_mil <= 100  ? 'B'
                 : $per_mil <= 500  ? 'C'
                 : 'F';
    return {
        total_requests => $total,
        verified_fps   => $fps,
        fp_rate_pct    => sprintf('%.5f', $rate_pct) + 0,
        fp_per_million => sprintf('%.2f', $per_mil) + 0,
        slo_target_pct => $target_pct,
        slo_met        => $met,
        grade          => $grade,
    };
}

# ---------------------------------------------------------------------------
# 10. Differential SemanticWAF Upgrade Replay Evaluator (#93)
# ---------------------------------------------------------------------------
sub diff_waf_replay {
    my ($lines_or_path, %opts) = @_;
    require TrapGuard::SemanticWAF;
    require TrapGuard::LogParser;

    my $old_waf = TrapGuard::SemanticWAF->new(
        mode                     => ($opts{old_mode} // 'balance'),
        paranoia_level           => int($opts{old_pl}  || 1),
        detection_paranoia_level => int($opts{old_dpl} || 2),
    );
    my $new_waf = TrapGuard::SemanticWAF->new(
        mode                     => ($opts{new_mode} // 'balance'),
        paranoia_level           => int($opts{new_pl}  || 2),
        detection_paranoia_level => int($opts{new_dpl} || 3),
    );

    my @lines;
    if (ref($lines_or_path) eq 'ARRAY') {
        @lines = @$lines_or_path;
    } elsif (defined $lines_or_path && -r $lines_or_path) {
        my $limit = int($opts{limit} || 20000);
        if (open my $fh, '<', $lines_or_path) {
            while (my $l = <$fh>) {
                chomp $l;
                push @lines, $l;
                last if @lines >= $limit;
            }
            close $fh;
        }
    }

    my ($parsed, $unchanged, $newly_blocked, $newly_allowed) = (0, 0, 0, 0);
    my (@samples_blocked, @samples_allowed);
    my %scratch;

    for my $line (@lines) {
        my $ev = ref($line) eq 'HASH' ? $line : TrapGuard::LogParser::parse_line_into($line, 'diff', \%scratch);
        next unless ref($ev) eq 'HASH' && defined $ev->{target};
        $parsed++;
        my %req = (
            target     => $ev->{target},
            method     => ($ev->{method} // 'GET'),
            domain     => ($ev->{domain} // ''),
            user_agent => ($ev->{user_agent} // ''),
        );
        my $r_old = $old_waf->analyze_request(%req);
        my $r_new = $new_waf->analyze_request(%req);
        if ($r_old->{blocked} == $r_new->{blocked}) {
            $unchanged++;
        } elsif ($r_new->{blocked} && !$r_old->{blocked}) {
            $newly_blocked++;
            push @samples_blocked, {
                target   => substr($req{target}, 0, 140),
                new_rule => $r_new->{top_rule},
                score    => $r_new->{attack_score},
            } if @samples_blocked < 25;
        } else {
            $newly_allowed++;
            push @samples_allowed, {
                target   => substr($req{target}, 0, 140),
                old_rule => $r_old->{top_rule},
            } if @samples_allowed < 25;
        }
    }

    return {
        parsed_lines          => $parsed,
        unchanged             => $unchanged,
        newly_blocked         => $newly_blocked,
        newly_allowed         => $newly_allowed,
        safe_to_promote       => ($newly_blocked == 0 ? 1 : 0),
        newly_blocked_samples => \@samples_blocked,
        newly_allowed_samples => \@samples_allowed,
    };
}

sub summary {
    my ($self, $now) = @_;
    $now //= CORE::time();
    return {
        enabled               => $self->{enabled},
        known_good_ips        => scalar(keys %{$self->{_known_good}}),
        muted_rules           => $self->list_muted_rules($now),
        trusted_alerts_count  => scalar(@{$self->{_trusted_alerts}}),
        maintenance           => $self->is_maintenance_active($now),
        slo                   => $self->compute_fp_slo(),
        noisy_rules           => $self->noisy_rules_report(limit => 10),
    };
}

1;
