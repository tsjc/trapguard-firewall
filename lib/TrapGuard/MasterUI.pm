package TrapGuard::MasterUI;

use strict;
use warnings;
use Digest::SHA qw(hmac_sha256_hex);
use POSIX qw(strftime uname);
use JSON::PP ();

use TrapGuard::UI ();
use TrapGuard::MasterStore ();

sub _esc { return TrapGuard::UI::html_escape($_[0]); }

sub _url_q {
    my ($s) = @_;
    return '' unless defined $s;
    $s =~ s/([^A-Za-z0-9\-_.~])/sprintf('%%%02X', ord($1))/ge;
    return $s;
}

sub csrf_token {
    my ($secret, $session_key) = @_;
    return hmac_sha256_hex(($session_key || 'master'), ($secret || 'master-secret'));
}

sub verify_csrf {
    my ($secret, $provided, $session_key) = @_;
    return 0 unless defined $provided && $provided ne '';
    my $expected = csrf_token($secret, $session_key);
    return 0 if length($provided) != length($expected);
    my $diff = 0;
    for my $i (0 .. length($expected) - 1) {
        $diff |= ord(substr($provided, $i, 1)) ^ ord(substr($expected, $i, 1));
    }
    return $diff == 0 ? 1 : 0;
}

sub handle_request {
    my (%opts) = @_;
    my $store       = $opts{store};
    my $method      = uc($opts{method} // 'GET');
    my $params      = TrapGuard::UI::parse_query_string($opts{query_string} // '');
    if ($method eq 'POST' && defined $opts{body} && $opts{body} ne '') {
        my $post = TrapGuard::UI::parse_query_string($opts{body});
        $params->{$_} = $post->{$_} for keys %{$post};
    }

    my $csrf_secret = $opts{csrf_secret} || 'trapguard-master';
    my $session_key = $opts{session_key} || 'master-admin';
    my $tab         = $params->{tab} || 'blacklist';
    $tab = 'blacklist' unless $tab =~ /\A(?:blacklist|daily|lookup|rules|fleet|security)\z/;

    my @alerts;
    my $minted_token;

    if ($method eq 'POST') {
        my $action = $params->{action} // '';
        if (!verify_csrf($csrf_secret, $params->{csrf_token}, $session_key)) {
            push @alerts, { type => 'danger', text => 'Security token verification failed. Please reload and try again.' };
        }
        elsif ($action eq 'master_ban') {
            my $raw_ip = $params->{ip}     // '';
            my $reason = $params->{reason} // 'master-manual-block';
            my ($ok, $res) = $store->set_ip_status($raw_ip, 'blocked', $reason, 'master-panel');
            push @alerts, {
                type => ($ok ? 'success' : 'danger'),
                text => $ok ? "Added / approved $res on Master Blacklist." : $res,
            };
        }
        elsif ($action eq 'master_unban') {
            my $raw_ip = $params->{ip} // '';
            my ($ok, $res) = $store->set_ip_status($raw_ip, 'unbanned', 'master-unban', 'master-panel');
            push @alerts, {
                type => ($ok ? 'success' : 'danger'),
                text => $ok ? "Marked $res as unbanned in Master Blacklist." : $res,
            };
        }
        elsif ($action eq 'save_master_rules') {
            $tab = 'rules';
            my ($ok, $msg) = $store->save_master_rules($params->{rules_text} // '');
            push @alerts, { type => ($ok ? 'success' : 'danger'), text => $msg };
        }
        elsif ($action eq 'token_op') {
            $tab = 'fleet';
            my ($ok, $msg) = $store->update_token_state($params->{token_id} // '', $params->{op} // '');
            push @alerts, { type => ($ok ? 'success' : 'danger'), text => $msg };
        }
        elsif ($action eq 'mint_token') {
            $tab = 'fleet';
            my $res = $store->register_server_token({
                node       => $params->{node}       // '',
                trust_tier => $params->{trust_tier} // 'trusted',
                platform   => 'Admin-Provisioned',
            }, admin_mint => 1);
            if ($res->{ok}) {
                $minted_token = $res;
                push @alerts, { type => 'success', text => "Minted unique token $res->{token_id} for server '$res->{node}' ($res->{trust_tier}). Copy credentials below — shown once!" };
            }
            else {
                push @alerts, { type => 'danger', text => ($res->{reason} || $res->{error} || 'Failed to mint token') };
            }
        }
        elsif ($action eq 'save_security') {
            $tab = 'security';
            my ($ok, $msg) = $store->save_security_settings({
                open_registration         => ($params->{open_registration}       ? 1 : 0),
                require_log_proof         => ($params->{require_log_proof}       ? 1 : 0),
                auto_blacklist_flooders   => ($params->{auto_blacklist_flooders} ? 1 : 0),
                quorum_required           => $params->{quorum_required},
                probation_per_min         => $params->{probation_per_min},
                probation_per_hour        => $params->{probation_per_hour},
                probation_per_day         => $params->{probation_per_day},
                trusted_per_min           => $params->{trusted_per_min},
                trusted_per_hour          => $params->{trusted_per_hour},
                trusted_per_day           => $params->{trusted_per_day},
                dup_cooldown_sec          => $params->{dup_cooldown_sec},
                submitter_block_threshold => $params->{submitter_block_threshold},
                reg_per_ip_24h            => $params->{reg_per_ip_24h},
            });
            push @alerts, { type => ($ok ? 'success' : 'danger'), text => $msg };
        }
        elsif ($action eq 'save_allowlist') {
            $tab = 'security';
            my ($ok, $msg) = $store->save_master_allowlist($params->{allowlist_text} // '');
            push @alerts, { type => ($ok ? 'success' : 'danger'), text => $msg };
        }
        elsif ($action eq 'unblock_submitter') {
            $tab = 'security';
            my ($ok, $msg) = $store->unblock_submitter_ip($params->{ip} // '');
            push @alerts, { type => ($ok ? 'success' : 'danger'), text => $msg };
        }
    }

    my $stats      = $store->compute_stats();
    my $days       = $store->list_days();
    my $nodes      = $store->list_nodes();
    my $tokens     = $store->list_tokens();
    my $sec_cfg    = $store->get_security_settings();
    my $allowlist  = $store->get_master_allowlist();
    my $sub_blocks = $store->list_submitter_blocks();
    my $today      = $stats->{today_date};
    my $sel_date   = $params->{date} || (@{$days} ? $days->[0]{date} : $today);
    $sel_date      = $today unless $sel_date =~ /\A\d{4}-\d{2}-\d{2}\z/;

    my $search     = $params->{search} // '';
    my $server     = $params->{server} // 'all';
    my $status_flt = $params->{status} // 'all';
    my $action_flt = $params->{filter_action} // 'all';

    my $blacklist  = ($tab eq 'blacklist')
        ? $store->query_blacklist(search => $search, server => $server, status => $status_flt, limit => 250)
        : [];

    my $day_events = ($tab eq 'daily')
        ? $store->read_day($sel_date, search => $search, server => $server, action => $action_flt, limit => 500)
        : [];

    my $lookup_ip  = $params->{ip} // '';
    $lookup_ip     =~ s/\A\s+|\s+\z//g;
    my $lookup_res = ($tab eq 'lookup' && $lookup_ip ne '')
        ? $store->lookup_ip($lookup_ip, limit => 500)
        : undef;

    my ($master_rules_text, $master_rules_meta) = $store->get_master_rules();
    my (undef, $hostname) = uname();

    return {
        tab               => $tab,
        alerts            => \@alerts,
        hostname          => $hostname || 'master',
        stats             => $stats,
        days              => $days,
        store_data_dir    => $store->{data_dir},
        nodes             => $nodes,
        tokens            => $tokens,
        minted_token      => $minted_token,
        security_settings => $sec_cfg,
        master_allowlist  => $allowlist,
        submitter_blocks  => $sub_blocks,
        sel_date          => $sel_date,
        blacklist         => $blacklist,
        day_events        => $day_events,
        lookup_ip         => $lookup_ip,
        lookup_res        => $lookup_res,
        master_rules_text => $master_rules_text,
        master_rules_meta => $master_rules_meta,
        search            => $search,
        server      => $server,
        status_flt  => $status_flt,
        action_flt  => $action_flt,
        csrf_token  => csrf_token($csrf_secret, $session_key),
        auth_token  => $opts{auth_token},
        agent_key   => $opts{agent_key} || '',
        public_url  => $opts{public_url} || 'http://YOUR-MASTER-IP:8383',
    };
}

sub _href {
    my ($st, %q) = @_;
    $q{token} = $st->{auth_token} if defined $st->{auth_token} && $st->{auth_token} ne '';
    my @pairs = map { _url_q($_) . '=' . _url_q($q{$_}) } grep { defined $q{$_} && $q{$_} ne '' } sort keys %q;
    return '/?' . join('&amp;', @pairs);
}

sub _hid_auth {
    my ($st) = @_;
    return '' unless defined $st->{auth_token} && $st->{auth_token} ne '';
    return '<input type="hidden" name="token" value="' . _esc($st->{auth_token}) . '">';
}

sub _short_ts {
    my ($iso) = @_;
    return '-' unless defined $iso && $iso ne '';
    my $s = $iso;
    $s =~ s/\A\d{4}-//;
    $s =~ s/T/ /;
    $s =~ s/Z\z//;
    return $s;
}

sub render_page {
    my ($st) = @_;
    my $stats = $st->{stats};
    my $tab   = $st->{tab};
    my $csrf  = _esc($st->{csrf_token});
    my $hauth = _hid_auth($st);
    my $shield = TrapGuard::UI::_shield_svg(36);
    my $base_css = TrapGuard::UI::_styles();

    my $body = $base_css . _master_styles();
    $body .= '<div class="tg-wrap">';

    # Hero Command Header
    $body .= '<div class="tg-hero">';
    $body .= '<div class="tg-hero-main">';
    $body .= '<div class="tg-brand">';
    $body .= '<div class="tg-logo">' . $shield . '</div>';
    $body .= '<div>';
    $body .= '<div class="tg-title-row"><h1 class="tg-title">TrapGuard Master Blacklist</h1>'
           . '<span class="tg-edition">Central Fleet Server · ' . _esc($st->{hostname}) . '</span></div>';
    $body .= '<p class="tg-subtitle">Centralized blacklist log, daily attack archives, and instant IP threat history across every cPanel &amp; standalone node.</p>';
    $body .= '</div></div>';
    $body .= '<div class="tg-status-strip">'
           . '<span class="tg-pill tg-pill-ok"><span class="tg-dot tg-dot-ok"></span>Master Online</span>'
           . '<span class="tg-pill tg-pill-active">' . int($stats->{active_blacklisted}) . ' Active Blacklisted IPs</span>'
           . '<span class="tg-pill tg-pill-info">' . int($stats->{connected_nodes}) . ' Reporting Server' . ($stats->{connected_nodes} == 1 ? '' : 's') . '</span>'
           . '<span class="tg-pill tg-pill-slate">' . int($stats->{total_days}) . ' Day' . ($stats->{total_days} == 1 ? '' : 's') . ' Archived</span>'
           . '</div>';
    $body .= '</div>';

    $body .= '<div class="tg-hero-actions">';
    my $tok_q = (defined $st->{auth_token} && $st->{auth_token} ne '') ? ('?token=' . _url_q($st->{auth_token})) : '';
    my $ref_u = _href($st, tab => $tab);
    my $ref_svg = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" style="margin-right:6px" aria-hidden="true"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>';
    $body .= '<a href="' . $ref_u . '" class="tg-btn tg-btn-primary" onclick="event.preventDefault();window.location.href=this.href+\'&_r=\'+Date.now();">' . $ref_svg . 'Refresh Blocks</a>';
    $body .= '<button type="button" id="tg-master-autoref" class="tg-btn tg-btn-ghost" onclick="tgToggleMasterAutoRef()">Auto-Refresh: OFF</button>';
    $body .= '<a href="/api/v1/blacklist.txt' . $tok_q . '" class="tg-btn tg-btn-ghost">Export .TXT</a>';
    $body .= '<a href="/api/v1/blacklist.json' . $tok_q . '" class="tg-btn tg-btn-ghost">Export .JSON</a>';
    $body .= '<a href="/logout" class="tg-btn tg-btn-ghost">Sign Out</a>';
    $body .= '</div></div>';

    # Alerts
    for my $al (@{$st->{alerts}}) {
        my $cls = 'tg-alert-' . _esc($al->{type} || 'info');
        $body .= '<div class="tg-alert ' . $cls . '">' . _esc($al->{text}) . '</div>';
    }

    # KPI Strip
    $body .= '<div class="tg-metrics">';
    $body .= TrapGuard::UI::_metric_card('Master Blacklist',  int($stats->{active_blacklisted}), 'danger',  int($stats->{total_unique_ips}) . ' total IPs seen');
    $body .= TrapGuard::UI::_metric_card('Blocked Today',     int($stats->{today_blocks}),       'warn',    $stats->{today_date} . ' UTC');
    $body .= TrapGuard::UI::_metric_card('Total Incidents',   int($stats->{total_hits}),         'primary', 'Across all servers');
    $body .= TrapGuard::UI::_metric_card('Reporting Servers', int($stats->{connected_nodes}),    'ok',      'cPanel & standalone');
    $body .= TrapGuard::UI::_metric_card('Daily Log Archive', int($stats->{total_days}),         'info',    'Per-day UTC logs');
    $body .= '</div>';

    # Navigation Tabs
    my $rmeta = $st->{master_rules_meta} || {};
    my @tabs = (
        ['blacklist', 'Master Blacklist',        int($stats->{active_blacklisted})],
        ['daily',     'Daily Logs',              int($stats->{total_days})],
        ['lookup',    'IP Lookup',               undef],
        ['rules',     'Master Rules',            int($rmeta->{rule_count} || 0)],
        ['fleet',     'Registered Servers',      int($stats->{connected_nodes})],
        ['security',  'Anti-Abuse & Quotas',     int($stats->{blocked_submitters} || 0)],
    );
    $body .= '<nav class="tg-tabs">';
    for my $t (@tabs) {
        my $active = ($tab eq $t->[0]) ? ' tg-tab-active' : '';
        my $chip = defined $t->[2] ? '<span class="tg-tab-count">' . int($t->[2]) . '</span>' : '';
        $body .= '<a class="tg-tab' . $active . '" href="' . _href($st, tab => $t->[0]) . '">' . $t->[1] . $chip . '</a>';
    }
    $body .= '</nav>';

    $body .= '<div class="tg-panel">';
    if ($tab eq 'blacklist') {
        $body .= _render_blacklist_tab($st, $csrf, $hauth);
    }
    elsif ($tab eq 'daily') {
        $body .= _render_daily_tab($st, $csrf, $hauth);
    }
    elsif ($tab eq 'lookup') {
        $body .= _render_lookup_tab($st, $csrf, $hauth);
    }
    elsif ($tab eq 'rules') {
        $body .= _render_master_rules_tab($st, $csrf, $hauth);
    }
    elsif ($tab eq 'fleet') {
        $body .= _render_fleet_tab($st, $csrf, $hauth);
    }
    elsif ($tab eq 'security') {
        $body .= _render_security_tab($st, $csrf, $hauth);
    }
    $body .= '</div></div>';
    $body .= '<script>(function(){var k="tg_master_autoref",t=null,b=document.getElementById("tg-master-autoref");function sync(){if(!b)return;var on=sessionStorage.getItem(k)==="1";b.textContent=on?"Auto-Refresh: ON (15s)":"Auto-Refresh: OFF";b.style.borderColor=on?"#10b981":"";b.style.color=on?"#6ee7b7":"";if(t){clearInterval(t);t=null;}if(on){t=setInterval(function(){if(document.activeElement&&(document.activeElement.tagName==="INPUT"||document.activeElement.tagName==="TEXTAREA"))return;window.location.reload();},15000);}}window.tgToggleMasterAutoRef=function(){sessionStorage.setItem(k,sessionStorage.getItem(k)==="1"?"0":"1");sync();};sync();})();</script>';

    return <<"HTML";
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>TrapGuard Master Blacklist Server</title>
</head>
<body class="tg-standalone-body">
$body
</body>
</html>
HTML
}

sub _render_blacklist_tab {
    my ($st, $csrf, $hauth) = @_;
    my $nodes = $st->{nodes} || [];

    my $out = '<div class="tg-grid-2 tg-mb">';

    # Filter card
    $out .= '<div class="tg-card tg-card-compact">';
    $out .= '<div class="tg-card-kicker">Search Master Blacklist</div>';
    $out .= '<form method="get" action="/" class="tg-row-form">';
    $out .= $hauth;
    $out .= '<input type="hidden" name="tab" value="blacklist">';
    $out .= '<input type="text" name="search" value="' . _esc($st->{search}) . '" placeholder="IP, rule, path, domain, server..." class="tg-input tg-grow">';
    $out .= '<select name="status" class="tg-select">';
    for my $o (['all', 'All Status'], ['blocked', 'Blacklisted'], ['unbanned', 'Unbanned']) {
        my $sel = ($st->{status_flt} eq $o->[0]) ? ' selected' : '';
        $out .= '<option value="' . $o->[0] . '"' . $sel . '>' . $o->[1] . '</option>';
    }
    $out .= '</select>';
    if (@{$nodes}) {
        $out .= '<select name="server" class="tg-select"><option value="all">All Servers</option>';
        for my $nd (@{$nodes}) {
            my $sel = (lc($st->{server}) eq lc($nd->{node})) ? ' selected' : '';
            $out .= '<option value="' . _esc($nd->{node}) . '"' . $sel . '>' . _esc($nd->{node}) . '</option>';
        }
        $out .= '</select>';
    }
    $out .= '<button type="submit" class="tg-btn tg-btn-primary">Filter</button>';
    $out .= '<a href="' . _href($st, tab => 'blacklist') . '" class="tg-btn tg-btn-secondary">Reset</a>';
    $out .= '</form></div>';

    # Quick manual blacklist / lookup card
    $out .= '<div class="tg-card tg-card-compact">';
    $out .= '<div class="tg-card-kicker">Add IP to Master Blacklist</div>';
    $out .= '<form method="post" action="/" class="tg-row-form">';
    $out .= $hauth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="blacklist">';
    $out .= '<input type="hidden" name="action" value="master_ban">';
    $out .= '<input type="text" name="ip" placeholder="IPv4 or IPv6 address" class="tg-input tg-grow">';
    $out .= '<input type="text" name="reason" placeholder="Reason (e.g. credential-stuffing)" class="tg-input" style="max-width:210px">';
    $out .= '<button type="submit" class="tg-btn tg-btn-danger">Blacklist IP</button>';
    $out .= '</form></div>';
    $out .= '</div>';

    my $rows = $st->{blacklist} || [];
    if (!@{$rows}) {
        $out .= '<div class="tg-empty"><div class="tg-empty-title">Master Blacklist is empty</div>'
              . '<div class="tg-empty-sub">Connect your cPanel and standalone TrapGuard servers (see the Connected Fleet &amp; Setup tab) and every blocked IP will stream here automatically.</div></div>';
        return $out;
    }

    my $geo_map = TrapGuard::UI::resolve_ip_countries($st->{store_data_dir}, [ map { $_->{ip} } @{$rows} ]);

    $out .= '<div class="tg-table-wrap"><table class="tg-table">';
    $out .= '<thead><tr>'
          . '<th>IP Address &amp; Region</th><th>Status &amp; Hits</th><th>Why Blocked (Reasons &amp; Last Path)</th>'
          . '<th>Servers Hit</th><th>Last Seen (UTC)</th><th style="text-align:right">Actions</th>'
          . '</tr></thead><tbody>';

    for my $r (@{$rows}) {
        my $ip_esc = _esc($r->{ip});
        my $is_bl  = (($r->{status} // '') eq 'blocked');
        my $st_b   = $is_bl
            ? '<span class="tg-badge tg-badge-danger">BLACKLISTED</span>'
            : '<span class="tg-badge tg-badge-ok">' . _esc(uc($r->{status} // 'unbanned')) . '</span>';

        my $cc       = $r->{country_code} || ($geo_map->{$r->{ip}} ? $geo_map->{$r->{ip}}{cc}      : '');
        my $cname    = $r->{country}      || ($geo_map->{$r->{ip}} ? $geo_map->{$r->{ip}}{country} : '');
        my $geo_chip = TrapGuard::UI::_country_badge($cc, $cname);

        my $reasons_html = join(' ', map { '<span class="tg-rule-chip">' . _esc($_) . '</span>' } @{$r->{reasons} || [$r->{last_reason} // '-']});
        my $servers_html = join(' ', map { '<span class="tg-chip">' . _esc($_) . '</span>' } @{$r->{servers} || []});
        my $lookup_href  = _href($st, tab => 'lookup', ip => $r->{ip});

        $out .= '<tr>';
        $out .= '<td class="tg-nowrap"><a class="tg-ip-link tg-mono" href="' . $lookup_href . '"><strong>' . $ip_esc . '</strong></a>'
              . ($geo_chip ne '' ? '<div style="margin-top:3px">' . $geo_chip . '</div>' : '')
              . '<div class="tg-subline">First: ' . _esc(_short_ts($r->{first_seen})) . '</div></td>';
        $out .= '<td class="tg-nowrap">' . $st_b . '<div class="tg-subline"><strong>' . int($r->{hit_count} || 0) . '</strong> hit(s) · ' . _esc(uc($r->{last_driver} // '-')) . '</div></td>';
        $out .= '<td class="tg-break"><div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:3px">' . $reasons_html . '</div>'
              . '<div class="tg-subline tg-mono">' . _esc($r->{last_path} // '') . ' <span class="tg-dim">on ' . _esc($r->{last_domain} // '') . '</span></div></td>';
        $out .= '<td><div style="display:flex;flex-wrap:wrap;gap:4px">' . $servers_html . '</div></td>';
        $out .= '<td class="tg-mono tg-nowrap tg-dim" title="' . _esc($r->{last_seen}) . '">' . _esc(_short_ts($r->{last_seen})) . '</td>';
        $out .= '<td class="tg-nowrap" style="text-align:right">';
        $out .= '<a href="' . $lookup_href . '" class="tg-btn tg-btn-xs tg-btn-primary">History</a> ';
        if ($is_bl) {
            $out .= '<form method="post" action="/" class="tg-inline-form">' . $hauth
                  . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                  . '<input type="hidden" name="tab" value="blacklist">'
                  . '<input type="hidden" name="action" value="master_unban">'
                  . '<input type="hidden" name="ip" value="' . $ip_esc . '">'
                  . '<button type="submit" class="tg-btn tg-btn-xs tg-btn-secondary">Mark Unbanned</button></form>';
        }
        else {
            $out .= '<form method="post" action="/" class="tg-inline-form">' . $hauth
                  . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                  . '<input type="hidden" name="tab" value="blacklist">'
                  . '<input type="hidden" name="action" value="master_ban">'
                  . '<input type="hidden" name="ip" value="' . $ip_esc . '">'
                  . '<input type="hidden" name="reason" value="re-blacklisted">'
                  . '<button type="submit" class="tg-btn tg-btn-xs tg-btn-danger">Re-Block</button></form>';
        }
        $out .= '</td></tr>';
    }

    $out .= '</tbody></table></div>';
    return $out;
}

sub _render_daily_tab {
    my ($st, $csrf, $hauth) = @_;
    my $days   = $st->{days} || [];
    my $sel    = $st->{sel_date};
    my $events = $st->{day_events} || [];
    my $nodes  = $st->{nodes} || [];

    my $out = '<div class="tg-daily-layout">';

    # Left: Per-Day Archive Sidebar
    $out .= '<div class="tg-card tg-day-sidebar">';
    $out .= '<h3>Daily Log Archive</h3>';
    $out .= '<p class="tg-help">Select any UTC day to inspect all blocks and reasons recorded on that date.</p>';
    if (!@{$days}) {
        $out .= '<div class="tg-muted" style="font-size:13px">No daily logs recorded yet.</div>';
    }
    else {
        $out .= '<div class="tg-day-list">';
        for my $d (@{$days}) {
            my $act = ($d->{date} eq $sel) ? ' tg-day-active' : '';
            $out .= '<a class="tg-day-item' . $act . '" href="' . _href($st, tab => 'daily', date => $d->{date}) . '">'
                  . '<div><strong class="tg-mono">' . _esc($d->{date}) . '</strong>'
                  . '<div class="tg-day-sub">' . int($d->{unique_ips}) . ' unique IP(s)</div></div>'
                  . '<span class="tg-badge ' . ($d->{date} eq $sel ? 'tg-badge-info' : 'tg-badge-muted') . '">' . int($d->{events}) . '</span>'
                  . '</a>';
        }
        $out .= '</div>';
    }
    $out .= '</div>';

    # Right: Selected Day's Complete Log
    $out .= '<div class="tg-day-main">';
    $out .= '<div class="tg-card tg-card-compact tg-mb">';
    $out .= '<div class="tg-card-head" style="margin-bottom:8px"><div>'
          . '<h3>Daily Log for <span class="tg-mono">' . _esc($sel) . '</span> (UTC)</h3>'
          . '<p class="tg-help" style="margin-bottom:0">Showing ' . scalar(@{$events}) . ' event(s) logged on ' . _esc($sel) . '.</p>'
          . '</div></div>';
    $out .= '<form method="get" action="/" class="tg-row-form">';
    $out .= $hauth;
    $out .= '<input type="hidden" name="tab" value="daily">';
    $out .= '<input type="hidden" name="date" value="' . _esc($sel) . '">';
    $out .= '<input type="text" name="search" value="' . _esc($st->{search}) . '" placeholder="Filter IP, path, reason, UA..." class="tg-input tg-grow">';
    if (@{$nodes}) {
        $out .= '<select name="server" class="tg-select"><option value="all">All Servers</option>';
        for my $nd (@{$nodes}) {
            my $s = (lc($st->{server}) eq lc($nd->{node})) ? ' selected' : '';
            $out .= '<option value="' . _esc($nd->{node}) . '"' . $s . '>' . _esc($nd->{node}) . '</option>';
        }
        $out .= '</select>';
    }
    $out .= '<button type="submit" class="tg-btn tg-btn-primary">Filter Day</button>';
    $out .= '</form></div>';

    if (!@{$events}) {
        $out .= '<div class="tg-empty"><div class="tg-empty-title">No events recorded for ' . _esc($sel) . '</div></div>';
    }
    else {
        $out .= '<div class="tg-table-wrap"><table class="tg-table">';
        $out .= '<thead><tr><th>Time (UTC)</th><th>Server &amp; IP</th><th>Target &amp; Path</th><th>Why Blocked (Rule &amp; Action)</th></tr></thead><tbody>';
        for my $ev (@{$events}) {
            my $act = $ev->{action} // '';
            my $bc  = ($act eq 'permanent' || $act eq 'manual') ? 'tg-badge-danger'
                    : $act eq 'temporary' ? 'tg-badge-warn'
                    : $act eq 'unban'     ? 'tg-badge-ok'
                    : 'tg-badge-info';
            my $t = $ev->{iso_time} // '';
            $t =~ s/\A\d{4}-\d{2}-\d{2}T//;
            $t =~ s/Z\z//;
            my $lhref = _href($st, tab => 'lookup', ip => $ev->{ip});

            $out .= '<tr>';
            $out .= '<td class="tg-mono tg-nowrap tg-dim">' . _esc($t) . '</td>';
            $out .= '<td class="tg-nowrap"><a class="tg-ip-link tg-mono" href="' . $lhref . '"><strong>' . _esc($ev->{ip}) . '</strong></a>'
                  . '<div style="margin-top:3px"><span class="tg-chip">' . _esc($ev->{node}) . '</span></div></td>';
            $out .= '<td class="tg-break" title="' . _esc($ev->{user_agent} // '') . '">'
                  . '<div class="tg-mono"><strong>' . _esc($ev->{path}) . '</strong></div>'
                  . '<div class="tg-subline">' . _esc($ev->{domain})
                  . ($ev->{status} ? ' · HTTP ' . int($ev->{status}) : '')
                  . ($ev->{user_agent} ? ' · UA: ' . _esc(substr($ev->{user_agent}, 0, 52)) : '')
                  . '</div></td>';
            $out .= '<td><div style="margin-bottom:4px"><span class="tg-badge ' . $bc . '">' . _esc(uc($act)) . '</span> '
                  . '<span class="tg-chip">' . _esc(uc($ev->{driver} // '-')) . '</span></div>'
                  . '<span class="tg-rule-chip">' . _esc($ev->{reason} // $ev->{rule} // '-') . '</span></td>';
            $out .= '</tr>';
        }
        $out .= '</tbody></table></div>';
    }

    $out .= '</div></div>';
    return $out;
}

sub _render_lookup_tab {
    my ($st, $csrf, $hauth) = @_;
    my $out = '<div class="tg-card">';
    $out .= '<h3>IP Address Lookup &amp; Full Fleet History</h3>';
    $out .= '<p class="tg-help">Enter any IPv4 or IPv6 address to inspect its current blacklist status, every server it attacked, and its complete chronological block history with exact reasons.</p>';
    $out .= '<form method="get" action="/" class="tg-row-form">';
    $out .= $hauth;
    $out .= '<input type="hidden" name="tab" value="lookup">';
    $out .= '<input type="text" name="ip" value="' . _esc($st->{lookup_ip}) . '" placeholder="Enter IPv4 or IPv6 (e.g. 185.220.101.44 or 2001:db8::9)" class="tg-input tg-grow tg-mono" autofocus>';
    $out .= '<button type="submit" class="tg-btn tg-btn-primary">Lookup IP History</button>';
    $out .= '</form></div>';

    my $lr = $st->{lookup_res};
    return $out unless defined $lr;

    if (!$lr->{valid}) {
        $out .= '<div class="tg-alert tg-alert-danger">' . _esc($lr->{error}) . '</div>';
        return $out;
    }

    if (!$lr->{found}) {
        $out .= '<div class="tg-empty"><div class="tg-empty-title">No record found for <span class="tg-mono">' . _esc($lr->{ip}) . '</span></div>'
              . '<div class="tg-empty-sub">This IP has never been reported or blocked by any server in your TrapGuard fleet.</div></div>';
        return $out;
    }

    my $sum  = $lr->{summary} || {};
    my $hist = $lr->{history} || [];
    my $is_bl = (($sum->{status} // '') eq 'blocked');

    # Rich IP Intelligence Summary Card
    $out .= '<div class="tg-card">';
    $out .= '<div class="tg-card-head"><div>';
    $out .= '<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">'
          . '<h3 class="tg-mono" style="margin:0;font-size:20px">' . _esc($lr->{ip}) . '</h3>'
          . ($is_bl ? '<span class="tg-badge tg-badge-danger">BLACKLISTED</span>' : '<span class="tg-badge tg-badge-ok">' . _esc(uc($sum->{status} // 'clean')) . '</span>')
          . '</div>';
    $out .= '<p class="tg-help" style="margin-top:4px;margin-bottom:0">First seen <code>' . _esc($sum->{first_seen} // '-') . '</code> &middot; Last seen <code>' . _esc($sum->{last_seen} // '-') . '</code> &middot; <strong>' . scalar(@{$hist}) . '</strong> recorded event(s)</p>';
    $out .= '</div>';

    $out .= '<form method="post" action="/" class="tg-inline-form">' . $hauth
          . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
          . '<input type="hidden" name="tab" value="lookup">'
          . '<input type="hidden" name="ip" value="' . _esc($lr->{ip}) . '">'
          . ($is_bl
              ? '<input type="hidden" name="action" value="master_unban"><button type="submit" class="tg-btn tg-btn-secondary">Mark Unbanned</button>'
              : '<input type="hidden" name="action" value="master_ban"><input type="hidden" name="reason" value="re-blacklisted"><button type="submit" class="tg-btn tg-btn-danger">Add to Master Blacklist</button>')
          . '</form></div>';

    $out .= '<div class="tg-grid-2" style="margin-top:12px">';
    $out .= '<div><div class="tg-card-kicker">Servers Attacked (' . scalar(@{$sum->{servers} || []}) . ')</div>'
          . '<div class="tg-cf-chips">' . join('', map { '<span class="tg-chip">' . _esc($_) . '</span>' } @{$sum->{servers} || []}) . '</div></div>';
    $out .= '<div><div class="tg-card-kicker">All Reasons / Triggered Rules (' . scalar(@{$sum->{reasons} || []}) . ')</div>'
          . '<div class="tg-cf-chips">' . join('', map { '<span class="tg-rule-chip">' . _esc($_) . '</span>' } @{$sum->{reasons} || []}) . '</div></div>';
    $out .= '</div></div>';

    # Full Chronological Timeline Table
    $out .= '<div class="tg-card">';
    $out .= '<h3>Complete Chronological Incident History</h3>';
    $out .= '<div class="tg-table-wrap"><table class="tg-table">';
    $out .= '<thead><tr><th>Date &amp; Time (UTC)</th><th>Server</th><th>Action &amp; Backend</th><th>Target &amp; Path</th><th>Why Blocked &amp; Details</th></tr></thead><tbody>';

    for my $ev (@{$hist}) {
        my $act = $ev->{action} // '';
        my $bc  = ($act eq 'permanent' || $act eq 'manual') ? 'tg-badge-danger'
                : $act eq 'temporary' ? 'tg-badge-warn'
                : $act eq 'unban'     ? 'tg-badge-ok'
                : 'tg-badge-info';
        my $day_href = _href($st, tab => 'daily', date => ($ev->{day} // ''));

        $out .= '<tr>';
        $out .= '<td class="tg-mono tg-nowrap"><a class="tg-ip-link" href="' . $day_href . '">' . _esc($ev->{iso_time} // '') . '</a></td>';
        $out .= '<td class="tg-nowrap"><span class="tg-chip">' . _esc($ev->{node} // '-') . '</span></td>';
        $out .= '<td class="tg-nowrap"><span class="tg-badge ' . $bc . '">' . _esc(uc($act)) . '</span> '
              . '<span class="tg-chip">' . _esc(uc($ev->{driver} // '-')) . '</span></td>';
        $out .= '<td class="tg-break"><div class="tg-mono"><strong>' . _esc($ev->{path} // '-') . '</strong></div>'
              . '<div class="tg-subline">' . _esc($ev->{domain} // '-') . ($ev->{status} ? ' · HTTP ' . int($ev->{status}) : '') . '</div></td>';
        $out .= '<td class="tg-break"><span class="tg-rule-chip">' . _esc($ev->{reason} // $ev->{rule} // '-') . '</span>'
              . ($ev->{user_agent} ? '<div class="tg-subline">UA: <span class="tg-mono">' . _esc($ev->{user_agent}) . '</span></div>' : '')
              . ($ev->{message}    ? '<div class="tg-subline tg-dim">' . _esc($ev->{message}) . '</div>' : '')
              . '</td>';
        $out .= '</tr>';
    }

    $out .= '</tbody></table></div></div>';
    return $out;
}

sub _render_master_rules_tab {
    my ($st, $csrf, $hauth) = @_;
    my $meta = $st->{master_rules_meta} || {};
    my $sha  = substr($meta->{sha256} // '-', 0, 16);
    my $upd  = $meta->{updated_at} // '-';
    my $cnt  = int($meta->{rule_count} || 0);

    my $out = '<div class="tg-card">';
    $out .= '<div class="tg-card-head"><div>'
          . '<h3>Published Master Rules List</h3>'
          . '<p class="tg-help">Every TrapGuard server checks <code>/feeds/rules.txt</code> daily (around midnight UTC) and automatically pulls updates while preserving each server&apos;s own local custom rules. Every rule is validated before publishing.</p>'
          . '<div class="tg-badges">'
          . '<span class="tg-badge tg-badge-ok">' . $cnt . ' Active Rules</span>'
          . '<span class="tg-badge tg-badge-info">SHA-256: ' . _esc($sha) . '</span>'
          . '<span class="tg-badge tg-badge-muted">Updated: ' . _esc($upd) . '</span>'
          . '</div></div>'
          . '<a class="tg-btn tg-btn-secondary" href="/feeds/rules.txt">View Raw rules.txt</a>'
          . '</div>';

    $out .= '<form method="post" action="/">';
    $out .= $hauth;
    $out .= '<input type="hidden" name="csrf_token" value="' . $csrf . '">';
    $out .= '<input type="hidden" name="tab" value="rules">';
    $out .= '<input type="hidden" name="action" value="save_master_rules">';
    $out .= '<textarea name="rules_text" rows="24" class="tg-code-editor">' . _esc($st->{master_rules_text}) . '</textarea>';
    $out .= '<div class="tg-form-actions"><button type="submit" class="tg-btn tg-btn-primary">Validate &amp; Publish Master Rules</button></div>';
    $out .= '</form></div>';
    return $out;
}

sub _render_fleet_tab {
    my ($st, $csrf, $hauth) = @_;
    my $nodes  = $st->{nodes}  || [];
    my $tokens = $st->{tokens} || [];
    my $minted = $st->{minted_token};
    my $url    = _esc($st->{public_url});
    my $akey   = _esc($st->{agent_key});
    my $now    = time();

    my $out = '';
    if (ref($minted) eq 'HASH') {
        $out .= '<div class="tg-card" style="border-left:4px solid #059669">'
              . '<h3>Newly Minted Unique Server Credentials (Shown Once!)</h3>'
              . '<div class="tg-kv-list">'
              . TrapGuard::UI::_kv_row('Server Node',        $minted->{node})
              . TrapGuard::UI::_kv_row('Token ID',           $minted->{token_id})
              . TrapGuard::UI::_kv_row('Unique Server Token (master_api_key)', $minted->{token})
              . TrapGuard::UI::_kv_row('HMAC Signing Secret (master_signing_secret)', $minted->{signing_secret})
              . TrapGuard::UI::_kv_row('Trust Tier',         uc($minted->{trust_tier}))
              . '</div></div>';
    }

    $out .= '<div class="tg-card">';
    $out .= '<h3>Unique Per-Install Server Tokens &amp; Quotas</h3>';
    $out .= '<p class="tg-help">Each server generates a unique HMAC-signed token when it installs. Self-registered servers start in <strong>PROBATION</strong> (strict throttling + multi-subnet quorum before public listing) until promoted to <strong>TRUSTED</strong>.</p>';
    if (@{$tokens}) {
        $out .= '<div class="tg-table-wrap"><table class="tg-table">';
        $out .= '<thead><tr><th>Server &amp; Token ID</th><th>Tier &amp; Status</th><th>Quota (Hr / Day)</th><th>Accepted / Rejected / Strikes</th><th style="text-align:right">Controls</th></tr></thead><tbody>';
        for my $t (@{$tokens}) {
            my $tier_b = ($t->{trust_tier} // '') eq 'trusted'
                ? '<span class="tg-badge tg-badge-ok">TRUSTED</span>'
                : '<span class="tg-badge tg-badge-warn">PROBATION</span>';
            my $st_b = ($t->{status} // '') eq 'active'
                ? '<span class="tg-badge tg-badge-info">ACTIVE</span>'
                : '<span class="tg-badge tg-badge-danger">' . _esc(uc($t->{status} // 'REVOKED')) . '</span>';
            my $tid = _esc($t->{token_id});
            $out .= '<tr>'
                  . '<td class="tg-nowrap"><strong class="tg-mono">' . _esc($t->{node}) . '</strong>'
                  . '<div class="tg-subline tg-mono">' . $tid . ' · ' . _esc($t->{registered_ip} || '-') . '</div></td>'
                  . '<td class="tg-nowrap">' . $tier_b . ' ' . $st_b
                  . ($t->{suspend_reason} ? '<div class="tg-subline">' . _esc($t->{suspend_reason}) . '</div>' : '') . '</td>'
                  . '<td class="tg-mono tg-nowrap">' . int($t->{used_hour} || 0) . '/' . int($t->{limit_hour} || 0) . ' hr · ' . int($t->{used_day} || 0) . '/' . int($t->{limit_day} || 0) . ' day</td>'
                  . '<td class="tg-mono tg-nowrap">' . int($t->{total_accepted} || 0) . ' ok · ' . int($t->{total_rejected} || 0) . ' rej · <strong>' . int($t->{fraud_strikes} || 0) . '</strong> strikes</td>'
                  . '<td class="tg-nowrap" style="text-align:right">';
            my $mkbtn = sub {
                my ($op, $lbl, $cls) = @_;
                return '<form method="post" action="/" style="display:inline;margin-left:4px">'
                     . $hauth . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                     . '<input type="hidden" name="tab" value="fleet"><input type="hidden" name="action" value="token_op">'
                     . '<input type="hidden" name="token_id" value="' . $tid . '"><input type="hidden" name="op" value="' . $op . '">'
                     . '<button type="submit" class="tg-btn tg-btn-xs ' . $cls . '">' . $lbl . '</button></form>';
            };
            if (($t->{status} // '') ne 'active') {
                $out .= $mkbtn->('unsuspend', 'Reactivate', 'tg-btn-secondary');
            }
            elsif (($t->{trust_tier} // '') ne 'trusted') {
                $out .= $mkbtn->('trust', 'Promote Trusted', 'tg-btn-primary');
            }
            else {
                $out .= $mkbtn->('probation', 'Probation', 'tg-btn-secondary');
            }
            $out .= $mkbtn->('revoke_purge', 'Revoke &amp; Purge', 'tg-btn-danger') if ($t->{status} // '') ne 'revoked';
            $out .= '</td></tr>';
        }
        $out .= '</tbody></table></div>';
    }
    else {
        $out .= '<div class="tg-empty" style="padding:18px">No unique per-install server tokens registered yet. Run <code>./install.sh</code> or <code>trapguard-ctl register</code> on a server, or mint one below.</div>';
    }
    $out .= '<form method="post" action="/" class="tg-row-form" style="margin-top:14px">'
          . $hauth . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
          . '<input type="hidden" name="tab" value="fleet"><input type="hidden" name="action" value="mint_token">'
          . '<input type="text" name="node" placeholder="Server hostname (e.g. web01.example.com)" class="tg-input tg-grow" required>'
          . '<select name="trust_tier" class="tg-select"><option value="trusted">Trusted Tier</option><option value="probation">Probation Tier</option></select>'
          . '<button type="submit" class="tg-btn tg-btn-primary">Mint Unique Server Token</button></form></div>';

    $out .= '<div class="tg-card">';
    $out .= '<h3>Registered TrapGuard Servers (Midnight UTC Check-In)</h3>';
    $out .= '<p class="tg-help">Every cPanel, DirectAdmin, and standalone Linux server registers on boot and checks in automatically every night around midnight UTC (00:00&ndash;00:15 UTC) to report health telemetry and pull updated Master Rules.</p>';
    if (!@{$nodes}) {
        $out .= '<div class="tg-empty" style="padding:20px"><div class="tg-empty-title">No servers have registered yet</div>'
              . '<div class="tg-empty-sub">Install TrapGuard on any cPanel/WHM, DirectAdmin, or standalone Linux server to auto-register.</div></div>';
    }
    else {
        $out .= '<div class="tg-table-wrap"><table class="tg-table">';
        $out .= '<thead><tr><th>Status &amp; Server</th><th>Platform &amp; Firewall</th><th>Rules / Logs / Decoys</th><th>Blocks (24h / Total)</th><th>Last Check-In (UTC)</th><th>Logs</th></tr></thead><tbody>';
        for my $nd (@{$nodes}) {
            my $last_ts = $nd->{last_checkin_ts} || $nd->{last_ts} || 0;
            my $online  = ($now - $last_ts) <= 93600;    # within 26h
            my $st_b    = $online
                ? '<span class="tg-badge tg-badge-ok">ONLINE</span>'
                : '<span class="tg-badge tg-badge-warn">OVERDUE</span>';

            $out .= '<tr>'
                  . '<td class="tg-nowrap">' . $st_b . ' <strong class="tg-mono">' . _esc($nd->{node}) . '</strong>'
                  . '<div class="tg-subline tg-mono">' . _esc($nd->{remote_addr} // '-') . '</div></td>'
                  . '<td><div>' . _esc($nd->{platform} // 'Linux') . '</div>'
                  . '<div style="margin-top:3px"><span class="tg-chip">' . _esc(uc($nd->{last_driver} // '-')) . '</span></div></td>'
                  . '<td class="tg-mono tg-nowrap">' . int($nd->{rules_count} || 0) . ' rules · ' . int($nd->{watched_logs} || 0) . ' logs · ' . int($nd->{honeypot_sites} || 0) . ' decoys</td>'
                  . '<td class="tg-mono tg-nowrap"><strong>' . int($nd->{blocked_24h} || 0) . '</strong> / ' . int($nd->{total_events} || $nd->{total_blocked} || 0) . '</td>'
                  . '<td class="tg-mono tg-dim tg-nowrap">' . _esc(_short_ts($nd->{last_checkin} || $nd->{last_seen})) . '</td>'
                  . '<td><a class="tg-btn tg-btn-xs tg-btn-secondary" href="' . _href($st, tab => 'blacklist', server => $nd->{node}) . '">View IPs</a></td>'
                  . '</tr>';
        }
        $out .= '</tbody></table></div>';
    }
    $out .= '</div>';

    $out .= '<div class="tg-card">';
    $out .= '<h3>Install &amp; Auto-Register a Server</h3>';
    $out .= '<div class="tg-kv-list">';
    $out .= TrapGuard::UI::_kv_row('Master URL (master_url)', $st->{public_url});
    $out .= TrapGuard::UI::_kv_row('Trusted Enrollment Key (optional --enrollment-key)', $st->{agent_key});
    $out .= TrapGuard::UI::_kv_row('Blacklist Feed (.txt for CSF)', $st->{public_url} . '/api/v1/blacklist.txt');
    $out .= '</div>';
    $out .= '<pre class="tg-terminal" style="margin-top:14px">'
          . "# Automatic unique-token enrollment during install (starts in Probation + Quorum):\n"
          . "./install.sh --master-url $url\n\n"
          . "# Or enroll directly into Trusted tier with your Enrollment Key:\n"
          . "./install.sh --master-url $url --enrollment-key $akey</pre>";
    $out .= '</div>';

    return $out;
}

sub _render_security_tab {
    my ($st, $csrf, $hauth) = @_;
    my $s    = $st->{security_settings} || {};
    my $blks = $st->{submitter_blocks}  || [];
    my $al   = $st->{master_allowlist}  // '';

    my $chk = sub { TrapGuard::Config::to_bool($s->{$_[0]}) ? ' checked' : '' };

    my $out = '<div class="tg-card">';
    $out .= '<h3>Anti-Fraud, Log-Watcher Verification &amp; Per-Server Submission Quotas</h3>';
    $out .= '<p class="tg-help">Protects the global blocklist from fake IP submissions, spoofing, and submitter flooding. Protected infrastructure (RFC1918, Loopback, all 22 Cloudflare CIDRs, Public DNS resolvers, Googlebot/Bingbot, and fleet servers) can never be blacklisted.</p>';
    $out .= '<form method="post" action="/">' . $hauth
          . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
          . '<input type="hidden" name="tab" value="security"><input type="hidden" name="action" value="save_security">'
          . '<div class="tg-grid-2">'
          . '<div><label><input type="checkbox" name="open_registration" value="1"' . $chk->('open_registration') . '> Allow Open Self-Registration (Probation Tier + Quorum)</label><br>'
          . '<label><input type="checkbox" name="require_log_proof" value="1"' . $chk->('require_log_proof') . '> Require Genuine LogWatcher Proof + HMAC Signature</label><br>'
          . '<label><input type="checkbox" name="auto_blacklist_flooders" value="1"' . $chk->('auto_blacklist_flooders') . '> Auto-Blacklist Abusive Submitter IPs Flooding Fake IPs</label></div>'
          . '<div class="tg-grid-2">'
          . '<div><label>Probation Quorum (distinct /24s)</label><input type="number" name="quorum_required" value="' . int($s->{quorum_required} || 2) . '" class="tg-input"></div>'
          . '<div><label>Submitter Auto-Block Abuse Score</label><input type="number" name="submitter_block_threshold" value="' . int($s->{submitter_block_threshold} || 10) . '" class="tg-input"></div>'
          . '<div><label>Probation IPs / Min / Hr / Day</label><div style="display:flex;gap:4px">'
          . '<input type="number" name="probation_per_min" value="' . int($s->{probation_per_min} || 10) . '" class="tg-input">'
          . '<input type="number" name="probation_per_hour" value="' . int($s->{probation_per_hour} || 50) . '" class="tg-input">'
          . '<input type="number" name="probation_per_day" value="' . int($s->{probation_per_day} || 200) . '" class="tg-input"></div></div>'
          . '<div><label>Trusted IPs / Min / Hr / Day</label><div style="display:flex;gap:4px">'
          . '<input type="number" name="trusted_per_min" value="' . int($s->{trusted_per_min} || 30) . '" class="tg-input">'
          . '<input type="number" name="trusted_per_hour" value="' . int($s->{trusted_per_hour} || 250) . '" class="tg-input">'
          . '<input type="number" name="trusted_per_day" value="' . int($s->{trusted_per_day} || 1500) . '" class="tg-input"></div></div>'
          . '<div><label>Duplicate IP Cooldown (sec)</label><input type="number" name="dup_cooldown_sec" value="' . int($s->{dup_cooldown_sec} // 600) . '" class="tg-input"></div>'
          . '<div><label>Max Self-Registrations / IP / 24h</label><input type="number" name="reg_per_ip_24h" value="' . int($s->{reg_per_ip_24h} || 3) . '" class="tg-input"></div>'
          . '</div></div>'
          . '<div class="tg-form-actions"><button type="submit" class="tg-btn tg-btn-primary">Save Anti-Abuse Settings</button></div>'
          . '</form></div>';

    $out .= '<div class="tg-card"><h3>Blocked Submitter IPs (' . scalar(@{$blks}) . ')</h3>';
    $out .= '<p class="tg-help">Submitter IPs automatically blocked for flooding fake IPs, forged log proofs, invalid HMACs, or registration abuse. Their tokens are auto-suspended and uncorroborated IPs purged.</p>';
    if (@{$blks}) {
        $out .= '<div class="tg-table-wrap"><table class="tg-table"><thead><tr><th>Submitter IP</th><th>Reason &amp; Score</th><th>Expires (UTC)</th><th style="text-align:right">Action</th></tr></thead><tbody>';
        for my $b (@{$blks}) {
            $out .= '<tr><td class="tg-mono tg-nowrap"><strong>' . _esc($b->{ip}) . '</strong></td>'
                  . '<td>' . _esc($b->{reason}) . ' (offenses: ' . int($b->{offenses} || 1) . ')</td>'
                  . '<td class="tg-mono tg-nowrap">' . _esc($b->{expires_at} || '-') . '</td>'
                  . '<td style="text-align:right"><form method="post" action="/" style="display:inline">'
                  . $hauth . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                  . '<input type="hidden" name="tab" value="security"><input type="hidden" name="action" value="unblock_submitter">'
                  . '<input type="hidden" name="ip" value="' . _esc($b->{ip}) . '">'
                  . '<button type="submit" class="tg-btn tg-btn-xs tg-btn-secondary">Unblock IP</button></form></td></tr>';
        }
        $out .= '</tbody></table></div>';
    }
    else {
        $out .= '<div class="tg-empty" style="padding:16px">No submitter IPs currently blocked.</div>';
    }
    $out .= '</div>';

    $out .= '<div class="tg-card"><h3>Master Protected Allowlist (<code>master_allowlist.conf</code>)</h3>'
          . '<p class="tg-help">Add any custom IPv4/IPv6 addresses or CIDRs that can NEVER be blacklisted by any server.</p>'
          . '<form method="post" action="/">' . $hauth
          . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
          . '<input type="hidden" name="tab" value="security"><input type="hidden" name="action" value="save_allowlist">'
          . '<textarea name="allowlist_text" rows="8" class="tg-code-editor">' . _esc($al) . '</textarea>'
          . '<div class="tg-form-actions"><button type="submit" class="tg-btn tg-btn-primary">Save Master Allowlist</button></div>'
          . '</form></div>';

    return $out;
}

sub render_login_page {
    my (%opts) = @_;
    my $err = $opts{error} // '';
    my $html = TrapGuard::UI::render_login_page(error => $err);
    $html =~ s/TrapGuard Security Panel/TrapGuard Master Blacklist/g;
    $html =~ s{/var/lib/trapguard/ui_token}{/var/lib/trapguard-master/admin_token}g;
    return $html;
}

sub _master_styles {
    return <<'CSS';
<style>
.tg-ip-link { color: #1d4ed8; text-decoration: none; }
.tg-ip-link:hover { text-decoration: underline; color: #1e40af; }
.tg-daily-layout { display: grid; grid-template-columns: 270px minmax(0, 1fr); gap: 16px; align-items: start; }
@media (max-width: 860px) { .tg-daily-layout { grid-template-columns: 1fr; } }
.tg-day-sidebar { padding: 16px; }
.tg-day-list { display: flex; flex-direction: column; gap: 6px; max-height: 600px; overflow-y: auto; }
.tg-day-item { display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 9px 11px; border-radius: 8px; border: 1px solid #e2e8f0; background: #f8fafc; text-decoration: none; color: #0f172a; transition: background .12s, border-color .12s; }
.tg-day-item:hover { background: #eff6ff; border-color: #bfdbfe; text-decoration: none; }
.tg-day-active { background: #0f172a !important; border-color: #0f172a !important; color: #ffffff !important; }
.tg-day-sub { font-size: 11.5px; color: #64748b; margin-top: 2px; }
.tg-day-active .tg-day-sub { color: #94a3b8; }
.tg-day-main { min-width: 0; }
</style>
CSS
}

1;
