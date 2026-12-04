package TrapGuard::PortalUI;

use strict;
use warnings;
use POSIX qw(strftime);

use TrapGuard::UI ();
use TrapGuard::MasterStore ();

sub _esc { return TrapGuard::UI::html_escape($_[0]); }

sub _url_q {
    my ($s) = @_;
    return '' unless defined $s;
    $s =~ s/([^A-Za-z0-9\-_.~])/sprintf('%%%02X', ord($1))/ge;
    return $s;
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

sub _risk_badge {
    my ($score) = @_;
    $score = int($score || 0);
    if ($score >= 85) {
        return '<span class="tp-risk tp-risk-crit">' . $score . '% CRITICAL</span>';
    }
    if ($score >= 60) {
        return '<span class="tp-risk tp-risk-high">' . $score . '% HIGH</span>';
    }
    if ($score > 0) {
        return '<span class="tp-risk tp-risk-med">' . $score . '% MEDIUM</span>';
    }
    return '<span class="tp-risk tp-risk-clean">0% CLEAN</span>';
}

sub _sev_badge {
    my ($sev, $label) = @_;
    my $cls = ($sev // '') eq 'critical' ? 'tp-cat-crit'
            : ($sev // '') eq 'high'     ? 'tp-cat-high'
            : 'tp-cat-med';
    return '<span class="tp-cat ' . $cls . '">' . _esc($label) . '</span>';
}

sub _shell {
    my (%opts) = @_;
    my $title   = _esc($opts{title} || 'TrapGuard Threat Intelligence & Live Blocklist');
    my $active  = $opts{active} || 'home';
    my $content = $opts{content} || '';
    my $brand   = _esc($opts{site_name} || 'TrapGuard Threat Intel');
    my $shield  = TrapGuard::UI::_shield_svg(30);
    my $css     = _styles();

    my $nav = sub {
        my ($id, $href, $label) = @_;
        my $cls = ($active eq $id) ? ' tp-nav-active' : '';
        return '<a class="tp-nav-link' . $cls . '" href="' . $href . '">' . $label . '</a>';
    };

    return <<"HTML";
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$title</title>
$css
</head>
<body>
<header class="tp-topbar">
  <div class="tp-container tp-topbar-inner">
    <a class="tp-brand" href="/">
      <span class="tp-brand-icon">$shield</span>
      <span class="tp-brand-text"><strong>$brand</strong><small>Real-Time Cross-Platform Blocklist</small></span>
    </a>
    <nav class="tp-nav">
      @{[ $nav->('home',    '/',        'Live Blocklist') ]}
      @{[ $nav->('install', '/install', 'Install') ]}
      @{[ $nav->('lookup',  '/lookup',  'IP Lookup') ]}
      @{[ $nav->('daily',   '/daily',   'Daily Logs') ]}
      @{[ $nav->('rules',   '/rules',   'Master Rules') ]}
      @{[ $nav->('feeds',   '/feeds',   'Feeds &amp; API') ]}
    </nav>
    <div style="display:flex;align-items:center;gap:10px">
      <a href="/install" class="tp-install-cta" onclick="tgOpenInstall(event)">Install on Server</a>
      <div class="tp-live-tag"><span class="tp-live-dot"></span>LIVE FEED</div>
    </div>
  </div>
</header>
<main>
$content
</main>
<div id="tg-install-modal" class="tp-modal-backdrop" role="dialog" aria-modal="true" hidden>
  <div class="tp-modal" onclick="event.stopPropagation()">
    <div class="tp-modal-head">
      <div>
        <div class="tp-kicker" style="color:#10b981;margin-bottom:3px">UNIVERSAL AUTO-DETECTING INSTALLER</div>
        <h2 style="margin:0;color:#fff;font-size:20px">Install TrapGuard on Any Linux Server</h2>
      </div>
      <button type="button" class="tp-modal-close" onclick="tgCloseInstall()" aria-label="Close">&times;</button>
    </div>
    <p style="margin:0 0 12px;font-size:13.5px;color:#cbd5e1">Run this single command as <code>root</code>. It auto-detects cPanel/WHM, DirectAdmin, Plesk, CyberPanel, Standalone, Apache, NGINX, LiteSpeed, OpenLiteSpeed, CSF, Imunify360, fail2ban, nftables &amp; iptables.</p>
    <div class="tp-modal-cmdbox">
      <code id="tg-modal-cmd">curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash</code>
      <button type="button" class="tp-btn tp-btn-sm tp-btn-emerald" onclick="tgCopy(this,document.getElementById('tg-modal-cmd').textContent)">Copy Command</button>
    </div>
    <div class="tp-modal-opts">
      <label><input type="checkbox" id="tg-opt-dry" onchange="tgRebuildCmd()"> Dry-Run mode</label>
      <label><input type="checkbox" id="tg-opt-cf" onchange="tgRebuildCmd()"> Cloudflare Real-IP</label>
      <label><input type="checkbox" id="tg-opt-nohp" onchange="tgRebuildCmd()"> Skip decoy</label>
    </div>
    <div style="display:flex;gap:8px;justify-content:space-between;margin-top:12px">
      <a class="tp-btn tp-btn-sm tp-btn-outline" href="/install.sh" download="trapguard-install.sh">Download install.sh</a>
      <a class="tp-btn tp-btn-sm tp-btn-primary" href="/install">Full Install Guide &rarr;</a>
    </div>
  </div>
</div>
<footer class="tp-footer">
  <div class="tp-container tp-footer-inner">
    <div><strong>$brand</strong> &middot; Automated exploit-scanner intelligence across cPanel/WHM, DirectAdmin, Plesk, NGINX, Apache, LiteSpeed, Imunify360, CSF, fail2ban &amp; iptables.</div>
    <div class="tp-footer-links">
      <a href="/install">Install</a>
      <a href="/feeds/rules.txt">Master Rules</a>
      <a href="/feeds/blocklist.txt">Plaintext Feed</a>
      <a href="/feeds/blocklist.json">JSON Feed</a>
      <a href="/feeds/nginx-deny.txt">NGINX Deny</a>
      <a href="/feeds/apache-deny.txt">Apache Conf</a>
    </div>
  </div>
</footer>
<script>
function tgOpenInstall(e){if(e)e.preventDefault();var m=document.getElementById('tg-install-modal');if(m){m.hidden=false;tgRebuildCmd();}}
function tgCloseInstall(){var m=document.getElementById('tg-install-modal');if(m)m.hidden=true;}
function tgCopy(btn,txt){function ok(){var o=btn.textContent;btn.textContent='Copied!';setTimeout(function(){btn.textContent=o;},1500);}if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(txt).then(ok).catch(fb);}else{fb();}function fb(){var ta=document.createElement('textarea');ta.value=txt;ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.select();try{document.execCommand('copy');ok();}catch(e){}document.body.removeChild(ta);}}
function tgRebuildCmd(){var base='curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash';var f=[];if(document.getElementById('tg-opt-dry').checked)f.push('--dry-run-default');if(document.getElementById('tg-opt-cf').checked)f.push('--install-cloudflare-realip');if(document.getElementById('tg-opt-nohp').checked)f.push('--no-honeypot');document.getElementById('tg-modal-cmd').textContent=f.length?(base+' -s -- '+f.join(' ')):base;}
(function(){var m=document.getElementById('tg-install-modal');if(m)m.addEventListener('click',tgCloseInstall);})();
</script>
</body>
</html>
HTML
}

sub render_home {
    my (%opts) = @_;
    my $store     = $opts{store};
    my $search    = $opts{search}   // '';
    my $platform  = $opts{platform} // 'all';
    my $category  = $opts{category} // 'all';
    my $site_name = $opts{site_name} || 'TrapGuard Threat Intel';
    my $show_dom  = $opts{show_domains} ? 1 : 0;

    my $stats = $store->compute_stats();
    my $cats  = $store->category_breakdown();
    my $plats = $store->platform_breakdown();
    my $raw   = $store->query_blacklist(status => 'blocked', search => $search, limit => 250);

    my @rows;
    for my $r (@{$raw}) {
        my $pub = TrapGuard::MasterStore::public_ip_record($r, show_domains => $show_dom);
        if ($platform ne '' && $platform ne 'all') {
            next unless grep { lc($_) eq lc($platform) } @{$pub->{platforms}};
        }
        if ($category ne '' && $category ne 'all') {
            next unless grep { lc($_) eq lc($category) } @{$pub->{categories}};
        }
        push @rows, $pub;
    }

    # Sample recent IPs for one-click hero demo pills
    my @sample_ips = map { $_->{ip} } @rows[0 .. ($#rows > 3 ? 3 : $#rows)];

    my $html = '';

    # Editorial Hero + Instant IP Lookup
    $html .= '<section class="tp-hero"><div class="tp-container">';
    $html .= '<div class="tp-hero-inner">';
    $html .= '<div class="tp-hero-eyebrow">CROSS-PLATFORM WEB EXPLOIT INTELLIGENCE</div>';
    $html .= '<h1>Live Exploit Blocklist &amp; IP Threat Lookup</h1>';
    $html .= '<p class="tp-hero-sub">Real-time database of hostile IPs caught probing <code>.env</code> secrets, site backups, SQL injection, ARTEX AI scanners, and hidden admin login traps across cPanel, NGINX, Apache, and LiteSpeed servers.</p>';

    $html .= '<form class="tp-hero-search" method="get" action="/lookup">';
    $html .= '<input type="text" name="ip" placeholder="Lookup any IPv4 or IPv6 address (e.g. 185.220.101.44)..." required>';
    $html .= '<button type="submit">Lookup IP History</button>';
    $html .= '</form>';
    $html .= '<div class="tp-hero-actions">'
           . '<button type="button" class="tp-hero-install-btn" onclick="tgOpenInstall(event)">Install on Any Server (Auto-Detect)</button>'
           . '<a class="tp-hero-sec-btn" href="/install">How Auto-Detection Works &rarr;</a>'
           . '</div>';

    if (@sample_ips) {
        $html .= '<div class="tp-sample-ips"><span>Recent attackers:</span> '
               . join(' ', map { '<a class="tp-sample-chip" href="/ip/' . _url_q($_) . '">' . _esc($_) . '</a>' } @sample_ips)
               . '</div>';
    }

    $html .= '<div class="tp-hero-stats">';
    $html .= _hero_stat(int($stats->{active_blacklisted}), 'Active Blocked IPs');
    $html .= _hero_stat(int($stats->{today_blocks}),       'Blocked Today (UTC)');
    $html .= _hero_stat(int($stats->{total_hits}),         'Total Attacks Logged');
    $html .= _hero_stat(scalar(@{$plats}) || int($stats->{connected_nodes}), 'Platforms Reporting');
    $html .= '</div></div></div></section>';

    # Body container
    $html .= '<div class="tp-container tp-main">';

    # Two-column Intelligence Breakdown (Attack Categories + Platforms & Quick Feeds)
    $html .= '<div class="tp-grid-2 tp-mb">';

    # Left: Attack Categories
    $html .= '<div class="tp-card">';
    $html .= '<h2>What Attackers Are Trying</h2>';
    $html .= '<p class="tp-muted">Live breakdown of malicious intent across all currently blacklisted IPs.</p>';
    if (@{$cats}) {
        $html .= '<div class="tp-bars">';
        for my $c (@{$cats}[0 .. ($#{$cats} > 5 ? 5 : $#{$cats})]) {
            my $w = $c->{pct} < 6 ? 6 : $c->{pct};
            $html .= '<a class="tp-bar-row" href="/?category=' . _url_q($c->{category}) . '">'
                   . '<div class="tp-bar-head"><span>' . _esc($c->{category}) . '</span><strong>' . int($c->{count}) . ' IPs (' . int($c->{pct}) . '%)</strong></div>'
                   . '<div class="tp-bar-track"><div class="tp-bar-fill" style="width:' . $w . '%"></div></div>'
                   . '</a>';
        }
        $html .= '</div>';
    }
    else {
        $html .= '<div class="tp-empty-sm">Waiting for first threat events from connected TrapGuard nodes.</div>';
    }
    $html .= '</div>';

    # Right: Platforms + Direct Blocklist Feeds
    $html .= '<div class="tp-card">';
    $html .= '<h2>Platforms &amp; Live Blocklist Feeds</h2>';
    $html .= '<p class="tp-muted">Subscribe directly from CSF, NGINX, Apache, or query our JSON API.</p>';
    if (@{$plats}) {
        $html .= '<div class="tp-kicker">REPORTING PLATFORMS</div>';
        $html .= '<div class="tp-chips tp-mb-sm">'
               . join('', map {
                     '<a class="tp-plat-chip" href="/?platform=' . _url_q($_->{platform}) . '">'
                   . _esc($_->{platform}) . ' <span>' . int($_->{count}) . '</span></a>'
                 } @{$plats})
               . '</div>';
    }
    $html .= '<div class="tp-kicker">PUBLIC EXPORT FEEDS</div>';
    $html .= '<div class="tp-feed-grid">';
    $html .= '<a class="tp-feed-btn" href="/feeds/rules.txt"><strong>rules.txt</strong><small>Master Rules (checked daily)</small></a>';
    $html .= '<a class="tp-feed-btn" href="/feeds/blocklist.txt"><strong>blocklist.txt</strong><small>Plaintext / CSF csf.blocklists</small></a>';
    $html .= '<a class="tp-feed-btn" href="/feeds/nginx-deny.txt"><strong>nginx-deny.txt</strong><small>Ready-to-include deny rules</small></a>';
    $html .= '<a class="tp-feed-btn" href="/feeds/apache-deny.txt"><strong>apache-deny.txt</strong><small>Apache 2.4 Require not ip</small></a>';
    $html .= '</div>';
    $html .= '</div>';

    $html .= '</div>';

    # Live Blocklist Filter + Table
    $html .= '<div class="tp-card">';
    $html .= '<div class="tp-card-head"><div><h2>Published Live Blocklist</h2>'
           . '<p class="tp-muted" style="margin-bottom:0">Showing <strong>' . scalar(@rows) . '</strong> actively blocked IP(s). Click any IP to inspect its full cross-platform attack timeline.</p></div>'
           . '<a class="tp-btn tp-btn-outline" href="/feeds">Integration Guide &rarr;</a></div>';

    $html .= '<form method="get" action="/" class="tp-filter-row">';
    $html .= '<input type="text" name="search" value="' . _esc($search) . '" placeholder="Filter by IP, probe path (/.env, backup.zip), or rule..." class="tp-input tp-grow">';
    $html .= '<select name="category" class="tp-select"><option value="all">All Attack Categories</option>';
    for my $c (@{$cats}) {
        my $s = (lc($category) eq lc($c->{category})) ? ' selected' : '';
        $html .= '<option value="' . _esc($c->{category}) . '"' . $s . '>' . _esc($c->{category}) . '</option>';
    }
    $html .= '</select>';
    $html .= '<select name="platform" class="tp-select"><option value="all">All Platforms</option>';
    for my $pl (@{$plats}) {
        my $s = (lc($platform) eq lc($pl->{platform})) ? ' selected' : '';
        $html .= '<option value="' . _esc($pl->{platform}) . '"' . $s . '>' . _esc($pl->{platform}) . '</option>';
    }
    $html .= '</select>';
    $html .= '<button type="submit" class="tp-btn tp-btn-primary">Filter</button>';
    if ($search ne '' || $category ne 'all' || $platform ne 'all') {
        $html .= '<a href="/" class="tp-btn tp-btn-outline">Reset</a>';
    }
    $html .= '</form>';

    if (!@rows) {
        $html .= '<div class="tp-empty">No matching blacklisted IPs found.</div>';
    }
    else {
        $html .= '<div class="tp-table-wrap"><table class="tp-table">';
        $html .= '<thead><tr><th>IP Address</th><th>Risk &amp; Hits</th><th>What They Were Trying To Do</th><th>Platforms Targeted</th><th>Last Seen (UTC)</th><th style="text-align:right">Dossier</th></tr></thead><tbody>';

        for my $r (@rows) {
            my $ip_u  = '/ip/' . _url_q($r->{ip});
            my $cls0  = TrapGuard::MasterStore::classify_attack($r->{last_reason}, $r->{last_path}, '');
            my $cats_h = join(' ', map { _sev_badge($cls0->{severity}, $_) } @{$r->{categories}}[0 .. ($#{$r->{categories}} > 1 ? 1 : $#{$r->{categories}})]);
            my $paths_h = join(' &middot; ', map { '<code>' . _esc($_) . '</code>' } @{$r->{paths}}[0 .. ($#{$r->{paths}} > 2 ? 2 : $#{$r->{paths}})]);
            my $plats_h = join(' ', map { '<span class="tp-chip">' . _esc($_) . '</span>' } @{$r->{platforms}});

            $html .= '<tr>';
            $html .= '<td class="tp-nowrap"><a class="tp-ip-link" href="' . $ip_u . '">' . _esc($r->{ip}) . '</a>'
                   . '<div class="tp-sub">First: ' . _esc(_short_ts($r->{first_seen})) . '</div></td>';
            $html .= '<td class="tp-nowrap">' . _risk_badge($r->{risk_score})
                   . '<div class="tp-sub"><strong>' . int($r->{hit_count}) . '</strong> incident(s)</div></td>';
            $html .= '<td class="tp-break"><div class="tp-chips" style="margin-bottom:5px">' . $cats_h . '</div>'
                   . '<div class="tp-sub">' . $paths_h . '</div></td>';
            $html .= '<td><div class="tp-chips">' . $plats_h . '</div></td>';
            $html .= '<td class="tp-mono tp-nowrap tp-dim">' . _esc(_short_ts($r->{last_seen})) . '</td>';
            $html .= '<td class="tp-nowrap" style="text-align:right"><a class="tp-btn tp-btn-sm tp-btn-dark" href="' . $ip_u . '">Inspect &rarr;</a></td>';
            $html .= '</tr>';
        }
        $html .= '</tbody></table></div>';
    }
    $html .= '</div></div>';

    return _shell(
        title     => "$site_name — Live Exploit Blocklist & IP Threat Lookup",
        active    => 'home',
        site_name => $site_name,
        content   => $html,
    );
}

sub render_ip_page {
    my (%opts) = @_;
    my $store     = $opts{store};
    my $raw_ip    = $opts{ip} // '';
    my $site_name = $opts{site_name} || 'TrapGuard Threat Intel';
    my $show_dom  = $opts{show_domains} ? 1 : 0;

    $raw_ip =~ s/\A\s+|\s+\z//g;

    my $html = '<div class="tp-container tp-main">';

    # Top Lookup Bar
    $html .= '<div class="tp-card tp-mb">';
    $html .= '<div class="tp-kicker">IP THREAT INTELLIGENCE LOOKUP</div>';
    $html .= '<form method="get" action="/lookup" class="tp-filter-row" style="margin:0">';
    $html .= '<input type="text" name="ip" value="' . _esc($raw_ip) . '" placeholder="Enter any IPv4 or IPv6 address (e.g. 185.220.101.44 or 2001:db8::9)" class="tp-input tp-grow tp-mono" autofocus>';
    $html .= '<button type="submit" class="tp-btn tp-btn-primary">Inspect IP</button>';
    $html .= '</form></div>';

    if ($raw_ip eq '') {
        $html .= '<div class="tp-empty"><div class="tp-empty-title">Search any IPv4 or IPv6 address</div>'
               . '<div class="tp-empty-sub">See whether an IP is on the TrapGuard blocklist, which platforms it targeted (cPanel, NGINX, Apache, LiteSpeed, Imunify360), and its complete chronological history of exploit attempts.</div></div>';
        $html .= '</div>';
        return _shell(title => "IP Lookup — $site_name", active => 'lookup', site_name => $site_name, content => $html);
    }

    my $res = $store->lookup_ip($raw_ip, limit => 500);
    if (!$res->{valid}) {
        $html .= '<div class="tp-alert-err">Invalid IP address format: <code>' . _esc($raw_ip) . '</code>. Enter a valid IPv4 or IPv6 address.</div></div>';
        return _shell(title => "Invalid IP — $site_name", active => 'lookup', site_name => $site_name, content => $html);
    }

    my $ip = $res->{ip};
    if (!$res->{found} || ref($res->{summary}) ne 'HASH') {
        $html .= '<div class="tp-dossier-clean">';
        $html .= '<div class="tp-clean-badge">NOT LISTED · CLEAN</div>';
        $html .= '<h1 class="tp-mono" style="margin:8px 0 6px">' . _esc($ip) . '</h1>';
        $html .= '<p class="tp-muted">This IP address has <strong>0 recorded attacks</strong> across all reporting platforms and is not on the TrapGuard blocklist.</p>';
        $html .= '<a class="tp-btn tp-btn-outline" href="/">Back to Live Blocklist</a>';
        $html .= '</div></div>';
        return _shell(title => "$ip (Clean) — $site_name", active => 'lookup', site_name => $site_name, content => $html);
    }

    my $pub  = TrapGuard::MasterStore::public_ip_record($res->{summary}, show_domains => $show_dom);
    my $hist = $res->{history} || [];
    my $is_bl = ($pub->{status} eq 'blocked');

    # Plain-English Automated Threat Summary
    my $plat_list = join(', ', @{$pub->{platforms}});
    my $cat_list  = join(', ', @{$pub->{categories}});
    my $narrative = sprintf(
        'This IP was caught <strong>%d time%s</strong> across <strong>%d platform%s</strong> (%s) attempting <strong>%s</strong>.',
        $pub->{hit_count}, ($pub->{hit_count} == 1 ? '' : 's'),
        scalar(@{$pub->{platforms}}), (scalar(@{$pub->{platforms}}) == 1 ? '' : 's'),
        _esc($plat_list),
        _esc($cat_list),
    );

    # Dossier Hero Card
    $html .= '<div class="tp-dossier-card tp-mb">';
    $html .= '<div class="tp-dossier-top">';
    $html .= '<div>';
    $html .= '<div class="tp-chips" style="margin-bottom:8px">'
           . ($is_bl ? '<span class="tp-status-bl">ACTIVE BLACKLIST</span>' : '<span class="tp-status-ok">' . _esc(uc($pub->{status})) . '</span>')
           . _risk_badge($pub->{risk_score})
           . '</div>';
    $html .= '<h1 class="tp-dossier-ip tp-mono">' . _esc($ip) . '</h1>';
    $html .= '<p class="tp-narrative">' . $narrative . '</p>';
    $html .= '</div>';

    $html .= '<div class="tp-score-box">'
           . '<div class="tp-score-val">' . int($pub->{risk_score}) . '<span>/100</span></div>'
           . '<div class="tp-score-lbl">Confidence Score</div>'
           . '<a class="tp-btn tp-btn-sm tp-btn-outline" style="margin-top:10px" href="/api/lookup?ip=' . _url_q($ip) . '">JSON API</a>'
           . '</div>';
    $html .= '</div>';

    # Key Metadata Grid
    $html .= '<div class="tp-meta-grid">';
    $html .= _meta_tile('First Seen (UTC)',   $pub->{first_seen});
    $html .= _meta_tile('Last Seen (UTC)',    $pub->{last_seen});
    $html .= _meta_tile('Total Incidents',    $pub->{hit_count} . ' recorded');
    $html .= _meta_tile('Platforms Targeted', scalar(@{$pub->{platforms}}) . ' platform(s)');
    $html .= '</div>';

    $html .= '<div class="tp-grid-2" style="margin-top:16px">';
    $html .= '<div><div class="tp-kicker">PLATFORMS ATTACKED</div><div class="tp-chips">'
           . join('', map { '<span class="tp-chip">' . _esc($_) . '</span>' } @{$pub->{platforms}})
           . '</div></div>';
    $html .= '<div><div class="tp-kicker">ATTACK CATEGORIES &amp; SIGNATURES</div><div class="tp-chips">'
           . join('', map { '<span class="tp-rule">' . _esc($_) . '</span>' } @{$pub->{reasons}})
           . '</div></div>';
    $html .= '</div></div>';

    # Complete Cross-Platform Timeline
    $html .= '<div class="tp-card">';
    $html .= '<h2>Cross-Platform Attack Timeline (' . scalar(@{$hist}) . ' Events)</h2>';
    $html .= '<p class="tp-muted">Every recorded action by <code>' . _esc($ip) . '</code> across all monitored platforms, newest first.</p>';

    $html .= '<div class="tp-timeline">';
    for my $ev (@{$hist}) {
        my $safe_path = TrapGuard::MasterStore::sanitize_public_path($ev->{path} // '/', $ev->{domain});
        my $cls       = TrapGuard::MasterStore::classify_attack($ev->{rule}, $safe_path, $ev->{user_agent});
        my $plat      = $ev->{platform} || uc($ev->{driver} || 'Linux');
        my $act       = uc($ev->{action} // 'BLOCKED');
        my $day       = $ev->{day} // substr($ev->{iso_time} // '', 0, 10);

        $html .= '<div class="tp-event">';
        $html .= '<div class="tp-event-dot ' . ($cls->{severity} eq 'critical' ? 'tp-dot-crit' : 'tp-dot-high') . '"></div>';
        $html .= '<div class="tp-event-body">';
        $html .= '<div class="tp-event-head">';
        $html .= '<div class="tp-chips">'
               . _sev_badge($cls->{severity}, $cls->{category})
               . '<span class="tp-chip">' . _esc($plat) . '</span>'
               . '<span class="tp-chip">' . _esc($act) . ' · ' . _esc(uc($ev->{driver} // '-')) . '</span>'
               . '</div>';
        $html .= '<a class="tp-event-time tp-mono" href="/daily/' . _url_q($day) . '">' . _esc($ev->{iso_time} // '') . '</a>';
        $html .= '</div>';

        $html .= '<div class="tp-event-desc">' . _esc($cls->{desc}) . '</div>';
        $html .= '<div class="tp-event-req"><code>' . _esc(($ev->{method} || 'GET') . ' ' . $safe_path) . '</code>'
               . ($ev->{status} ? ' <span class="tp-http">HTTP ' . int($ev->{status}) . '</span>' : '')
               . ($show_dom && $ev->{domain} ? ' <span class="tp-dim">on ' . _esc($ev->{domain}) . '</span>' : '')
               . '</div>';
        $html .= '<div class="tp-event-foot">'
               . '<span>Rule: <code class="tp-rule-inline">' . _esc($ev->{rule} // '-') . '</code></span>'
               . ($ev->{user_agent} ? ' &middot; <span>User-Agent: <code>' . _esc($ev->{user_agent}) . '</code></span>' : '')
               . '</div>';
        $html .= '</div></div>';
    }
    $html .= '</div></div></div>';

    return _shell(
        title     => "$ip Threat Report — $site_name",
        active    => 'lookup',
        site_name => $site_name,
        content   => $html,
    );
}

sub render_daily_page {
    my (%opts) = @_;
    my $store     = $opts{store};
    my $days      = $store->list_days();
    my $today     = strftime('%Y-%m-%d', gmtime());
    my $date      = $opts{date} || (@{$days} ? $days->[0]{date} : $today);
    $date         = $today unless $date =~ /\A\d{4}-\d{2}-\d{2}\z/;
    my $search    = $opts{search} // '';
    my $site_name = $opts{site_name} || 'TrapGuard Threat Intel';

    my $events = $store->read_day($date, search => $search, limit => 400);

    my $html = '<div class="tp-container tp-main">';
    $html .= '<div class="tp-daily-grid">';

    # Sidebar: Days
    $html .= '<div class="tp-card tp-day-side">';
    $html .= '<h2>Daily Archives</h2>';
    $html .= '<p class="tp-muted">UTC attack logs partitioned by day.</p>';
    if (!@{$days}) {
        $html .= '<div class="tp-empty-sm">No archived days yet.</div>';
    }
    else {
        $html .= '<div class="tp-day-list">';
        for my $d (@{$days}) {
            my $act = ($d->{date} eq $date) ? ' tp-day-active' : '';
            $html .= '<a class="tp-day-row' . $act . '" href="/daily/' . _url_q($d->{date}) . '">'
                   . '<div><strong class="tp-mono">' . _esc($d->{date}) . '</strong>'
                   . '<div class="tp-day-meta">' . int($d->{unique_ips}) . ' unique IPs</div></div>'
                   . '<span class="tp-day-cnt">' . int($d->{events}) . '</span></a>';
        }
        $html .= '</div>';
    }
    $html .= '</div>';

    # Main day log
    $html .= '<div class="tp-card" style="min-width:0">';
    $html .= '<div class="tp-card-head"><div><h2>Attack Log for <span class="tp-mono">' . _esc($date) . '</span> (UTC)</h2>'
           . '<p class="tp-muted" style="margin-bottom:0">' . scalar(@{$events}) . ' incident(s) logged across all platforms.</p></div></div>';

    $html .= '<form method="get" action="/daily/' . _url_q($date) . '" class="tp-filter-row">';
    $html .= '<input type="text" name="search" value="' . _esc($search) . '" placeholder="Filter by IP, path, rule, or User-Agent..." class="tp-input tp-grow">';
    $html .= '<button type="submit" class="tp-btn tp-btn-primary">Filter</button>';
    $html .= '</form>';

    if (!@{$events}) {
        $html .= '<div class="tp-empty">No attack events recorded for ' . _esc($date) . '.</div>';
    }
    else {
        $html .= '<div class="tp-table-wrap"><table class="tp-table">';
        $html .= '<thead><tr><th>Time (UTC)</th><th>IP Address</th><th>Platform</th><th>Attempted Action &amp; Path</th></tr></thead><tbody>';
        for my $ev (@{$events}) {
            my $safe_path = TrapGuard::MasterStore::sanitize_public_path($ev->{path} // '/', $ev->{domain});
            my $cls       = TrapGuard::MasterStore::classify_attack($ev->{rule}, $safe_path, $ev->{user_agent});
            my $t         = $ev->{iso_time} // '';
            $t =~ s/\A\d{4}-\d{2}-\d{2}T//;
            $t =~ s/Z\z//;

            $html .= '<tr>';
            $html .= '<td class="tp-mono tp-nowrap tp-dim">' . _esc($t) . '</td>';
            $html .= '<td class="tp-nowrap"><a class="tp-ip-link" href="/ip/' . _url_q($ev->{ip}) . '">' . _esc($ev->{ip}) . '</a></td>';
            $html .= '<td><span class="tp-chip">' . _esc($ev->{platform} || uc($ev->{driver} || 'Linux')) . '</span></td>';
            $html .= '<td class="tp-break"><div style="margin-bottom:4px">' . _sev_badge($cls->{severity}, $cls->{category}) . ' <span class="tp-rule">' . _esc($ev->{rule} // '-') . '</span></div>'
                   . '<div class="tp-sub"><code>' . _esc(($ev->{method} || 'GET') . ' ' . $safe_path) . '</code>'
                   . ($ev->{user_agent} ? ' &middot; UA: ' . _esc(substr($ev->{user_agent}, 0, 56)) : '')
                   . '</div></td>';
            $html .= '</tr>';
        }
        $html .= '</tbody></table></div>';
    }
    $html .= '</div></div></div>';

    return _shell(
        title     => "Daily Log $date — $site_name",
        active    => 'daily',
        site_name => $site_name,
        content   => $html,
    );
}

sub render_rules_page {
    my (%opts) = @_;
    my $store     = $opts{store};
    my $site_name = $opts{site_name} || 'TrapGuard Threat Intel';
    my ($txt, $meta) = $store->get_master_rules();

    my $cnt = int($meta->{rule_count} || 0);
    my $sha = substr($meta->{sha256} // '-', 0, 16);
    my $upd = $meta->{updated_at} // '-';

    my $html = '<div class="tp-container tp-main">';
    $html .= '<div class="tp-card tp-mb">';
    $html .= '<div class="tp-card-head"><div>'
           . '<h2>Published Master Exploit Detection Rules</h2>'
           . '<p class="tp-muted" style="margin-bottom:10px">TrapGuard servers check this published list daily (midnight UTC) to automatically protect against newly emerging web scanners, ARTEX AI frameworks, secret harvesters, and exploit probes without overwriting local custom rules.</p>'
           . '<div class="tp-chips">'
           . '<span class="tp-chip">' . $cnt . ' Active Rules</span>'
           . '<span class="tp-chip tp-mono">SHA-256: ' . _esc($sha) . '</span>'
           . '<span class="tp-chip tp-mono">Updated: ' . _esc($upd) . '</span>'
           . '</div></div>'
           . '<div class="tp-chips">'
           . '<a class="tp-btn tp-btn-primary" href="/feeds/rules.txt">Download rules.txt</a>'
           . '<a class="tp-btn tp-btn-outline" href="/feeds/rules.json">JSON Feed</a>'
           . '</div></div>';
    $html .= '<pre class="tp-code" style="max-height:640px;overflow:auto;white-space:pre">' . _esc($txt) . '</pre>';
    $html .= '</div></div>';

    return _shell(
        title     => "Master Rules List ($cnt Rules) — $site_name",
        active    => 'rules',
        site_name => $site_name,
        content   => $html,
    );
}

sub render_feeds_page {
    my (%opts) = @_;
    my $store     = $opts{store};
    my $stats     = $store->compute_stats();
    my $pub_url   = $opts{public_url} || 'https://blocklist.yourdomain.com';
    $pub_url      =~ s{/+\z}{};
    my $site_name = $opts{site_name} || 'TrapGuard Threat Intel';

    my $html = '<div class="tp-container tp-main">';
    $html .= '<div class="tp-card tp-mb">';
    $html .= '<h2>Public Blocklist Feeds &amp; Threat Lookup API</h2>';
    $html .= '<p class="tp-muted">Consume our live blocklist (<strong>' . int($stats->{active_blacklisted}) . '</strong> active hostile IPs) in CSF, NGINX, Apache, fail2ban, or your own security tooling.</p>';

    $html .= '<div class="tp-feed-grid tp-mb">';
    $html .= '<a class="tp-feed-btn" href="/feeds/rules.txt"><strong>/feeds/rules.txt</strong><small>Master exploit rules (daily sync)</small></a>';
    $html .= '<a class="tp-feed-btn" href="/feeds/blocklist.txt"><strong>/feeds/blocklist.txt</strong><small>One IP per line (CSF &amp; ipset ready)</small></a>';
    $html .= '<a class="tp-feed-btn" href="/feeds/blocklist.json"><strong>/feeds/blocklist.json</strong><small>Full JSON with risk scores &amp; categories</small></a>';
    $html .= '<a class="tp-feed-btn" href="/feeds/nginx-deny.txt"><strong>/feeds/nginx-deny.txt</strong><small>NGINX deny directives</small></a>';
    $html .= '<a class="tp-feed-btn" href="/feeds/apache-deny.txt"><strong>/feeds/apache-deny.txt</strong><small>Apache 2.4 Require not ip block</small></a>';
    $html .= '</div>';

    $html .= '<div class="tp-grid-2">';

    $html .= '<div><div class="tp-kicker">CSF FIREWALL (/etc/csf/csf.blocklists)</div>'
           . '<pre class="tp-code">' . _esc("TRAPGUARD|3600|0|$pub_url/feeds/blocklist.txt") . '</pre></div>';

    $html .= '<div><div class="tp-kicker">NGINX INCLUDE (cron hourly)</div>'
           . '<pre class="tp-code">' . _esc("curl -fsSL $pub_url/feeds/nginx-deny.txt -o /etc/nginx/conf.d/trapguard-blocklist.conf && nginx -t && systemctl reload nginx") . '</pre></div>';

    $html .= '<div><div class="tp-kicker">APACHE 2.4 INCLUDE</div>'
           . '<pre class="tp-code">' . _esc("curl -fsSL $pub_url/feeds/apache-deny.txt -o /etc/apache2/conf.d/trapguard-blocklist.conf && httpd -t && systemctl reload httpd") . '</pre></div>';

    $html .= '<div><div class="tp-kicker">LIVE JSON IP LOOKUP API</div>'
           . '<pre class="tp-code">' . _esc("curl -s \"$pub_url/api/lookup?ip=185.220.101.44\" | jq .") . '</pre></div>';

    $html .= '</div></div></div>';

    return _shell(
        title     => "Blocklist Feeds & API — $site_name",
        active    => 'feeds',
        site_name => $site_name,
        content   => $html,
    );
}

sub _hero_stat {
    my ($val, $lbl) = @_;
    return '<div class="tp-hstat"><strong>' . _esc($val) . '</strong><span>' . _esc($lbl) . '</span></div>';
}

sub _meta_tile {
    my ($k, $v) = @_;
    return '<div class="tp-meta-tile"><span>' . _esc($k) . '</span><strong class="tp-mono">' . _esc($v) . '</strong></div>';
}

sub _styles {
    return <<'CSS';
<style>
*, *::before, *::after { box-sizing: border-box; }
body {
  margin: 0;
  background: #f8fafc;
  color: #0f172a;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  line-height: 1.5;
}
a { color: #2563eb; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 4px; padding: 1.5px 5px; color: #0f172a; overflow-wrap: anywhere; }
.tp-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
.tp-container { max-width: 1240px; margin: 0 auto; padding: 0 22px; }

/* Topbar */
.tp-topbar { position: sticky; top: 0; z-index: 40; background: rgba(11,17,32,.96); backdrop-filter: blur(8px); border-bottom: 1px solid rgba(148,163,184,.16); color: #f8fafc; }
.tp-topbar-inner { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px; min-height: 64px; padding-top: 8px; padding-bottom: 8px; }
.tp-brand { display: inline-flex; align-items: center; gap: 11px; text-decoration: none; color: #ffffff; }
.tp-brand-icon { display: inline-flex; align-items: center; justify-content: center; width: 38px; height: 38px; border-radius: 9px; background: rgba(255,255,255,.07); border: 1px solid rgba(255,255,255,.12); }
.tp-brand-text { display: flex; flex-direction: column; line-height: 1.15; }
.tp-brand-text strong { font-size: 16px; font-weight: 700; letter-spacing: -0.02em; }
.tp-brand-text small { font-size: 11px; color: #94a3b8; }
.tp-nav { display: flex; flex-wrap: wrap; gap: 4px; }
.tp-nav-link { padding: 7px 13px; border-radius: 7px; font-size: 13.5px; font-weight: 600; color: #cbd5e1; text-decoration: none; transition: background .12s, color .12s; }
.tp-nav-link:hover { background: rgba(255,255,255,.08); color: #ffffff; }
.tp-nav-active { background: #e11d48; color: #ffffff !important; }
.tp-live-tag { display: inline-flex; align-items: center; gap: 7px; font-size: 11px; font-weight: 700; letter-spacing: 0.06em; color: #6ee7b7; background: rgba(16,185,129,.14); border: 1px solid rgba(16,185,129,.32); padding: 4px 10px; border-radius: 999px; }
.tp-live-dot { width: 7px; height: 7px; border-radius: 50%; background: #10b981; box-shadow: 0 0 0 3px rgba(16,185,129,.3); }

/* Hero */
.tp-hero {
  background: radial-gradient(circle at 20% 0%, #1e293b 0%, #0b1120 58%, #020617 100%);
  color: #f8fafc;
  padding: 50px 0 44px;
  border-bottom: 1px solid #1e293b;
}
.tp-hero-inner { max-width: 820px; margin: 0 auto; text-align: center; }
.tp-hero-eyebrow { display: inline-block; font-size: 11px; font-weight: 700; letter-spacing: 0.1em; color: #fda4af; background: rgba(225,29,72,.16); border: 1px solid rgba(225,29,72,.35); padding: 4px 11px; border-radius: 999px; margin-bottom: 14px; }
.tp-hero h1 { margin: 0 0 12px; font-size: 36px; font-weight: 800; letter-spacing: -0.03em; line-height: 1.12; color: #ffffff; }
.tp-hero-sub { margin: 0 auto 24px; font-size: 15.5px; color: #94a3b8; max-width: 680px; }
.tp-hero-sub code { background: rgba(255,255,255,.1); border-color: rgba(255,255,255,.15); color: #f8fafc; }
.tp-hero-search { display: flex; gap: 8px; max-width: 640px; margin: 0 auto 14px; background: rgba(255,255,255,.06); border: 1px solid rgba(148,163,184,.28); padding: 6px; border-radius: 11px; }
.tp-hero-search input { flex: 1; background: transparent; border: none; color: #ffffff; padding: 10px 12px; font-size: 14.5px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; outline: none; }
.tp-hero-search input::placeholder { color: #64748b; }
.tp-hero-search button { background: #e11d48; color: #ffffff; border: none; border-radius: 8px; padding: 10px 20px; font-size: 14px; font-weight: 700; cursor: pointer; white-space: nowrap; }
.tp-hero-search button:hover { background: #be123c; }
.tp-sample-ips { display: flex; flex-wrap: wrap; justify-content: center; align-items: center; gap: 6px; font-size: 12px; color: #94a3b8; margin-bottom: 28px; }
.tp-sample-chip { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #cbd5e1; background: rgba(255,255,255,.07); border: 1px solid rgba(255,255,255,.14); padding: 3px 9px; border-radius: 999px; text-decoration: none; }
.tp-sample-chip:hover { background: rgba(225,29,72,.28); border-color: rgba(225,29,72,.5); color: #ffffff; }
.tp-hero-stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-top: 8px; }
@media (max-width: 720px) { .tp-hero-stats { grid-template-columns: repeat(2, 1fr); } .tp-hero h1 { font-size: 27px; } }
.tp-hstat { background: rgba(255,255,255,.05); border: 1px solid rgba(148,163,184,.18); border-radius: 10px; padding: 14px 12px; }
.tp-hstat strong { display: block; font-size: 26px; font-weight: 800; color: #ffffff; line-height: 1.1; font-variant-numeric: tabular-nums; }
.tp-hstat span { display: block; font-size: 11.5px; color: #94a3b8; margin-top: 4px; text-transform: uppercase; letter-spacing: 0.04em; }

/* Main & Cards */
.tp-main { padding-top: 26px; padding-bottom: 44px; }
.tp-mb { margin-bottom: 18px; }
.tp-mb-sm { margin-bottom: 14px; }
.tp-grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 18px; }
.tp-grid-2 > * { min-width: 0; }
.tp-card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 22px 24px; box-shadow: 0 1px 3px rgba(15,23,42,.04); }
.tp-card h2 { margin: 0 0 6px; font-size: 18px; font-weight: 700; letter-spacing: -0.01em; color: #0f172a; }
.tp-card-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 14px; }
.tp-muted { margin: 0 0 14px; font-size: 13.5px; color: #64748b; }
.tp-kicker { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #64748b; margin-bottom: 8px; }

/* Bars & Chips */
.tp-bars { display: flex; flex-direction: column; gap: 11px; }
.tp-bar-row { display: block; text-decoration: none; color: inherit; }
.tp-bar-head { display: flex; justify-content: space-between; font-size: 13px; margin-bottom: 4px; color: #1e293b; }
.tp-bar-head strong { color: #0f172a; font-variant-numeric: tabular-nums; }
.tp-bar-track { height: 8px; background: #f1f5f9; border-radius: 999px; overflow: hidden; }
.tp-bar-fill { height: 100%; background: linear-gradient(90deg, #e11d48, #f43f5e); border-radius: 999px; }
.tp-chips { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.tp-chip { display: inline-block; padding: 3px 8px; border-radius: 6px; background: #f1f5f9; border: 1px solid #e2e8f0; color: #334155; font-size: 11.5px; font-weight: 600; }
.tp-plat-chip { display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px; border-radius: 7px; background: #f8fafc; border: 1px solid #cbd5e1; color: #0f172a; font-size: 12.5px; font-weight: 600; text-decoration: none; }
.tp-plat-chip:hover { border-color: #2563eb; background: #eff6ff; }
.tp-plat-chip span { background: #e2e8f0; color: #334155; padding: 1px 6px; border-radius: 999px; font-size: 11px; }
.tp-rule { display: inline-block; padding: 2px 7px; border-radius: 5px; background: #eff6ff; border: 1px solid #bfdbfe; color: #1e40af; font-size: 11.5px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.tp-cat { display: inline-block; padding: 2.5px 8px; border-radius: 999px; font-size: 11.5px; font-weight: 700; }
.tp-cat-crit { background: #ffe4e6; color: #9f1239; }
.tp-cat-high { background: #fef3c7; color: #92400e; }
.tp-cat-med  { background: #e0f2fe; color: #075985; }
.tp-risk { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 800; letter-spacing: 0.03em; }
.tp-risk-crit  { background: #dc2626; color: #ffffff; }
.tp-risk-high  { background: #d97706; color: #ffffff; }
.tp-risk-med   { background: #0284c7; color: #ffffff; }
.tp-risk-clean { background: #059669; color: #ffffff; }

/* Feeds grid */
.tp-feed-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; }
.tp-feed-btn { display: flex; flex-direction: column; gap: 2px; padding: 11px 13px; border-radius: 9px; background: #0f172a; color: #ffffff; text-decoration: none; border: 1px solid #1e293b; transition: transform .1s, background .12s; }
.tp-feed-btn:hover { background: #1e293b; transform: translateY(-1px); }
.tp-feed-btn strong { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; color: #f8fafc; }
.tp-feed-btn small { font-size: 11.5px; color: #94a3b8; }

/* Inputs & Buttons */
.tp-filter-row { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; align-items: center; }
.tp-input, .tp-select { padding: 8px 12px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 13.5px; background: #ffffff; color: #0f172a; }
.tp-grow { flex: 1 1 240px; min-width: 180px; }
.tp-btn { display: inline-flex; align-items: center; justify-content: center; padding: 8px 15px; border-radius: 8px; font-size: 13px; font-weight: 600; text-decoration: none; cursor: pointer; border: 1px solid transparent; }
.tp-btn-sm { padding: 5px 11px; font-size: 12px; }
.tp-btn-primary { background: #2563eb; color: #ffffff; }
.tp-btn-primary:hover { background: #1d4ed8; }
.tp-btn-dark { background: #0f172a; color: #ffffff; }
.tp-btn-dark:hover { background: #1e293b; }
.tp-btn-outline { background: #ffffff; color: #1e293b; border-color: #cbd5e1; }
.tp-btn-outline:hover { background: #f1f5f9; }
.tp-install-cta { display: inline-flex; align-items: center; gap: 7px; padding: 7px 14px; border-radius: 8px; background: #10b981; color: #022c22 !important; font-size: 13px; font-weight: 800; text-decoration: none; border: 1px solid #34d399; }
.tp-install-cta:hover { background: #34d399; }
.tp-btn-emerald { background: #10b981; color: #022c22; font-weight: 700; }
.tp-hero-actions { display: flex; flex-wrap: wrap; justify-content: center; align-items: center; gap: 12px; margin: 16px auto 22px; }
.tp-hero-install-btn { display: inline-flex; align-items: center; gap: 8px; padding: 12px 22px; border-radius: 10px; background: #10b981; color: #022c22; font-size: 15px; font-weight: 800; border: 1px solid #34d399; cursor: pointer; }
.tp-hero-install-btn:hover { background: #34d399; }
.tp-hero-sec-btn { display: inline-flex; align-items: center; padding: 11px 18px; border-radius: 10px; background: rgba(255,255,255,.07); color: #e2e8f0; border: 1px solid rgba(148,163,184,.28); font-size: 14px; font-weight: 600; text-decoration: none; }
.tp-modal-backdrop { position: fixed; inset: 0; z-index: 100; background: rgba(2,6,23,.76); display: flex; align-items: center; justify-content: center; padding: 18px; }
.tp-modal-backdrop[hidden] { display: none; }
.tp-modal { width: 100%; max-width: 640px; background: #0f172a; color: #f8fafc; border: 1px solid #334155; border-radius: 14px; padding: 24px 26px; }
.tp-modal-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 10px; }
.tp-modal-close { background: rgba(255,255,255,.08); color: #cbd5e1; border: 1px solid #334155; border-radius: 8px; width: 34px; height: 34px; font-size: 22px; cursor: pointer; }
.tp-modal-cmdbox { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; background: #020617; border: 1px solid #334155; border-radius: 9px; padding: 12px 14px; margin-bottom: 12px; }
.tp-modal-cmdbox code { flex: 1; background: transparent; border: none; color: #38bdf8; font-size: 13px; padding: 0; }
.tp-modal-opts { display: flex; flex-wrap: wrap; gap: 14px; margin-bottom: 10px; font-size: 13px; color: #cbd5e1; }

/* Table */
.tp-table-wrap { overflow-x: auto; border: 1px solid #e2e8f0; border-radius: 10px; }
.tp-table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
.tp-table th { text-align: left; padding: 10px 13px; background: #f8fafc; border-bottom: 1px solid #e2e8f0; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; }
.tp-table td { padding: 11px 13px; border-bottom: 1px solid #f1f5f9; vertical-align: middle; }
.tp-table tbody tr:hover { background: #f8fafc; }
.tp-table tr:last-child td { border-bottom: none; }
.tp-ip-link { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-weight: 700; color: #0f172a; text-decoration: none; font-size: 14px; }
.tp-ip-link:hover { color: #e11d48; text-decoration: underline; }
.tp-sub { font-size: 12px; color: #64748b; margin-top: 3px; }
.tp-nowrap { white-space: nowrap; }
.tp-break { word-break: break-word; max-width: 380px; }
.tp-dim { color: #64748b; }

/* IP Dossier */
.tp-dossier-card { background: #ffffff; border: 1px solid #cbd5e1; border-top: 4px solid #e11d48; border-radius: 12px; padding: 24px 26px; box-shadow: 0 4px 16px rgba(15,23,42,.06); }
.tp-dossier-top { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 18px; }
.tp-dossier-ip { margin: 0 0 8px; font-size: 30px; font-weight: 800; color: #0f172a; letter-spacing: -0.02em; }
.tp-narrative { margin: 0; font-size: 15px; color: #334155; max-width: 720px; }
.tp-status-bl { background: #0f172a; color: #fda4af; border: 1px solid #e11d48; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 800; letter-spacing: 0.05em; }
.tp-status-ok { background: #dcfce7; color: #166534; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 800; }
.tp-score-box { text-align: center; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 20px; min-width: 145px; }
.tp-score-val { font-size: 32px; font-weight: 800; color: #e11d48; line-height: 1; }
.tp-score-val span { font-size: 14px; color: #94a3b8; font-weight: 600; }
.tp-score-lbl { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: #64748b; margin-top: 4px; }
.tp-meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; margin-top: 18px; }
.tp-meta-tile { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 13px; }
.tp-meta-tile span { display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; color: #64748b; }
.tp-meta-tile strong { display: block; font-size: 13px; color: #0f172a; margin-top: 2px; }
.tp-dossier-clean { background: #ffffff; border: 1px solid #a7f3d0; border-top: 4px solid #059669; border-radius: 12px; padding: 36px 26px; text-align: center; }
.tp-clean-badge { display: inline-block; background: #dcfce7; color: #166534; padding: 4px 12px; border-radius: 999px; font-size: 12px; font-weight: 800; }

/* Timeline */
.tp-timeline { display: flex; flex-direction: column; gap: 12px; border-left: 2px solid #e2e8f0; padding-left: 18px; margin-left: 8px; }
.tp-event { position: relative; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }
.tp-event-dot { position: absolute; left: -25px; top: 18px; width: 12px; height: 12px; border-radius: 50%; border: 2px solid #ffffff; }
.tp-dot-crit { background: #e11d48; box-shadow: 0 0 0 2px #fda4af; }
.tp-dot-high { background: #d97706; box-shadow: 0 0 0 2px #fde68a; }
.tp-event-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; }
.tp-event-time { font-size: 12px; color: #64748b; text-decoration: none; }
.tp-event-time:hover { color: #2563eb; text-decoration: underline; }
.tp-event-desc { font-size: 13.5px; color: #334155; margin-bottom: 6px; }
.tp-event-req { margin-bottom: 6px; }
.tp-http { font-size: 11.5px; font-weight: 700; color: #b45309; margin-left: 4px; }
.tp-event-foot { font-size: 12px; color: #64748b; }

/* Daily layout */
.tp-daily-grid { display: grid; grid-template-columns: 270px minmax(0, 1fr); gap: 18px; align-items: start; }
@media (max-width: 840px) { .tp-daily-grid { grid-template-columns: 1fr; } }
.tp-day-list { display: flex; flex-direction: column; gap: 6px; max-height: 580px; overflow-y: auto; }
.tp-day-row { display: flex; justify-content: space-between; align-items: center; padding: 9px 12px; border-radius: 8px; border: 1px solid #e2e8f0; background: #f8fafc; text-decoration: none; color: #0f172a; }
.tp-day-row:hover { border-color: #2563eb; background: #eff6ff; }
.tp-day-active { background: #0f172a !important; border-color: #0f172a !important; color: #ffffff !important; }
.tp-day-meta { font-size: 11.5px; color: #64748b; }
.tp-day-active .tp-day-meta { color: #94a3b8; }
.tp-day-cnt { background: rgba(100,116,139,.15); padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 700; }

/* Code & Empty & Footer */
.tp-code { margin: 0 0 12px; padding: 12px 14px; background: #0f172a; color: #e2e8f0; border-radius: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; white-space: pre-wrap; word-break: break-all; }
.tp-empty { text-align: center; padding: 38px 20px; border: 1px dashed #cbd5e1; border-radius: 10px; color: #64748b; }
.tp-empty-title { font-size: 16px; font-weight: 700; color: #334155; margin-bottom: 6px; }
.tp-empty-sub { font-size: 13.5px; max-width: 520px; margin: 0 auto; }
.tp-empty-sm { font-size: 13px; color: #64748b; padding: 8px 0; }
.tp-alert-err { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; padding: 14px 16px; border-radius: 10px; }
.tp-footer { border-top: 1px solid #e2e8f0; background: #ffffff; padding: 22px 0; font-size: 12.5px; color: #64748b; }
.tp-footer-inner { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
.tp-footer-links { display: flex; flex-wrap: wrap; gap: 14px; }
.tp-footer-links a { color: #475569; text-decoration: none; font-weight: 600; }
.tp-footer-links a:hover { color: #0f172a; text-decoration: underline; }
</style>
CSS
}

1;
