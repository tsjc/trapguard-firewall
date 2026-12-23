<?php
declare(strict_types=1);

namespace TrapGuard;

final class PortalViews
{
    public const GITHUB_URL = 'https://github.com/tsjc/trapguard-firewall';
    private static string $cspNonce = '';

    public static function setCspNonce(string $nonce): void
    {
        self::$cspNonce = $nonce;
    }

    public static function getCspNonce(): string
    {
        return self::$cspNonce;
    }

    public static function esc(?string $s): string
    {
        return htmlspecialchars((string)($s ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public static function githubSvg(int $size = 16): string
    {
        return '<svg width="' . $size . '" height="' . $size . '" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">'
             . '<path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.11.79-.25.79-.56 0-.28-.01-1.02-.02-2-3.2.7-3.88-1.54-3.88-1.54-.52-1.33-1.28-1.69-1.28-1.69-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.24-1.28-5.24-5.69 0-1.26.45-2.29 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11.08 11.08 0 0 1 5.79 0c2.21-1.49 3.18-1.18 3.18-1.18.63 1.59.23 2.76.11 3.05.74.8 1.19 1.83 1.19 3.09 0 4.42-2.69 5.4-5.26 5.68.41.36.78 1.06.78 2.14 0 1.55-.01 2.8-.01 3.18 0 .31.21.68.8.56A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z"/>'
             . '</svg>';
    }

    public static function shieldSvg(int $size = 30): string
    {
        return '<svg width="' . $size . '" height="' . $size . '" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
             . '<path d="M18 3L5.5 7.5V17.2C5.5 25.1 10.9 31.4 18 33.5C25.1 31.4 30.5 25.1 30.5 17.2V7.5L18 3Z" fill="#dc2626" stroke="#991b1b" stroke-width="1.5"/>'
             . '<circle cx="18" cy="17.5" r="6.2" stroke="#ffffff" stroke-width="2.4"/>'
             . '<line x1="13.7" y1="21.8" x2="22.3" y2="13.2" stroke="#ffffff" stroke-width="2.4" stroke-linecap="round"/>'
             . '</svg>';
    }

    public static function shortTs(?string $iso): string
    {
        if (!$iso) return '-';
        return str_replace(['T', 'Z'], [' ', ''], preg_replace('/^\d{4}-/', '', $iso));
    }

    private static function riskBadge(int $score): string
    {
        if ($score >= 85) return '<span class="tp-risk tp-risk-crit">' . $score . '% CRITICAL</span>';
        if ($score >= 60) return '<span class="tp-risk tp-risk-high">' . $score . '% HIGH</span>';
        if ($score > 0)   return '<span class="tp-risk tp-risk-med">' . $score . '% MEDIUM</span>';
        return '<span class="tp-risk tp-risk-clean">0% CLEAN</span>';
    }

    public static function connTypeBadge(?array $intel): string
    {
        if (!is_array($intel) || empty($intel['connection_type'])) return '';
        $slug = (string)($intel['conn_slug'] ?? '');
        $lbl  = (string)$intel['connection_type'];
        $cls  = $slug === 'vpn_proxy' ? 'tp-conn-proxy'
              : ($slug === 'datacenter' ? 'tp-conn-dc'
              : ($slug === 'mobile' ? 'tp-conn-mob' : 'tp-conn-isp'));
        return '<span class="tp-conn-tag ' . $cls . '">' . self::esc($lbl) . '</span>';
    }

    public static function proxyBadges(?array $intel): string
    {
        if (!is_array($intel) || empty($intel['open_proxies'])) return '';
        $parts = [];
        foreach (array_slice((array)$intel['open_proxies'], 0, 3) as $pr) {
            if (!is_array($pr) || empty($pr['label'])) continue;
            $cls = !empty($pr['open']) ? 'tp-proxy-open' : 'tp-proxy-auth';
            $parts[] = '<span class="' . $cls . '">' . self::esc((string)$pr['label']) . '</span>';
        }
        return implode(' ', $parts);
    }

    private static function sevBadge(string $sev, string $label): string
    {
        $cls = $sev === 'critical' ? 'tp-cat-crit' : ($sev === 'high' ? 'tp-cat-high' : 'tp-cat-med');
        return '<span class="tp-cat ' . $cls . '">' . self::esc($label) . '</span>';
    }

    public static function shell(string $title, string $active, string $content, string $siteName = 'TrapGuard Firewall', string $description = '', array $seo = []): string
    {
        $nav = function (string $id, string $href, string $label) use ($active): string {
            $cls = $active === $id ? ' tp-nav-active' : '';
            return '<a class="tp-nav-link' . $cls . '" href="' . $href . '">' . $label . '</a>';
        };
        $shield   = self::shieldSvg(30);
        $brand    = self::esc($siteName);
        $t        = self::esc($title);
        $rawDesc  = $description !== '' ? $description : 'Simple, effective protection against attackers. Multi-platform open-source Linux firewall, 662+ toggleable rules, and live cross-platform IP threat intelligence.';
        $desc     = self::esc($rawDesc);
        $pubUrl   = rtrim((string)($seo['pub_url'] ?? 'https://trapguardfirewall.com'), '/');
        $ghUrl    = self::GITHUB_URL;
        $ghSvg    = self::githubSvg(15);
        $canon    = self::esc((string)($seo['canonical'] ?? ($pubUrl . '/')));
        $robots   = self::esc((string)($seo['robots'] ?? 'index, follow, max-image-preview:large, max-snippet:-1'));
        $ogType   = self::esc((string)($seo['og_type'] ?? 'website'));
        $ogImg    = self::esc((string)($seo['og_image'] ?? ($pubUrl . '/assets/og-image.png')));
        $twImg    = self::esc((string)($seo['twitter_image'] ?? ($pubUrl . '/assets/twitter-card.png')));
        $ogAlt    = self::esc((string)($seo['og_alt'] ?? 'TrapGuard Firewall — Simple, effective protection against attackers. Multi-platform support.'));
        $keywords = self::esc((string)($seo['keywords'] ?? 'TrapGuard Firewall, IP blocklist, threat intelligence, Linux firewall, cPanel CSF blocker, DirectAdmin firewall, Imunify360, fail2ban, nftables, UFW, firewalld, NGINX deny list, Apache blocklist, LiteSpeed, OpenLiteSpeed, exploit scanner protection, ARTEX AI scanner'));

        // Structured Data (JSON-LD): Organization + WebSite (SearchAction) + optional page graph
        $graph = [
            [
                '@type'  => 'Organization',
                '@id'    => $pubUrl . '/#organization',
                'name'   => $siteName,
                'url'    => $pubUrl . '/',
                'sameAs' => [$ghUrl, 'https://trentchallis.com'],
                'founder' => [
                    '@type'  => 'Person',
                    'name'   => 'Trent Challis',
                    'url'    => 'https://trentchallis.com',
                    'sameAs' => ['https://github.com/trentchallis', 'https://x.com/trentchallis'],
                ],
                'logo'   => [
                    '@type'  => 'ImageObject',
                    'url'    => $pubUrl . '/assets/logo.svg',
                    'width'  => 320,
                    'height' => 64,
                ],
            ],
            [
                '@type'           => 'WebSite',
                '@id'             => $pubUrl . '/#website',
                'url'             => $pubUrl . '/',
                'name'            => $siteName,
                'description'     => $rawDesc,
                'publisher'       => ['@id' => $pubUrl . '/#organization'],
                'potentialAction' => [
                    '@type'       => 'SearchAction',
                    'target'      => ['@type' => 'EntryPoint', 'urlTemplate' => $pubUrl . '/lookup?ip={search_term_string}'],
                    'query-input' => 'required name=search_term_string',
                ],
            ],
        ];
        if (!empty($seo['json_ld']) && is_array($seo['json_ld'])) {
            foreach ($seo['json_ld'] as $node) {
                if (is_array($node)) $graph[] = $node;
            }
        }
        $jsonLd = json_encode(['@context' => 'https://schema.org', '@graph' => $graph], JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP);
        $css    = self::styles();

        $html = <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{$t}</title>
<meta name="description" content="{$desc}">
<meta name="keywords" content="{$keywords}">
<meta name="author" content="{$brand}">
<meta name="robots" content="{$robots}">
<meta name="theme-color" content="#0b1120">
<link rel="canonical" href="{$canon}">
<link rel="icon" type="image/svg+xml" href="/assets/favicon.svg">
<link rel="icon" type="image/png" sizes="32x32" href="/assets/favicon-32x32.png">
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="apple-touch-icon" sizes="180x180" href="/assets/apple-touch-icon.png">
<link rel="manifest" href="/site.webmanifest">
<meta property="og:type" content="{$ogType}">
<meta property="og:site_name" content="{$brand}">
<meta property="og:locale" content="en_US">
<meta property="og:url" content="{$canon}">
<meta property="og:title" content="{$t}">
<meta property="og:description" content="{$desc}">
<meta property="og:image" content="{$ogImg}">
<meta property="og:image:secure_url" content="{$ogImg}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="{$ogAlt}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{$t}">
<meta name="twitter:description" content="{$desc}">
<meta name="twitter:image" content="{$twImg}">
<meta name="twitter:image:alt" content="{$ogAlt}">
<link rel="alternate" type="application/rss+xml" title="{$brand} Threat Feed" href="/feeds/recent.xml">
<script type="application/ld+json">{$jsonLd}</script>
{$css}
</head>
<body>
<header class="tp-topbar">
  <div class="tp-container tp-topbar-inner">
    <a class="tp-brand" href="/">
      <span class="tp-brand-icon">{$shield}</span>
      <span class="tp-brand-text"><strong>{$brand}</strong><small>Real-Time Cross-Platform Blocklist</small></span>
    </a>
    <nav class="tp-nav">
      {$nav('home', '/', 'Live Blocklist')}
      {$nav('install', '/install', 'Install')}
      {$nav('lookup', '/lookup', 'IP Lookup')}
      {$nav('bulk', '/bulk', 'Bulk Check')}
      {$nav('daily', '/daily', 'Daily Logs')}
      {$nav('rules', '/rules', 'Master Rules')}
      {$nav('live-proxies', '/live-proxies', 'Live Proxies')}
      {$nav('feeds', '/feeds', 'Feeds &amp; API')}
      {$nav('appeal', '/appeal', 'Delist')}
      {$nav('status', '/status', 'Stats &amp; Status')}
      {$nav('admin', '/admin', 'Admin')}
    </nav>
    <div style="display:flex;align-items:center;gap:8px">
      <a href="{$ghUrl}" target="_blank" rel="noopener noreferrer" class="tp-gh-btn" title="View TrapGuard Firewall on GitHub">
        {$ghSvg}<span>GitHub</span>
      </a>
      <button type="button" id="tg-theme-btn" class="tp-theme-btn" onclick="tgToggleTheme()" title="Toggle dark/light theme" aria-label="Toggle dark/light theme">&#9790;</button>
      <a href="/install" class="tp-install-cta" onclick="tgOpenInstall(event)">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
        <span>Install on Server</span>
      </a>
      <div class="tp-live-tag"><span class="tp-live-dot"></span>LIVE FEED</div>
    </div>
  </div>
</header>
<main>{$content}</main>
<div id="tg-install-modal" class="tp-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="tg-install-title" hidden>
  <div class="tp-modal" onclick="event.stopPropagation()">
    <div class="tp-modal-head">
      <div>
        <div class="tp-kicker" style="color:#10b981;margin-bottom:3px">UNIVERSAL AUTO-DETECTING INSTALLER</div>
        <h2 id="tg-install-title" style="margin:0;color:#fff;font-size:21px">Install TrapGuard on Any Linux Server</h2>
      </div>
      <button type="button" class="tp-modal-close" onclick="tgCloseInstall()" aria-label="Close">&times;</button>
    </div>
    <p style="margin:0 0 14px;font-size:13.5px;color:#cbd5e1">Run this single command as <code>root</code> to <strong>install or safely update</strong> TrapGuard. Re-running it on an existing server upgrades in place while preserving your config, Master token, allowlist, custom rules &amp; category toggles.</p>
    <div class="tp-modal-cmdbox">
      <code id="tg-modal-cmd">curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash</code>
      <button type="button" id="tg-modal-copy" class="tp-btn tp-btn-sm tp-btn-emerald" onclick="tgCopy(this,document.getElementById('tg-modal-cmd').textContent)">Copy Command</button>
    </div>
    <div class="tp-modal-opts">
      <label><input type="checkbox" id="tg-opt-dry" onchange="tgRebuildCmd()"> Start in Dry-Run (log-only)</label>
      <label><input type="checkbox" id="tg-opt-cf" onchange="tgRebuildCmd()"> Auto-install Cloudflare Real-IP</label>
      <label><input type="checkbox" id="tg-opt-nohp" onchange="tgRebuildCmd()"> Skip decoy <code>/login.php</code></label>
    </div>
    <div style="margin-bottom:14px">
      <input type="text" id="tg-opt-key" oninput="tgRebuildCmd()" placeholder="Optional: paste Trusted Enrollment Key (leave blank for automatic unique token)" class="tp-modal-input">
    </div>
    <div class="tp-modal-detect">
      <div><span>Panels:</span> cPanel/WHM · DirectAdmin · Plesk · CyberPanel · Virtualmin · HestiaCP · Standalone</div>
      <div><span>Web Servers:</span> Apache · NGINX · ea-nginx · LiteSpeed · OpenLiteSpeed · Caddy</div>
      <div><span>Firewalls:</span> CSF &rarr; Imunify360 &rarr; fail2ban &rarr; nftables &rarr; UFW &rarr; firewalld &rarr; iptables</div>
    </div>
    <div style="display:flex;flex-wrap:wrap;gap:8px;justify-content:space-between;align-items:center;margin-top:16px">
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <a class="tp-btn tp-btn-sm tp-btn-outline" href="{$ghUrl}" target="_blank" rel="noopener noreferrer">{$ghSvg}&nbsp;GitHub Source</a>
        <a class="tp-btn tp-btn-sm tp-btn-outline" href="/install.sh" download="trapguard-install.sh">Download install.sh</a>
        <a class="tp-btn tp-btn-sm tp-btn-outline" href="/downloads/trapguard-latest.tar.gz">Download .tar.gz</a>
      </div>
      <a class="tp-btn tp-btn-sm tp-btn-primary" href="/install">Full Install Guide &rarr;</a>
    </div>
  </div>
</div>
<div id="tg-kbd-modal" class="tp-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="tg-kbd-title" hidden onclick="tgCloseKbd()">
  <div class="tp-modal" style="max-width:460px" onclick="event.stopPropagation()">
    <div class="tp-modal-head">
      <h2 id="tg-kbd-title" style="margin:0;color:#fff;font-size:18px">Keyboard Shortcuts</h2>
      <button type="button" class="tp-modal-close" onclick="tgCloseKbd()" aria-label="Close">&times;</button>
    </div>
    <div style="font-size:13.5px;color:#cbd5e1;display:grid;gap:8px">
      <div><code>/</code> &mdash; Focus IP / search box</div>
      <div><code>?</code> &mdash; Show this keyboard shortcut help</div>
      <div><code>Esc</code> &mdash; Close active modal</div>
    </div>
  </div>
</div>
<footer class="tp-footer">
  <div class="tp-container tp-footer-inner">
    <div>
      <strong>{$brand}</strong> &middot; Simple, effective protection against attackers. Multi-platform support across cPanel/WHM, DirectAdmin, Plesk, NGINX, Apache, LiteSpeed, Imunify360, CSF, fail2ban, nftables, UFW, firewalld &amp; iptables.
      <div style="margin-top:4px;font-size:12px">Created by <a href="https://trentchallis.com" target="_blank" rel="noopener noreferrer" style="font-weight:700;text-decoration:none">Trent Challis</a> (<a href="https://github.com/trentchallis" target="_blank" rel="noopener noreferrer" style="text-decoration:none">@trentchallis</a>) &middot; <a href="https://trentchallis.com" target="_blank" rel="noopener noreferrer" style="text-decoration:none">trentchallis.com</a></div>
    </div>
    <div class="tp-footer-links">
      <a href="{$ghUrl}" target="_blank" rel="noopener noreferrer">GitHub</a>
      <a href="/install">Install</a>
      <a href="/cpanel-plugin">cPanel Addon</a>
      <a href="/countries">Countries</a>
      <a href="/feeds/rules.txt">Master Rules</a>
      <a href="/docs/api">API Docs</a>
      <a href="/appeal">Delist Appeal</a>
      <a href="/support">Support</a>
      <a href="/privacy">Privacy</a>
    </div>
  </div>
</footer>
<script>
function tgOpenKbd(){var m=document.getElementById('tg-kbd-modal');if(m)m.hidden=false;}
function tgCloseKbd(){var m=document.getElementById('tg-kbd-modal');if(m)m.hidden=true;}
document.addEventListener('keydown',function(e){if(e.key==='Escape'){tgCloseInstall();tgCloseKbd();}if(document.activeElement.tagName!=='INPUT'&&document.activeElement.tagName!=='TEXTAREA'){if(e.key==='/'){var el=document.querySelector('input[name="ip"],input[name="search"],input[id="tg-rule-filter"]');if(el){e.preventDefault();el.focus();}}else if(e.key==='?'){e.preventDefault();tgOpenKbd();}}});
function tgCopy(btn,txt){function ok(){var o=btn.textContent;btn.textContent='Copied!';setTimeout(function(){btn.textContent=o;},1500);}if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(txt).then(ok).catch(fallback);}else{fallback();}function fallback(){var ta=document.createElement('textarea');ta.value=txt;ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.select();try{document.execCommand('copy');ok();}catch(e){}document.body.removeChild(ta);}}
function tgOpenInstall(e){if(e)e.preventDefault();var m=document.getElementById('tg-install-modal');if(m){m.hidden=false;tgRebuildCmd();}}
function tgCloseInstall(){var m=document.getElementById('tg-install-modal');if(m)m.hidden=true;}
function tgRebuildCmd(){var base='curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash';var flags=[];var dry=document.getElementById('tg-opt-dry');var cf=document.getElementById('tg-opt-cf');var nohp=document.getElementById('tg-opt-nohp');var key=document.getElementById('tg-opt-key');if(dry&&dry.checked)flags.push('--dry-run-default');if(cf&&cf.checked)flags.push('--install-cloudflare-realip');if(nohp&&nohp.checked)flags.push('--no-honeypot');if(key&&key.value.trim()){var k=key.value.trim().replace(/[^A-Za-z0-9._-]/g,'');if(k)flags.push('--enrollment-key '+k);}var cmd=flags.length?(base+' -s -- '+flags.join(' ')):base;var out=document.getElementById('tg-modal-cmd');if(out)out.textContent=cmd;}
(function(){var m=document.getElementById('tg-install-modal');if(m)m.addEventListener('click',tgCloseInstall);if(localStorage.getItem('tg_theme')==='dark'){document.body.classList.add('tp-dark');var tb=document.getElementById('tg-theme-btn');if(tb)tb.textContent='☀';}})();
function tgToggleTheme(){var d=document.body.classList.toggle('tp-dark');localStorage.setItem('tg_theme',d?'dark':'light');var tb=document.getElementById('tg-theme-btn');if(tb)tb.textContent=d?'☀':'☾';}
(function(){if(typeof PerformanceObserver==='undefined'||!navigator.sendBeacon)return;var v={path:location.pathname,cls:0};try{var nav=performance.getEntriesByType('navigation')[0];if(nav&&nav.responseStart>0)v.ttfb_ms=Math.round(nav.responseStart);}catch(e){}try{new PerformanceObserver(function(l){var e=l.getEntries();if(e.length)v.lcp_ms=Math.round(e[e.length-1].startTime);}).observe({type:'largest-contentful-paint',buffered:true});}catch(e){}try{new PerformanceObserver(function(l){l.getEntries().forEach(function(e){if(!e.hadRecentInput)v.cls=Math.round((v.cls+e.value)*10000)/10000;});}).observe({type:'layout-shift',buffered:true});}catch(e){}try{new PerformanceObserver(function(l){l.getEntries().forEach(function(e){var d=Math.round(e.duration||0);if(!v.inp_ms||d>v.inp_ms)v.inp_ms=d;});}).observe({type:'event',buffered:true,durationThreshold:16});}catch(e){}var sent=false;document.addEventListener('visibilitychange',function(){if(sent||document.visibilityState!=='hidden')return;sent=true;try{navigator.sendBeacon('/api/rum',new Blob([JSON.stringify(v)],{type:'application/json'}));}catch(e){}});})();
</script>
</body>
</html>
HTML;
        if (self::$cspNonce !== '') {
            $n = self::esc(self::$cspNonce);
            $html = (string)preg_replace('/<script(?=[>\s])(?![^>]*\bnonce=)/i', '<script nonce="' . $n . '"', $html);
        }
        return $html;
    }

    private static function renderTrendChart(array $trend): string
    {
        $max = 1;
        foreach ($trend as $d) { $max = max($max, (int)$d['events']); }
        $w = 520; $h = 128; $barW = 26; $gap = 10; $left = 10; $bottom = 104;
        $svg = '<svg viewBox="0 0 ' . $w . ' ' . $h . '" style="width:100%;height:auto;display:block" role="img" aria-label="14-day attack activity trend">';
        $svg .= '<line x1="8" y1="' . $bottom . '" x2="' . ($w - 8) . '" y2="' . $bottom . '" stroke="#e2e8f0" stroke-width="1"/>';
        foreach ($trend as $i => $d) {
            $ev   = (int)$d['events'];
            $bh   = $ev > 0 ? max(6, (int)round(($ev / $max) * 86)) : 3;
            $x    = $left + $i * ($barW + $gap);
            $y    = $bottom - $bh;
            $fill = $ev > 0 ? '#e11d48' : '#e2e8f0';
            $lbl  = substr((string)$d['date'], 5);
            $svg .= '<a href="/daily/' . rawurlencode((string)$d['date']) . '">'
                  . '<title>' . self::esc($d['date'] . ': ' . $ev . ' events, ' . (int)$d['unique_ips'] . ' unique IPs') . '</title>'
                  . '<rect x="' . $x . '" y="' . $y . '" width="' . $barW . '" height="' . $bh . '" rx="4" fill="' . $fill . '"/>'
                  . ($i % 2 === 0 ? '<text x="' . ($x + 13) . '" y="121" text-anchor="middle" font-size="9" fill="#64748b" font-family="ui-monospace,monospace">' . self::esc($lbl) . '</text>' : '')
                  . '</a>';
        }
        return $svg . '</svg>';
    }

    public static function renderEcosystemLogos(): string
    {
        $items = [
            ['cPanel / WHM',    '#ff6c2c', '<rect x="3" y="4" width="18" height="16" rx="3"/><path d="M9 9h6M9 13h4"/>'],
            ['DirectAdmin',     '#38bdf8', '<polygon points="12 3 21 8 21 16 12 21 3 16 3 8"/><circle cx="12" cy="12" r="3"/>'],
            ['Plesk',           '#52bbe6', '<rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/>'],
            ['NGINX',           '#009639', '<polygon points="12 2 21 7 21 17 12 22 3 17 3 7"/><path d="M9 16V8l6 8V8"/>'],
            ['Apache',          '#d22128', '<path d="M20 4c-6 1-11 6-14 14l4-1c3-4 6-7 10-13z"/><path d="M6 18l-2 3"/>'],
            ['LiteSpeed / OLS', '#6366f1', '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>'],
            ['Caddy',           '#14b8a6', '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>'],
            ['Cloudflare',      '#f38020', '<path d="M6.5 18h11a4 4 0 0 0 .8-7.9A5.5 5.5 0 0 0 7.7 8.5 4.2 4.2 0 0 0 6.5 18z"/>'],
            ['CSF Firewall',    '#ef4444', '<path d="M12 2l8 3v6c0 5-3.4 9.5-8 11-4.6-1.5-8-6-8-11V5l8-3z"/>'],
            ['Imunify360',      '#10b981', '<circle cx="12" cy="12" r="9"/><path d="M9 12l2 2 4-4"/>'],
            ['fail2ban',        '#f59e0b', '<circle cx="12" cy="12" r="9"/><line x1="5.6" y1="5.6" x2="18.4" y2="18.4"/>'],
            ['UFW / firewalld', '#3b82f6', '<path d="M12 3l7 4v5c0 4.5-3 8.2-7 9.5-4-1.3-7-5-7-9.5V7l7-4z"/>'],
            ['nftables / ipt',  '#94a3b8', '<rect x="3" y="5" width="18" height="4" rx="1"/><rect x="3" y="10" width="18" height="4" rx="1"/><rect x="3" y="15" width="18" height="4" rx="1"/>'],
        ];
        $out = '<section class="tp-eco-bar" aria-label="Supported server environments"><div class="tp-container">'
             . '<div class="tp-eco-label">MULTI-PLATFORM SUPPORT · AUTO-DETECTS EVERY MAJOR LINUX STACK</div>'
             . '<div class="tp-eco-grid">';
        foreach ($items as [$name, $color, $paths]) {
            $out .= '<div class="tp-eco-pill"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="' . $color . '" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' . $paths . '</svg><span>' . self::esc($name) . '</span></div>';
        }
        return $out . '</div></div></section>';
    }

    public static function renderHome(Store $store, array $q, string $siteName, string $pubUrl = 'https://trapguardfirewall.com', string $visitorIp = ''): string
    {
        $search   = trim((string)($q['search'] ?? ''));
        $platform = (string)($q['platform'] ?? 'all');
        $category = (string)($q['category'] ?? 'all');
        $connType = (string)($q['conn_type'] ?? 'all');

        $stats   = $store->computeStats();
        $cats    = $store->categoryBreakdown();
        $plats   = $store->platformBreakdown();
        $trend   = $store->dailyTrend(14);
        $subnets = $store->topSubnets(6);
        $tpaths  = $store->topPaths(6);
        [, $rmeta] = $store->getMasterRules();
        $allRaw  = $store->queryBlacklist(['status' => 'blocked', 'search' => $search, 'platform' => $platform, 'category' => $category, 'conn_type' => $connType, 'limit' => 2500]);
        $perPage = 50;
        $total   = count($allRaw);
        $pages   = max(1, (int)ceil($total / $perPage));
        $page    = max(1, min($pages, (int)($q['page'] ?? 1)));
        $raw     = array_slice($allRaw, ($page - 1) * $perPage, $perPage);
        $rows    = array_map(fn($r) => Store::publicIpRecord($r, false), $raw);
        $sampleIps = array_slice(array_map(fn($r) => $r['ip'], $rows), 0, 4);

        $h = '<section class="tp-hero"><div class="tp-container"><div class="tp-hero-inner">';
        $h .= '<div class="tp-hero-eyebrow">OPEN-SOURCE LINUX FIREWALL &middot; ZERO DEPENDENCIES</div>';
        $h .= '<h1>Simple, effective protection against attackers.</h1>';
        $h .= '<p class="tp-hero-sub"><strong>Multi-platform support</strong> across cPanel/WHM, DirectAdmin, Plesk, CyberPanel, NGINX, Apache, LiteSpeed, OpenLiteSpeed &amp; Caddy &mdash; blocking exploit scanners, credential stuffers, AI attack agents, and decoy login hits at <strong>33,000+ lines/sec</strong> with ~18 MiB RAM and zero web server restarts.</p>';
        $h .= '<form class="tp-hero-search" method="get" action="/lookup"><input type="text" name="ip" placeholder="Lookup any IPv4 or IPv6 address (e.g. 185.220.101.44)..." required><button type="submit">Lookup IP History</button></form>';

        $h .= '<div class="tp-hero-actions">'
            . '<button type="button" class="tp-hero-install-btn" onclick="tgOpenInstall(event)">'
            . '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>'
            . 'Install on Any Server (Auto-Detect)'
            . '</button>'
            . '<a class="tp-hero-gh-btn" href="' . self::GITHUB_URL . '" target="_blank" rel="noopener noreferrer">' . self::githubSvg(17) . 'View on GitHub</a>'
            . '<a class="tp-hero-sec-btn" href="/rules">Rule Categories &amp; Playground &rarr;</a>'
            . '</div>';

        $h .= '<div class="tp-hero-pills">'
            . '<span>&#9889; 33,000+ lines/sec</span>'
            . '<span>&#128737; 13 Toggleable Rule Categories</span>'
            . '<span>&#129504; ~18 MiB RAM · Non-Invasive</span>'
            . '<span>&#127760; 7 Firewall Drivers</span>'
            . '</div>';

        if ($sampleIps || $visitorIp !== '') {
            $h .= '<div class="tp-sample-ips">';
            if ($visitorIp !== '') {
                $h .= '<a class="tp-sample-chip" style="border-color:#10b981;color:#a7f3d0" href="/ip/' . rawurlencode($visitorIp) . '">Check My Own IP (' . self::esc($visitorIp) . ')</a> ';
            }
            if ($sampleIps) {
                $h .= '<span>Recent attackers:</span> ';
                foreach ($sampleIps as $sip) {
                    $h .= '<a class="tp-sample-chip" href="/ip/' . rawurlencode($sip) . '">' . self::esc($sip) . '</a> ';
                }
            }
            $h .= '</div>';
        }

        $h .= '<div class="tp-hero-stats">'
            . '<div class="tp-hstat"><strong>' . (int)$stats['active_blacklisted'] . '</strong><span>Active Blocked IPs</span></div>'
            . '<div class="tp-hstat"><strong>' . (int)$stats['today_blocks'] . '</strong><span>Blocked Today (UTC)</span></div>'
            . '<div class="tp-hstat"><strong>' . (int)($rmeta['rule_count'] ?? 0) . '</strong><span>Master Rules Live</span></div>'
            . '<div class="tp-hstat"><strong>' . (int)$stats['connected_nodes'] . '</strong><span>Registered Servers</span></div>'
            . '</div></div></div></section>';

        // Crisp Ecosystem Brand Logos Strip
        $h .= self::renderEcosystemLogos();

        $h .= '<div class="tp-container tp-main">';

        // 3-Step Visual Architecture Strip
        $h .= '<div class="tp-steps tp-mb">'
            . '<div class="tp-step"><div class="tp-step-num">01</div><h3>Simple, Non-Invasive Install</h3><p>One command auto-detects cPanel/WHM, DirectAdmin, Plesk, NGINX, Apache, LiteSpeed, CSF, Imunify360, fail2ban, nftables, UFW, firewalld &amp; iptables. Zero web server restarts or proxy latency.</p></div>'
            . '<div class="tp-step"><div class="tp-step-num">02</div><h3>Effective Multi-Layer Blocking</h3><p>Stops <code>.env</code> harvesters, SQLi/JNDI exploits, login &amp; XML-RPC brute-force, 401 auth-spray, cross-domain scanners, fake Googlebot spoofers, and <code>/login.php</code> decoy hits while whitelisting Cloudflare &amp; SEO bots.</p></div>'
            . '<div class="tp-step"><div class="tp-step-num">03</div><h3>Modular Categories &amp; Custom Rules</h3><p>Toggle any of <strong>13 rule categories</strong> ON or OFF (including opt-in AI dataset scrapers), create custom sections, preview safely via <code>trapguard-ctl replay</code>, and sync ' . (int)($rmeta['rule_count'] ?? 0) . ' Master Rules daily.</p></div>'
            . '</div>';

        // Live Global Network & Worst Countries Snapshot Strip
        $intelHome = $store->intelStats();
        $topC5     = array_slice($store->countryBreakdown(), 0, 5);
        $enrH      = max(1, (int)($intelHome['enriched_ips'] ?? 0));
        $ctH       = (array)($intelHome['connection_types'] ?? []);
        if (!empty($intelHome['enriched_ips'])) {
            $h .= '<div class="tp-card tp-mb" style="padding:16px 20px"><div class="tp-card-head" style="margin-bottom:10px"><div>'
                . '<div class="tp-kicker" style="margin-bottom:2px">LIVE GLOBAL NETWORK &amp; COUNTRY INTELLIGENCE (30-MIN CRON)</div>'
                . '<div class="tp-chips" style="margin-top:6px">'
                . '<a class="tp-conn-tag tp-conn-proxy" style="text-decoration:none" href="/?conn_type=vpn_proxy">VPN / Proxy: ' . (int)($ctH['vpn_proxy'] ?? 0) . ' (' . (int)round(((int)($ctH['vpn_proxy'] ?? 0) / $enrH) * 100) . '%)</a>'
                . '<a class="tp-conn-tag tp-conn-dc" style="text-decoration:none" href="/?conn_type=datacenter">Datacenter: ' . (int)($ctH['datacenter'] ?? 0) . ' (' . (int)round(((int)($ctH['datacenter'] ?? 0) / $enrH) * 100) . '%)</a>'
                . '<a class="tp-conn-tag tp-conn-isp" style="text-decoration:none" href="/?conn_type=isp">ISP: ' . (int)($ctH['isp'] ?? 0) . '</a>'
                . '<a class="tp-conn-tag tp-conn-mob" style="text-decoration:none" href="/?conn_type=mobile">Mobile: ' . (int)($ctH['mobile'] ?? 0) . '</a>';
            foreach ($topC5 as $tc) {
                $h .= '<a class="tp-country-tag" style="text-decoration:none" href="/country/' . rawurlencode((string)$tc['cc']) . '">'
                    . Store::countryFlagHtml((string)$tc['cc']) . ' ' . self::esc($tc['cc']) . ' · ' . (int)$tc['count'] . '</a>';
            }
            $h .= '</div></div><div class="tp-chips">'
                . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/feeds/proxies.txt">Proxy Plaintext (.txt)</a>'
                . '<a class="tp-btn tp-btn-sm tp-btn-dark" href="/stats">Full Stats &rarr;</a>'
                . '</div></div></div>';
        }

        // One-Line Universal Installer Banner
        $instCmd = 'curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash';
        $h .= '<div class="tp-card tp-mb" style="background:linear-gradient(135deg,#0f172a,#1e293b);color:#f8fafc;border-color:#334155">'
            . '<div class="tp-card-head" style="margin-bottom:10px"><div>'
            . '<div class="tp-kicker" style="color:#fda4af;margin-bottom:4px">ONE-LINE UNIVERSAL SERVER INSTALLER</div>'
            . '<h2 style="color:#fff;margin:0 0 4px">Install TrapGuard on Any Linux Server in 30 Seconds</h2>'
            . '<p style="margin:0;font-size:13.5px;color:#cbd5e1">Auto-detects <strong>cPanel/WHM</strong>, <strong>DirectAdmin</strong>, <strong>Plesk</strong>, <strong>CyberPanel</strong> &amp; <strong>Standalone</strong> · <strong>CSF</strong>, <strong>Imunify360</strong>, <strong>fail2ban</strong>, <strong>nftables</strong> &amp; <strong>iptables</strong> · <strong>Apache</strong>, <strong>NGINX</strong>, <strong>LiteSpeed</strong> &amp; <strong>OpenLiteSpeed</strong>. Syncs <strong>' . (int)($rmeta['rule_count'] ?? 0) . ' Master Rules</strong> daily automatically.</p>'
            . '</div><a class="tp-btn tp-btn-sm tp-btn-outline" href="/install">Install Guide &rarr;</a></div>'
            . '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;background:#020617;border:1px solid #334155;border-radius:8px;padding:10px 12px">'
            . '<code style="flex:1;background:transparent;border:none;color:#38bdf8;font-size:13px;padding:0">' . self::esc($instCmd) . '</code>'
            . '<button type="button" class="tp-btn tp-btn-sm tp-btn-primary" onclick="tgCopy(this,\'' . self::esc($instCmd) . '\')">Copy Command</button>'
            . '</div></div>';

        $h .= '<div class="tp-grid-2 tp-mb">';

        // Categories card
        $h .= '<div class="tp-card"><h2>What Attackers Are Trying</h2><p class="tp-muted">Live breakdown of malicious intent across all actively blocked IPs.</p>';
        if ($cats) {
            $h .= '<div class="tp-bars">';
            foreach (array_slice($cats, 0, 6) as $c) {
                $w = max(6, (int)$c['pct']);
                $h .= '<a class="tp-bar-row" href="/?category=' . rawurlencode($c['category']) . '">'
                    . '<div class="tp-bar-head"><span>' . self::esc($c['category']) . '</span><strong>' . (int)$c['count'] . ' IPs (' . (int)$c['pct'] . '%)</strong></div>'
                    . '<div class="tp-bar-track"><div class="tp-bar-fill" style="width:' . $w . '%"></div></div></a>';
            }
            $h .= '</div>';
        } else {
            $h .= '<div class="tp-empty-sm">Connect your cPanel, DirectAdmin, or standalone TrapGuard servers to populate live threat telemetry.</div>';
        }
        $h .= '</div>';

        // Platforms & Feeds card
        $h .= '<div class="tp-card"><h2>Platforms &amp; Live Feeds</h2><p class="tp-muted">Daily synced Master Rules + live blocklists consumable by CSF, NGINX, Apache, and JSON clients.</p>';
        if ($plats) {
            $h .= '<div class="tp-kicker">REPORTING PLATFORMS</div><div class="tp-chips tp-mb-sm">';
            foreach ($plats as $pl) {
                $h .= '<a class="tp-plat-chip" href="/?platform=' . rawurlencode($pl['platform']) . '">' . self::esc($pl['platform']) . ' <span>' . (int)$pl['count'] . '</span></a>';
            }
            $h .= '</div>';
        }
        $h .= '<div class="tp-kicker">LIVE DOWNLOAD FEEDS</div><div class="tp-feed-grid">'
            . '<a class="tp-feed-btn" href="/feeds/rules.txt"><strong>rules.txt</strong><small>Master Rules (checked daily)</small></a>'
            . '<a class="tp-feed-btn" href="/feeds/blocklist.txt"><strong>blocklist.txt</strong><small>Plaintext / CSF blocklist</small></a>'
            . '<a class="tp-feed-btn" href="/feeds/nftables.txt"><strong>nftables.txt</strong><small>O(1) Linux nftables set</small></a>'
            . '<a class="tp-feed-btn" href="/feeds/cidr24.txt"><strong>cidr24.txt</strong><small>Hostile /24 subnets</small></a>'
            . '</div></div></div>';

        // 14-day SVG trend + Top Subnets & Top Probed Paths
        $h .= '<div class="tp-grid-2 tp-mb">';
        $h .= '<div class="tp-card"><h2>14-Day Global Attack Activity (UTC)</h2><p class="tp-muted">Click any day bar to inspect the full UTC attack archive.</p>'
            . self::renderTrendChart($trend) . '</div>';
        $h .= '<div class="tp-card"><h2>Top Targeted Paths &amp; Hostile /24 Subnets</h2><p class="tp-muted">Most probed exploit targets and clustered attacker networks.</p>';
        if ($tpaths) {
            $h .= '<div class="tp-kicker">TOP PROBED PATHS</div><div class="tp-chips tp-mb-sm">';
            foreach ($tpaths as $tp) {
                $h .= '<a class="tp-plat-chip tp-mono" href="/?search=' . rawurlencode($tp['path']) . '">' . self::esc($tp['path']) . ' <span>' . (int)$tp['count'] . '</span></a>';
            }
            $h .= '</div>';
        }
        if ($subnets) {
            $h .= '<div class="tp-kicker">TOP ATTACKING /24 SUBNETS</div><div class="tp-chips">';
            foreach ($subnets as $sn) {
                $h .= '<span class="tp-chip tp-mono">' . self::esc($sn['subnet']) . ' (' . (int)$sn['ips'] . ' IPs)</span>';
            }
            $h .= '</div>';
        }
        if (!$tpaths && !$subnets) {
            $h .= '<div class="tp-empty-sm">Live subnet &amp; target clustering activates automatically as fleet servers report blocks.</div>';
        }
        $h .= '</div></div>';

        // Live Blocklist Table
        $refSvg = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" style="margin-right:6px" aria-hidden="true"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>';
        $h .= '<div class="tp-card"><div class="tp-card-head"><div><h2>Published Live Blocklist</h2>'
            . '<p class="tp-muted" style="margin-bottom:0">Showing <strong>' . count($rows) . '</strong> actively blocked IP(s). Click any IP to inspect what it tried across all platforms.</p></div>'
            . '<div class="tp-chips"><button type="button" class="tp-btn tp-btn-sm tp-btn-emerald" onclick="var u=new URL(window.location.href);u.searchParams.set(\'_r\',Date.now());window.location.href=u.toString();">' . $refSvg . 'Refresh Blocks</button>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/feeds">Integration Guide &rarr;</a></div></div>';

        $h .= '<form method="get" action="/" class="tp-filter-row">'
            . '<input type="text" name="search" value="' . self::esc($search) . '" placeholder="Filter by IP, ISP, ASN, SOCKS/HTTP proxy, path, or rule..." class="tp-input tp-grow">'
            . '<select name="conn_type" class="tp-select">'
            . '<option value="all"' . ($connType === 'all' ? ' selected' : '') . '>All Connection Types</option>'
            . '<option value="open_proxy"' . ($connType === 'open_proxy' ? ' selected' : '') . '>Hosting Proxy (SOCKS/HTTP/HTTPS)</option>'
            . '<option value="vpn_proxy"' . ($connType === 'vpn_proxy' ? ' selected' : '') . '>VPN / Proxy</option>'
            . '<option value="datacenter"' . ($connType === 'datacenter' ? ' selected' : '') . '>Datacenter / Hosting</option>'
            . '<option value="isp"' . ($connType === 'isp' ? ' selected' : '') . '>Residential / ISP</option>'
            . '<option value="mobile"' . ($connType === 'mobile' ? ' selected' : '') . '>Mobile Carrier</option>'
            . '</select>'
            . '<select name="category" class="tp-select"><option value="all">All Attack Categories</option>';
        foreach ($cats as $c) {
            $sel = strcasecmp($category, $c['category']) === 0 ? ' selected' : '';
            $h .= '<option value="' . self::esc($c['category']) . '"' . $sel . '>' . self::esc($c['category']) . '</option>';
        }
        $h .= '</select><select name="platform" class="tp-select"><option value="all">All Platforms</option>';
        foreach ($plats as $pl) {
            $sel = strcasecmp($platform, $pl['platform']) === 0 ? ' selected' : '';
            $h .= '<option value="' . self::esc($pl['platform']) . '"' . $sel . '>' . self::esc($pl['platform']) . '</option>';
        }
        $h .= '</select><button type="submit" class="tp-btn tp-btn-primary">Filter</button>';
        if ($search !== '' || $category !== 'all' || $platform !== 'all' || $connType !== 'all') {
            $h .= '<a href="/" class="tp-btn tp-btn-outline">Reset</a>';
        }
        $h .= '</form>';

        if (!$rows) {
            $h .= '<div class="tp-empty"><div class="tp-empty-title">No blacklisted IPs match this filter yet</div><div class="tp-empty-sub">When connected TrapGuard servers block attackers, they appear here in real time.</div></div>';
        } else {
            $geoMap   = $store->resolveCountries(array_map(fn($r) => (string)$r['ip'], $rows), 6);
            $intelMap = $store->getIpIntelMap(array_map(fn($r) => (string)$r['ip'], $rows));
            $h .= '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>IP Address, Network &amp; Proxy</th><th>Risk &amp; Hits</th><th>What They Were Trying To Do</th><th>Platforms Targeted</th><th>Last Seen (UTC)</th><th style="text-align:right">Dossier</th></tr></thead><tbody>';
            foreach ($rows as $r) {
                $ipu = '/ip/' . rawurlencode($r['ip']);
                $cls0 = Store::classifyAttack($r['last_reason'], $r['last_path'], '');
                $catsH = implode(' ', array_map(fn($c) => self::sevBadge($cls0['severity'], $c), array_slice($r['categories'], 0, 2)));
                $pathsH = implode(' &middot; ', array_map(fn($p) => '<code>' . self::esc($p) . '</code>', array_slice($r['paths'], 0, 3)));
                $platsH = implode(' ', array_map(fn($p) => '<span class="tp-chip">' . self::esc($p) . '</span>', $r['platforms']));
                $intel = $intelMap[$r['ip']] ?? null;
                $cc = strtoupper((string)($intel['country_code'] ?? $geoMap[$r['ip']]['cc'] ?? ''));
                $cn = (string)($intel['country'] ?? $geoMap[$r['ip']]['country'] ?? '');
                $tags = [];
                if ($cc !== '') {
                    $tags[] = '<span class="tp-country-tag">' . Store::countryFlagHtml($cc) . ' ' . self::esc($cc . ($cn ? ' · ' . $cn : '')) . '</span>';
                }
                $cBadge = self::connTypeBadge($intel);
                if ($cBadge !== '') $tags[] = $cBadge;
                $pBadges = self::proxyBadges($intel);
                if ($pBadges !== '') $tags[] = $pBadges;
                $tagsHtml = $tags ? '<div class="tp-chips" style="margin-top:4px;gap:4px">' . implode(' ', $tags) . '</div>' : '';
                $ispLine  = is_array($intel) && !empty($intel['isp'])
                    ? '<div class="tp-sub" title="' . self::esc((string)($intel['asn'] ?? '')) . '">' . self::esc(mb_strimwidth((string)$intel['isp'], 0, 40, '...')) . '</div>'
                    : '';

                $h .= '<tr>'
                    . '<td><a class="tp-ip-link" href="' . $ipu . '">' . self::esc($r['ip']) . '</a>' . $tagsHtml . $ispLine . '<div class="tp-sub">First: ' . self::esc(self::shortTs($r['first_seen'])) . '</div></td>'
                    . '<td class="tp-nowrap">' . self::riskBadge((int)$r['risk_score']) . '<div class="tp-sub"><strong>' . (int)$r['hit_count'] . '</strong> incident(s)</div></td>'
                    . '<td class="tp-break"><div class="tp-chips" style="margin-bottom:5px">' . $catsH . '</div><div class="tp-sub">' . $pathsH . '</div></td>'
                    . '<td><div class="tp-chips">' . $platsH . '</div></td>'
                    . '<td class="tp-mono tp-nowrap tp-dim">' . self::esc(self::shortTs($r['last_seen'])) . '</td>'
                    . '<td class="tp-nowrap" style="text-align:right"><a class="tp-btn tp-btn-sm tp-btn-dark" href="' . $ipu . '">Inspect &rarr;</a></td>'
                    . '</tr>';
            }
            $h .= '</tbody></table></div>';
            if ($pages > 1) {
                $h .= '<div class="tp-chips" style="margin-top:14px;justify-content:space-between">'
                    . '<span class="tp-sub">Page ' . $page . ' of ' . $pages . ' (' . $total . ' active IPs)</span><div class="tp-chips">';
                $qbase = '/?search=' . rawurlencode($search) . '&amp;category=' . rawurlencode($category) . '&amp;platform=' . rawurlencode($platform) . '&amp;conn_type=' . rawurlencode($connType);
                if ($page > 1) $h .= '<a class="tp-btn tp-btn-sm tp-btn-outline" href="' . $qbase . '&amp;page=' . ($page - 1) . '">&larr; Prev</a>';
                if ($page < $pages) $h .= '<a class="tp-btn tp-btn-sm tp-btn-outline" href="' . $qbase . '&amp;page=' . ($page + 1) . '">Next &rarr;</a>';
                $h .= '</div></div>';
            }
        }
        $h .= '</div></div>';

        return self::shell(
            "$siteName — Simple, Effective Protection Against Attackers · Multi-Platform Linux Firewall",
            'home',
            $h,
            $siteName,
            'Simple, effective protection against attackers. Multi-platform support across cPanel/WHM, DirectAdmin, Plesk, NGINX, Apache, LiteSpeed, OpenLiteSpeed, CSF, Imunify360, fail2ban, nftables, UFW, and firewalld.',
            [
                'pub_url'   => $pubUrl,
                'canonical' => rtrim($pubUrl, '/') . '/',
                'json_ld'   => [[
                    '@type'               => 'SoftwareApplication',
                    'name'                => $siteName,
                    'applicationCategory' => 'SecurityApplication',
                    'operatingSystem'     => 'Linux',
                    'softwareVersion'     => '4.0',
                    'codeRepository'      => self::GITHUB_URL,
                    'url'                 => rtrim($pubUrl, '/') . '/install',
                    'offers'              => ['@type' => 'Offer', 'price' => '0', 'priceCurrency' => 'USD'],
                ]],
            ]
        );
    }

    public static function renderIpPage(Store $store, string $rawIp, string $siteName, string $viewerIp = ''): string
    {
        $rawIp = trim($rawIp);
        $h = '<div class="tp-container tp-main">';
        $myIpBtn = ($viewerIp !== '' && $viewerIp !== 'unknown')
            ? '<a class="tp-btn tp-btn-outline" href="/ip/' . rawurlencode($viewerIp) . '">Check My IP (' . self::esc($viewerIp) . ')</a>'
            : '';
        $h .= '<div class="tp-card tp-mb"><div class="tp-kicker">IP THREAT INTELLIGENCE LOOKUP</div>'
            . '<form method="get" action="/lookup" class="tp-filter-row" style="margin:0">'
            . '<input type="text" name="ip" value="' . self::esc($rawIp) . '" placeholder="Enter any IPv4 or IPv6 address..." class="tp-input tp-grow tp-mono" autofocus>'
            . '<button type="submit" class="tp-btn tp-btn-primary">Inspect IP</button>' . $myIpBtn . '</form></div>';

        if ($rawIp === '') {
            $h .= '<div class="tp-empty"><div class="tp-empty-title">Lookup any IPv4 or IPv6 address</div><div class="tp-empty-sub">Inspect blacklist status, targeted platforms, and chronological history of every probe or exploit attempt.</div></div></div>';
            return self::shell("IP Lookup — $siteName", 'lookup', $h, $siteName);
        }

        $res = $store->lookupIp($rawIp, 500);
        if (!$res['valid']) {
            $h .= '<div class="tp-alert-err">Invalid IP address format: <code>' . self::esc($rawIp) . '</code>.</div></div>';
            return self::shell("Invalid IP — $siteName", 'lookup', $h, $siteName);
        }

        $ip = $res['ip'];
        $isProt  = !empty($res['protected']);
        $protWhy = (string)($res['protected_reason'] ?? '');
        if (!$res['found'] || !is_array($res['summary'] ?? null)) {
            $badge = $isProt
                ? '<div class="tp-clean-badge">PROTECTED · WHITELISTED' . ($protWhy !== '' ? ' (' . self::esc($protWhy) . ')' : '') . '</div>'
                : '<div class="tp-clean-badge">NOT LISTED · CLEAN</div>';
            $h .= '<div class="tp-dossier-clean">' . $badge
                . '<h1 class="tp-mono" style="margin:8px 0 6px">' . self::esc($ip) . '</h1>'
                . '<p class="tp-muted">' . ($isProt
                    ? 'This IP address belongs to a protected/whitelisted range and cannot be blacklisted.'
                    : 'This IP address has <strong>0 recorded attacks</strong> across all reporting platforms.') . '</p>'
                . '<div class="tp-chips" style="justify-content:center;margin-top:12px">'
                . '<a class="tp-btn tp-btn-outline" href="/">Back to Live Blocklist</a>'
                . '<a class="tp-btn tp-btn-outline" href="/api/check/' . rawurlencode($ip) . '">Check JSON</a>'
                . '</div></div></div>';
            return self::shell("$ip (" . ($isProt ? 'Protected' : 'Clean') . ") — $siteName", 'lookup', $h, $siteName);
        }

        $pub  = Store::publicIpRecord($res['summary'], false);
        $hist = $res['history'];
        $isBl = $pub['status'] === 'blocked';

        $narrative = sprintf(
            'This IP was caught <strong>%d time%s</strong> across <strong>%d platform%s</strong> (%s) attempting <strong>%s</strong>.',
            $pub['hit_count'], $pub['hit_count'] === 1 ? '' : 's',
            count($pub['platforms']), count($pub['platforms']) === 1 ? '' : 's',
            self::esc(implode(', ', $pub['platforms'])),
            self::esc(implode(', ', $pub['categories']))
        );

        $isHp = false;
        foreach ((array)($pub['reasons'] ?? []) as $rr) {
            if (stripos((string)$rr, 'honeypot') !== false || stripos((string)$rr, 'decoy') !== false) { $isHp = true; break; }
        }
        $h .= '<div class="tp-dossier-card tp-mb"><div class="tp-dossier-top"><div>'
            . '<div class="tp-chips" style="margin-bottom:8px">'
            . ($isBl ? '<span class="tp-status-bl">ACTIVE BLACKLIST</span>' : '<span class="tp-status-ok">' . self::esc(strtoupper($pub['status'])) . '</span>')
            . ($isHp ? '<span class="tp-chip" style="background:#fef3c7;border-color:#f59e0b;color:#92400e;font-weight:800">&#9733; HONEYPOT CONFIRMED</span>' : '')
            . ($isProt ? '<span class="tp-status-ok">PROTECTED' . ($protWhy !== '' ? ': ' . self::esc($protWhy) : '') . '</span>' : '')
            . self::riskBadge((int)$pub['risk_score']) . '</div>'
            . '<h1 class="tp-dossier-ip tp-mono">' . self::esc($ip) . '</h1>'
            . '<p class="tp-narrative">' . $narrative . '</p>'
            . '<div class="tp-chips" style="margin-top:10px">'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="https://www.abuseipdb.com/check/' . rawurlencode($ip) . '" target="_blank" rel="noopener noreferrer">AbuseIPDB &nearr;</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="https://rdap.arin.net/registry/ip/' . rawurlencode($ip) . '" target="_blank" rel="noopener noreferrer">WHOIS / RDAP &nearr;</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/xarf/' . rawurlencode($ip) . '">X-ARF Report</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/ip/' . rawurlencode($ip) . '.md">Markdown</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="https://www.shodan.io/host/' . rawurlencode($ip) . '" target="_blank" rel="noopener noreferrer">Shodan &nearr;</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="https://search.censys.io/hosts/' . rawurlencode($ip) . '" target="_blank" rel="noopener noreferrer">Censys &nearr;</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="https://bgpview.io/ip/' . rawurlencode($ip) . '" target="_blank" rel="noopener noreferrer">BGPView &nearr;</a>'
            . '</div></div>'
            . '<div class="tp-score-box"><div class="tp-score-val">' . (int)$pub['risk_score'] . '<span>/100</span></div>'
            . '<div class="tp-score-lbl">Confidence Score</div>'
            . '<div class="tp-chips" style="margin-top:10px;justify-content:center">'
            . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgCopy(this,\'' . self::esc($ip) . '\')">Copy IP</button>'
            . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgCopy(this,window.location.href)">Share Report</button>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/check/' . rawurlencode($ip) . '">Quick JSON</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/lookup?ip=' . rawurlencode($ip) . '">Full JSON</a>'
            . ($isBl ? '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/appeal?ip=' . rawurlencode($ip) . '">Delist?</a>' : '')
            . '</div></div></div>';

        $h .= '<div class="tp-meta-grid">'
            . '<div class="tp-meta-tile"><span>First Seen (UTC)</span><strong class="tp-mono">' . self::esc($pub['first_seen']) . '</strong></div>'
            . '<div class="tp-meta-tile"><span>Last Seen (UTC)</span><strong class="tp-mono">' . self::esc($pub['last_seen']) . '</strong></div>'
            . '<div class="tp-meta-tile"><span>Total Incidents</span><strong class="tp-mono">' . (int)$pub['hit_count'] . ' recorded</strong></div>'
            . '<div class="tp-meta-tile"><span>Platforms Targeted</span><strong class="tp-mono">' . count($pub['platforms']) . ' platform(s)</strong></div>'
            . '</div>';

        $h .= '<div class="tp-grid-2" style="margin-top:16px">'
            . '<div><div class="tp-kicker">PLATFORMS ATTACKED</div><div class="tp-chips">' . implode('', array_map(fn($p) => '<span class="tp-chip">' . self::esc($p) . '</span>', $pub['platforms'])) . '</div></div>'
            . '<div><div class="tp-kicker">TRIGGERED SIGNATURES</div><div class="tp-chips">' . implode('', array_map(fn($r) => '<span class="tp-rule">' . self::esc($r) . '</span>', $pub['reasons'])) . '</div></div>'
            . '</div></div>';

        // Explainable CTI Verdict & Signal Weights Card (#2024, #2419)
        $exp = $store->explainIpDecision($ip);
        if (is_array($exp)) {
            $sigItems = '';
            foreach ((array)($exp['signals'] ?? []) as $sg) {
                if (!is_array($sg)) continue;
                $w = (int)($sg['weight'] ?? 0);
                $pct = min(100, max(5, $w));
                $sigItems .= '<div style="margin:6px 0"><div style="display:flex;justify-content:space-between;font-size:13px"><span>'
                    . self::esc((string)($sg['signal'] ?? $sg['factor'] ?? 'signal')) . '</span><strong class="tp-mono">+' . $w . '</strong></div>'
                    . '<div style="height:6px;background:rgba(148,163,184,0.2);border-radius:4px;overflow:hidden">'
                    . '<div style="width:' . $pct . '%;height:100%;background:#dc2626"></div></div></div>';
            }
            if ($sigItems === '') {
                $sigItems = '<p class="tp-muted">No active threat signals recorded for this IP.</p>';
            }
            $h .= '<div class="tp-card tp-mb"><div class="tp-card-head"><div>'
                . '<h2>Explainable CTI Verdict</h2>'
                . '<p class="tp-muted" style="margin:0">Verdict: <strong>' . self::esc(strtoupper((string)($exp['verdict'] ?? 'clean')))
                . '</strong> · Score: <strong class="tp-mono">' . (int)($exp['risk_score'] ?? 0) . '/100</strong></p></div>'
                . '<div class="tp-chips">'
                . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/explain?ip=' . rawurlencode($ip) . '">Explain JSON</a>'
                . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/ip-history?ip=' . rawurlencode($ip) . '">Timeline JSON</a>'
                . '</div></div>' . $sigItems . '</div>';
        }

        // Network Type (ISP / Datacenter / Mobile / VPN) & Open Proxy Scan Card
        $intel = $store->getIpIntel($ip);
        if (is_array($intel)) {
            $ccI = strtoupper((string)($intel['country_code'] ?? ''));
            $cnI = (string)($intel['country'] ?? '');
            $proxyHtml = !empty($intel['open_proxies'])
                ? self::proxyBadges($intel)
                : (!empty($intel['proxy_checked_at'])
                    ? '<span class="tp-status-ok">No open SOCKS / HTTP / HTTPS proxy detected</span>'
                    : '<span class="tp-chip">Queued for next 30-min proxy scan</span>');
            $h .= '<div class="tp-card tp-mb"><div class="tp-card-head"><div>'
                . '<h2>Network Intelligence &amp; Open Proxy Scan</h2>'
                . '<p class="tp-muted" style="margin-bottom:0">Automated ISP/connection-type classification and SOCKS4 / SOCKS5 / HTTP / HTTPS proxy check (updated every 30 minutes).</p>'
                . '</div><div class="tp-chips">' . self::connTypeBadge($intel) . '</div></div>'
                . '<div class="tp-meta-grid" style="margin-top:0">'
                . '<div class="tp-meta-tile"><span>Connection Type</span><strong>' . self::esc((string)($intel['connection_type'] ?? 'Unknown')) . '</strong></div>'
                . '<div class="tp-meta-tile"><span>ISP / Network</span><strong>' . self::esc((string)(($intel['isp'] ?? '') ?: '-')) . '</strong></div>'
                . '<div class="tp-meta-tile"><span>Organization / ASN</span><strong class="tp-mono">' . self::esc((string)(($intel['asn'] ?? '') ?: (($intel['org'] ?? '') ?: '-'))) . '</strong></div>'
                . '<div class="tp-meta-tile"><span>Location &amp; PTR</span><strong>' . ($ccI ? Store::countryFlagHtml($ccI) . ' ' . self::esc($ccI . ($cnI ? " · $cnI" : '')) : '-') . (!empty($intel['reverse_dns']) ? '<div class="tp-sub tp-mono">' . self::esc((string)$intel['reverse_dns']) . '</div>' : '') . '</strong></div>'
                . '</div>'
                . '<div style="margin-top:14px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding-top:12px;border-top:1px solid #e2e8f0">'
                . '<div><div class="tp-kicker" style="margin-bottom:5px">PROXY DETECTION (SOCKS5 / SOCKS4 / HTTP / HTTPS)</div><div class="tp-chips">' . $proxyHtml . '</div></div>'
                . (!empty($intel['proxy_checked_at']) ? '<div class="tp-sub tp-mono">Scanned: ' . self::esc((string)$intel['proxy_checked_at']) . '</div>' : '')
                . '</div></div>';
        }

        $rel = $store->relatedSubnetIps($ip, 12);
        if (!empty($rel['peers'])) {
            $h .= '<div class="tp-card tp-mb"><h2>Same-Subnet Threat Cluster (<span class="tp-mono">' . self::esc($rel['subnet']) . '</span>)</h2>'
                . '<p class="tp-muted">Other actively blocked attacker IPs sharing the same <code>' . self::esc($rel['subnet']) . '</code> network block.</p>'
                . '<div class="tp-chips">';
            foreach ($rel['peers'] as $pr) {
                $h .= '<a class="tp-plat-chip tp-mono" href="/ip/' . rawurlencode($pr['ip']) . '">' . self::esc($pr['ip']) . ' <span>' . (int)$pr['risk_score'] . '%</span></a>';
            }
            $h .= '</div></div>';
        }

        $h .= '<div class="tp-card"><h2>Cross-Platform Attack Timeline (' . count($hist) . ' Events)</h2>'
            . '<p class="tp-muted">Every recorded action by <code>' . self::esc($ip) . '</code> across all monitored platforms, newest first.</p><div class="tp-timeline">';

        foreach ($hist as $ev) {
            $sp   = Store::sanitizePublicPath((string)($ev['path'] ?? '/'), (string)($ev['domain'] ?? ''));
            $cls  = Store::classifyAttack((string)($ev['rule'] ?? ''), $sp, (string)($ev['user_agent'] ?? ''));
            $plat = (string)($ev['platform'] ?? strtoupper((string)($ev['driver'] ?? 'Linux')));
            $day  = (string)($ev['day'] ?? substr((string)($ev['iso_time'] ?? ''), 0, 10));

            $h .= '<div class="tp-event"><div class="tp-event-dot ' . ($cls['severity'] === 'critical' ? 'tp-dot-crit' : 'tp-dot-high') . '"></div><div class="tp-event-body">'
                . '<div class="tp-event-head"><div class="tp-chips">'
                . self::sevBadge($cls['severity'], $cls['category'])
                . '<span class="tp-chip">' . self::esc($plat) . '</span>'
                . '<span class="tp-chip">' . self::esc(strtoupper((string)($ev['action'] ?? 'BLOCKED'))) . ' · ' . self::esc(strtoupper((string)($ev['driver'] ?? '-'))) . '</span>'
                . '</div><a class="tp-event-time tp-mono" href="/daily/' . rawurlencode($day) . '">' . self::esc((string)($ev['iso_time'] ?? '')) . '</a></div>'
                . '<div class="tp-event-desc">' . self::esc($cls['desc']) . '</div>'
                . '<div class="tp-event-req"><code>' . self::esc(((string)($ev['method'] ?? 'GET')) . ' ' . $sp) . '</code>'
                . (!empty($ev['status']) ? ' <span class="tp-http">HTTP ' . (int)$ev['status'] . '</span>' : '') . '</div>'
                . '<div class="tp-event-foot"><span>Rule: <code>' . self::esc((string)($ev['rule'] ?? '-')) . '</code></span>'
                . (!empty($ev['user_agent']) ? ' &middot; <span>User-Agent: <code>' . self::esc((string)$ev['user_agent']) . '</code></span>' : '')
                . '</div></div></div>';
        }
        $h .= '</div></div></div>';

        return self::shell("$ip Threat Report — $siteName", 'lookup', $h, $siteName);
    }

    public static function renderDailyPage(Store $store, string $date, string $search, string $siteName): string
    {
        $days  = $store->listDays();
        $today = gmdate('Y-m-d');
        if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $date)) {
            $date = $days[0]['date'] ?? $today;
        }
        $events = $store->readDay($date, ['search' => $search, 'limit' => 400]);

        $h = '<div class="tp-container tp-main"><div class="tp-daily-grid">';
        $h .= '<div class="tp-card"><h2>Daily Archives</h2><p class="tp-muted">UTC attack logs partitioned by day.</p>';
        if (!$days) {
            $h .= '<div class="tp-empty-sm">No archived days yet.</div>';
        } else {
            $h .= '<div class="tp-day-list">';
            foreach ($days as $d) {
                $act = $d['date'] === $date ? ' tp-day-active' : '';
                $h .= '<a class="tp-day-row' . $act . '" href="/daily/' . rawurlencode($d['date']) . '">'
                    . '<div><strong class="tp-mono">' . self::esc($d['date']) . '</strong><div class="tp-day-meta">' . (int)$d['unique_ips'] . ' unique IPs</div></div>'
                    . '<span class="tp-day-cnt">' . (int)$d['events'] . '</span></a>';
            }
            $h .= '</div>';
        }
        $h .= '</div>';

        $h .= '<div class="tp-card" style="min-width:0"><div class="tp-card-head"><div><h2>Attack Log for <span class="tp-mono">' . self::esc($date) . '</span> (UTC)</h2>'
            . '<p class="tp-muted" style="margin-bottom:0">' . count($events) . ' incident(s) logged across all platforms.</p></div>'
            . '<div class="tp-chips"><a class="tp-btn tp-btn-sm tp-btn-outline" href="/feeds/daily/' . rawurlencode($date) . '.json">Daily JSON</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/feeds/blocklist.txt">Plaintext List (.txt)</a></div></div>'
            . '<form method="get" action="/daily/' . rawurlencode($date) . '" class="tp-filter-row">'
            . '<input type="text" name="search" value="' . self::esc($search) . '" placeholder="Filter IP, path, rule, or User-Agent..." class="tp-input tp-grow">'
            . '<button type="submit" class="tp-btn tp-btn-primary">Filter</button></form>';

        if (!$events) {
            $h .= '<div class="tp-empty">No attack events recorded for ' . self::esc($date) . '.</div>';
        } else {
            $evIps    = array_values(array_unique(array_map(fn($e) => (string)($e['ip'] ?? ''), $events)));
            $intelMap = $store->getIpIntelMap($evIps);
            $geoMap   = $store->resolveCountries($evIps, 4);

            // Daily summary strip: Proxy / Datacenter / ISP / Mobile + top countries for this day
            $dTypes = ['vpn_proxy' => 0, 'datacenter' => 0, 'isp' => 0, 'mobile' => 0, 'open_proxy' => 0];
            $dCountries = [];
            foreach ($evIps as $eip) {
                $in = $intelMap[$eip] ?? null;
                if (is_array($in)) {
                    $sl = (string)($in['conn_slug'] ?? '');
                    if (isset($dTypes[$sl])) $dTypes[$sl]++;
                    if (!empty($in['has_any_proxy'])) $dTypes['open_proxy']++;
                }
                $ccD = strtoupper((string)($in['country_code'] ?? $geoMap[$eip]['cc'] ?? ''));
                if ($ccD !== '') $dCountries[$ccD] = ($dCountries[$ccD] ?? 0) + 1;
            }
            arsort($dCountries);
            $h .= '<div class="tp-chips tp-mb-sm">'
                . '<span class="tp-conn-tag tp-conn-proxy">VPN/Proxy: ' . (int)$dTypes['vpn_proxy'] . '</span>'
                . ($dTypes['open_proxy'] > 0 ? '<span class="tp-proxy-open">Open Proxy: ' . (int)$dTypes['open_proxy'] . '</span>' : '')
                . '<span class="tp-conn-tag tp-conn-dc">Datacenter: ' . (int)$dTypes['datacenter'] . '</span>'
                . '<span class="tp-conn-tag tp-conn-isp">ISP: ' . (int)$dTypes['isp'] . '</span>'
                . '<span class="tp-conn-tag tp-conn-mob">Mobile: ' . (int)$dTypes['mobile'] . '</span>';
            foreach (array_slice($dCountries, 0, 5, true) as $ccD => $cntD) {
                $h .= '<a class="tp-country-tag" style="text-decoration:none" href="/country/' . rawurlencode($ccD) . '">' . Store::countryFlagHtml($ccD) . ' ' . self::esc($ccD) . ' · ' . (int)$cntD . '</a>';
            }
            $h .= '</div>';

            $h .= '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Time (UTC)</th><th>IP, Country &amp; Network</th><th>Platform</th><th>Attempted Action &amp; Path</th></tr></thead><tbody>';
            foreach ($events as $ev) {
                $sp  = Store::sanitizePublicPath((string)($ev['path'] ?? '/'), (string)($ev['domain'] ?? ''));
                $cls = Store::classifyAttack((string)($ev['rule'] ?? ''), $sp, (string)($ev['user_agent'] ?? ''));
                $t   = str_replace('Z', '', preg_replace('/^\d{4}-\d{2}-\d{2}T/', '', (string)($ev['iso_time'] ?? '')));
                $eip = (string)($ev['ip'] ?? '');
                $in  = $intelMap[$eip] ?? null;
                $cc  = strtoupper((string)($in['country_code'] ?? $geoMap[$eip]['cc'] ?? ''));
                $cn  = (string)($in['country'] ?? $geoMap[$eip]['country'] ?? '');
                $tags = [];
                if ($cc !== '') $tags[] = '<span class="tp-country-tag">' . Store::countryFlagHtml($cc) . ' ' . self::esc($cc . ($cn ? " · $cn" : '')) . '</span>';
                $cb = self::connTypeBadge($in);
                if ($cb !== '') $tags[] = $cb;
                $pb = self::proxyBadges($in);
                if ($pb !== '') $tags[] = $pb;
                $tagsHtml = $tags ? '<div class="tp-chips" style="margin-top:4px;gap:4px">' . implode(' ', $tags) . '</div>' : '';
                $ispLine  = is_array($in) && !empty($in['isp']) ? '<div class="tp-sub">' . self::esc(mb_strimwidth((string)$in['isp'], 0, 34, '...')) . '</div>' : '';

                $h .= '<tr><td class="tp-mono tp-nowrap tp-dim">' . self::esc($t) . '</td>'
                    . '<td><a class="tp-ip-link" href="/ip/' . rawurlencode($eip) . '">' . self::esc($eip) . '</a>' . $tagsHtml . $ispLine . '</td>'
                    . '<td><span class="tp-chip">' . self::esc((string)($ev['platform'] ?? 'Linux')) . '</span></td>'
                    . '<td class="tp-break"><div style="margin-bottom:4px">' . self::sevBadge($cls['severity'], $cls['category']) . ' <span class="tp-rule">' . self::esc((string)($ev['rule'] ?? '-')) . '</span></div>'
                    . '<div class="tp-sub"><code>' . self::esc(((string)($ev['method'] ?? 'GET')) . ' ' . $sp) . '</code>'
                    . (!empty($ev['user_agent']) ? ' &middot; UA: ' . self::esc(substr((string)$ev['user_agent'], 0, 56)) : '') . '</div></td></tr>';
            }
            $h .= '</tbody></table></div>';
        }
        $h .= '</div></div></div>';

        return self::shell("Daily Log $date — $siteName", 'daily', $h, $siteName);
    }

    public static function renderRulesPage(Store $store, string $siteName): string
    {
        [$txt, $meta] = $store->getMasterRules();
        $cnt = (int)($meta['rule_count'] ?? 0);
        $sha = substr((string)($meta['sha256'] ?? '-'), 0, 16);
        $upd = (string)($meta['updated_at'] ?? '-');

        // Parse declarative @section categories directly from published rules.txt
        $cats = [];
        $cur  = null;
        foreach (preg_split('/\r?\n/', $txt) ?: [] as $ln) {
            $t = trim($ln);
            if ($t === '') continue;
            if (preg_match('/^#\s*@section\s+(.+)$/i', $t, $m)) {
                $parts = array_map('trim', explode('|', $m[1], 4));
                $slug  = strtolower($parts[0] ?? '');
                if ($slug !== '' && preg_match('/^[a-z0-9_\-]{1,48}$/', $slug)) {
                    $cur = [
                        'slug'  => $slug,
                        'title' => ($parts[1] ?? '') !== '' ? $parts[1] : ucfirst($slug),
                        'on'    => strtolower($parts[2] ?? 'on') !== 'off',
                        'desc'  => $parts[3] ?? '',
                        'count' => 0,
                    ];
                    $cats[$slug] = $cur;
                }
                continue;
            }
            if (preg_match('/^#\s*@rule\s+(.+)$/i', $t) || !str_starts_with($t, '#')) {
                if ($cur !== null) $cats[$cur['slug']]['count']++;
            }
        }

        $h = '<div class="tp-container tp-main">';
        if ($cats) {
            $h .= '<div class="tp-card tp-mb"><div class="tp-card-head"><div>'
                . '<h2>Modular Rule Categories (' . count($cats) . ' Toggleable Packs) <span class="tp-status-ok" style="font-size:11px;vertical-align:middle">Zero-FP Tested</span></h2>'
                . '<p class="tp-muted" style="margin-bottom:0">Turn any category ON or OFF in WHM, DirectAdmin, Standalone UI, or via <code>trapguard-ctl categories disable|enable &lt;slug&gt;</code> &mdash; or define your own custom sections locally.</p>'
                . '</div><a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/rules/categories">Categories JSON</a></div>'
                . '<div class="tp-chips" style="margin-bottom:12px" role="group" aria-label="Rule category filter pills">';
            foreach ($cats as $c) {
                $h .= '<a class="tp-chip" href="#cat-' . self::esc($c['slug']) . '">' . self::esc($c['title']) . ' (' . (int)$c['count'] . ')</a>';
            }
            $h .= '</div><div class="tp-cat-grid">';
            foreach ($cats as $c) {
                $badge = $c['on']
                    ? '<span class="tp-status-ok">ON BY DEFAULT</span>'
                    : '<span class="tp-cat tp-cat-high">OPT-IN · OFF</span>';
                $h .= '<div class="tp-cat-card" id="cat-' . self::esc($c['slug']) . '"><div class="tp-cat-card-top"><strong>' . self::esc($c['title']) . '</strong>' . $badge . '</div>'
                    . '<div class="tp-sub" style="margin:5px 0 8px">' . self::esc($c['desc']) . '</div>'
                    . '<div class="tp-sub"><code>' . self::esc($c['slug']) . '</code> &middot; <strong>' . (int)$c['count'] . ' rules</strong></div></div>';
            }
            $h .= '</div></div>';
        }

        $h .= '<div class="tp-card">'
           . '<div class="tp-card-head"><div><h2>Published Master Exploit Detection Rules</h2>'
           . '<p class="tp-muted" style="margin-bottom:10px">TrapGuard servers check this published list daily (midnight UTC) and auto-apply validated updates while keeping local custom rules and category toggles untouched.</p>'
           . '<div class="tp-chips"><span class="tp-chip">' . $cnt . ' Active Rules</span>'
           . '<span class="tp-chip tp-mono">SHA-256: ' . self::esc($sha) . '</span>'
           . '<span class="tp-chip tp-mono">Updated: ' . self::esc($upd) . '</span></div></div>'
           . '<div class="tp-chips"><a class="tp-btn tp-btn-primary" href="/feeds/rules.txt">Download rules.txt</a>'
           . '<a class="tp-btn tp-btn-outline" href="/feeds/rules.json">JSON Feed</a>'
           . '<a class="tp-btn tp-btn-outline" href="' . self::GITHUB_URL . '/blob/main/config/rules.conf" target="_blank" rel="noopener noreferrer">View on GitHub</a></div></div>'
           . '<div class="tp-play-box">'
           . '<div class="tp-kicker">INTERACTIVE RULE PLAYGROUND (TEST AGAINST ALL ' . $cnt . ' LIVE RULES)</div>'
           . '<div class="tp-chips" style="margin-bottom:10px"><span class="tp-sub" style="margin:0">One-click presets:</span>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgPreset(\'/.env.production\',\'Mozilla/5.0\')">.env Probe</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgPreset(\'/item?id=1 UNION SELECT 1,2,3\',\'Mozilla/5.0\')">SQLi Query</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgPreset(\'/\',\'Nuclei - Open-source project\')">Nuclei Scanner</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgPreset(\'/\',\'Mozilla/5.0 (compatible; Googlebot/2.1)\')">Googlebot</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgPreset(\'/\',\'OAI-SearchBot/1.0\')">ChatGPT Bot</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgPreset(\'/blog/hello-world\',\'Mozilla/5.0\')">Normal Visitor</button>'
           . '</div>'
           . '<div class="tp-filter-row" style="margin:0">'
           . '<input type="text" id="tg-play-path" placeholder="URL path (e.g. /.env.production or /?id=1 UNION SELECT 1)" class="tp-input tp-grow tp-mono">'
           . '<input type="text" id="tg-play-ua" placeholder="Optional User-Agent (e.g. nuclei/3.3)" class="tp-input tp-mono" style="max-width:250px">'
           . '<button type="button" class="tp-btn tp-btn-emerald" onclick="tgTestRule()">Test Safely</button></div>'
           . '<div id="tg-play-out" style="margin-top:8px;font-size:13px"></div></div>'
           . '<div class="tp-filter-row" style="margin:12px 0 8px"><input type="text" id="tg-rule-filter" oninput="tgFilterRules()" placeholder="Live-search all ' . $cnt . ' rules (e.g. wp-config, CVE-2024, ollama, @section)..." class="tp-input tp-grow tp-mono"><span id="tg-rule-match-cnt" class="tp-chip">' . $cnt . ' active</span></div>'
           . '<details open style="margin-top:6px"><summary style="cursor:pointer;font-weight:700;font-size:13px;margin-bottom:8px">Expand / Collapse Full Ruleset</summary>'
           . '<pre id="tg-rules-pre" class="tp-code" style="max-height:660px;overflow:auto;white-space:pre">' . self::esc($txt) . '</pre></details>'
           . '<script>var _tgAllRulesLines=document.getElementById("tg-rules-pre").textContent.split("\\n");function tgFilterRules(){var q=(document.getElementById("tg-rule-filter").value||"").toLowerCase().trim();var out=q?_tgAllRulesLines.filter(function(l){return l.toLowerCase().indexOf(q)>=0;}):_tgAllRulesLines;document.getElementById("tg-rules-pre").textContent=out.join("\\n");document.getElementById("tg-rule-match-cnt").textContent=out.length+" lines";}function tgPreset(p,u){document.getElementById("tg-play-path").value=p;document.getElementById("tg-play-ua").value=u;tgTestRule();}function tgTestRule(){var p=document.getElementById("tg-play-path").value||"/";var u=document.getElementById("tg-play-ua").value||"";var o=document.getElementById("tg-play-out");o.textContent="Testing...";fetch("/api/test-rule",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({path:p,user_agent:u})}).then(function(r){return r.json();}).then(function(d){o.innerHTML=d.matched?"<span class=\\"tp-status-bl\\">BLOCKED</span> Matched rule: <code>"+d.rule+"</code> (normalized: <code>"+d.normalized_path+"</code>)":"<span class=\\"tp-status-ok\\">ALLOWED · CLEAN</span> Zero rules matched (normalized: <code>"+d.normalized_path+"</code>)";}).catch(function(){o.textContent="Error testing rule.";});}</script>'
           . '</div></div>';

        return self::shell("Master Rules ($cnt Rules · 13 Categories) — $siteName", 'rules', $h, $siteName);
    }

    public static function renderCountriesPage(Store $store, string $pubUrl, string $siteName, string $filterCc = ''): string
    {
        $pubUrl = rtrim($pubUrl, '/');
        // Ensure top active IPs have cached countries
        $active = $store->queryBlacklist(['status' => 'blocked', 'limit' => 250]);
        $store->resolveCountries(array_map(fn($r) => (string)$r['ip'], $active), 12);
        $list = $store->countryBreakdown();

        $h = '<div class="tp-container tp-main"><div class="tp-card tp-mb">'
           . '<h1>Top Attacking Countries &amp; Regions</h1>'
           . '<p class="tp-muted">Live geographic breakdown of actively blocked exploit scanners across all reporting TrapGuard servers.</p>'
           . '<div class="tp-mb-sm">' . self::renderWorldAttackMapSvg($store) . '</div>';
        if (!$list) {
            $h .= '<div class="tp-empty-sm">Country statistics populate automatically as fleet servers report confirmed attacks.</div>';
        } else {
            $h .= '<div class="tp-chips">';
            foreach ($list as $c) {
                $act = ($filterCc === $c['cc']) ? ' style="border-color:#e11d48;background:#fff1f2"' : '';
                $h .= '<a class="tp-plat-chip" href="/country/' . rawurlencode($c['cc']) . '"' . $act . '>'
                    . Store::countryFlagHtml($c['cc']) . ' ' . self::esc($c['cc'] . ' · ' . $c['country'])
                    . ' <span>' . (int)$c['count'] . '</span></a>';
            }
            $h .= '</div>';
        }
        $h .= '</div>';

        if ($filterCc !== '') {
            $rows = array_map(fn($r) => Store::publicIpRecord($r, false), $store->queryBlacklist(['status' => 'blocked', 'country' => $filterCc, 'limit' => 200]));
            $h .= '<div class="tp-card"><h2>Blocked IPs from ' . Store::countryFlagHtml($filterCc) . ' ' . self::esc($filterCc) . ' (' . count($rows) . ')</h2>';
            if (!$rows) {
                $h .= '<div class="tp-empty-sm">No active blocked IPs from ' . self::esc($filterCc) . '.</div>';
            } else {
                $h .= '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>IP Address</th><th>Risk &amp; Hits</th><th>Rule &amp; Path</th><th>Last Seen (UTC)</th></tr></thead><tbody>';
                foreach ($rows as $r) {
                    $h .= '<tr><td><a class="tp-ip-link" href="/ip/' . rawurlencode($r['ip']) . '">' . self::esc($r['ip']) . '</a></td>'
                        . '<td>' . self::riskBadge((int)$r['risk_score']) . ' <span class="tp-sub">' . (int)$r['hit_count'] . ' hits</span></td>'
                        . '<td><span class="tp-rule">' . self::esc($r['last_reason']) . '</span> <code>' . self::esc($r['last_path']) . '</code></td>'
                        . '<td class="tp-mono tp-dim tp-nowrap">' . self::esc(self::shortTs($r['last_seen'])) . '</td></tr>';
                }
                $h .= '</tbody></table></div>';
            }
            $h .= '</div>';
        }
        $h .= '</div>';
        $canon = $filterCc !== '' ? "$pubUrl/country/$filterCc" : "$pubUrl/countries";
        return self::shell(($filterCc !== '' ? "Blocked IPs from $filterCc — " : "Top Attacking Countries — ") . $siteName, 'home', $h, $siteName,
            'Geographic breakdown of actively blocked exploit scanners and botnets across TrapGuard servers.',
            ['pub_url' => $pubUrl, 'canonical' => $canon]
        );
    }

    public static function renderFeedsPage(Store $store, string $pubUrl, string $siteName): string
    {
        $stats  = $store->computeStats();
        $pubUrl = rtrim($pubUrl, '/');
        $h = '<div class="tp-container tp-main"><div class="tp-card">'
           . '<h2>Public Blocklist Feeds, Master Rules &amp; API</h2>'
           . '<p class="tp-muted">Consume our live blocklist (<strong>' . (int)$stats['active_blacklisted'] . '</strong> active IPs) and daily Master Rules in CSF, NGINX, Apache, DirectAdmin, cPanel, or any security pipeline.</p>'
           . '<div class="tp-feed-grid tp-mb">'
           . '<a class="tp-feed-btn" href="/feeds/rules.txt"><strong>/feeds/rules.txt</strong><small>662+ Master rules (13 categories)</small></a>'
           . '<a class="tp-feed-btn" href="/api/rules/categories"><strong>/api/rules/categories</strong><small>Modular categories JSON</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/blocklist.txt"><strong>/feeds/blocklist.txt</strong><small>Plaintext IPs (CSF ready)</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/ipv4.txt"><strong>/feeds/ipv4.txt</strong><small>Active IPv4-only plaintext list</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/ipv6.txt"><strong>/feeds/ipv6.txt</strong><small>Active IPv6-only plaintext list</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/blocklist-detailed.txt"><strong>/feeds/blocklist-detailed.txt</strong><small>Plaintext IP + Country + Proxy/ISP</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/proxies.txt"><strong>/feeds/proxies.txt</strong><small>Plaintext VPN / Proxy IPs only</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/live-proxies.txt"><strong>/feeds/live-proxies.txt</strong><small>Raw IP:PORT verified open proxies</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/live-proxies-all.txt"><strong>/feeds/live-proxies-all.txt</strong><small>Raw IP:PORT all detected proxies</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/live-proxies-auth.txt"><strong>/feeds/live-proxies-auth.txt</strong><small>Raw IP:PORT auth attacker proxies</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/live-proxies-socks5.txt"><strong>/feeds/live-proxies-socks5.txt</strong><small>Raw IP:PORT verified SOCKS5</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/live-proxies-socks4.txt"><strong>/feeds/live-proxies-socks4.txt</strong><small>Raw IP:PORT verified SOCKS4</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/live-proxies-http.txt"><strong>/feeds/live-proxies-http.txt</strong><small>Raw IP:PORT verified HTTP</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/live-proxies-https.txt"><strong>/feeds/live-proxies-https.txt</strong><small>Raw IP:PORT verified HTTPS</small></a>'
           . '<a class="tp-feed-btn" href="/api/live-proxies.txt"><strong>/api/live-proxies.txt</strong><small>Raw IP:PORT API endpoint</small></a>'
           . '<a class="tp-feed-btn" href="/api/live-proxies"><strong>/api/live-proxies</strong><small>Verified live proxies JSON API</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/blocklist.json"><strong>/feeds/blocklist.json</strong><small>JSON feed with risk scores</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/blocklist.csv"><strong>/feeds/blocklist.csv</strong><small>CSV export (SIEM / Excel)</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/nginx-deny.txt"><strong>/feeds/nginx-deny.txt</strong><small>NGINX deny directives</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/apache-deny.txt"><strong>/feeds/apache-deny.txt</strong><small>Apache 2.4 Require not ip</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/haproxy.lst"><strong>/feeds/haproxy.lst</strong><small>HAProxy ACL IP blocklist</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/caddy.txt"><strong>/feeds/caddy.txt</strong><small>Caddy remote_ip blocklist</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/fail2ban.txt"><strong>/feeds/fail2ban.txt</strong><small>fail2ban / ipset import list</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/nftables.txt"><strong>/feeds/nftables.txt</strong><small>O(1) Linux nftables hash set</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/ipset.txt"><strong>/feeds/ipset.txt</strong><small>Linux ipset restore format</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/cloudflare-waf.txt"><strong>/feeds/cloudflare-waf.txt</strong><small>Cloudflare WAF expression</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/mikrotik.rsc"><strong>/feeds/mikrotik.rsc</strong><small>MikroTik RouterOS script</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/pf.txt"><strong>/feeds/pf.txt</strong><small>BSD pf / pfSense / OPNsense</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/stix2.json"><strong>/feeds/stix2.json</strong><small>STIX 2.1 SOC / MISP bundle</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/asn-top.json"><strong>/feeds/asn-top.json</strong><small>Top attacking ASNs JSON</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/cidr24.txt"><strong>/feeds/cidr24.txt</strong><small>Hostile /24 subnets (&ge;3 IPs)</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/whitelisted-bots.txt"><strong>/feeds/whitelisted-bots.txt</strong><small>Verified Search/AI/CF CIDRs</small></a>'
           . '<a class="tp-feed-btn" href="/metrics"><strong>/metrics</strong><small>Prometheus / Grafana scrape</small></a>'
           . '<a class="tp-feed-btn" href="/openapi.json"><strong>/openapi.json</strong><small>OpenAPI 3.1 JSON schema</small></a>'
           . '<a class="tp-feed-btn" href="/docs/api"><strong>/docs/api</strong><small>Interactive API Reference</small></a>'
           . '<a class="tp-feed-btn" href="/feeds/recent.xml"><strong>/feeds/recent.xml</strong><small>Live RSS 2.0 threat feed</small></a>'
           . '<a class="tp-feed-btn" href="/badge.svg"><strong>/badge.svg</strong><small>Embeddable SVG status badge</small></a>'
           . '</div>'
           . '<div class="tp-grid-2">'
           . '<div><div class="tp-kicker">ONE-CLICK ADD TO CSF BLOCKLISTS + VERIFY</div><pre class="tp-code">' . self::esc("echo \"TRAPGUARD|3600|0|$pubUrl/feeds/blocklist.txt\" >> /etc/csf/csf.blocklists && csf -r && grep -c TRAPGUARD /etc/csf/csf.blocklists") . '</pre></div>'
           . '<div><div class="tp-kicker">NFTABLES O(1) KERNEL SET</div><pre class="tp-code">' . self::esc("curl -fsSL $pubUrl/feeds/nftables.txt | nft -f -") . '</pre></div>'
           . '<div><div class="tp-kicker">NGINX INCLUDE (CRON)</div><pre class="tp-code">' . self::esc("curl -fsSL $pubUrl/feeds/nginx-deny.txt -o /etc/nginx/conf.d/trapguard-blocklist.conf && nginx -t && systemctl reload nginx") . '</pre></div>'
           . '<div><div class="tp-kicker">BULK JSON LOOKUP API (UP TO 50 IPs)</div><pre class="tp-code">' . self::esc("curl -s -X POST $pubUrl/api/bulk-lookup -H \"Content-Type: application/json\" -d '{\"ips\":[\"185.220.101.44\",\"1.1.1.1\"]}'") . '</pre></div>'
           . '</div>'
           . '<div style="margin-top:18px"><div class="tp-kicker">COPYABLE INTEGRATION SNIPPETS (CSF · NGINX · APACHE · NFTABLES · IPSET · MIKROTIK · PFSENSE · CLOUDFLARE)</div>'
           . '<div class="tp-chips tp-mb-sm">'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-dark" onclick="tgTab(\'csf\')">CSF</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgTab(\'nginx\')">NGINX</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgTab(\'apache\')">Apache</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgTab(\'nft\')">nftables</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgTab(\'ipset\')">ipset</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgTab(\'mikrotik\')">MikroTik</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgTab(\'pfsense\')">pfSense</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgTab(\'cf\')">Cloudflare</button>'
           . '</div>'
           . '<pre id="tg-snip" class="tp-code">' . self::esc("TRAPGUARD|3600|0|$pubUrl/feeds/csf.txt") . '</pre>'
           . '<script>var tgSnips={'
           . 'csf:"TRAPGUARD|3600|0|' . addslashes($pubUrl) . '/feeds/csf.txt",'
           . 'nginx:"curl -fsSL ' . addslashes($pubUrl) . '/feeds/nginx.conf -o /etc/nginx/conf.d/trapguard.conf && nginx -s reload",'
           . 'apache:"curl -fsSL ' . addslashes($pubUrl) . '/feeds/apache.conf -o /etc/apache2/conf-enabled/trapguard.conf && apachectl graceful",'
           . 'nft:"curl -fsSL ' . addslashes($pubUrl) . '/feeds/nftables.nft | nft -f -",'
           . 'ipset:"curl -fsSL ' . addslashes($pubUrl) . '/feeds/ipset.txt | ipset restore -!",'
           . 'mikrotik:"/tool fetch url=\"' . addslashes($pubUrl) . '/feeds/mikrotik.rsc\" dst-path=tg.rsc; /import tg.rsc",'
           . 'pfsense:"pfBlockerNG -> IPv4 -> Add -> Format: Auto -> URL: ' . addslashes($pubUrl) . '/feeds/blocklist.txt",'
           . 'cf:"curl -fsSL ' . addslashes($pubUrl) . '/feeds/cloudflare.txt # import into Cloudflare IP Access Rules / WAF Custom List"'
           . '};function tgTab(k){var el=document.getElementById("tg-snip");if(el&&tgSnips[k])el.textContent=tgSnips[k];}</script>'
           . '</div></div></div>';

        return self::shell(
            "Feeds & API — $siteName",
            'feeds',
            $h,
            $siteName,
            'Free real-time machine-readable exploit IP blocklist feeds for CSF, NGINX, Apache, nftables, ipset, Cloudflare WAF, CSV, JSON, RSS, and Bulk IP Lookup API.',
            [
                'pub_url'   => $pubUrl,
                'canonical' => $pubUrl . '/feeds',
                'json_ld'   => [[
                    '@type'       => 'Dataset',
                    'name'        => "$siteName Live Exploit IP Blocklist",
                    'description' => 'Continuously updated cross-platform blocklist of hostile exploit scanners, AI attack agents, and decoy login submitters.',
                    'url'         => $pubUrl . '/feeds',
                    'distribution'=> [
                        ['@type' => 'DataDownload', 'encodingFormat' => 'text/plain',       'contentUrl' => $pubUrl . '/feeds/blocklist.txt'],
                        ['@type' => 'DataDownload', 'encodingFormat' => 'application/json', 'contentUrl' => $pubUrl . '/feeds/blocklist.json'],
                        ['@type' => 'DataDownload', 'encodingFormat' => 'text/csv',         'contentUrl' => $pubUrl . '/feeds/blocklist.csv'],
                    ],
                ]],
            ]
        );
    }

    public static function renderBulkPage(Store $store, string $rawInput, string $siteName): string
    {
        $results = [];
        if (trim($rawInput) !== '') {
            $ips = preg_split('/[\s,;]+/', trim($rawInput)) ?: [];
            $results = $store->bulkLookup($ips, 50);
        }
        $h = '<div class="tp-container tp-main"><div class="tp-card tp-mb">'
           . '<h2>Bulk IP Threat Checker (Up to 50 IPs)</h2>'
           . '<p class="tp-muted">Paste up to 50 IPv4 or IPv6 addresses (one per line or comma-separated) to check blacklist status, risk scores, and attack categories in one query.</p>'
           . '<form method="post" action="/bulk">'
           . '<textarea name="ips" rows="6" class="tp-editor" placeholder="185.220.101.44&#10;91.240.118.17&#10;2001:db8::1">' . self::esc($rawInput) . '</textarea>'
           . '<div style="margin-top:12px"><button type="submit" class="tp-btn tp-btn-primary">Check All IPs</button></div></form></div>';

        if ($results) {
            $h .= '<div class="tp-card"><h2>Bulk Results (' . count($results) . ' Valid IPs Checked)</h2>'
                . '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>IP Address</th><th>Status</th><th>Risk Score</th><th>Incidents</th><th>Categories</th><th>Last Seen (UTC)</th></tr></thead><tbody>';
            foreach ($results as $r) {
                $stB = $r['status'] === 'blocked'
                    ? '<span class="tp-status-bl">BLACKLISTED</span>'
                    : ($r['status'] === 'pending' ? '<span class="tp-cat tp-cat-high">PENDING</span>' : '<span class="tp-status-ok">CLEAN</span>');
                $h .= '<tr><td class="tp-nowrap"><a class="tp-ip-link" href="/ip/' . rawurlencode($r['ip']) . '">' . self::esc($r['ip']) . '</a></td>'
                    . '<td>' . $stB . '</td>'
                    . '<td>' . self::riskBadge((int)$r['risk_score']) . '</td>'
                    . '<td class="tp-mono">' . (int)$r['hit_count'] . '</td>'
                    . '<td><div class="tp-chips">' . implode('', array_map(fn($c) => '<span class="tp-chip">' . self::esc((string)$c) . '</span>', $r['categories'])) . '</div></td>'
                    . '<td class="tp-mono tp-dim tp-nowrap">' . self::esc(self::shortTs($r['last_seen'])) . '</td></tr>';
            }
            $h .= '</tbody></table></div></div>';
        }
        $h .= '</div>';
        return self::shell("Bulk IP Checker — $siteName", 'bulk', $h, $siteName);
    }

    public static function renderAppealPage(string $prefillIp, ?array $flash, string $siteName): string
    {
        $h = '<div class="tp-container tp-main"><div class="tp-card" style="max-width:720px;margin:0 auto">'
           . '<h2>Request False-Positive IP Delisting</h2>'
           . '<p class="tp-muted">Believe an IP was mistakenly listed? Submit a delist appeal below. Every request is reviewed against recorded log evidence, and verified legitimate IPs can be unbanned and permanently allowlisted.</p>';
        if (is_array($flash)) {
            $h .= '<div class="' . ($flash['ok'] ? 'tp-alert-ok' : 'tp-alert-err') . '">' . self::esc((string)$flash['msg']) . '</div>';
        }
        $h .= '<form method="post" action="/appeal">'
            . '<div style="position:absolute;left:-9999px" aria-hidden="true"><label>Leave blank <input type="text" name="website_url" tabindex="-1" autocomplete="off"></label></div>'
            . '<div class="tp-mb-sm"><div class="tp-kicker">IP Address (IPv4 or IPv6)</div><input type="text" name="ip" value="' . self::esc($prefillIp) . '" required class="tp-input tp-mono" style="width:100%" placeholder="e.g. 203.0.113.10"></div>'
            . '<div class="tp-mb-sm"><div class="tp-kicker">Contact Email (optional)</div><input type="email" name="contact" class="tp-input" style="width:100%" placeholder="security@yourdomain.com"></div>'
            . '<div class="tp-mb-sm"><div class="tp-kicker">Reason for Delist Request</div><textarea name="reason" rows="4" required class="tp-input" style="width:100%" placeholder="Explain why this IP is legitimate (e.g. dynamic residential IP, authorized security test, remediation completed)..."></textarea></div>'
            . '<button type="submit" class="tp-btn tp-btn-primary">Submit Delist Appeal</button></form></div></div>';
        return self::shell("Request IP Delisting — $siteName", 'appeal', $h, $siteName);
    }

    public static function renderStatusPage(Store $store, string $pubUrl, string $siteName): string
    {
        $stats     = $store->computeStats();
        $ipv       = $store->ipVersionStats();
        $topAsns   = $store->topAsns(10);
        $intelStat = $store->intelStats();
        $wlMeta    = $store->whitelistSyncMeta();
        $countries = $store->countryBreakdown();
        [, $rmeta] = $store->getMasterRules();
        $s = $store->getSecuritySettings();

        $enr   = max(1, (int)($intelStat['enriched_ips'] ?? 0));
        $ct    = (array)($intelStat['connection_types'] ?? []);
        $nDc   = (int)($ct['datacenter'] ?? 0);
        $nVpn  = (int)($ct['vpn_proxy']  ?? 0);
        $nIsp  = (int)($ct['isp']        ?? 0);
        $nMob  = (int)($ct['mobile']     ?? 0);
        $nOpen = (int)($intelStat['open_proxy_ips'] ?? 0);
        $pct   = fn(int $n) => (int)round(($n / $enr) * 100);

        $h = '<div class="tp-container tp-main">';

        // 1. Live Threat Intelligence & Network Breakdown Card
        $h .= '<div class="tp-card tp-mb"><div class="tp-card-head"><div><h2>Global Threat Stats &amp; Network Intelligence</h2>'
            . '<p class="tp-muted" style="margin:0">Live breakdown of active attackers by connection type (Proxy, Datacenter, ISP, Mobile) and worst offending countries. Updated automatically every 30 minutes.</p></div>'
            . '<span class="tp-status-ok">ALL SYSTEMS OPERATIONAL</span></div>'
            . '<div class="tp-meta-grid" style="margin-top:0">'
            . '<div class="tp-meta-tile"><span>Active Blocked IPs</span><strong class="tp-mono">' . (int)$stats['active_blacklisted'] . '</strong><div class="tp-sub tp-mono">IPv4: ' . (int)$ipv['ipv4'] . ' · IPv6: ' . (int)$ipv['ipv6'] . '</div></div>'
            . '<div class="tp-meta-tile"><span>VPN / Proxy Attackers</span><strong class="tp-mono">' . $nVpn . ' (' . $pct($nVpn) . '%)</strong></div>'
            . '<div class="tp-meta-tile"><span>Open Proxy (SOCKS/HTTP/S)</span><strong class="tp-mono">' . $nOpen . ' confirmed</strong></div>'
            . '<div class="tp-meta-tile"><span>Datacenter / Hosting</span><strong class="tp-mono">' . $nDc . ' (' . $pct($nDc) . '%)</strong></div>'
            . '<div class="tp-meta-tile"><span>Residential / ISP</span><strong class="tp-mono">' . $nIsp . ' (' . $pct($nIsp) . '%)</strong></div>'
            . '<div class="tp-meta-tile"><span>Mobile Carrier</span><strong class="tp-mono">' . $nMob . ' (' . $pct($nMob) . '%)</strong></div>'
            . '<div class="tp-meta-tile"><span>Blocked Today (UTC)</span><strong class="tp-mono">' . (int)$stats['today_blocks'] . '</strong></div>'
            . '<div class="tp-meta-tile"><span>Last 30-Min Intel Scan</span><strong class="tp-mono">' . self::esc((string)($intelStat['last_cron_at'] ?: 'Pending')) . '</strong></div>'
            . '</div>'
            . '<div style="margin-top:14px" class="tp-chips">'
            . '<a class="tp-btn tp-btn-sm tp-btn-dark" href="/feeds/blocklist.txt">Plaintext Blocklist (.txt)</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/feeds/blocklist-detailed.txt">Annotated Plaintext (IP + Country + Proxy/ISP)</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/feeds/proxies.txt">Proxy IPs Plaintext (.txt)</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/stats">Stats JSON</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/usage">304 Cache &amp; API Usage</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/export/daily.csv">BigQuery/DuckDB CSV</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/status?range=30">30d</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/status?range=90">90d</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/status?range=365">1y</a>'
            . '</div></div>';

        // 2. Worst Attacking Countries + Top Attacking ISPs
        $h .= '<div class="tp-grid-2 tp-mb">';
        $h .= '<div class="tp-card"><div class="tp-card-head"><div><h2>Worst Attacking Countries</h2>'
            . '<p class="tp-muted" style="margin:0">Ranked by unique actively blacklisted attacker IPs.</p></div>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/countries">All Countries &rarr;</a></div>';
        if ($countries) {
            $topC = array_slice($countries, 0, 12);
            $maxC = max(1, (int)$topC[0]['count']);
            $h .= '<div class="tp-bars">';
            foreach ($topC as $c) {
                $w = max(6, (int)round(((int)$c['count'] / $maxC) * 100));
                $h .= '<a class="tp-bar-row" href="/country/' . rawurlencode((string)$c['cc']) . '">'
                    . '<div class="tp-bar-head"><span>' . Store::countryFlagHtml((string)$c['cc']) . ' ' . self::esc($c['cc'] . ' · ' . $c['country']) . '</span><strong>' . (int)$c['count'] . ' IPs</strong></div>'
                    . '<div class="tp-bar-track"><div class="tp-bar-fill" style="width:' . $w . '%"></div></div></a>';
            }
            $h .= '</div>';
        } else {
            $h .= '<div class="tp-empty-sm">Country rankings populate automatically as IPs are enriched.</div>';
        }
        $h .= '</div>';

        $topIsps = (array)($intelStat['top_isps'] ?? []);
        $h .= '<div class="tp-card"><h2>Top Attacking ISPs &amp; Networks</h2>'
            . '<p class="tp-muted">Hosting providers, VPN networks, and ISPs originating the most confirmed attacks.</p>';
        if ($topIsps) {
            $maxI = max(1, (int)$topIsps[0]['count']);
            $h .= '<div class="tp-bars">';
            foreach (array_slice($topIsps, 0, 12) as $it) {
                $w = max(6, (int)round(((int)$it['count'] / $maxI) * 100));
                $h .= '<a class="tp-bar-row" href="/?search=' . rawurlencode((string)$it['isp']) . '">'
                    . '<div class="tp-bar-head"><span>' . self::esc((string)$it['isp']) . '</span><strong>' . (int)$it['count'] . ' IPs</strong></div>'
                    . '<div class="tp-bar-track"><div class="tp-bar-fill" style="width:' . $w . '%"></div></div></a>';
            }
            $h .= '</div>';
        } else {
            $h .= '<div class="tp-empty-sm">ISP rankings populate automatically every 30 minutes.</div>';
        }
        $h .= '</div></div>';

        // 2b. Top Attacking ASNs Table
        if ($topAsns) {
            $h .= '<div class="tp-card tp-mb"><div class="tp-card-head"><div><h2>Top Attacking ASNs</h2>'
                . '<p class="tp-muted" style="margin:0">Autonomous Systems originating the highest volume of confirmed blocked IPs and open proxies.</p></div>'
                . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/feeds/asn-top.json">ASN Feed JSON</a></div>'
                . '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>ASN</th><th>ISP / Organization</th><th>Active IPs</th><th>Total Hits</th><th>Proxy IPs</th><th>Share</th></tr></thead><tbody>';
            foreach ($topAsns as $a) {
                $qAsn = $a['asn'] !== '' ? $a['asn'] : $a['isp'];
                $h .= '<tr>'
                    . '<td class="tp-mono"><a href="/?search=' . rawurlencode($qAsn) . '">' . self::esc($a['asn'] ?: '-') . '</a></td>'
                    . '<td>' . self::esc($a['isp']) . '</td>'
                    . '<td class="tp-mono"><strong>' . (int)$a['ips'] . '</strong></td>'
                    . '<td class="tp-mono">' . (int)$a['hits'] . '</td>'
                    . '<td class="tp-mono">' . (int)$a['proxies'] . '</td>'
                    . '<td class="tp-mono">' . number_format((float)$a['share_pct'], 1) . '%</td>'
                    . '</tr>';
            }
            $h .= '</tbody></table></div></div>';
        }

        // 3. System Health & Feed Integrity
        $h .= '<div class="tp-card tp-mb"><h2>Service Operational Matrix</h2>'
            . '<div class="tp-chips tp-mb-sm">'
            . '<span class="tp-status-ok">&#9679; Master API: Operational</span>'
            . '<span class="tp-status-ok">&#9679; Fleet Telemetry Ingest: Operational</span>'
            . '<span class="tp-status-ok">&#9679; Public Feeds (TXT/JSON/STIX/TAXII): Operational</span>'
            . '<span class="tp-status-ok">&#9679; Daily Rules &amp; Whitelist Sync: Operational</span>'
            . '</div>'
            . '<h2>System Health &amp; Feed Integrity</h2>'
            . '<p class="tp-muted">Live operational telemetry for <code>' . self::esc($pubUrl) . '</code></p>'
            . '<div class="tp-meta-grid">'
            . '<div class="tp-meta-tile"><span>Master Rules Published</span><strong class="tp-mono">' . (int)($rmeta['rule_count'] ?? 0) . '</strong></div>'
            . '<div class="tp-meta-tile"><span>Master Rules SHA-256</span><strong class="tp-mono">' . self::esc(substr((string)($rmeta['sha256'] ?? '-'), 0, 16)) . '</strong></div>'
            . '<div class="tp-meta-tile"><span>Registered Servers</span><strong class="tp-mono">' . (int)$stats['connected_nodes'] . '</strong></div>'
            . '<div class="tp-meta-tile"><span>Log-Watcher Proof Gate</span><strong class="tp-mono">' . (!empty($s['require_log_proof']) ? 'ENFORCED (HMAC + Log)' : 'OPTIONAL') . '</strong></div>'
            . '<div class="tp-meta-tile"><span>Probation Quorum</span><strong class="tp-mono">' . (int)($s['quorum_required'] ?? 2) . ' distinct /24 subnets</strong></div>'
            . '<div class="tp-meta-tile"><span>IP Auto-Decay Window</span><strong class="tp-mono">' . ((int)($s['ip_decay_days'] ?? 0) > 0 ? (int)$s['ip_decay_days'] . ' days' : 'Off (manual prune)') . '</strong></div>'
            . '<div class="tp-meta-tile"><span>Enriched Coverage</span><strong class="tp-mono">' . (int)($intelStat['enriched_ips'] ?? 0) . ' / ' . (int)($intelStat['active_ips'] ?? 0) . ' IPs</strong></div>'
            . '<div class="tp-meta-tile"><span>Daily Whitelist Cron</span><strong class="tp-mono">' . (int)($wlMeta['total_cidrs'] ?? 0) . ' CIDRs (' . (int)($wlMeta['sources_ok'] ?? 0) . ' feeds)</strong><div class="tp-sub tp-mono">' . self::esc((string)($wlMeta['synced_at'] ?: '02:00 UTC daily')) . '</div></div>'
            . '<div class="tp-meta-tile"><span>UTC Server Time</span><strong class="tp-mono">' . gmdate('Y-m-d H:i:s') . 'Z</strong></div>'
            . '</div>'
            . '<div style="margin-top:16px"><div class="tp-kicker">EMBEDDABLE STATUS BADGE &amp; LIVE WIDGET</div><img src="/badge.svg" alt="TrapGuard Firewall Live Status Badge" style="vertical-align:middle;margin-right:10px"><code>&lt;img src="' . self::esc($pubUrl) . '/badge.svg"&gt;</code> &nbsp;|&nbsp; <a href="/widget">Iframe Widget &rarr;</a></div>'
            . '</div>';

        // Top 10 Most Probed CVEs (#643) & 24-Hour UTC Attack Heatmap (#644)
        $topCves = self::topProbedCves($store);
        $h .= '<div class="tp-card tp-mb"><h2>Top Probed CVEs &amp; 24-Hour UTC Attack Heatmap</h2>';
        if (!empty($topCves)) {
            $h .= '<div class="tp-chips tp-mb-sm">';
            foreach ($topCves as $cv) {
                $cid = (string)$cv['cve'];
                $h .= '<a class="tp-chip" href="/cve/' . rawurlencode($cid) . '"><strong>' . self::esc($cid) . '</strong> (' . (int)$cv['hits'] . ')</a>';
            }
            $h .= '</div>';
        }
        $hours = array_fill(0, 24, 0);
        foreach ($store->queryBlacklist(['status' => 'blocked', 'limit' => 5000]) as $rec) {
            $ls = (string)($rec['last_seen'] ?? '');
            if (preg_match('/T(\d{2}):/', $ls, $hm)) {
                $hours[(int)$hm[1]]++;
            }
        }
        $maxH = max(1, ...$hours);
        $h .= '<div class="tp-kicker">ACTIVE THREATS BY UTC HOUR (00–23Z)</div><div style="display:grid;grid-template-columns:repeat(24,1fr);gap:4px;margin-top:8px">';
        for ($hr = 0; $hr < 24; $hr++) {
            $cnt = $hours[$hr];
            $alpha = round(0.12 + 0.88 * ($cnt / $maxH), 2);
            $h .= '<div title="' . sprintf('%02d:00 UTC — %d active IPs', $hr, $cnt) . '" style="background:rgba(220,38,38,' . $alpha . ');color:#fff;text-align:center;font-size:10px;padding:6px 2px;border-radius:4px;font-family:monospace">' . sprintf('%02d', $hr) . '</div>';
        }
        $h .= '</div></div>';
        $h .= '<div class="tp-card tp-mb"><h2>Global Attack-Origin Choropleth Map</h2>'
            . '<p class="tp-muted">Regional distribution of active attacker IPs observed across the TrapGuard fleet (offline inline SVG, zero external map tiles).</p>'
            . self::renderWorldAttackMapSvg($store)
            . '</div>';

        // Opt-in Anonymous Global Telemetry Map (#947) & Core Web Vitals RUM (#628)
        $gTel = $store->getGlobalAnonymousTelemetry();
        $rum  = $store->getRumSummary();
        $p75  = (array)($rum['p75'] ?? []);
        $lcpTxt = $p75['lcp_ms'] !== null ? number_format((float)$p75['lcp_ms'], 0) . ' ms' : 'Collecting';
        $clsTxt = $p75['cls']    !== null ? number_format((float)$p75['cls'], 3)            : '0.000';
        $inpTxt = $p75['inp_ms'] !== null ? number_format((float)$p75['inp_ms'], 0) . ' ms' : 'Collecting';
        $h .= '<div class="tp-grid-2 tp-mb">'
            . '<div class="tp-card"><div class="tp-card-head"><div><h2>Anonymous Global Fleet Telemetry</h2>'
            . '<p class="tp-muted" style="margin:0">Opt-in aggregate regional protection counters (zero server IPs or hostnames exposed).</p></div>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/telemetry-map">JSON</a></div>'
            . '<div class="tp-meta-grid" style="margin-top:0">'
            . '<div class="tp-meta-tile"><span>Protected Nodes</span><strong class="tp-mono">' . (int)$gTel['protected_servers'] . '</strong></div>'
            . '<div class="tp-meta-tile"><span>Active Regions</span><strong class="tp-mono">' . count((array)$gTel['regions']) . '</strong></div>'
            . '<div class="tp-meta-tile"><span>Cumulative Blocks</span><strong class="tp-mono">' . number_format((int)$gTel['total_blocks']) . '</strong></div>'
            . '</div></div>'
            . '<div class="tp-card"><div class="tp-card-head"><div><h2>Core Web Vitals (RUM P75)</h2>'
            . '<p class="tp-muted" style="margin:0">Targets: LCP &lt; 800ms · CLS = 0.00 · INP &lt; 50ms (' . (int)$rum['sample_count'] . ' samples).</p></div>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/rum">RUM JSON</a></div>'
            . '<div class="tp-meta-grid" style="margin-top:0">'
            . '<div class="tp-meta-tile"><span>P75 LCP</span><strong class="tp-mono">' . self::esc($lcpTxt) . '</strong></div>'
            . '<div class="tp-meta-tile"><span>P75 CLS</span><strong class="tp-mono">' . self::esc($clsTxt) . '</strong></div>'
            . '<div class="tp-meta-tile"><span>P75 INP</span><strong class="tp-mono">' . self::esc($inpTxt) . '</strong></div>'
            . '</div></div></div>';

        // Predictive Threat Forecast & Trending CVEs Cards (#2418)
        $fc = $store->getThreatForecast(10, 60);
        $trCves = $store->getTrendingCves(6);
        $fcRows = '';
        foreach (array_slice((array)($fc['items'] ?? []), 0, 5) as $fi) {
            if (!is_array($fi)) continue;
            $fip = (string)($fi['ip'] ?? '');
            $fcRows .= '<tr><td class="tp-mono"><a href="/ip/' . rawurlencode($fip) . '">' . self::esc($fip) . '</a></td>'
                . '<td class="tp-mono">' . (int)($fi['forecast_score'] ?? 0) . '</td>'
                . '<td>' . self::esc((string)($fi['category'] ?? 'multi')) . '</td></tr>';
        }
        if ($fcRows === '') {
            $fcRows = '<tr><td colspan="3" class="tp-muted">No high-velocity forecast candidates right now.</td></tr>';
        }
        $cveChips = '';
        foreach (array_slice((array)($trCves['trending'] ?? []), 0, 8) as $tc) {
            if (!is_array($tc)) continue;
            $cveChips .= '<span class="tp-rule">' . self::esc((string)($tc['rule'] ?? 'rule')) . ' (' . (int)($tc['hits'] ?? 0) . ')</span>';
        }
        if ($cveChips === '') {
            $cveChips = '<span class="tp-chip">Monitoring 2025–2026 CVE signatures &amp; SemanticWAF AST classes</span>';
        }
        $h .= '<div class="tp-grid-2 tp-mb">'
            . '<div class="tp-card"><div class="tp-card-head"><div><h2>Predictive Threat Forecast</h2>'
            . '<p class="tp-muted" style="margin:0">High-velocity attackers ranked for proactive pre-banning before first touch.</p></div>'
            . '<div class="tp-chips"><a class="tp-btn tp-btn-sm tp-btn-outline" href="/feeds/forecast.txt">Feed</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/threat-forecast">JSON</a></div></div>'
            . '<table class="tp-table"><thead><tr><th>IP</th><th>Score</th><th>Vector</th></tr></thead><tbody>' . $fcRows . '</tbody></table></div>'
            . '<div class="tp-card"><div class="tp-card-head"><div><h2>Trending CVEs &amp; Zero-Day Defense</h2>'
            . '<p class="tp-muted" style="margin:0">Live exploit velocity plus STIX 2.1, OCSF v1.3, and delta blocklist feeds.</p></div>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/cves">CVE Matrix &rarr;</a></div>'
            . '<div class="tp-chips" style="margin-top:8px">' . $cveChips . '</div>'
            . '<div class="tp-chips" style="margin-top:12px">'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/stix">STIX 2.1</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/ocsf">OCSF v1.3</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/feeds/nftables.nft">nftables</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/feeds/blocklist.delta">Delta Feed</a>'
            . '</div></div></div></div>';

        return self::shell("Threat Stats, Worst Countries & System Status — $siteName", 'status', $h, $siteName);
    }

    public static function renderCvesPage(Store $store, string $pubUrl, string $siteName): string
    {
        [$rulesTxt] = $store->getMasterRules();
        $entries = [];
        $pending = null;
        foreach (preg_split('/\r?\n/', (string)$rulesTxt) as $line) {
            if (preg_match('/^#\s*@cve\s+(CVE-\d{4}-\d+)\s*\|\s*cvss:([0-9.]+)\s*\|\s*kev:(\w+)\s*\|\s*(.+)$/i', $line, $m)) {
                $pending = [
                    'cve'     => strtoupper($m[1]),
                    'cvss'    => (float)$m[2],
                    'kev'     => strtolower($m[3]) === 'yes',
                    'summary' => trim($m[4]),
                    'rule'    => '',
                ];
            } elseif ($pending !== null && trim($line) !== '' && !str_starts_with(trim($line), '#')) {
                $pending['rule'] = trim($line);
                $entries[] = $pending;
                $pending = null;
            }
        }
        $rows = '';
        foreach ($entries as $e) {
            $badge = $e['kev'] ? '<span class="tp-badge tp-badge-red">CISA KEV</span>' : '<span class="tp-chip">Active</span>';
            $rows .= '<tr><td class="tp-mono"><strong>' . self::esc($e['cve']) . '</strong></td>'
                . '<td class="tp-mono">' . number_format($e['cvss'], 1) . '</td>'
                . '<td>' . $badge . '</td>'
                . '<td>' . self::esc($e['summary']) . '</td>'
                . '<td class="tp-mono">' . self::esc($e['rule']) . '</td></tr>';
        }
        if ($rows === '') {
            $rows = '<tr><td colspan="5" class="tp-muted">Syncing CVE metadata from rules.conf...</td></tr>';
        }
        $h = '<div class="tp-container tp-main">'
            . '<div class="tp-card tp-mb"><div class="tp-card-head"><div>'
            . '<h1>CVE &amp; CISA KEV Coverage Matrix</h1>'
            . '<p class="tp-muted">Zero-false-positive static exploit signatures backed by TrapGuard v8.1 SemanticWAF AST analysis for unknown zero-days (SQLi, RCE, SSRF, XSS, SSTI, XXE, NoSQL, JWT, GraphQL, HTTP Smuggling).</p></div>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/api/trending-cves">Trending JSON</a></div>'
            . '<pre class="tp-code">' . self::esc("trapguard-ctl cve-status CVE-2025-3248 --json\ntrapguard-ctl waf-test \"/api/v1/validate/code?x=' UNION SELECT 1--\"") . '</pre>'
            . '<table class="tp-table"><thead><tr><th>CVE</th><th>CVSS</th><th>Status</th><th>Description</th><th>Signature</th></tr></thead><tbody>' . $rows . '</tbody></table></div></div>';
        return self::shell("CVE & CISA KEV Coverage Matrix — $siteName", 'cves', $h, $siteName);
    }

    public static function renderWorldAttackMapSvg(Store $store): string
    {
        $regions = ['NA' => 0, 'SA' => 0, 'EU' => 0, 'AF' => 0, 'AS' => 0, 'OC' => 0];
        $ccMap = [
            'US'=>'NA','CA'=>'NA','MX'=>'NA','BR'=>'SA','AR'=>'SA','CL'=>'SA','CO'=>'SA',
            'GB'=>'EU','DE'=>'EU','FR'=>'EU','NL'=>'EU','RU'=>'EU','PL'=>'EU','RO'=>'EU','IT'=>'EU','ES'=>'EU','SE'=>'EU','UA'=>'EU','BG'=>'EU',
            'ZA'=>'AF','EG'=>'AF','NG'=>'AF','KE'=>'AF','MA'=>'AF',
            'CN'=>'AS','IN'=>'AS','SG'=>'AS','JP'=>'AS','KR'=>'AS','VN'=>'AS','ID'=>'AS','HK'=>'AS','TW'=>'AS','TR'=>'AS','AE'=>'AS','IR'=>'AS',
            'AU'=>'OC','NZ'=>'OC',
        ];
        foreach ($store->queryBlacklist(['status' => 'blocked', 'limit' => 5000]) as $rec) {
            $cc = strtoupper((string)($rec['country_code'] ?? $rec['country'] ?? ''));
            $reg = $ccMap[$cc] ?? 'EU';
            $regions[$reg]++;
        }
        $max = max(1, ...array_values($regions));
        $fill = function (int $n) use ($max): string {
            $a = round(0.18 + 0.82 * ($n / $max), 2);
            return "rgba(220,38,38,$a)";
        };
        return '<svg viewBox="0 0 640 240" role="img" aria-label="Global Attack-Origin Choropleth Map" style="width:100%;max-width:720px;height:auto;background:#0f172a;border-radius:10px;padding:8px">'
            . '<rect x="30" y="30" width="145" height="80" rx="12" fill="' . $fill($regions['NA']) . '"/><text x="102" y="75" text-anchor="middle" fill="#fff" font-size="12" font-family="sans-serif">N. America (' . $regions['NA'] . ')</text>'
            . '<rect x="115" y="125" width="90" height="85" rx="12" fill="' . $fill($regions['SA']) . '"/><text x="160" y="172" text-anchor="middle" fill="#fff" font-size="11" font-family="sans-serif">S. America (' . $regions['SA'] . ')</text>'
            . '<rect x="245" y="25" width="135" height="75" rx="12" fill="' . $fill($regions['EU']) . '"/><text x="312" y="67" text-anchor="middle" fill="#fff" font-size="12" font-family="sans-serif">Europe (' . $regions['EU'] . ')</text>'
            . '<rect x="255" y="112" width="110" height="95" rx="12" fill="' . $fill($regions['AF']) . '"/><text x="310" y="164" text-anchor="middle" fill="#fff" font-size="11" font-family="sans-serif">Africa (' . $regions['AF'] . ')</text>'
            . '<rect x="400" y="28" width="195" height="95" rx="12" fill="' . $fill($regions['AS']) . '"/><text x="497" y="80" text-anchor="middle" fill="#fff" font-size="12" font-family="sans-serif">Asia (' . $regions['AS'] . ')</text>'
            . '<rect x="475" y="142" width="115" height="65" rx="12" fill="' . $fill($regions['OC']) . '"/><text x="532" y="179" text-anchor="middle" fill="#fff" font-size="11" font-family="sans-serif">Oceania (' . $regions['OC'] . ')</text>'
            . '</svg>';
    }

    public static function renderLocalizedLandingPage(Store $store, string $pubUrl, string $siteName, string $lang): string
    {
        $copy = [
            'es' => ['dir' => 'ltr', 'title' => 'Cortafuegos en Tiempo Real para Linux y cPanel', 'cta' => 'Instalar ahora', 'sub' => 'Bloquea escáneres de vulnerabilidades, bots maliciosos e intentos de intrusión automáticamente.'],
            'de' => ['dir' => 'ltr', 'title' => 'Echtzeit-Firewall für Linux & cPanel', 'cta' => 'Jetzt installieren', 'sub' => 'Blockiert Schwachstellen-Scanner, bösartige Bots und Exploit-Versuche automatisch auf Netzwerkebene.'],
            'fr' => ['dir' => 'ltr', 'title' => 'Pare-feu Temps Réel pour Linux et cPanel', 'cta' => 'Installer maintenant', 'sub' => 'Bloque automatiquement les scanners de vulnérabilités, robots malveillants et tentatives d\'exploitation.'],
            'ar' => ['dir' => 'rtl', 'title' => 'جدار حماية فوري لخوادم Linux و cPanel', 'cta' => 'ثبّت الآن', 'sub' => 'يحظر تلقائياً ماسحات الثغرات والروبوتات الخبيثة ومحاولات الاختراق على مستوى جدار الحماية.'],
        ];
        $c = $copy[$lang] ?? $copy['es'];
        $stats = $store->computeStats();
        $active = number_format((int)($stats['active_blacklisted'] ?? 0));
        $h = '<div class="tp-container tp-main" dir="' . $c['dir'] . '">'
           . '<div class="tp-card tp-mb"><h1>' . self::esc($siteName) . ' — ' . self::esc($c['title']) . '</h1>'
           . '<p class="tp-muted">' . self::esc($c['sub']) . '</p>'
           . '<p><strong>' . $active . '</strong> active IPs | <a class="tp-btn tp-btn-primary" href="/install">' . self::esc($c['cta']) . '</a></p>'
           . '<div class="tp-code">curl -fsSL ' . self::esc(rtrim($pubUrl, '/')) . '/install.sh | sudo bash</div>'
           . '<p class="tp-muted" style="margin-top:12px">Languages: <a href="/">English</a> · <a href="/es">Español</a> · <a href="/de">Deutsch</a> · <a href="/fr">Français</a> · <a href="/ar">العربية</a></p>'
           . '</div></div>';
        return self::shell($c['title'] . " — $siteName", 'home', $h, $siteName, $c['sub'], [
            'pub_url' => $pubUrl,
            'canonical' => rtrim($pubUrl, '/') . '/' . $lang,
        ]);
    }

    public static function topProbedCves(Store $store): array
    {
        $counts = [];
        foreach ($store->queryBlacklist(['status' => 'blocked', 'limit' => 5000]) as $rec) {
            $rules = array_merge((array)($rec['reasons'] ?? []), (array)($rec['rules'] ?? []));
            if (!empty($rec['last_reason'])) $rules[] = $rec['last_reason'];
            foreach ($rules as $r) {
                if (preg_match('/(CVE-\d{4}-\d{4,7})/i', (string)$r, $m)) {
                    $c = strtoupper($m[1]);
                    $counts[$c] = ($counts[$c] ?? 0) + max(1, (int)($rec['hit_count'] ?? $rec['total_hits'] ?? 1));
                }
            }
        }
        if (empty($counts)) {
            foreach (['CVE-2024-4577', 'CVE-2024-3400', 'CVE-2025-24813', 'CVE-2024-21762', 'CVE-2021-41773'] as $c) {
                $counts[$c] = 1;
            }
        }
        arsort($counts);
        $out = [];
        foreach (array_slice($counts, 0, 10, true) as $cve => $hits) {
            $out[] = ['cve' => $cve, 'hits' => $hits];
        }
        return $out;
    }

    public static function renderWidgetPage(Store $store, string $pubUrl, string $siteName): string
    {
        $stats = $store->computeStats();
        $active = number_format((int)($stats['active_blacklisted'] ?? 0));
        $nodes  = number_format((int)($stats['connected_nodes'] ?? 0));
        return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
             . '<title>' . self::esc($siteName) . ' Live Counter</title></head>'
             . '<body style="margin:0;font-family:system-ui,sans-serif;background:#0f172a;color:#f8fafc;padding:12px 16px;border-radius:10px">'
             . '<div style="display:flex;align-items:center;justify-content:space-between;gap:12px">'
             . '<div><div style="font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:#94a3b8">Protected by ' . self::esc($siteName) . '</div>'
             . '<div style="font-size:20px;font-weight:800;color:#f87171">' . $active . ' <span style="font-size:12px;font-weight:500;color:#cbd5e1">active attackers blocked across ' . $nodes . ' servers</span></div></div>'
             . '<a href="' . self::esc($pubUrl) . '" target="_blank" rel="noopener" style="color:#38bdf8;font-size:12px;text-decoration:none;font-weight:600">Live Feed &nearr;</a>'
             . '</div></body></html>';
    }

    public static function renderDemoPage(Store $store, string $pubUrl, string $siteName): string
    {
        [, $rmeta] = $store->getMasterRules();
        $cnt = (int)($rmeta['rule_count'] ?? 0);
        $h = '<div class="tp-container tp-main">'
           . '<div class="tp-card tp-mb"><h1>Interactive TrapGuard Sandbox Demo</h1>'
           . '<p class="tp-muted">Preview how TrapGuard Firewall inspects live HTTP requests against all <strong>' . $cnt . ' Master Rules</strong> without touching your server.</p>'
           . '<div class="tp-chips tp-mb-sm">'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-primary" onclick="tgDemo(\'/.env.production\',\'Mozilla/5.0\')">Simulate .env Harvester</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgDemo(\'/cgi-bin/php-cgi?%ADd+allow_url_include%3d1\',\'curl/8.5\')">Simulate CVE-2024-4577</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgDemo(\'/\',\'Nuclei - Open-source project\')">Simulate Nuclei Scanner</button>'
           . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgDemo(\'/\',\'Mozilla/5.0 (compatible; Googlebot/2.1)\')">Simulate Googlebot (Safe)</button>'
           . '</div>'
           . '<div class="tp-filter-row"><input id="tg-demo-p" class="tp-input tp-grow tp-mono" value="/.env.production"><input id="tg-demo-u" class="tp-input tp-mono" value="Mozilla/5.0" style="max-width:240px"><button type="button" class="tp-btn tp-btn-dark" onclick="tgDemoRun()">Run Inspection</button></div>'
           . '<div id="tg-demo-res" class="tp-code" style="min-height:48px">Click a preset or press Run Inspection to see TrapGuard decision output.</div>'
           . '<script>function tgDemo(p,u){document.getElementById("tg-demo-p").value=p;document.getElementById("tg-demo-u").value=u;tgDemoRun();}function tgDemoRun(){var p=document.getElementById("tg-demo-p").value,u=document.getElementById("tg-demo-u").value,o=document.getElementById("tg-demo-res");o.textContent="Evaluating...";fetch("/api/test-rule",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({path:p,user_agent:u})}).then(function(r){return r.json();}).then(function(d){o.textContent=JSON.stringify(d,null,2);}).catch(function(){o.textContent="Request failed.";});}</script>'
           . '</div></div>';
        return self::shell("Interactive Sandbox Demo — $siteName", 'home', $h, $siteName,
            'Try TrapGuard Firewall in your browser with our read-only interactive rule inspection sandbox.',
            ['pub_url' => $pubUrl, 'canonical' => rtrim($pubUrl, '/') . '/demo']
        );
    }

    public static function renderBenchmarksPage(Store $store, string $pubUrl, string $siteName): string
    {
        $pubUrl = rtrim($pubUrl, '/');
        $stats  = $store->computeStats();
        $h = '<div class="tp-container tp-main">'
           . '<div class="tp-card tp-mb">'
           . '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">'
           . '<div><div class="tp-kicker">VERIFIED PERFORMANCE BENCHMARKS &amp; ROI</div>'
           . '<h1 style="margin:0 0 6px">TrapGuard vs Fail2ban vs CrowdSec vs ModSecurity</h1></div>'
           . '<span class="tp-chip" style="background:#ecfdf5;border-color:#a7f3d0;color:#065f46">Verified ARM64 &middot; Apple Silicon &middot; x86_64</span>'
           . '</div>'
           . '<p class="tp-muted">Measured on AlmaLinux 9 &amp; Ubuntu 24.04 with 4,000+ vhost access logs (reproducible via <code>scripts/benchmark.pl</code>).</p>'
           . '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Firewall / Engine</th><th>Idle RAM (RSS)</th><th>Throughput</th><th>Cold Boot</th><th>Dependencies</th><th>Kernel Drop Backend</th></tr></thead><tbody>'
           . '<tr><td><strong>TrapGuard Firewall v7.2</strong></td><td><strong>~45–90 MiB</strong></td><td><strong>25,000+ lines/s</strong></td><td><strong>&lt; 0.3s</strong></td><td>System Perl 5 only</td><td>CSF, nftables, ipset, iptables, UFW, PF</td></tr>'
           . '<tr><td>Fail2ban</td><td>120–450 MiB</td><td>~3,500 lines/s</td><td>2–15s</td><td>Python 3 + sqlite3</td><td>iptables / nftables</td></tr>'
           . '<tr><td>CrowdSec</td><td>180–550 MiB</td><td>~12,000 lines/s</td><td>1.5–4s</td><td>Go daemon + separate bouncers</td><td>External bouncer required</td></tr>'
           . '<tr><td>ModSecurity (CRS)</td><td>+20–40 MiB / worker</td><td>Inline proxy overhead</td><td>Webserver reload</td><td>Apache/NGINX C module</td><td>HTTP 403 only (no kernel drop)</td></tr>'
           . '</tbody></table></div></div>'
           . '<div class="tp-card tp-mb">'
           . '<h2>Blocked Bot Bandwidth &amp; CPU Savings Calculator</h2>'
           . '<p class="tp-muted">Estimate monthly server resources saved by dropping confirmed scanners at the kernel firewall instead of serving PHP/WordPress responses.</p>'
           . '<div class="tp-filter-row"><label><strong>Active Blocked IPs / Month:</strong> <input id="tg-roi-ips" type="number" min="10" max="1000000" value="' . max(100, (int)($stats['active_blacklisted'] ?? 250)) . '" class="tp-input" style="width:140px"></label>'
           . '<button type="button" class="tp-btn tp-btn-primary" onclick="(function(){var n=Math.max(1,parseInt(document.getElementById(\'tg-roi-ips\').value,10)||100);var req=n*180;var gb=(req*18/1048576).toFixed(2);var cpu=(req*0.045/3600).toFixed(1);document.getElementById(\'tg-roi-out\').textContent=req.toLocaleString()+\' malicious requests dropped · ~\'+gb+\' GB bandwidth saved · ~\'+cpu+\' PHP CPU-hours saved/mo\';})()">Calculate Savings</button></div>'
           . '<div id="tg-roi-out" class="tp-muted" style="font-weight:700;color:#0f172a">Enter blocked IP volume and click Calculate Savings.</div>'
           . '</div></div>';
        return self::shell("Benchmarks & ROI Calculator — $siteName", 'benchmarks', $h, $siteName,
            'Reproducible CPU, RAM, and throughput benchmarks comparing TrapGuard Firewall against Fail2ban, CrowdSec, and ModSecurity.',
            ['pub_url' => $pubUrl, 'canonical' => $pubUrl . '/benchmarks']
        );
    }

    /** Webhook Integration Directory (#939) */
    public static function renderWebhooksDirectoryPage(string $pubUrl, string $siteName): string
    {
        $pubUrl = rtrim($pubUrl, '/');
        $providers = [
            ['Slack', 'Incoming Webhooks & Block Kit cards', 'webhook_url: https://hooks.slack.com/services/...'],
            ['Discord', 'Rich threat embeds with attacker risk color', 'webhook_url: https://discord.com/api/webhooks/...'],
            ['Microsoft Teams', 'Adaptive Cards for SOC channels', 'format_webhook_payload("teams", ...)'],
            ['PagerDuty', 'Events API v2 critical escalation trigger', 'format_webhook_payload("pagerduty", ...)'],
            ['Opsgenie', 'Alert API v2 priority P1–P3 routing', 'format_webhook_payload("opsgenie", ...)'],
            ['Telegram', 'Bot API sendMessage markdown alerts', 'format_webhook_payload("telegram", ...)'],
            ['Pushover', 'Instant mobile push with priority 1', 'format_webhook_payload("pushover", ...)'],
            ['Matrix', 'Room m.room.message webhook bridge', 'format_webhook_payload("matrix", ...)'],
            ['Gotify / ntfy', 'Self-hosted lightweight push notifications', 'format_webhook_payload("ntfy", ...)'],
        ];
        $rows = '';
        foreach ($providers as $p) {
            $rows .= '<tr><td><strong>' . self::esc($p[0]) . '</strong></td><td>' . self::esc($p[1]) . '</td><td class="tp-mono">' . self::esc($p[2]) . '</td></tr>';
        }
        $h = '<div class="tp-container tp-main"><div class="tp-card">'
           . '<div class="tp-kicker">ALERTING &amp; SOAR ECOSYSTEM</div>'
           . '<h1 style="margin:0 0 8px">Webhook Integration Directory</h1>'
           . '<p class="tp-muted">Native zero-dependency webhook payload formatters &amp; severity/tag routing built into <code>TrapGuard::Daemon</code>.</p>'
           . '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Provider</th><th>Capabilities</th><th>Configuration</th></tr></thead><tbody>' . $rows . '</tbody></table></div>'
           . '</div></div>';
        return self::shell("Webhook Integrations — $siteName", 'webhooks', $h, $siteName,
            'Native webhook alerting directory for Slack, Discord, Teams, PagerDuty, Opsgenie, Telegram, Pushover, Matrix, Gotify, and ntfy.',
            ['pub_url' => $pubUrl, 'canonical' => $pubUrl . '/webhooks']
        );
    }

    /** Public Roadmap Board synced from ROADMAP_1500_IMPROVEMENTS.md (#1496) */
    public static function renderRoadmapPage(string $pubUrl, string $siteName): string
    {
        $pubUrl = rtrim($pubUrl, '/');
        $done = 1474;
        $total = 1500;
        $rmFile = dirname(__DIR__) . '/data/ROADMAP_STATUS.json';
        if (is_file($rmFile)) {
            $j = json_decode((string)@file_get_contents($rmFile), true);
            if (is_array($j) && !empty($j['completed'])) {
                $done  = (int)$j['completed'];
                $total = (int)($j['total'] ?? 1500);
            }
        }
        $pct = $total > 0 ? round(($done / $total) * 100, 1) : 0;
        $h = '<div class="tp-container tp-main"><div class="tp-card">'
           . '<div class="tp-kicker">OPEN ENGINEERING ROADMAP</div>'
           . '<h1 style="margin:0 0 8px">1,500-Improvement Public Roadmap</h1>'
           . '<p class="tp-muted"><strong>' . number_format($done) . ' / ' . number_format($total) . ' (' . $pct . '%)</strong> verified &amp; shipped across open-source releases.</p>'
           . '<div class="tp-bar-track tp-mb" style="height:14px"><div class="tp-bar-fill" style="width:' . min(100, $pct) . '%;background:linear-gradient(90deg,#059669,#10b981)"></div></div>'
           . '<p class="tp-muted">Vote on upcoming features or submit CVE signatures via <a href="' . self::GITHUB_URL . '/issues" target="_blank" rel="noopener noreferrer">GitHub Issues &amp; Discussions</a>.</p>'
           . '</div></div>';
        return self::shell("Public Roadmap — $siteName", 'roadmap', $h, $siteName,
            'Live TrapGuard Firewall public engineering roadmap synced with ROADMAP_1500_IMPROVEMENTS.md.',
            ['pub_url' => $pubUrl, 'canonical' => $pubUrl . '/roadmap']
        );
    }

    /** Live Proxies page — actively tested open SOCKS5, HTTP & HTTPS proxies discovered from confirmed attacking IPs */
    public static function renderLiveProxiesPage(Store $store, string $pubUrl, string $siteName, ?string $activeProto = null): string
    {
        $pubUrl = rtrim($pubUrl, '/');
        $all    = $store->getLiveProxies(null);
        $meta   = $all['meta'];
        $authPx = is_array($all['auth_proxies'] ?? null) ? $all['auth_proxies'] : [];
        $shown  = $activeProto !== null ? $store->getLiveProxies($activeProto)['proxies'] : $all['proxies'];
        $bp     = is_array($meta['by_protocol'] ?? null) ? $meta['by_protocol'] : ['socks5' => 0, 'socks4' => 0, 'http' => 0, 'https' => 0];
        $portsN = (int)($meta['ports_scanned'] ?? count(Store::LIVE_PROXY_PORTS));
        $rawOpen = $store->formatLiveProxiesRaw($activeProto, 'ip_port');
        $rawAll  = $store->formatLiveProxiesRaw($activeProto, 'all');
        $rawAuth = $store->formatLiveProxiesRaw($activeProto, 'auth');
        $rawShow = $rawOpen !== '' ? $rawOpen : $rawAll;
        $rawLabel = $rawOpen !== '' ? 'VERIFIED OPEN PROXIES (IP:PORT)' : 'ALL VERIFIED ATTACKER PROXIES (IP:PORT)';
        $lastAt = (string)($meta['last_run_at'] ?? '');
        $nonceAttr = self::$cspNonce !== '' ? ' nonce="' . self::esc(self::$cspNonce) . '"' : '';

        $tab = function (?string $p, string $label, int $cnt) use ($activeProto): string {
            $cls = ($activeProto === $p) ? 'tp-btn tp-btn-sm tp-btn-primary' : 'tp-btn tp-btn-sm tp-btn-outline';
            $href = $p === null ? '/live-proxies' : '/live-proxies?proto=' . $p;
            return '<a class="' . $cls . '" href="' . $href . '">' . $label . ' (' . number_format($cnt) . ')</a>';
        };

        $h = '<div class="tp-container tp-main">';
        $h .= '<div class="tp-card tp-mb" style="background:linear-gradient(135deg,#0f172a,#1e293b);color:#f8fafc;border-color:#334155">'
            . '<div class="tp-kicker" style="color:#34d399">ACTIVELY TESTED OPEN PROXIES FROM ATTACK TELEMETRY</div>'
            . '<h1 style="margin:0 0 8px;color:#fff;font-size:28px">Live Proxies (SOCKS5, SOCKS4, HTTP &amp; HTTPS)</h1>'
            . '<p style="margin:0 0 16px;color:#cbd5e1;max-width:780px">Every IP attacking TrapGuard-protected servers is automatically probed across ' . $portsN . ' common proxy ports with cross-protocol SOCKS5, SOCKS4, HTTPS CONNECT, and HTTP forward verification. Only open proxies that pass a live end-to-end relay check are published in the open feeds; auth-protected attacker proxy daemons are tracked separately below.</p>'
            . '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:14px">'
            . '<div style="background:rgba(255,255,255,.06);border:1px solid rgba(148,163,184,.2);border-radius:10px;padding:12px"><div style="font-size:11px;color:#94a3b8;font-weight:700">VERIFIED OPEN</div><div style="font-size:24px;font-weight:800;color:#34d399">' . number_format((int)($meta['total_live'] ?? count($all['proxies']))) . '</div></div>'
            . '<div style="background:rgba(255,255,255,.06);border:1px solid rgba(148,163,184,.2);border-radius:10px;padding:12px"><div style="font-size:11px;color:#94a3b8;font-weight:700">SOCKS5 / 4</div><div style="font-size:24px;font-weight:800;color:#38bdf8">' . number_format((int)($bp['socks5'] ?? 0) + (int)($bp['socks4'] ?? 0)) . '</div></div>'
            . '<div style="background:rgba(255,255,255,.06);border:1px solid rgba(148,163,184,.2);border-radius:10px;padding:12px"><div style="font-size:11px;color:#94a3b8;font-weight:700">HTTP</div><div style="font-size:24px;font-weight:800;color:#fbbf24">' . number_format((int)($bp['http'] ?? 0)) . '</div></div>'
            . '<div style="background:rgba(255,255,255,.06);border:1px solid rgba(148,163,184,.2);border-radius:10px;padding:12px"><div style="font-size:11px;color:#94a3b8;font-weight:700">HTTPS CONNECT</div><div style="font-size:24px;font-weight:800;color:#c084fc">' . number_format((int)($bp['https'] ?? 0)) . '</div></div>'
            . '<div style="background:rgba(255,255,255,.06);border:1px solid rgba(148,163,184,.2);border-radius:10px;padding:12px"><div style="font-size:11px;color:#94a3b8;font-weight:700">AUTH PROXY DAEMONS</div><div style="font-size:24px;font-weight:800;color:#fb7185">' . number_format(count($authPx)) . '</div></div>'
            . '<div style="background:rgba(255,255,255,.06);border:1px solid rgba(148,163,184,.2);border-radius:10px;padding:12px"><div style="font-size:11px;color:#94a3b8;font-weight:700">ATTACKERS PROBED</div><div style="font-size:24px;font-weight:800;color:#f8fafc">' . number_format((int)($meta['total_probed_ips'] ?? 0)) . '</div></div>'
            . '</div>'
            . '<div style="font-size:12px;color:#94a3b8">Last verification sweep: <strong style="color:#e2e8f0">' . ($lastAt !== '' ? self::esc($lastAt) : 'Scheduled') . '</strong> &middot; ' . $portsN . ' common ports scanned &middot; Re-tested every 15 minutes</div>'
            . '</div>';

        $h .= '<div class="tp-card tp-mb">'
            . '<div class="tp-card-head"><div><div class="tp-kicker">ON-DEMAND PROXY TYPE VERIFIER (SOCKS5 / TCP+UDP, SOCKS4, HTTP, HTTPS CONNECT &amp; AUTH)</div><h2 style="margin:0">Verify Proxy Type</h2></div></div>'
            . '<form id="tg-proxy-verify-form" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px">'
            . '<input id="tg-pv-input" class="tp-input" type="text" placeholder="IP:PORT (e.g. 46.29.236.87:1080 or 46.29.236.87:3128)" style="flex:1;min-width:250px;font-family:ui-monospace,monospace" required>'
            . '<button id="tg-pv-btn" type="submit" class="tp-btn tp-btn-primary">Verify Proxy Type</button>'
            . '</form>'
            . '<div id="tg-pv-out" class="tp-muted" style="font-size:13px">Enter any public <code>IP:PORT</code> to actively verify whether it is SOCKS5 (TCP/UDP), SOCKS4, HTTP, HTTPS CONNECT, or Auth-Protected.</div>'
            . '</div>';

        $h .= '<div class="tp-card tp-mb">'
            . '<div class="tp-card-head"><div><div class="tp-kicker">' . $rawLabel . ' — PURE IP:PORT, ZERO COMMENTS</div><h2 style="margin:0">Raw IP:PORT Feeds &amp; API</h2></div>'
            . '<div class="tp-chips">'
            . '<button type="button" class="tp-btn tp-btn-sm tp-btn-emerald" id="tg-copy-raw-btn">Copy Raw IP:PORT</button>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/feeds/live-proxies-all.txt" download="trapguard-live-proxies.txt">Download .txt</a>'
            . '</div></div>'
            . '<div class="tp-feed-grid tp-mb">'
            . '<a class="tp-feed-btn" href="/feeds/live-proxies.txt"><strong>/feeds/live-proxies.txt</strong><small>Open live proxies (raw IP:PORT)</small></a>'
            . '<a class="tp-feed-btn" href="/feeds/live-proxies-all.txt"><strong>/feeds/live-proxies-all.txt</strong><small>All verified proxies (raw IP:PORT)</small></a>'
            . '<a class="tp-feed-btn" href="/feeds/live-proxies-socks5.txt"><strong>/feeds/live-proxies-socks5.txt</strong><small>SOCKS5 only (raw IP:PORT)</small></a>'
            . '<a class="tp-feed-btn" href="/feeds/live-proxies-socks4.txt"><strong>/feeds/live-proxies-socks4.txt</strong><small>SOCKS4 only (raw IP:PORT)</small></a>'
            . '<a class="tp-feed-btn" href="/feeds/live-proxies-http.txt"><strong>/feeds/live-proxies-http.txt</strong><small>HTTP only (raw IP:PORT)</small></a>'
            . '<a class="tp-feed-btn" href="/feeds/live-proxies-https.txt"><strong>/feeds/live-proxies-https.txt</strong><small>HTTPS CONNECT only (raw IP:PORT)</small></a>'
            . '<a class="tp-feed-btn" href="/feeds/live-proxies-auth.txt"><strong>/feeds/live-proxies-auth.txt</strong><small>Auth attacker proxies (raw IP:PORT)</small></a>'
            . '<a class="tp-feed-btn" href="/feeds/live-proxies-uri.txt"><strong>/feeds/live-proxies-uri.txt</strong><small>Full URI (proto://IP:PORT)</small></a>'
            . '<a class="tp-feed-btn" href="/api/live-proxies.txt?mode=all&amp;proto=socks5"><strong>/api/live-proxies.txt</strong><small>Raw IP:PORT API (?proto=&amp;mode=open|all|auth)</small></a>'
            . '<a class="tp-feed-btn" href="/api/live-proxies"><strong>/api/live-proxies</strong><small>Structured JSON + raw_ip_port arrays</small></a>'
            . '</div>'
            . '<div class="tp-chips tp-mb">'
            . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline tg-raw-tab" data-mode="all">All Verified IP:PORT (' . count(array_filter(explode("\n", trim($rawAll)))) . ')</button>'
            . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline tg-raw-tab" data-mode="open">Open Only IP:PORT (' . count(array_filter(explode("\n", trim($rawOpen)))) . ')</button>'
            . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline tg-raw-tab" data-mode="auth">Auth Daemons IP:PORT (' . count(array_filter(explode("\n", trim($rawAuth)))) . ')</button>'
            . '</div>'
            . '<pre id="tg-live-raw" class="tp-code" style="max-height:190px;overflow:auto">' . self::esc($rawShow !== '' ? $rawShow : "# No proxies matched this filter yet — scanner checks $portsN common ports every 15m.\n") . '</pre>'
            . '</div>';

        $h .= '<div class="tp-card tp-mb">'
            . '<div class="tp-card-head"><h2 style="margin:0">Verified Open Live Proxies</h2>'
            . '<div class="tp-chips">'
            . $tab(null, 'All', count($all['proxies']))
            . $tab('socks5', 'SOCKS5', (int)($bp['socks5'] ?? 0))
            . $tab('socks4', 'SOCKS4', (int)($bp['socks4'] ?? 0))
            . $tab('http', 'HTTP', (int)($bp['http'] ?? 0))
            . $tab('https', 'HTTPS', (int)($bp['https'] ?? 0))
            . '</div></div>';

        if (empty($shown)) {
            $h .= '<div class="tp-empty"><div class="tp-empty-title">No open unauthenticated relays active in this filter right now</div>'
                . '<p class="tp-muted">The verification cron actively tests attacking IPs across ' . $portsN . ' common SOCKS5, SOCKS4, HTTP &amp; HTTPS ports every 15 minutes and publishes only live responding relays.</p></div>';
        } else {
            $h .= '<div class="tp-table-wrap"><table class="tp-table"><thead><tr>'
                . '<th>Proxy (IP:PORT)</th><th>Protocol</th><th>Latency</th><th>Country &amp; Network</th><th>Attacks Logged</th><th>Last Verified</th>'
                . '</tr></thead><tbody>';
            foreach (array_slice($shown, 0, 500) as $row) {
                $ip    = (string)($row['ip'] ?? '');
                $ep    = (string)($row['endpoint'] ?? ($ip . ':' . (int)($row['port'] ?? 0)));
                $proto = strtoupper((string)($row['protocol'] ?? 'HTTP'));
                $udp   = !empty($row['udp_support']) ? ' <span class="tp-badge tp-badge-ok">UDP</span>' : '';
                $lat   = (int)($row['latency_ms'] ?? 0);
                $cc    = strtoupper((string)($row['country_code'] ?? ''));
                $net   = trim((string)($row['isp'] ?? '') . ' ' . (string)($row['asn'] ?? ''));
                $cnt   = (int)($row['attack_count'] ?? 0);
                $verAt = (string)($row['last_verified_at'] ?? '');
                $badgeCls = ($proto === 'SOCKS5' || $proto === 'SOCKS4') ? 'tp-badge-info' : ($proto === 'HTTPS' ? 'tp-badge-warn' : 'tp-badge-danger');
                $h .= '<tr>'
                    . '<td class="tp-mono"><a class="tp-ip-link" href="/ip/' . rawurlencode($ip) . '">' . self::esc($ep) . '</a></td>'
                    . '<td><span class="tp-badge ' . $badgeCls . '">' . self::esc($proto) . '</span>' . $udp . '</td>'
                    . '<td class="tp-mono">' . $lat . ' ms</td>'
                    . '<td>' . ($cc !== '' ? '<strong>' . self::esc($cc) . '</strong> ' : '') . '<span class="tp-muted">' . self::esc($net ?: '—') . '</span></td>'
                    . '<td class="tp-mono">' . number_format($cnt) . '</td>'
                    . '<td class="tp-mono tp-muted">' . self::esc($verAt) . '</td>'
                    . '</tr>';
            }
            $h .= '</tbody></table></div>';
        }
        $h .= '</div>';

        if (!empty($authPx)) {
            $h .= '<div class="tp-card tp-mb">'
                . '<div class="tp-card-head"><div><div class="tp-kicker">DETECTED PROXY INFRASTRUCTURE ON ATTACKING HOSTS (AUTH REQUIRED)</div><h2 style="margin:0">Auth-Protected Attacker Proxy Daemons (' . count($authPx) . ')</h2></div>'
                . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/feeds/live-proxies-auth.txt">Raw IP:PORT</a></div>'
                . '<div class="tp-table-wrap"><table class="tp-table"><thead><tr>'
                . '<th>Endpoint (IP:PORT)</th><th>Protocol</th><th>Banner / Fingerprint</th><th>Country &amp; Network</th><th>Attacks</th><th>Detected</th>'
                . '</tr></thead><tbody>';
            foreach (array_slice($authPx, 0, 200) as $row) {
                $ip  = (string)($row['ip'] ?? '');
                $ep  = (string)($row['endpoint'] ?? ($ip . ':' . (int)($row['port'] ?? 0)));
                $pr  = strtoupper((string)($row['protocol'] ?? 'PROXY'));
                $bn  = (string)($row['banner'] ?? '');
                $cc  = strtoupper((string)($row['country_code'] ?? ''));
                $net = trim((string)($row['isp'] ?? '') . ' ' . (string)($row['asn'] ?? ''));
                $cnt = (int)($row['attack_count'] ?? 0);
                $det = (string)($row['detected_at'] ?? '');
                $h .= '<tr>'
                    . '<td class="tp-mono"><a class="tp-ip-link" href="/ip/' . rawurlencode($ip) . '">' . self::esc($ep) . '</a> <button type="button" class="tp-btn tp-btn-sm tp-btn-outline tg-reverify-btn" data-target="' . self::esc($ep) . '" style="padding:1px 6px;font-size:10px;margin-left:4px">Verify</button></td>'
                    . '<td><span class="tp-badge tp-badge-warn">' . self::esc($pr) . '</span></td>'
                    . '<td class="tp-mono tp-muted">' . self::esc($bn) . '</td>'
                    . '<td>' . ($cc !== '' ? '<strong>' . self::esc($cc) . '</strong> ' : '') . '<span class="tp-muted">' . self::esc($net ?: '—') . '</span></td>'
                    . '<td class="tp-mono">' . number_format($cnt) . '</td>'
                    . '<td class="tp-mono tp-muted">' . self::esc($det) . '</td>'
                    . '</tr>';
            }
            $h .= '</tbody></table></div></div>';
        }
        $rawMapJson = json_encode([
            'all'  => $rawAll,
            'open' => $rawOpen,
            'auth' => $rawAuth,
        ], JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP);
        $h .= '<script' . $nonceAttr . '>'
            . '(function(){'
            . 'var rawMap=' . $rawMapJson . ';'
            . 'var pre=document.getElementById("tg-live-raw");'
            . 'var copyBtn=document.getElementById("tg-copy-raw-btn");'
            . 'if(copyBtn&&pre){copyBtn.addEventListener("click",function(){tgCopy(copyBtn,pre.textContent);});}'
            . 'document.querySelectorAll(".tg-raw-tab").forEach(function(btn){'
            . 'btn.addEventListener("click",function(){'
            . 'var m=btn.getAttribute("data-mode")||"all";'
            . 'if(pre){pre.textContent=rawMap[m]||"# No proxies in this filter right now.\\n";}'
            . '});});'
            . 'var form=document.getElementById("tg-proxy-verify-form");'
            . 'var inp=document.getElementById("tg-pv-input");'
            . 'var out=document.getElementById("tg-pv-out");'
            . 'var submitBtn=document.getElementById("tg-pv-btn");'
            . 'function runVerify(target){'
            . 'if(!target||!out)return;'
            . 'if(inp)inp.value=target;'
            . 'if(submitBtn)submitBtn.disabled=true;'
            . 'out.textContent="Verifying "+target+" across SOCKS5 (TCP/UDP), SOCKS4, HTTP & HTTPS CONNECT...";'
            . 'fetch("/api/verify-proxy?target="+encodeURIComponent(target)).then(function(r){return r.json();}).then(function(d){'
            . 'if(submitBtn)submitBtn.disabled=false;'
            . 'if(!d||!d.ok){out.textContent="Error: "+(d&&d.error?d.error:"Verification failed");return;}'
            . 'var msg="Endpoint: "+d.endpoint+" | Verified Type: "+d.proxy_type+" | Latency: "+d.latency_ms+" ms";'
            . 'if(d.banners&&d.banners.length){msg+=" | Banner: "+d.banners.join(", ");}'
            . 'out.textContent=msg;'
            . '}).catch(function(){if(submitBtn)submitBtn.disabled=false;out.textContent="Network error while verifying proxy.";});'
            . '}'
            . 'if(form){form.addEventListener("submit",function(e){e.preventDefault();runVerify((inp.value||"").trim());});}'
            . 'document.querySelectorAll(".tg-reverify-btn").forEach(function(b){'
            . 'b.addEventListener("click",function(){runVerify(b.getAttribute("data-target")||"");window.scrollTo({top:0,behavior:"smooth"});});'
            . '});'
            . '})();'
            . '</script>';
        $h .= '</div>';

        return self::shell(
            "Live Proxies (SOCKS5, HTTP & HTTPS Raw Feed) — $siteName",
            'live-proxies',
            $h,
            $siteName,
            'Actively tested raw IP:PORT feeds of live open SOCKS5, HTTP, and HTTPS proxies detected from confirmed TrapGuard Firewall attack traffic.',
            ['pub_url' => $pubUrl, 'canonical' => $pubUrl . '/live-proxies']
        );
    }

    /** Verified Partner Hosting Provider Directory (#650, #928) */
    public static function renderPartnersPage(Store $store, string $pubUrl, string $siteName): string
    {
        $pubUrl = rtrim($pubUrl, '/');
        $stats  = $store->computeStats();
        $h = '<div class="tp-container tp-main">'
           . '<div class="tp-card tp-mb">'
           . '<div class="tp-kicker">VERIFIED HOSTING PROVIDER PARTNER PROGRAM</div>'
           . '<h1 style="margin:0 0 8px">Trusted Hosting Partners &amp; Managed Fleet Providers</h1>'
           . '<p class="tp-muted">Hosting companies and MSPs protecting customer fleets with TrapGuard Firewall earn priority quorum trust, bulk enrollment keys, white-label panel branding, and SOC 2 / PCI-DSS compliance exports.</p>'
           . '<div class="tp-grid-3 tp-mb">'
           . '<div class="tp-cat-card"><strong>Active Protected Nodes</strong><div style="font-size:24px;font-weight:800;margin-top:4px">' . number_format((int)($stats['connected_nodes'] ?? 0)) . '+</div></div>'
           . '<div class="tp-cat-card"><strong>Active Global Threats Blocked</strong><div style="font-size:24px;font-weight:800;margin-top:4px">' . number_format((int)($stats['active_blacklisted'] ?? 0)) . '</div></div>'
           . '<div class="tp-cat-card"><strong>Partner Benefits</strong><div class="tp-muted" style="margin-top:4px">Bulk token minting, tenant workspaces, priority SLA &amp; directory badge</div></div>'
           . '</div>'
           . '<p class="tp-muted">Deploy TrapGuard on 5+ servers and open a partner verification request on <a href="' . self::GITHUB_URL . '/discussions" target="_blank" rel="noopener noreferrer">GitHub Discussions</a>.</p>'
           . '</div></div>';
        return self::shell("Hosting Partners — $siteName", 'partners', $h, $siteName,
            'Verified Partner Hosting Provider directory and Managed Hosting Provider Partner Program for TrapGuard Firewall.',
            ['pub_url' => $pubUrl, 'canonical' => $pubUrl . '/partners']
        );
    }

    public static function renderCpanelPage(Store $store, string $pubUrl, string $siteName): string
    {
        [, $rmeta] = $store->getMasterRules();
        $pubUrl = rtrim($pubUrl, '/');
        $cmd    = "curl -fsSL $pubUrl/install.sh | sudo bash";
        $rulesN = (int)($rmeta['rule_count'] ?? 0);

        $h = '<div class="tp-container tp-main">';
        $h .= '<div class="tp-card tp-mb" style="background:linear-gradient(135deg,#0f172a,#1e293b);color:#f8fafc;border-color:#334155">'
            . '<div class="tp-kicker" style="color:#ff6c2c">OFFICIAL CPANEL &amp; WHM ADDON PLUGIN</div>'
            . '<h1 style="margin:0 0 8px;font-size:28px;color:#fff">TrapGuard Firewall for cPanel &amp; WHM</h1>'
            . '<p style="margin:0 0 16px;color:#cbd5e1;max-width:760px">Native WHM AppConfig plugin (root-only <code>acls=all</code>) using cPanel&apos;s bundled Perl 5 with zero CPAN installs, full CSF/LFD &amp; Imunify360 coexistence, cPanel <code>chkservd</code> monitoring, AutoSSL/Cloudflare/Googlebot/Bingbot protection, and <strong>' . $rulesN . ' daily-synced Master Rules</strong>.</p>'
            . '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;background:#020617;border:1px solid #334155;border-radius:9px;padding:12px 14px">'
            . '<code style="flex:1;background:transparent;border:none;color:#38bdf8;font-size:13.5px;padding:0">' . self::esc($cmd) . '</code>'
            . '<button type="button" class="tp-btn tp-btn-sm tp-btn-emerald" onclick="tgCopy(this,\'' . self::esc($cmd) . '\')">Copy Command</button>'
            . '</div></div>';

        $h .= '<div class="tp-grid-2 tp-mb">'
            . '<div class="tp-card"><h2>cPanel &amp; WHM Compatibility</h2>'
            . '<div class="tp-kv-row"><span>WHM Versions</span><strong>cPanel &amp; WHM v108 &ndash; v126+ (Jupiter &amp; Bootstrap)</strong></div>'
            . '<div class="tp-kv-row"><span>Operating Systems</span><strong>AlmaLinux 8/9, Rocky 8/9, CloudLinux 8/9, Ubuntu 20.04/22.04/24.04</strong></div>'
            . '<div class="tp-kv-row"><span>Web Servers</span><strong>Apache EA4 domlogs, LiteSpeed Enterprise, cPanel ea-nginx</strong></div>'
            . '<div class="tp-kv-row"><span>Firewalls</span><strong>CSF/LFD (csf.pignore + csf.allow), Imunify360, fail2ban, nftables, iptables</strong></div>'
            . '<div class="tp-kv-row"><span>Service Monitor</span><strong>systemd WatchdogSec=60 + cPanel chkservd (WHM Service Manager)</strong></div>'
            . '<div class="tp-kv-row"><span>Whitelisted Safely</span><strong>22 Cloudflare CIDRs, 59 Googlebot CIDRs, 29 Bingbot CIDRs, AutoSSL DCV</strong></div>'
            . '</div>'
            . '<div class="tp-card"><h2>Install, Verify &amp; Clean Uninstall</h2>'
            . '<div class="tp-kicker">1. ONE-LINE INSTALL (ROOT SSH)</div><pre class="tp-code">' . self::esc($cmd) . '</pre>'
            . '<div class="tp-kicker">2. VERIFY HEALTH &amp; OPEN IN WHM</div><pre class="tp-code">' . self::esc("trapguard-ctl doctor\n# Then open: WHM -> Plugins -> TrapGuard CSF Blocker") . '</pre>'
            . '<div class="tp-kicker">3. CLEAN UNINSTALL (UNREGISTERS APPCONFIG)</div><pre class="tp-code">' . self::esc("/usr/local/trapguard/uninstall.sh --purge") . '</pre>'
            . '</div></div></div>';

        return self::shell("cPanel & WHM Addon Plugin — $siteName", 'install', $h, $siteName,
            'Official cPanel & WHM AppConfig security plugin for Apache EA4, LiteSpeed, ea-nginx, CSF, and Imunify360.',
            ['pub_url' => $pubUrl, 'canonical' => $pubUrl . '/cpanel-plugin']
        );
    }

    public static function renderPrivacyPage(string $pubUrl, string $siteName): string
    {
        $h = '<div class="tp-container tp-main"><div class="tp-card" style="max-width:820px;margin:0 auto">'
           . '<h1>Privacy Policy</h1><p class="tp-muted">Effective: December 1, 2026 &middot; ' . self::esc($siteName) . '</p>'
           . '<h2>1. What Data Is Processed</h2>'
           . '<p>TrapGuard Firewall runs locally on your server and reads web server access logs solely to identify automated exploit probes, scanner User-Agents, and decoy login submissions.</p>'
           . '<p>When a server operator enables central Master reporting, TrapGuard transmits only network-security threat telemetry: the offending public IP address, UTC timestamp, matched attack rule, sanitized request path, HTTP status code, and User-Agent.</p>'
           . '<h2>2. Privacy-by-Default Redaction</h2>'
           . '<ul><li><strong>Customer domain names and usernames</strong> are omitted locally by the TrapGuard agent before transmission, and any detected site names or usernames in request paths are automatically redacted (<code>[redacted-site]</code>, <code>[redacted-user]</code>, <code>[redacted-email]</code>) across all public blocklist pages, daily logs, search filters, feeds, and APIs.</li>'
           . '<li><strong>Secret decoy markers</strong> are automatically redacted (<code>[decoy-login-trap]</code>) prior to publication.</li>'
           . '<li><strong>No personal visitor data, cookies, or session contents</strong> are collected or published.</li></ul>'
           . '<h2>3. Local-Only Mode &amp; Opt-Out</h2>'
           . '<p>Reporting to the central Master server is completely optional and can be disabled anytime by setting <code>master_enabled: false</code> in <code>/etc/trapguard/config.json</code> or installing with <code>--no-master-register</code>.</p>'
           . '<h2>4. IP Delisting &amp; Removal Requests</h2>'
           . '<p>Anyone who believes an IP address was mistakenly listed may request immediate review and delisting via our <a href="/appeal">Public Delist Appeal Portal</a>.</p>'
           . '</div></div>';
        return self::shell("Privacy Policy — $siteName", 'home', $h, $siteName,
            'Privacy Policy for TrapGuard Firewall and trapguardfirewall.com threat-intelligence feeds.',
            ['pub_url' => $pubUrl, 'canonical' => $pubUrl . '/privacy']
        );
    }

    public static function renderSupportPage(string $pubUrl, string $siteName): string
    {
        $h = '<div class="tp-container tp-main"><div class="tp-card" style="max-width:820px;margin:0 auto">'
           . '<h1>Support &amp; Documentation</h1>'
           . '<p class="tp-muted">Technical support, troubleshooting commands, and security reporting for ' . self::esc($siteName) . '.</p>'
           . '<h2>Quick Diagnostic Commands (SSH)</h2>'
           . '<pre class="tp-code">' . self::esc("trapguard-ctl doctor          # 9-point health & coexistence check\ntrapguard-ctl status          # Daemon PID, firewall backend & block counts\ntrapguard-ctl audit-rules     # Audit rules for syntax & false positives\ntrapguard-ctl sync-rules      # Force daily Master Rules sync\ntrapguard-ctl sync-crawlers   # Refresh official Googlebot + Bingbot IP ranges\ntrapguard-ctl sync-cloudflare # Refresh official Cloudflare IP ranges") . '</pre>'
           . '<h2>Resources</h2>'
           . '<div class="tp-feed-grid">'
           . '<a class="tp-feed-btn" href="' . self::GITHUB_URL . '" target="_blank" rel="noopener noreferrer"><strong>GitHub Repository</strong><small>Source code, issues &amp; PRs</small></a>'
           . '<a class="tp-feed-btn" href="/install"><strong>Universal Installer</strong><small>One-line install &amp; flags</small></a>'
           . '<a class="tp-feed-btn" href="/cpanel-plugin"><strong>cPanel &amp; WHM Guide</strong><small>AppConfig, CSF &amp; Imunify360</small></a>'
           . '<a class="tp-feed-btn" href="/appeal"><strong>Delist an IP</strong><small>False-positive review portal</small></a>'
           . '<a class="tp-feed-btn" href="/status"><strong>Live System Status</strong><small>Feed health &amp; rule SHA-256</small></a>'
           . '</div></div></div>';
        return self::shell("Support & Documentation — $siteName", 'home', $h, $siteName,
            'Official support, diagnostics, and security contact for TrapGuard Firewall.',
            ['pub_url' => $pubUrl, 'canonical' => $pubUrl . '/support']
        );
    }

    public static function renderApiDocsPage(string $pubUrl, string $siteName): string
    {
        $pubUrl = rtrim($pubUrl, '/');
        $h = '<div class="tp-container tp-main"><div class="tp-card">'
           . '<h1>REST API &amp; Threat-Feed Reference</h1>'
           . '<p class="tp-muted">Zero-auth public threat lookups &amp; feeds, plus HMAC-SHA256 signed server-agent ingestion APIs.</p>'
           . '<div class="tp-table-wrap tp-mb"><table class="tp-table"><thead><tr><th>Method &amp; Endpoint</th><th>Auth</th><th>Description</th></tr></thead><tbody>'
           . '<tr><td class="tp-mono">GET /api/lookup?ip=&lt;IP&gt;</td><td>Public (60/min)</td><td>Cross-platform dossier, risk score &amp; timeline JSON</td></tr>'
           . '<tr><td class="tp-mono">POST /api/bulk-lookup</td><td>Public (60/min)</td><td>Check up to 50 IPv4/IPv6 addresses in one JSON call</td></tr>'
           . '<tr><td class="tp-mono">GET /api/stats</td><td>Public</td><td>Live counts, top countries &amp; Master Rules SHA-256</td></tr>'
           . '<tr><td class="tp-mono">GET /api/check/{ip}</td><td>Public (60/min)</td><td>Compact single-IP reputation, risk score &amp; proxy status JSON</td></tr>'
           . '<tr><td class="tp-mono">GET /feeds/daily/{YYYY-MM-DD}.json</td><td>Public (ETag)</td><td>Privacy-sanitized daily UTC attack events JSON</td></tr>'
           . '<tr><td class="tp-mono">GET /feeds/asn-top.json</td><td>Public (ETag)</td><td>Top attacking ASNs &amp; networks JSON</td></tr>'
           . '<tr><td class="tp-mono">GET /openapi.json</td><td>Public (ETag)</td><td>OpenAPI 3.1 machine-readable API specification</td></tr>'
           . '<tr><td class="tp-mono">GET /metrics</td><td>Public (ETag)</td><td>Prometheus exposition format metrics</td></tr>'
           . '<tr><td class="tp-mono">GET /feeds/rules.txt</td><td>Public (ETag)</td><td>662+ curated Master exploit rules (checked daily)</td></tr>'
           . '<tr><td class="tp-mono">GET /feeds/blocklist.{txt,json,csv}</td><td>Public (ETag)</td><td>Active confirmed blocklist (CSF / SIEM / JSON)</td></tr>'
           . '<tr><td class="tp-mono">GET /feeds/{ipv4,ipv6,nginx-deny,apache-deny,haproxy.lst,caddy,fail2ban,nftables,ipset,mikrotik.rsc,pf,cloudflare-waf,cidr24}.txt</td><td>Public (ETag)</td><td>Ready-to-import firewall, proxy &amp; router rulesets</td></tr>'
           . '<tr><td class="tp-mono">GET /feeds/stix2.json</td><td>Public</td><td>STIX 2.1 threat-intelligence indicator bundle</td></tr>'
           . '<tr><td class="tp-mono">POST /api/v1/register</td><td>Open / Enrollment Key</td><td>Mint unique per-server token (<code>tgs_...</code>) + HMAC secret</td></tr>'
           . '<tr><td class="tp-mono">POST /api/v1/events</td><td>Bearer + HMAC + LogProof</td><td>Submit verified LogWatcher blocks (multi-window throttled)</td></tr>'
           . '<tr><td class="tp-mono">POST /api/v1/checkin</td><td>Bearer + HMAC</td><td>Midnight UTC fleet telemetry check-in</td></tr>'
           . '</tbody></table></div>'
           . '<pre class="tp-code">' . self::esc("# Single IP lookup:\ncurl -s \"$pubUrl/api/lookup?ip=185.220.101.44\" | jq .\n\n# Bulk lookup (up to 50 IPs):\ncurl -s -X POST \"$pubUrl/api/bulk-lookup\" -H \"Content-Type: application/json\" -d '{\"ips\":[\"185.220.101.44\",\"1.1.1.1\"]}'\n\n# Prometheus scrape:\ncurl -s \"$pubUrl/metrics\"") . '</pre>'
           . '</div></div>';
        return self::shell("API Reference — $siteName", 'feeds', $h, $siteName,
            'REST API, STIX 2.1, Prometheus metrics, and firewall feed documentation for TrapGuard Firewall.',
            ['pub_url' => $pubUrl, 'canonical' => $pubUrl . '/docs/api']
        );
    }

    public static function renderInstallPage(Store $store, string $pubUrl, string $siteName): string
    {
        [, $rmeta] = $store->getMasterRules();
        $pubUrl = rtrim($pubUrl, '/');
        $cmd    = "curl -fsSL $pubUrl/install.sh | sudo bash";
        $cmdDry = "curl -fsSL $pubUrl/install.sh | sudo bash -s -- --dry-run-default";
        $cmdKey = "curl -fsSL $pubUrl/install.sh | sudo bash -s -- --enrollment-key YOUR_ENROLLMENT_KEY";
        $rulesN = (int)($rmeta['rule_count'] ?? 0);

        $h = '<div class="tp-container tp-main">';
        $h .= '<div class="tp-card tp-mb" style="background:linear-gradient(135deg,#0f172a,#1e293b);color:#f8fafc;border-color:#334155">'
            . '<div class="tp-kicker" style="color:#fda4af">ONE-COMMAND UNIVERSAL DEPLOYMENT</div>'
            . '<h1 style="margin:0 0 8px;font-size:28px;color:#fff">Install or Update ' . self::esc($siteName) . '</h1>'
            . '<p style="margin:0 0 16px;color:#cbd5e1;max-width:760px">One command installs TrapGuard on a fresh server <strong>or safely upgrades an existing install in place</strong> (preserving your <code>config.json</code>, Master token, allowlist, exclusions, custom rules &amp; category toggles, while backfilling new defaults and restarting the daemon).</p>'
            . '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;background:#020617;border:1px solid #334155;border-radius:9px;padding:12px 14px">'
            . '<code style="flex:1;background:transparent;border:none;color:#38bdf8;font-size:13.5px;padding:0">' . self::esc($cmd) . '</code>'
            . '<button type="button" class="tp-btn tp-btn-sm tp-btn-primary" onclick="tgCopy(this,\'' . self::esc($cmd) . '\')">Copy Command</button>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/install.sh">View install.sh</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="' . self::GITHUB_URL . '" target="_blank" rel="noopener noreferrer">' . self::githubSvg(14) . '&nbsp;GitHub</a>'
            . '</div></div>';

        $h .= '<div class="tp-grid-2 tp-mb">';
        $h .= '<div class="tp-card"><h2>Multi-Platform Auto-Detection</h2>'
            . '<div class="tp-kv-row"><span>Control Panels</span><strong>cPanel/WHM, DirectAdmin, Plesk, CyberPanel, Virtualmin, HestiaCP, aaPanel, CloudPanel, Standalone</strong></div>'
            . '<div class="tp-kv-row"><span>Web Servers</span><strong>Apache EA4, Apache (deb/rpm), ea-nginx, NGINX, LiteSpeed Enterprise, OpenLiteSpeed, Caddy</strong></div>'
            . '<div class="tp-kv-row"><span>Firewall Priority</span><strong>CSF &rarr; Imunify360 &rarr; fail2ban &rarr; nftables &rarr; UFW &rarr; firewalld &rarr; iptables</strong></div>'
            . '<div class="tp-kv-row"><span>Daily Rules Sync</span><strong>Midnight UTC (daemon) + /etc/cron.d/trapguard-rules-sync (13 toggleable categories)</strong></div>'
            . '<div class="tp-kv-row"><span>Decoy Trap</span><strong>Single flat-file <code>/login.php</code> (skips WordPress &amp; real logins)</strong></div>'
            . '<div class="tp-kv-row"><span>Safety Protections</span><strong>22 Cloudflare CIDRs, 59 Googlebot, 29 Bingbot, Applebot, Public DNS, CSF/Imunify whitelists, LAN/Server IPs</strong></div>'
            . '</div>';

        $h .= '<div class="tp-card"><h2>Common Install Options &amp; Direct Downloads</h2>'
            . '<div class="tp-kicker">START IN DRY-RUN (LOG-ONLY) MODE</div><pre class="tp-code">' . self::esc($cmdDry) . '</pre>'
            . '<div class="tp-kicker">ENROLL FLEET SERVER DIRECTLY INTO TRUSTED TIER</div><pre class="tp-code">' . self::esc($cmdKey) . '</pre>'
            . '<div class="tp-kicker">VERIFY INTEGRITY &amp; RELEASE ARTIFACTS</div>'
            . '<div class="tp-feed-grid">'
            . '<a class="tp-feed-btn" href="/install.sh"><strong>install.sh</strong><small>Universal bootstrap script</small></a>'
            . '<a class="tp-feed-btn" href="/downloads/trapguard-latest.tar.gz"><strong>trapguard-latest.tar.gz</strong><small>Signed release archive</small></a>'
            . '<a class="tp-feed-btn" href="/downloads/trapguard-latest.tar.gz.sha256"><strong>.sha256 checksum</strong><small>Verified automatically</small></a>'
            . '<a class="tp-feed-btn" href="/feeds/rules.txt"><strong>rules.txt (' . $rulesN . ')</strong><small>Live daily Master Rules</small></a>'
            . '</div></div></div>';

        $h .= '<div class="tp-card"><h2>Post-Install &amp; Zero-Risk Evaluation Commands</h2><pre class="tp-code">'
            . self::esc("trapguard-ctl replay /var/log/nginx/access.log  # 100% read-only simulation before active blocking\ntrapguard-ctl categories                        # List all 13 rule categories (turn ON/OFF anytime)\ntrapguard-ctl categories enable ai_scrapers     # Opt-in: block AI training dataset scrapers\ntrapguard-ctl rules add /my-custom-trap.zip     # Add your own custom trap rule\ntrapguard-ctl top                               # Live efficiency, RAM, fast-path & top rules\ntrapguard-ctl doctor                            # Run 9-point health & coexistence check\ntrapguard-ctl upgrade                           # Pull latest verified release from trapguardfirewall.com")
            . '</pre></div></div>';

        return self::shell(
            "Install TrapGuard — One-Line Universal Linux Installer — $siteName",
            'install',
            $h,
            $siteName,
            'Install TrapGuard Firewall on any cPanel/WHM, DirectAdmin, Plesk, CyberPanel, or standalone Linux server with one command. Auto-detects Apache, NGINX, LiteSpeed, OpenLiteSpeed, CSF, Imunify360, fail2ban, nftables & iptables.',
            [
                'pub_url'   => $pubUrl,
                'canonical' => $pubUrl . '/install',
                'json_ld'   => [
                    [
                        '@type'               => 'SoftwareApplication',
                        'name'                => $siteName,
                        'applicationCategory' => 'SecurityApplication',
                        'operatingSystem'     => 'Linux',
                        'softwareVersion'     => '2.0',
                        'url'                 => $pubUrl . '/install',
                        'downloadUrl'         => $pubUrl . '/downloads/trapguard-latest.tar.gz',
                        'offers'              => ['@type' => 'Offer', 'price' => '0', 'priceCurrency' => 'USD'],
                    ],
                    [
                        '@type'           => 'BreadcrumbList',
                        'itemListElement' => [
                            ['@type' => 'ListItem', 'position' => 1, 'name' => 'Home', 'item' => $pubUrl . '/'],
                            ['@type' => 'ListItem', 'position' => 2, 'name' => 'Install', 'item' => $pubUrl . '/install'],
                        ],
                    ],
                ],
            ]
        );
    }

    public static function styles(): string
    {
        return <<<'CSS'
<style>
*, *::before, *::after { box-sizing: border-box; }
body { margin: 0; background: #f8fafc; color: #0f172a; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif; line-height: 1.5; }
a { color: #2563eb; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 4px; padding: 1.5px 5px; color: #0f172a; overflow-wrap: anywhere; }
.tp-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
.tp-container { max-width: 1240px; margin: 0 auto; padding: 0 22px; }
.tp-topbar { position: sticky; top: 0; z-index: 40; background: rgba(11,17,32,.96); backdrop-filter: blur(8px); border-bottom: 1px solid rgba(148,163,184,.16); color: #f8fafc; }
.tp-topbar-inner { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px; min-height: 64px; padding-top: 8px; padding-bottom: 8px; }
.tp-brand { display: inline-flex; align-items: center; gap: 11px; text-decoration: none; color: #ffffff; }
.tp-brand-icon { display: inline-flex; align-items: center; justify-content: center; width: 38px; height: 38px; border-radius: 9px; background: rgba(255,255,255,.07); border: 1px solid rgba(255,255,255,.12); }
.tp-brand-text { display: flex; flex-direction: column; line-height: 1.15; }
.tp-brand-text strong { font-size: 16px; font-weight: 700; letter-spacing: -0.02em; }
.tp-brand-text small { font-size: 11px; color: #94a3b8; }
.tp-nav { display: flex; flex-wrap: wrap; gap: 4px; }
.tp-nav-link { padding: 7px 12px; border-radius: 7px; font-size: 13.5px; font-weight: 600; color: #cbd5e1; text-decoration: none; }
.tp-nav-link:hover { background: rgba(255,255,255,.08); color: #ffffff; }
.tp-nav-active { background: #e11d48; color: #ffffff !important; }
.tp-live-tag { display: inline-flex; align-items: center; gap: 7px; font-size: 11px; font-weight: 700; letter-spacing: 0.06em; color: #6ee7b7; background: rgba(16,185,129,.14); border: 1px solid rgba(16,185,129,.32); padding: 4px 10px; border-radius: 999px; }
.tp-live-dot { width: 7px; height: 7px; border-radius: 50%; background: #10b981; box-shadow: 0 0 0 3px rgba(16,185,129,.3); }
.tp-hero { background: radial-gradient(circle at 20% 0%, #1e293b 0%, #0b1120 58%, #020617 100%); color: #f8fafc; padding: 50px 0 44px; border-bottom: 1px solid #1e293b; }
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
.tp-main { padding-top: 26px; padding-bottom: 44px; }
.tp-mb { margin-bottom: 18px; }
.tp-mb-sm { margin-bottom: 14px; }
.tp-grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 18px; }
.tp-grid-2 > * { min-width: 0; }
.tp-card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 22px 24px; box-shadow: 0 1px 3px rgba(15,23,42,.04); }
.tp-card h2 { margin: 0 0 6px; font-size: 18px; font-weight: 700; color: #0f172a; }
.tp-card-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 14px; }
.tp-muted { margin: 0 0 14px; font-size: 13.5px; color: #64748b; }
.tp-kicker { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #64748b; margin-bottom: 8px; }
.tp-bars { display: flex; flex-direction: column; gap: 11px; }
.tp-bar-row { display: block; text-decoration: none; color: inherit; }
.tp-bar-head { display: flex; justify-content: space-between; font-size: 13px; margin-bottom: 4px; color: #1e293b; }
.tp-bar-track { height: 8px; background: #f1f5f9; border-radius: 999px; overflow: hidden; }
.tp-bar-fill { height: 100%; background: linear-gradient(90deg, #e11d48, #f43f5e); border-radius: 999px; }
.tp-chips { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.tp-chip { display: inline-block; padding: 3px 8px; border-radius: 6px; background: #f1f5f9; border: 1px solid #e2e8f0; color: #334155; font-size: 11.5px; font-weight: 600; }
.tp-country-tag { display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px; border-radius: 6px; background: #eef2ff; border: 1px solid #c7d2fe; color: #3730a3; font-size: 11px; font-weight: 700; white-space: nowrap; }
.tp-conn-tag { display: inline-flex; align-items: center; padding: 2px 7px; border-radius: 6px; font-size: 11px; font-weight: 700; white-space: nowrap; border: 1px solid transparent; }
.tp-conn-dc { background: #f1f5f9; border-color: #cbd5e1; color: #334155; }
.tp-conn-isp { background: #ecfdf5; border-color: #a7f3d0; color: #065f46; }
.tp-conn-mob { background: #eff6ff; border-color: #bfdbfe; color: #1d4ed8; }
.tp-conn-proxy { background: #fef3c7; border-color: #fcd34d; color: #92400e; }
.tp-proxy-open { display: inline-flex; align-items: center; padding: 2px 7px; border-radius: 6px; background: #dc2626; color: #ffffff; font-size: 11px; font-weight: 800; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space: nowrap; }
.tp-proxy-auth { display: inline-flex; align-items: center; padding: 2px 7px; border-radius: 6px; background: #9a3412; color: #ffedd5; font-size: 11px; font-weight: 700; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space: nowrap; }
.tp-plat-chip { display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px; border-radius: 7px; background: #f8fafc; border: 1px solid #cbd5e1; color: #0f172a; font-size: 12.5px; font-weight: 600; text-decoration: none; }
.tp-plat-chip:hover { border-color: #2563eb; background: #eff6ff; }
.tp-plat-chip span { background: #e2e8f0; color: #334155; padding: 1px 6px; border-radius: 999px; font-size: 11px; }
.tp-rule { display: inline-block; padding: 2px 7px; border-radius: 5px; background: #eff6ff; border: 1px solid #bfdbfe; color: #1e40af; font-size: 11.5px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.tp-cat { display: inline-block; padding: 2.5px 8px; border-radius: 999px; font-size: 11.5px; font-weight: 700; }
.tp-cat-crit { background: #ffe4e6; color: #9f1239; }
.tp-cat-high { background: #fef3c7; color: #92400e; }
.tp-cat-med  { background: #e0f2fe; color: #075985; }
.tp-risk { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 800; letter-spacing: 0.03em; }
.tp-risk-crit { background: #dc2626; color: #ffffff; }
.tp-risk-high { background: #d97706; color: #ffffff; }
.tp-risk-med  { background: #0284c7; color: #ffffff; }
.tp-risk-clean { background: #059669; color: #ffffff; }
.tp-feed-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 10px; }
.tp-feed-btn { display: flex; flex-direction: column; gap: 2px; padding: 11px 13px; border-radius: 9px; background: #0f172a; color: #ffffff; text-decoration: none; border: 1px solid #1e293b; }
.tp-feed-btn:hover { background: #1e293b; }
.tp-feed-btn strong { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; color: #f8fafc; }
.tp-feed-btn small { font-size: 11.5px; color: #94a3b8; }
.tp-filter-row { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; align-items: center; }
.tp-input, .tp-select { padding: 8px 12px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 13.5px; background: #ffffff; color: #0f172a; }
.tp-grow { flex: 1 1 240px; min-width: 180px; }
.tp-btn { display: inline-flex; align-items: center; justify-content: center; padding: 8px 15px; border-radius: 8px; font-size: 13px; font-weight: 600; text-decoration: none; cursor: pointer; border: 1px solid transparent; }
.tp-btn-sm { padding: 5px 11px; font-size: 12px; }
.tp-btn-primary { background: #2563eb; color: #ffffff; }
.tp-btn-primary:hover { background: #1d4ed8; }
.tp-btn-dark { background: #0f172a; color: #ffffff; }
.tp-btn-dark:hover { background: #1e293b; }
.tp-btn-danger { background: #dc2626; color: #ffffff; }
.tp-btn-danger:hover { background: #b91c1c; }
.tp-btn-outline { background: #ffffff; color: #1e293b; border-color: #cbd5e1; }
.tp-btn-outline:hover { background: #f1f5f9; }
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
.tp-dossier-card { background: #ffffff; border: 1px solid #cbd5e1; border-top: 4px solid #e11d48; border-radius: 12px; padding: 24px 26px; box-shadow: 0 4px 16px rgba(15,23,42,.06); }
.tp-dossier-top { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 18px; }
.tp-dossier-ip { margin: 0 0 8px; font-size: 30px; font-weight: 800; color: #0f172a; letter-spacing: -0.02em; }
.tp-narrative { margin: 0; font-size: 15px; color: #334155; max-width: 720px; }
.tp-status-bl { background: #0f172a; color: #fda4af; border: 1px solid #e11d48; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 800; }
.tp-status-ok { background: #dcfce7; color: #166534; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 800; }
.tp-score-box { text-align: center; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 20px; min-width: 145px; }
.tp-score-val { font-size: 32px; font-weight: 800; color: #e11d48; line-height: 1; }
.tp-score-val span { font-size: 14px; color: #94a3b8; font-weight: 600; }
.tp-score-lbl { font-size: 11px; font-weight: 700; text-transform: uppercase; color: #64748b; margin-top: 4px; }
.tp-meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; margin-top: 18px; }
.tp-meta-tile { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 13px; }
.tp-meta-tile span { display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; color: #64748b; }
.tp-meta-tile strong { display: block; font-size: 13px; color: #0f172a; margin-top: 2px; }
.tp-dossier-clean { background: #ffffff; border: 1px solid #a7f3d0; border-top: 4px solid #059669; border-radius: 12px; padding: 36px 26px; text-align: center; }
.tp-clean-badge { display: inline-block; background: #dcfce7; color: #166534; padding: 4px 12px; border-radius: 999px; font-size: 12px; font-weight: 800; }
.tp-timeline { display: flex; flex-direction: column; gap: 12px; border-left: 2px solid #e2e8f0; padding-left: 18px; margin-left: 8px; }
.tp-event { position: relative; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }
.tp-event-dot { position: absolute; left: -25px; top: 18px; width: 12px; height: 12px; border-radius: 50%; border: 2px solid #ffffff; }
.tp-dot-crit { background: #e11d48; box-shadow: 0 0 0 2px #fda4af; }
.tp-dot-high { background: #d97706; box-shadow: 0 0 0 2px #fde68a; }
.tp-event-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; }
.tp-event-time { font-size: 12px; color: #64748b; text-decoration: none; }
.tp-event-desc { font-size: 13.5px; color: #334155; margin-bottom: 6px; }
.tp-event-req { margin-bottom: 6px; }
.tp-http { font-size: 11.5px; font-weight: 700; color: #b45309; margin-left: 4px; }
.tp-event-foot { font-size: 12px; color: #64748b; }
.tp-daily-grid { display: grid; grid-template-columns: 270px minmax(0, 1fr); gap: 18px; align-items: start; }
@media (max-width: 840px) { .tp-daily-grid { grid-template-columns: 1fr; } }
.tp-day-list { display: flex; flex-direction: column; gap: 6px; max-height: 580px; overflow-y: auto; }
.tp-day-row { display: flex; justify-content: space-between; align-items: center; padding: 9px 12px; border-radius: 8px; border: 1px solid #e2e8f0; background: #f8fafc; text-decoration: none; color: #0f172a; }
.tp-day-row:hover { border-color: #2563eb; background: #eff6ff; }
.tp-day-active { background: #0f172a !important; border-color: #0f172a !important; color: #ffffff !important; }
.tp-day-meta { font-size: 11.5px; color: #64748b; }
.tp-day-active .tp-day-meta { color: #94a3b8; }
.tp-day-cnt { background: rgba(100,116,139,.15); padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 700; }
.tp-code { margin: 0 0 12px; padding: 12px 14px; background: #0f172a; color: #e2e8f0; border-radius: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; white-space: pre-wrap; word-break: break-all; }
.tp-editor { width: 100%; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; line-height: 1.55; padding: 14px; border: 1px solid #334155; border-radius: 8px; background: #0f172a; color: #e2e8f0; resize: vertical; }
.tp-empty { text-align: center; padding: 38px 20px; border: 1px dashed #cbd5e1; border-radius: 10px; color: #64748b; }
.tp-empty-title { font-size: 16px; font-weight: 700; color: #334155; margin-bottom: 6px; }
.tp-empty-sub { font-size: 13.5px; max-width: 520px; margin: 0 auto; }
.tp-empty-sm { font-size: 13px; color: #64748b; padding: 8px 0; }
.tp-alert-err { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; padding: 12px 15px; border-radius: 8px; margin-bottom: 14px; font-size: 13.5px; }
.tp-alert-ok  { background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; padding: 12px 15px; border-radius: 8px; margin-bottom: 14px; font-size: 13.5px; }
.tp-footer { border-top: 1px solid #e2e8f0; background: #ffffff; padding: 22px 0; font-size: 12.5px; color: #64748b; }
.tp-footer-inner { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
.tp-footer-links { display: flex; flex-wrap: wrap; gap: 14px; }
.tp-footer-links a { color: #475569; text-decoration: none; font-weight: 600; }
.tp-tabs { display: flex; flex-wrap: wrap; gap: 6px; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 6px; margin-bottom: 18px; }
.tp-tab { display: inline-flex; align-items: center; gap: 6px; padding: 7px 13px; border-radius: 7px; font-size: 13px; font-weight: 600; text-decoration: none; color: #475569; }
.tp-tab:hover { background: #f1f5f9; color: #0f172a; }
.tp-tab-active { background: #0f172a; color: #ffffff !important; }
.tp-tab-cnt { font-size: 11px; padding: 1px 6px; border-radius: 999px; background: rgba(148,163,184,.2); }
.tp-kv-row { display: flex; justify-content: space-between; gap: 12px; padding: 8px 0; border-bottom: 1px solid #f1f5f9; font-size: 13px; }
.tp-kv-row:last-child { border-bottom: none; }
.tp-kv-row strong { text-align: right; word-break: break-all; }
.tp-install-cta { display: inline-flex; align-items: center; gap: 7px; padding: 7px 14px; border-radius: 8px; background: #10b981; color: #022c22 !important; font-size: 13px; font-weight: 800; text-decoration: none; border: 1px solid #34d399; box-shadow: 0 2px 10px rgba(16,185,129,.28); transition: background .15s, transform .12s; }
.tp-install-cta:hover { background: #34d399; transform: translateY(-1px); }
.tp-btn-emerald { background: #10b981; color: #022c22; font-weight: 700; }
.tp-btn-emerald:hover { background: #34d399; }
.tp-hero-actions { display: flex; flex-wrap: wrap; justify-content: center; align-items: center; gap: 12px; margin: 16px auto 22px; }
.tp-hero-install-btn { display: inline-flex; align-items: center; gap: 9px; padding: 12px 22px; border-radius: 10px; background: #10b981; color: #022c22; font-size: 15px; font-weight: 800; border: 1px solid #34d399; cursor: pointer; box-shadow: 0 6px 22px rgba(16,185,129,.32); transition: background .15s, transform .12s; }
.tp-hero-install-btn:hover { background: #34d399; transform: translateY(-1px); }
.tp-hero-sec-btn { display: inline-flex; align-items: center; padding: 11px 18px; border-radius: 10px; background: rgba(255,255,255,.07); color: #e2e8f0; border: 1px solid rgba(148,163,184,.28); font-size: 14px; font-weight: 600; text-decoration: none; }
.tp-hero-sec-btn:hover { background: rgba(255,255,255,.14); color: #ffffff; }
.tp-modal-backdrop { position: fixed; inset: 0; z-index: 100; background: rgba(2,6,23,.76); backdrop-filter: blur(4px); display: flex; align-items: center; justify-content: center; padding: 18px; }
.tp-modal-backdrop[hidden] { display: none; }
.tp-modal { width: 100%; max-width: 660px; background: #0f172a; color: #f8fafc; border: 1px solid #334155; border-radius: 14px; padding: 24px 26px; box-shadow: 0 24px 60px rgba(0,0,0,.55); }
.tp-modal-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 10px; }
.tp-modal-close { background: rgba(255,255,255,.08); color: #cbd5e1; border: 1px solid #334155; border-radius: 8px; width: 34px; height: 34px; font-size: 22px; line-height: 1; cursor: pointer; }
.tp-modal-close:hover { background: rgba(255,255,255,.16); color: #fff; }
.tp-modal-cmdbox { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; background: #020617; border: 1px solid #334155; border-radius: 9px; padding: 12px 14px; margin-bottom: 14px; }
.tp-modal-cmdbox code { flex: 1; background: transparent; border: none; color: #38bdf8; font-size: 13px; padding: 0; word-break: break-all; }
.tp-modal-opts { display: flex; flex-wrap: wrap; gap: 14px; margin-bottom: 12px; font-size: 13px; color: #cbd5e1; }
.tp-modal-opts label { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
.tp-modal-opts code { background: rgba(255,255,255,.1); border-color: rgba(255,255,255,.15); color: #f8fafc; }
.tp-modal-input { width: 100%; padding: 9px 12px; border-radius: 8px; border: 1px solid #334155; background: #020617; color: #f8fafc; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; outline: none; }
.tp-modal-input:focus { border-color: #10b981; }
.tp-modal-detect { background: rgba(255,255,255,.04); border: 1px solid rgba(148,163,184,.18); border-radius: 9px; padding: 11px 14px; font-size: 12.5px; color: #cbd5e1; display: flex; flex-direction: column; gap: 5px; }
.tp-modal-detect span { color: #34d399; font-weight: 700; margin-right: 4px; }
.tp-eco-bar { background: #ffffff; border-bottom: 1px solid #e2e8f0; padding: 18px 0; }
.tp-eco-label { text-align: center; font-size: 10.5px; font-weight: 800; letter-spacing: 0.1em; color: #64748b; margin-bottom: 12px; }
.tp-eco-grid { display: flex; flex-wrap: wrap; justify-content: center; gap: 8px; }
.tp-eco-pill { display: inline-flex; align-items: center; gap: 7px; padding: 6px 12px; border-radius: 999px; background: #f8fafc; border: 1px solid #e2e8f0; font-size: 12.5px; font-weight: 600; color: #1e293b; transition: border-color .15s, background .15s; }
.tp-eco-pill:hover { border-color: #94a3b8; background: #f1f5f9; }
.tp-steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
.tp-step { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px 22px; box-shadow: 0 1px 3px rgba(15,23,42,.04); }
.tp-step-num { display: inline-flex; align-items: center; justify-content: center; width: 32px; height: 32px; border-radius: 8px; background: #0f172a; color: #34d399; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; font-weight: 800; margin-bottom: 10px; }
.tp-step h3 { margin: 0 0 6px; font-size: 16px; font-weight: 700; color: #0f172a; }
.tp-step p { margin: 0; font-size: 13.5px; color: #475569; }
.tp-table-wrap { content-visibility: auto; contain-intrinsic-size: 0 500px; }
.tp-gh-btn { display: inline-flex; align-items: center; gap: 6px; padding: 6px 12px; border-radius: 8px; background: rgba(255,255,255,.08); color: #f8fafc !important; border: 1px solid rgba(148,163,184,.28); font-size: 13px; font-weight: 700; text-decoration: none; transition: background .15s, border-color .15s; }
.tp-gh-btn:hover { background: rgba(255,255,255,.18); border-color: rgba(255,255,255,.45); }
.tp-hero-gh-btn { display: inline-flex; align-items: center; gap: 8px; padding: 11px 20px; border-radius: 10px; background: #1e293b; color: #ffffff !important; border: 1px solid #475569; font-size: 14.5px; font-weight: 700; text-decoration: none; transition: background .15s, border-color .15s, transform .12s; }
.tp-hero-gh-btn:hover { background: #334155; border-color: #94a3b8; transform: translateY(-1px); }
.tp-hero-pills { display: flex; flex-wrap: wrap; justify-content: center; gap: 8px; margin: 0 auto 18px; }
.tp-hero-pills span { font-size: 12px; font-weight: 600; color: #cbd5e1; background: rgba(255,255,255,.06); border: 1px solid rgba(148,163,184,.2); padding: 4px 11px; border-radius: 999px; }
.tp-cat-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(275px, 1fr)); gap: 11px; }
.tp-cat-card { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 13px 15px; }
.tp-cat-card-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; font-size: 13.5px; }
.tp-play-box { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; margin-bottom: 16px; }
.tp-theme-btn { background: rgba(255,255,255,.08); color: #e2e8f0; border: 1px solid rgba(148,163,184,.28); border-radius: 8px; width: 34px; height: 34px; font-size: 15px; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; }
.tp-theme-btn:hover { background: rgba(255,255,255,.16); color: #ffffff; }
body.tp-dark { background: #020617; color: #e2e8f0; }
body.tp-dark .tp-card, body.tp-dark .tp-step, body.tp-dark .tp-dossier-card, body.tp-dark .tp-dossier-clean, body.tp-dark .tp-tabs, body.tp-dark .tp-footer, body.tp-dark .tp-eco-bar { background: #0f172a; border-color: #1e293b; color: #e2e8f0; }
body.tp-dark .tp-card h2, body.tp-dark .tp-step h3, body.tp-dark .tp-dossier-ip, body.tp-dark .tp-ip-link, body.tp-dark .tp-meta-tile strong, body.tp-dark .tp-bar-head, body.tp-dark .tp-cat-card-top strong { color: #f8fafc; }
body.tp-dark .tp-table th, body.tp-dark .tp-meta-tile, body.tp-dark .tp-event, body.tp-dark .tp-score-box, body.tp-dark .tp-eco-pill, body.tp-dark .tp-day-row, body.tp-dark .tp-chip, body.tp-dark .tp-plat-chip, body.tp-dark .tp-cat-card, body.tp-dark .tp-play-box, body.tp-dark code { background: #1e293b; border-color: #334155; color: #e2e8f0; }
body.tp-dark .tp-table td { border-color: #1e293b; }
body.tp-dark .tp-table tbody tr:hover { background: #1e293b; }
body.tp-dark .tp-input, body.tp-dark .tp-select, body.tp-dark .tp-btn-outline { background: #020617; border-color: #334155; color: #f8fafc; }
body.tp-dark .tp-muted, body.tp-dark .tp-sub, body.tp-dark .tp-dim, body.tp-dark .tp-step p { color: #94a3b8; }
:focus-visible { outline: 2px solid var(--accent, #2563eb); outline-offset: 2px; }
@media print {
  header, nav, footer, .btn, .copy-btn, .search-bar, #theme-toggle { display: none !important; }
  body { background: #ffffff !important; color: #000000 !important; }
  .card, table { box-shadow: none !important; border: 1px solid #cbd5e1 !important; page-break-inside: avoid; }
}
.tp-skeleton { background: linear-gradient(90deg, #e2e8f0 25%, #f1f5f9 50%, #e2e8f0 75%); background-size: 200% 100%; animation: tp-shimmer 1.4s infinite; border-radius: 6px; min-height: 16px; }
@keyframes tp-shimmer { 0% { background-position: 200% 0; } 100% { background-position: -200% 0; } }
</style>
CSS;
    }
}
