<?php
declare(strict_types=1);

namespace TrapGuard;

final class AdminViews
{
    public static function renderLogin(string $error = ''): string
    {
        $shield = PortalViews::shieldSvg(44);
        $errHtml = $error !== ''
            ? '<div style="background:#7f1d1d;border:1px solid #dc2626;color:#fecaca;padding:10px 12px;border-radius:8px;font-size:13px;margin-bottom:14px;text-align:left">' . PortalViews::esc($error) . '</div>'
            : '';
        return <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Admin Sign In — TrapGuard Master</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(circle at top,#1e293b 0%,#0f172a 60%,#020617 100%);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif;color:#f8fafc;padding:20px}
.card{width:100%;max-width:410px;background:#0f172a;border:1px solid #334155;border-radius:14px;box-shadow:0 20px 50px rgba(0,0,0,.45);padding:34px 30px;text-align:center}
h1{margin:12px 0 6px;font-size:22px;font-weight:700;color:#fff}
p.sub{margin:0 0 22px;font-size:13.5px;color:#94a3b8}
label{display:block;text-align:left;font-size:12px;font-weight:600;color:#cbd5e1;margin-bottom:6px;text-transform:uppercase;letter-spacing:.04em}
input[type=password]{width:100%;padding:11px 13px;background:#020617;border:1px solid #334155;border-radius:8px;color:#f8fafc;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13.5px;outline:none;margin-bottom:16px}
button{width:100%;padding:11px;background:#e11d48;color:#fff;border:none;border-radius:8px;font-size:14px;font-weight:700;cursor:pointer}
button:hover{background:#be123c}
.hint{margin-top:16px;font-size:12px;color:#64748b}
a{color:#93c5fd;text-decoration:none}
</style>
</head>
<body>
<div class="card">
  {$shield}
  <h1>TrapGuard Master Admin</h1>
  <p class="sub">Sign in with your Master Admin Token to manage the fleet blacklist, Master Rules, unique server tokens, and anti-abuse quotas.</p>
  {$errHtml}
  <form method="post" action="/admin/login">
    <label for="token">Master Admin Token</label>
    <input id="token" type="password" name="token" placeholder="Paste 64-character admin token" required autofocus>
    <button type="submit">Sign In to Master Admin</button>
  </form>
  <p class="hint"><a href="/">&larr; Back to Public Blocklist Website</a></p>
</div>
</body>
</html>
HTML;
    }

    public static function renderAdmin(Store $store, array $opts): string
    {
        $tab      = (string)($opts['tab'] ?? 'blacklist');
        $alerts   = $opts['alerts'] ?? [];
        $minted   = $opts['minted'] ?? null;
        $csrf     = PortalViews::esc((string)$opts['csrf']);
        $agentKey = (string)($opts['agent_key'] ?? '');
        $pubUrl   = rtrim((string)($opts['public_url'] ?? 'https://trapguardfirewall.com'), '/');
        $siteName = (string)($opts['site_name'] ?? 'TrapGuard Firewall');
        $q        = $opts['query'] ?? [];

        $stats  = $store->computeStats();
        $nodes  = $store->listNodes();
        $tokens = $store->listTokens();
        $days   = $store->listDays();
        [$rulesText, $rmeta] = $store->getMasterRules();

        $h = '<div class="tp-container tp-main">';

        $refSvg = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" style="margin-right:6px" aria-hidden="true"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>';
        $h .= '<div class="tp-card tp-mb" style="background:linear-gradient(135deg,#0f172a,#1e293b);color:#f8fafc;border-color:#334155">'
            . '<div class="tp-card-head" style="margin-bottom:0"><div>'
            . '<h2 style="color:#fff;margin:0 0 4px">TrapGuard Master Control Panel</h2>'
            . '<p style="margin:0;font-size:13px;color:#94a3b8">Manage the global blocklist, Master Rules, unique per-install server tokens, log-watcher verification, throttling quotas, and auto-blocked flooders.</p>'
            . '</div><div class="tp-chips">'
            . '<button type="button" class="tp-btn tp-btn-sm tp-btn-emerald" onclick="tgRefreshNow(this)">' . $refSvg . 'Refresh Blocks</button>'
            . '<button type="button" id="tg-admin-autoref" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgToggleAutoRef()">Auto-Refresh: OFF</button>'
            . '<a class="tp-btn tp-btn-sm tp-btn-outline" href="/">View Public Website</a>'
            . '<a class="tp-btn tp-btn-sm tp-btn-danger" href="/admin/logout">Sign Out</a>'
            . '</div></div></div>';

        foreach ($alerts as $al) {
            $cls = ($al['type'] ?? '') === 'danger' ? 'tp-alert-err' : 'tp-alert-ok';
            $h .= '<div class="' . $cls . '">' . PortalViews::esc((string)$al['text']) . '</div>';
        }

        $tabs = [
            ['blacklist', 'Master Blacklist',   (int)$stats['active_blacklisted']],
            ['rules',     'Master Rules',       (int)($rmeta['rule_count'] ?? 0)],
            ['fleet',     'Registered Servers', (int)$stats['connected_nodes']],
            ['security',  'Anti-Abuse & Quotas',(int)($stats['blocked_submitters'] ?? 0)],
            ['appeals',   'Delist Appeals',     $store->openAppealsCount()],
            ['daily',     'Daily Logs',         (int)$stats['total_days']],
            ['lookup',    'IP Lookup',          null],
        ];
        $h .= '<nav class="tp-tabs">';
        foreach ($tabs as $t) {
            $act = $tab === $t[0] ? ' tp-tab-active' : '';
            $cnt = $t[2] !== null ? '<span class="tp-tab-cnt">' . $t[2] . '</span>' : '';
            $h .= '<a class="tp-tab' . $act . '" href="/admin?tab=' . $t[0] . '">' . $t[1] . $cnt . '</a>';
        }
        $h .= '</nav>';

        if ($tab === 'rules') {
            $sha = substr((string)($rmeta['sha256'] ?? '-'), 0, 16);
            $upd = (string)($rmeta['updated_at'] ?? '-');
            $h .= '<div class="tp-card">'
                . '<div class="tp-card-head"><div><h2>Master Rules Editor (<code>/feeds/rules.txt</code>)</h2>'
                . '<p class="tp-muted">Update rules anytime. Every cPanel, DirectAdmin, and standalone server checks daily (midnight UTC) and validates before applying.</p>'
                . '<div class="tp-chips"><span class="tp-chip">' . (int)($rmeta['rule_count'] ?? 0) . ' Active Rules</span>'
                . '<span class="tp-chip tp-mono">SHA-256: ' . PortalViews::esc($sha) . '</span>'
                . '<span class="tp-chip tp-mono">Updated: ' . PortalViews::esc($upd) . '</span></div></div>'
                . '<a class="tp-btn tp-btn-outline" href="/feeds/rules.txt">Raw rules.txt</a></div>'
                . '<form method="post" action="/admin">'
                . '<input type="hidden" name="csrf_token" value="' . $csrf . '">'
                . '<input type="hidden" name="tab" value="rules">'
                . '<input type="hidden" name="action" value="save_master_rules">'
                . '<textarea name="rules_text" rows="24" class="tp-editor">' . PortalViews::esc($rulesText) . '</textarea>'
                . '<div style="margin-top:14px"><button type="submit" class="tp-btn tp-btn-primary">Validate &amp; Publish Master Rules</button></div>'
                . '</form></div>';
        } elseif ($tab === 'fleet') {
            if (is_array($minted)) {
                $h .= '<div class="tp-card tp-mb" style="border-left:4px solid #059669"><h2>Newly Minted Unique Server Credentials (Shown Once!)</h2>'
                    . '<div class="tp-kv-row"><span>Server Node</span><strong class="tp-mono">' . PortalViews::esc((string)$minted['node']) . '</strong></div>'
                    . '<div class="tp-kv-row"><span>Token ID</span><strong class="tp-mono">' . PortalViews::esc((string)$minted['token_id']) . '</strong></div>'
                    . '<div class="tp-kv-row"><span>Unique Server Token (master_api_key)</span><strong class="tp-mono">' . PortalViews::esc((string)$minted['token']) . '</strong></div>'
                    . '<div class="tp-kv-row"><span>HMAC Signing Secret (master_signing_secret)</span><strong class="tp-mono">' . PortalViews::esc((string)$minted['signing_secret']) . '</strong></div>'
                    . '<div class="tp-kv-row"><span>Trust Tier</span><strong>' . PortalViews::esc(strtoupper((string)$minted['trust_tier'])) . '</strong></div>'
                    . '</div>';
            }

            $h .= '<div class="tp-card tp-mb"><h2>Unique Per-Install Server Tokens &amp; Submission Quotas</h2>'
                . '<p class="tp-muted">Every server generates a unique HMAC-signed token when it installs. Self-registered servers start in <strong>PROBATION</strong> (strict per-minute/hour/day limits + multi-subnet quorum before public listing) until promoted to <strong>TRUSTED</strong>.</p>';
            if (!$tokens) {
                $h .= '<div class="tp-empty-sm">No unique per-install tokens registered yet. Run <code>./install.sh</code> or <code>trapguard-ctl register</code> on a server, or mint one below.</div>';
            } else {
                $h .= '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Server &amp; Token ID</th><th>Tier &amp; Status</th><th>Quota (Hr / Day)</th><th>Accepted / Rejected / Strikes</th><th style="text-align:right">Controls</th></tr></thead><tbody>';
                foreach ($tokens as $t) {
                    $tid = PortalViews::esc((string)$t['token_id']);
                    $tierB = ($t['trust_tier'] ?? '') === 'trusted'
                        ? '<span class="tp-status-ok">TRUSTED</span>'
                        : '<span class="tp-cat tp-cat-high">PROBATION</span>';
                    $stB = ($t['status'] ?? '') === 'active'
                        ? '<span class="tp-chip">ACTIVE</span>'
                        : '<span class="tp-status-bl">' . PortalViews::esc(strtoupper((string)($t['status'] ?? 'REVOKED'))) . '</span>';
                    $mkBtn = function (string $op, string $lbl, string $cls) use ($csrf, $tid): string {
                        return '<form method="post" action="/admin" style="display:inline;margin-left:4px">'
                             . '<input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="fleet">'
                             . '<input type="hidden" name="action" value="token_op"><input type="hidden" name="token_id" value="' . $tid . '">'
                             . '<input type="hidden" name="op" value="' . $op . '"><button type="submit" class="tp-btn tp-btn-sm ' . $cls . '">' . $lbl . '</button></form>';
                    };
                    $btns = '';
                    if (($t['status'] ?? '') !== 'active') $btns .= $mkBtn('unsuspend', 'Reactivate', 'tp-btn-outline');
                    elseif (($t['trust_tier'] ?? '') !== 'trusted') $btns .= $mkBtn('trust', 'Promote Trusted', 'tp-btn-primary');
                    else $btns .= $mkBtn('probation', 'Probation', 'tp-btn-outline');
                    if (($t['status'] ?? '') !== 'revoked') $btns .= $mkBtn('revoke_purge', 'Revoke &amp; Purge', 'tp-btn-danger');

                    $h .= '<tr><td class="tp-nowrap"><strong class="tp-mono">' . PortalViews::esc((string)$t['node']) . '</strong>'
                        . '<div class="tp-sub tp-mono">' . $tid . ' · ' . PortalViews::esc((string)($t['registered_ip'] ?: '-')) . '</div></td>'
                        . '<td>' . $tierB . ' ' . $stB
                        . (!empty($t['ready_to_promote']) ? ' <span class="tp-status-ok">READY TO PROMOTE</span>' : '')
                        . '<div class="tp-sub">Reputation: <strong>' . (int)($t['reputation_score'] ?? 80) . '/100</strong>'
                        . (!empty($t['suspend_reason']) ? ' · ' . PortalViews::esc((string)$t['suspend_reason']) : '') . '</div></td>'
                        . '<td class="tp-mono tp-nowrap">' . (int)($t['used_hour'] ?? 0) . '/' . (int)($t['limit_hour'] ?? 0) . ' hr · ' . (int)($t['used_day'] ?? 0) . '/' . (int)($t['limit_day'] ?? 0) . ' day</td>'
                        . '<td class="tp-mono tp-nowrap">' . (int)($t['total_accepted'] ?? 0) . ' ok · ' . (int)($t['total_rejected'] ?? 0) . ' rej · <strong>' . (int)($t['fraud_strikes'] ?? 0) . '</strong> strikes</td>'
                        . '<td class="tp-nowrap" style="text-align:right">' . $btns . '</td></tr>';
                }
                $h .= '</tbody></table></div>';
            }
            $h .= '<form method="post" action="/admin" class="tp-filter-row" style="margin:14px 0 0">'
                . '<input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="fleet"><input type="hidden" name="action" value="mint_token">'
                . '<input type="text" name="node" placeholder="Server hostname (e.g. web01.example.com)" class="tp-input tp-grow" required>'
                . '<select name="trust_tier" class="tp-select"><option value="trusted">Trusted Tier</option><option value="probation">Probation Tier</option></select>'
                . '<button type="submit" class="tp-btn tp-btn-primary">Mint Unique Server Token</button></form></div>';

            $now = time();
            $h .= '<div class="tp-card tp-mb"><h2>Registered Servers (Midnight UTC Check-In)</h2>'
                . '<p class="tp-muted">Every server running TrapGuard automatically checks in around midnight UTC (00:00&ndash;00:15 UTC) to report stats and pull updated Master Rules.</p>';
            if (!$nodes) {
                $h .= '<div class="tp-empty"><div class="tp-empty-title">No servers checked in yet</div><div class="tp-empty-sub">Install TrapGuard on any cPanel/WHM, DirectAdmin, or standalone Linux server to auto-register.</div></div>';
            } else {
                $h .= '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Status &amp; Server</th><th>Platform &amp; Firewall</th><th>Rules / Logs / Decoys</th><th>Blocks (24h / Total)</th><th>Last Check-In (UTC)</th></tr></thead><tbody>';
                foreach ($nodes as $nd) {
                    $lts = (int)($nd['last_checkin_ts'] ?? $nd['last_ts'] ?? 0);
                    $online = ($now - $lts) <= 93600;
                    $stB = $online ? '<span class="tp-status-ok">ONLINE</span>' : '<span class="tp-cat tp-cat-high">OVERDUE</span>';
                    $h .= '<tr><td class="tp-nowrap">' . $stB . ' <strong class="tp-mono">' . PortalViews::esc((string)$nd['node']) . '</strong>'
                        . '<div class="tp-sub tp-mono">' . PortalViews::esc((string)($nd['remote_addr'] ?? '-')) . '</div></td>'
                        . '<td><div>' . PortalViews::esc((string)($nd['platform'] ?? 'Linux')) . '</div><div class="tp-sub"><span class="tp-chip">' . PortalViews::esc(strtoupper((string)($nd['last_driver'] ?? '-'))) . '</span></div></td>'
                        . '<td class="tp-mono tp-nowrap">' . (int)($nd['rules_count'] ?? 0) . ' rules · ' . (int)($nd['watched_logs'] ?? 0) . ' logs · ' . (int)($nd['honeypot_sites'] ?? 0) . ' decoys</td>'
                        . '<td class="tp-mono tp-nowrap"><strong>' . (int)($nd['blocked_24h'] ?? 0) . '</strong> / ' . (int)($nd['total_events'] ?? $nd['total_blocked'] ?? 0) . '</td>'
                        . '<td class="tp-mono tp-dim tp-nowrap">' . PortalViews::esc(PortalViews::shortTs((string)($nd['last_checkin'] ?? $nd['last_seen'] ?? ''))) . '</td></tr>';
                }
                $h .= '</tbody></table></div>';
            }
            $h .= '</div>';

            $h .= '<div class="tp-card"><h2>Install &amp; Auto-Register a Server</h2>'
                . '<div class="tp-kv-row"><span>Master Server URL</span><strong class="tp-mono">' . PortalViews::esc($pubUrl) . '</strong></div>'
                . '<div class="tp-kv-row"><span>Trusted Enrollment Key (optional --enrollment-key)</span><strong class="tp-mono">' . PortalViews::esc($agentKey) . '</strong></div>'
                . '<div class="tp-kv-row"><span>Daily Master Rules Feed</span><strong class="tp-mono">' . PortalViews::esc($pubUrl . '/feeds/rules.txt') . '</strong></div>'
                . '<pre class="tp-code" style="margin-top:12px">' . PortalViews::esc("# Standard install (automatically generates a unique per-server token + HMAC secret):\n./install.sh --master-url $pubUrl\n\n# Or enroll your own fleet servers straight into Trusted tier:\n./install.sh --master-url $pubUrl --enrollment-key $agentKey") . '</pre>'
                . '</div>';
        } elseif ($tab === 'security') {
            $s    = $store->getSecuritySettings();
            $blks = $store->listSubmitterBlocks();
            $al   = $store->getMasterAllowlist();
            $chk  = fn(string $k): string => !empty($s[$k]) ? ' checked' : '';

            $h .= '<div class="tp-card tp-mb"><h2>Anti-Fraud, Log-Watcher Proof &amp; Per-Server Quotas</h2>'
                . '<p class="tp-muted">Protects the global blocklist against forged submissions, fake IP floods, and Sybil registration attacks. Protected infrastructure (RFC1918, Loopback, all 22 Cloudflare CIDRs, Public DNS, Googlebot/Bingbot, and fleet servers) can never be blacklisted.</p>'
                . '<form method="post" action="/admin"><input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="security"><input type="hidden" name="action" value="save_security">'
                . '<div class="tp-mb-sm">'
                . '<label style="display:block;margin-bottom:6px;font-size:13.5px"><input type="checkbox" name="open_registration" value="1"' . $chk('open_registration') . '> <strong>Allow Open Self-Registration</strong> (installers mint unique tokens in Probation tier + Quorum)</label>'
                . '<label style="display:block;margin-bottom:6px;font-size:13.5px"><input type="checkbox" name="require_log_proof" value="1"' . $chk('require_log_proof') . '> <strong>Require Genuine LogWatcher Proof + HMAC Signature</strong> (rejects raw curl/spoofed events)</label>'
                . '<label style="display:block;margin-bottom:6px;font-size:13.5px"><input type="checkbox" name="auto_blacklist_flooders" value="1"' . $chk('auto_blacklist_flooders') . '> <strong>Auto-Blacklist Submitter IPs Flooding Fake IPs</strong> (blocks &amp; blacklists API attackers)</label>'
                . '</div>'
                . '<div class="tp-meta-grid">'
                . '<div class="tp-meta-tile"><span>Probation Quorum (distinct /24s)</span><input type="number" name="quorum_required" value="' . (int)$s['quorum_required'] . '" class="tp-input" style="width:100%;margin-top:4px"></div>'
                . '<div class="tp-meta-tile"><span>Submitter Block Abuse Score</span><input type="number" name="submitter_block_threshold" value="' . (int)$s['submitter_block_threshold'] . '" class="tp-input" style="width:100%;margin-top:4px"></div>'
                . '<div class="tp-meta-tile"><span>Duplicate IP Cooldown (sec)</span><input type="number" name="dup_cooldown_sec" value="' . (int)$s['dup_cooldown_sec'] . '" class="tp-input" style="width:100%;margin-top:4px"></div>'
                . '<div class="tp-meta-tile"><span>Max Self-Registrations / IP / 24h</span><input type="number" name="reg_per_ip_24h" value="' . (int)$s['reg_per_ip_24h'] . '" class="tp-input" style="width:100%;margin-top:4px"></div>'
                . '<div class="tp-meta-tile"><span>Stale IP Auto-Decay (days, 0 = auto-off; Prune button uses 90)</span><input type="number" name="ip_decay_days" value="' . (int)($s['ip_decay_days'] ?? 0) . '" class="tp-input" style="width:100%;margin-top:4px"></div>'
                . '<div class="tp-meta-tile"><span>Public Lookup API Limit / Min</span><input type="number" name="public_api_per_min" value="' . (int)($s['public_api_per_min'] ?? 60) . '" class="tp-input" style="width:100%;margin-top:4px"></div>'
                . '<div class="tp-meta-tile"><span>Probation Limit (Min / Hr / Day)</span><div style="display:flex;gap:4px;margin-top:4px">'
                . '<input type="number" name="probation_per_min" value="' . (int)$s['probation_per_min'] . '" class="tp-input" style="width:33%">'
                . '<input type="number" name="probation_per_hour" value="' . (int)$s['probation_per_hour'] . '" class="tp-input" style="width:33%">'
                . '<input type="number" name="probation_per_day" value="' . (int)$s['probation_per_day'] . '" class="tp-input" style="width:34%"></div></div>'
                . '<div class="tp-meta-tile"><span>Trusted Limit (Min / Hr / Day)</span><div style="display:flex;gap:4px;margin-top:4px">'
                . '<input type="number" name="trusted_per_min" value="' . (int)$s['trusted_per_min'] . '" class="tp-input" style="width:33%">'
                . '<input type="number" name="trusted_per_hour" value="' . (int)$s['trusted_per_hour'] . '" class="tp-input" style="width:33%">'
                . '<input type="number" name="trusted_per_day" value="' . (int)$s['trusted_per_day'] . '" class="tp-input" style="width:34%"></div></div>'
                . '</div><div style="margin-top:14px"><button type="submit" class="tp-btn tp-btn-primary">Save Anti-Abuse Settings</button></div></form></div>';

            $h .= '<div class="tp-card tp-mb"><h2>Blocked Submitter IPs (' . count($blks) . ')</h2>'
                . '<p class="tp-muted">Submitter IPs automatically blocked for flooding fake IPs, submitting protected infrastructure, forging log proofs, or registration abuse. Their tokens are auto-suspended and uncorroborated IPs purged.</p>';
            if (!$blks) {
                $h .= '<div class="tp-empty-sm">No submitter IPs currently blocked.</div>';
            } else {
                $h .= '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Submitter IP</th><th>Reason &amp; Offenses</th><th>Expires (UTC)</th><th style="text-align:right">Action</th></tr></thead><tbody>';
                foreach ($blks as $b) {
                    $bip = PortalViews::esc((string)$b['ip']);
                    $h .= '<tr><td class="tp-mono tp-nowrap"><strong>' . $bip . '</strong></td>'
                        . '<td>' . PortalViews::esc((string)($b['reason'] ?? '')) . ' (offenses: ' . (int)($b['offenses'] ?? 1) . ')</td>'
                        . '<td class="tp-mono tp-nowrap">' . PortalViews::esc((string)($b['expires_at'] ?? '-')) . '</td>'
                        . '<td style="text-align:right"><form method="post" action="/admin" style="display:inline">'
                        . '<input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="security">'
                        . '<input type="hidden" name="action" value="unblock_submitter"><input type="hidden" name="ip" value="' . $bip . '">'
                        . '<button type="submit" class="tp-btn tp-btn-sm tp-btn-outline">Unblock IP</button></form></td></tr>';
                }
                $h .= '</tbody></table></div>';
            }
            $h .= '</div>';

            $h .= '<div class="tp-card tp-mb"><h2>Master Protected Allowlist (<code>master_allowlist.conf</code>)</h2>'
                . '<p class="tp-muted">Add any custom IPv4/IPv6 addresses or CIDRs that can NEVER be blacklisted by any server.</p>'
                . '<form method="post" action="/admin"><input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="security"><input type="hidden" name="action" value="save_allowlist">'
                . '<textarea name="allowlist_text" rows="8" class="tp-editor">' . PortalViews::esc($al) . '</textarea>'
                . '<div style="margin-top:12px"><button type="submit" class="tp-btn tp-btn-primary">Save Master Allowlist</button></div></form></div>';

            // Maintenance & Disaster-Recovery Backup + Admin Audit Log
            $audit = $store->readAuditLog(40);
            $h .= '<div class="tp-card tp-mb"><div class="tp-card-head"><div><h2>Maintenance &amp; Data Backup</h2>'
                . '<p class="tp-muted" style="margin:0">Prune expired stale IPs or export a redacted JSON backup snapshot (secrets never included).</p></div>'
                . '<div class="tp-chips">'
                . '<form method="post" action="/admin" style="display:inline"><input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="security"><input type="hidden" name="action" value="prune_expired"><button type="submit" class="tp-btn tp-btn-outline">Prune Stale IPs Now</button></form>'
                . '<a class="tp-btn tp-btn-primary" href="/admin?action=export_backup">Download JSON Backup</a>'
                . '</div></div></div>';

            $h .= '<div class="tp-card"><h2>Immutable Admin Audit Log (Last ' . count($audit) . ' Actions)</h2>';
            if (!$audit) {
                $h .= '<div class="tp-empty-sm">No admin audit entries recorded yet.</div>';
            } else {
                $h .= '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Time (UTC)</th><th>Admin IP</th><th>Action</th><th>Details</th></tr></thead><tbody>';
                foreach ($audit as $au) {
                    $h .= '<tr><td class="tp-mono tp-dim tp-nowrap">' . PortalViews::esc(PortalViews::shortTs((string)($au['iso_time'] ?? ''))) . '</td>'
                        . '<td class="tp-mono tp-nowrap">' . PortalViews::esc((string)($au['actor_ip'] ?? '-')) . '</td>'
                        . '<td><span class="tp-chip">' . PortalViews::esc((string)($au['action'] ?? '-')) . '</span></td>'
                        . '<td>' . PortalViews::esc((string)($au['detail'] ?? '')) . '</td></tr>';
                }
                $h .= '</tbody></table></div>';
            }
            $h .= '</div>';
        } elseif ($tab === 'appeals') {
            $appeals = $store->listAppeals();
            $h .= '<div class="tp-card"><h2>False-Positive Delist Appeals (' . count($appeals) . ')</h2>'
                . '<p class="tp-muted">Public delist requests submitted via <code>/appeal</code>. Approving marks the IP unbanned (and can optionally add it to your Master Protected Allowlist).</p>';
            if (!$appeals) {
                $h .= '<div class="tp-empty-sm">No delist appeals submitted yet.</div>';
            } else {
                $h .= '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Submitted &amp; IP</th><th>Status</th><th>Requester &amp; Justification</th><th style="text-align:right">Decision</th></tr></thead><tbody>';
                foreach ($appeals as $ap) {
                    $aid = PortalViews::esc((string)$ap['id']);
                    $st  = (string)($ap['status'] ?? 'open');
                    $stB = $st === 'open' ? '<span class="tp-cat tp-cat-high">OPEN</span>' : ($st === 'approved' ? '<span class="tp-status-ok">APPROVED</span>' : '<span class="tp-status-bl">REJECTED</span>');
                    $btns = '';
                    if ($st === 'open') {
                        foreach ([['approve', 'Unban', 'tp-btn-outline'], ['approve_allowlist', 'Unban + Allowlist', 'tp-btn-primary'], ['reject', 'Reject', 'tp-btn-danger']] as [$dec, $lbl, $cls]) {
                            $btns .= '<form method="post" action="/admin" style="display:inline;margin-left:4px">'
                                   . '<input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="appeals">'
                                   . '<input type="hidden" name="action" value="resolve_appeal"><input type="hidden" name="appeal_id" value="' . $aid . '">'
                                   . '<input type="hidden" name="decision" value="' . $dec . '"><button type="submit" class="tp-btn tp-btn-sm ' . $cls . '">' . $lbl . '</button></form>';
                        }
                    }
                    $h .= '<tr><td class="tp-nowrap"><a class="tp-ip-link" href="/admin?tab=lookup&amp;ip=' . rawurlencode((string)$ap['ip']) . '">' . PortalViews::esc((string)$ap['ip']) . '</a><div class="tp-sub tp-mono">' . PortalViews::esc(PortalViews::shortTs((string)($ap['created_at'] ?? ''))) . '</div></td>'
                        . '<td>' . $stB . '</td>'
                        . '<td class="tp-break"><div>' . PortalViews::esc((string)($ap['reason'] ?? '')) . '</div><div class="tp-sub">' . PortalViews::esc((string)($ap['contact'] ?: 'no email')) . ' · from ' . PortalViews::esc((string)($ap['requester_ip'] ?? '-')) . '</div></td>'
                        . '<td class="tp-nowrap" style="text-align:right">' . ($btns ?: '<span class="tp-sub">' . PortalViews::esc((string)($ap['resolved_at'] ?? 'done')) . '</span>') . '</td></tr>';
                }
                $h .= '</tbody></table></div>';
            }
            $h .= '</div>';
        } elseif ($tab === 'daily') {
            $selDate = (string)($q['date'] ?? ($days[0]['date'] ?? gmdate('Y-m-d')));
            $events  = $store->readDay($selDate, ['search' => (string)($q['search'] ?? ''), 'public' => false, 'limit' => 500]);
            $h .= '<div class="tp-daily-grid"><div class="tp-card"><h2>Daily Logs</h2><div class="tp-day-list">';
            foreach ($days as $d) {
                $act = $d['date'] === $selDate ? ' tp-day-active' : '';
                $h .= '<a class="tp-day-row' . $act . '" href="/admin?tab=daily&amp;date=' . rawurlencode($d['date']) . '">'
                    . '<strong class="tp-mono">' . PortalViews::esc($d['date']) . '</strong><span class="tp-day-cnt">' . (int)$d['events'] . '</span></a>';
            }
            $h .= '</div></div><div class="tp-card" style="min-width:0"><h2>Events on <span class="tp-mono">' . PortalViews::esc($selDate) . '</span></h2>';
            if (!$events) {
                $h .= '<div class="tp-empty">No events on ' . PortalViews::esc($selDate) . '.</div>';
            } else {
                $h .= '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Time</th><th>Server &amp; IP</th><th>Domain &amp; Path</th><th>Rule &amp; Driver</th></tr></thead><tbody>';
                foreach ($events as $ev) {
                    $h .= '<tr><td class="tp-mono tp-dim tp-nowrap">' . PortalViews::esc(PortalViews::shortTs((string)($ev['iso_time'] ?? ''))) . '</td>'
                        . '<td class="tp-nowrap"><a class="tp-ip-link" href="/admin?tab=lookup&amp;ip=' . rawurlencode((string)$ev['ip']) . '">' . PortalViews::esc((string)$ev['ip']) . '</a><div class="tp-sub"><span class="tp-chip">' . PortalViews::esc((string)($ev['node'] ?? '-')) . '</span></div></td>'
                        . '<td class="tp-break"><div class="tp-mono"><strong>' . PortalViews::esc((string)($ev['path'] ?? '/')) . '</strong></div><div class="tp-sub">' . PortalViews::esc((string)($ev['domain'] ?? '-')) . '</div></td>'
                        . '<td><span class="tp-rule">' . PortalViews::esc((string)($ev['rule'] ?? '-')) . '</span> <span class="tp-chip">' . PortalViews::esc(strtoupper((string)($ev['driver'] ?? '-'))) . '</span></td></tr>';
                }
                $h .= '</tbody></table></div>';
            }
            $h .= '</div></div>';
        } elseif ($tab === 'lookup') {
            $ipQ = trim((string)($q['ip'] ?? ''));
            $h .= '<div class="tp-card tp-mb"><h2>Full Internal IP History Lookup</h2>'
                . '<form method="get" action="/admin" class="tp-filter-row" style="margin:0">'
                . '<input type="hidden" name="tab" value="lookup">'
                . '<input type="text" name="ip" value="' . PortalViews::esc($ipQ) . '" placeholder="Enter IPv4 or IPv6..." class="tp-input tp-grow tp-mono">'
                . '<button type="submit" class="tp-btn tp-btn-primary">Lookup</button></form></div>';
            if ($ipQ !== '') {
                $lr = $store->lookupIp($ipQ, 500);
                if (!$lr['valid']) {
                    $h .= '<div class="tp-alert-err">' . PortalViews::esc((string)$lr['error']) . '</div>';
                } elseif (!$lr['found']) {
                    $h .= '<div class="tp-empty">No history found for <code>' . PortalViews::esc($lr['ip']) . '</code>.</div>';
                } else {
                    $h .= '<div class="tp-card"><h2>History for <span class="tp-mono">' . PortalViews::esc($lr['ip']) . '</span> (' . count($lr['history']) . ' events)</h2>'
                        . '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Time (UTC)</th><th>Server &amp; Platform</th><th>Domain &amp; Raw Path</th><th>Rule &amp; Action</th></tr></thead><tbody>';
                    foreach ($lr['history'] as $ev) {
                        $h .= '<tr><td class="tp-mono tp-nowrap tp-dim">' . PortalViews::esc((string)($ev['iso_time'] ?? '')) . '</td>'
                            . '<td><span class="tp-chip">' . PortalViews::esc((string)($ev['node'] ?? '-')) . '</span> <span class="tp-sub">' . PortalViews::esc((string)($ev['platform'] ?? '')) . '</span></td>'
                            . '<td class="tp-break"><div class="tp-mono"><strong>' . PortalViews::esc((string)($ev['path'] ?? '/')) . '</strong></div><div class="tp-sub">' . PortalViews::esc((string)($ev['domain'] ?? '-')) . ' · UA: ' . PortalViews::esc((string)($ev['user_agent'] ?? '-')) . '</div></td>'
                            . '<td><span class="tp-rule">' . PortalViews::esc((string)($ev['rule'] ?? '-')) . '</span> <span class="tp-chip">' . PortalViews::esc(strtoupper((string)($ev['action'] ?? '-'))) . '</span></td></tr>';
                    }
                    $h .= '</tbody></table></div></div>';
                }
            }
        } else {
            $search   = (string)($q['search'] ?? '');
            $stFlt    = (string)($q['status'] ?? 'all');
            $ccFlt    = strtoupper((string)($q['country'] ?? 'ALL'));
            $ctFlt    = strtolower((string)($q['conn_type'] ?? 'all'));
            $rows     = $store->queryBlacklist(['search' => $search, 'status' => $stFlt, 'country' => $ccFlt, 'conn_type' => $ctFlt, 'public' => false, 'limit' => 250]);
            $geoMap   = $store->resolveCountries(array_map(fn($r) => (string)$r['ip'], $rows), 8);
            $intelMap = $store->getIpIntelMap(array_map(fn($r) => (string)$r['ip'], $rows));
            $ccList   = $store->countryBreakdown();
            $h .= '<div class="tp-grid-2 tp-mb">'
                . '<div class="tp-card"><div class="tp-kicker">Filter Master Blacklist (' . (int)($stats['pending_ips'] ?? 0) . ' pending quorum)</div>'
                . '<form method="get" action="/admin" class="tp-filter-row" style="margin:0"><input type="hidden" name="tab" value="blacklist">'
                . '<input type="text" name="search" value="' . PortalViews::esc($search) . '" placeholder="Search IP, ISP, proxy, server, rule..." class="tp-input tp-grow">'
                . '<select name="status" class="tp-select">'
                . '<option value="all"'      . ($stFlt === 'all' ? ' selected' : '') . '>All Statuses</option>'
                . '<option value="blocked"'  . ($stFlt === 'blocked' ? ' selected' : '') . '>Published Blacklist</option>'
                . '<option value="pending"'  . ($stFlt === 'pending' ? ' selected' : '') . '>Pending Quorum</option>'
                . '<option value="unbanned"' . ($stFlt === 'unbanned' ? ' selected' : '') . '>Unbanned</option>'
                . '</select>'
                . '<select name="conn_type" class="tp-select">'
                . '<option value="all"'        . ($ctFlt === 'all' ? ' selected' : '') . '>All Types</option>'
                . '<option value="open_proxy"' . ($ctFlt === 'open_proxy' ? ' selected' : '') . '>Open Proxy</option>'
                . '<option value="vpn_proxy"'  . ($ctFlt === 'vpn_proxy' ? ' selected' : '') . '>VPN / Proxy</option>'
                . '<option value="datacenter"' . ($ctFlt === 'datacenter' ? ' selected' : '') . '>Datacenter</option>'
                . '<option value="isp"'        . ($ctFlt === 'isp' ? ' selected' : '') . '>Residential ISP</option>'
                . '<option value="mobile"'     . ($ctFlt === 'mobile' ? ' selected' : '') . '>Mobile</option>'
                . '</select>'
                . '<select name="country" class="tp-select"><option value="ALL">All Regions</option>';
            foreach ($ccList as $cb) {
                $sel = $ccFlt === $cb['cc'] ? ' selected' : '';
                $h .= '<option value="' . PortalViews::esc($cb['cc']) . '"' . $sel . '>' . PortalViews::esc($cb['cc'] . ' — ' . $cb['country'] . ' (' . $cb['count'] . ')') . '</option>';
            }
            $h .= '</select><button type="submit" class="tp-btn tp-btn-primary">Filter</button></form></div>'
                . '<div class="tp-card"><div class="tp-kicker">Add IP to Master Blacklist</div>'
                . '<form method="post" action="/admin" class="tp-filter-row" style="margin:0"><input type="hidden" name="csrf_token" value="' . $csrf . '">'
                . '<input type="hidden" name="tab" value="blacklist"><input type="hidden" name="action" value="master_ban">'
                . '<input type="text" name="ip" placeholder="IPv4 or IPv6" class="tp-input tp-grow">'
                . '<input type="text" name="reason" placeholder="Reason" class="tp-input" style="max-width:170px">'
                . '<button type="submit" class="tp-btn tp-btn-danger">Blacklist IP</button></form></div></div>';

            $h .= '<div class="tp-card"><div class="tp-card-head" style="margin-bottom:10px"><div><h2 style="margin:0">Live Master Blacklist (' . count($rows) . ' Shown)</h2></div>'
                . '<div class="tp-chips"><form method="post" action="/admin" style="display:inline"><input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="blacklist"><input type="hidden" name="action" value="run_intel_enrich"><button type="submit" class="tp-btn tp-btn-sm tp-btn-outline">Run IP Intel Scan</button></form>'
                . '<button type="button" class="tp-btn tp-btn-sm tp-btn-outline" onclick="tgRefreshNow(this)">' . $refSvg . 'Refresh</button></div></div>'
                . '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>IP, Country &amp; Network</th><th>Status &amp; Hits</th><th>Reasons &amp; Last Path</th><th>Servers</th><th style="text-align:right">Actions</th></tr></thead><tbody>';
            foreach ($rows as $r) {
                $st   = (string)($r['status'] ?? 'blocked');
                $ipS  = (string)$r['ip'];
                $ipE  = PortalViews::esc($ipS);
                $in   = $intelMap[$ipS] ?? null;
                $cc   = strtoupper((string)($in['country_code'] ?? $r['country_code'] ?? $geoMap[$ipS]['cc'] ?? ''));
                $cn   = (string)($in['country'] ?? $r['country'] ?? $geoMap[$ipS]['country'] ?? '');
                $tags = [];
                if ($cc !== '') $tags[] = '<span class="tp-country-tag" title="' . PortalViews::esc($cn ?: $cc) . '">' . Store::countryFlagHtml($cc) . ' ' . PortalViews::esc($cc . ($cn ? ' · ' . $cn : '')) . '</span>';
                $cb = PortalViews::connTypeBadge($in);
                if ($cb !== '') $tags[] = $cb;
                $pb = PortalViews::proxyBadges($in);
                if ($pb !== '') $tags[] = $pb;
                $geoB = $tags ? '<div class="tp-chips" style="margin-top:4px;gap:4px">' . implode(' ', $tags) . '</div>' : '';
                $ispL = is_array($in) && !empty($in['isp']) ? '<div class="tp-sub">' . PortalViews::esc(mb_strimwidth((string)$in['isp'], 0, 36, '...')) . '</div>' : '';
                $stBadge = $st === 'blocked'
                    ? '<span class="tp-status-bl">BLACKLISTED</span>'
                    : ($st === 'pending' ? '<span class="tp-cat tp-cat-high">PENDING QUORUM</span>' : '<span class="tp-status-ok">UNBANNED</span>');
                $h .= '<tr><td><a class="tp-ip-link" href="/admin?tab=lookup&amp;ip=' . rawurlencode($ipS) . '">' . $ipE . '</a>' . $geoB . $ispL . '<div class="tp-sub">' . PortalViews::esc(PortalViews::shortTs((string)($r['last_seen'] ?? ''))) . '</div></td>'
                    . '<td class="tp-nowrap">' . $stBadge . '<div class="tp-sub">' . (int)($r['hit_count'] ?? 0) . ' hits</div></td>'
                    . '<td class="tp-break"><div class="tp-chips">' . implode('', array_map(fn($x) => '<span class="tp-rule">' . PortalViews::esc((string)$x) . '</span>', $r['reasons'] ?? [])) . '</div><div class="tp-sub tp-mono">' . PortalViews::esc((string)($r['last_path'] ?? '')) . ' on ' . PortalViews::esc((string)($r['last_domain'] ?? '')) . '</div></td>'
                    . '<td><div class="tp-chips">' . implode('', array_map(fn($x) => '<span class="tp-chip">' . PortalViews::esc((string)$x) . '</span>', $r['servers'] ?? [])) . '</div></td>'
                    . '<td class="tp-nowrap" style="text-align:right"><form method="post" action="/admin" style="display:inline">'
                    . '<input type="hidden" name="csrf_token" value="' . $csrf . '"><input type="hidden" name="tab" value="blacklist">'
                    . '<input type="hidden" name="ip" value="' . $ipE . '">'
                    . ($st === 'blocked'
                        ? '<input type="hidden" name="action" value="master_unban"><button type="submit" class="tp-btn tp-btn-sm tp-btn-outline">Mark Unbanned</button>'
                        : '<input type="hidden" name="action" value="master_ban"><input type="hidden" name="reason" value="admin-approved"><button type="submit" class="tp-btn tp-btn-sm tp-btn-danger">' . ($st === 'pending' ? 'Approve &amp; Publish' : 'Re-Block') . '</button>')
                    . '</form></td></tr>';
            }
            $h .= '</tbody></table></div></div>';
        }

        $h .= '</div>';
        $h .= '<script>(function(){var k="tg_admin_autoref",t=null,b=document.getElementById("tg-admin-autoref");window.tgRefreshNow=function(btn){if(btn){btn.disabled=true;btn.textContent="Refreshing...";}var u=new URL(window.location.href);u.searchParams.set("_r",Date.now());window.location.href=u.toString();};function sync(){if(!b)return;var on=sessionStorage.getItem(k)==="1";b.textContent=on?"Auto-Refresh: ON (15s)":"Auto-Refresh: OFF";b.style.borderColor=on?"#10b981":"";if(t){clearInterval(t);t=null;}if(on){t=setInterval(function(){if(document.activeElement&&(document.activeElement.tagName==="INPUT"||document.activeElement.tagName==="TEXTAREA"))return;tgRefreshNow();},15000);}}window.tgToggleAutoRef=function(){sessionStorage.setItem(k,sessionStorage.getItem(k)==="1"?"0":"1");sync();};sync();})();</script>';
        return PortalViews::shell("Master Admin — $siteName", 'admin', $h, $siteName, '', [
            'robots'    => 'noindex, nofollow',
            'canonical' => $pubUrl . '/admin',
            'pub_url'   => $pubUrl,
        ]);
    }
}
