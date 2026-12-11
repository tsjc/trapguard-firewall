<?php
declare(strict_types=1);
/**
 * cPanel Jupiter End-User Read-Only "Blocked Threats" Card
 * Shows attacks blocked ONLY on domains owned by the logged-in cPanel user (strict tenant isolation).
 */
$user = $_SERVER['REMOTE_USER'] ?? '';
if ($user === '' || !preg_match('/^[a-z0-9._\-]{1,64}$/i', $user)) {
    http_response_code(403);
    exit('Unauthorized');
}
$domains = [];
if (is_readable('/etc/userdomains')) {
    foreach (@file('/etc/userdomains', FILE_IGNORE_NEW_LINES) ?: [] as $ln) {
        if (preg_match('/^([^:\s]+):\s*' . preg_quote($user, '/') . '\s*$/i', $ln, $m)) {
            $domains[strtolower($m[1])] = true;
        }
    }
}
$blocked = 0;
$recent  = [];
$histFile = '/var/lib/trapguard/blocks.jsonl';
if ($domains && is_readable($histFile)) {
    foreach (array_reverse(@file($histFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []) as $ln) {
        $ev = json_decode($ln, true);
        if (!is_array($ev)) continue;
        $dom = strtolower((string)($ev['domain'] ?? ''));
        if (!isset($domains[$dom])) continue;
        if (($ev['action'] ?? '') === 'permanent' || ($ev['action'] ?? '') === 'temporary') {
            $blocked++;
            if (count($recent) < 10) $recent[] = $ev;
        }
    }
}
header('Content-Type: text/html; charset=utf-8');
echo '<div class="panel panel-default"><div class="panel-heading"><strong>TrapGuard Security Shield</strong></div><div class="panel-body">';
echo '<p>Threats automatically blocked on your ' . count($domains) . ' domain(s): <strong>' . $blocked . '</strong></p>';
echo '</div></div>';
