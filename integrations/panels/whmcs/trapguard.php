<?php
declare(strict_types=1);
/**
 * WHMCS Addon Module: TrapGuard Firewall Security Status Widget
 * Place in: modules/addons/trapguard/trapguard.php
 */
if (!defined('WHMCS')) { die('Direct access forbidden.'); }

function trapguard_config(): array
{
    return [
        'name'        => 'TrapGuard Firewall',
        'description' => 'Displays live TrapGuard threat-intel & server block counts in WHMCS Admin and Client Area.',
        'version'     => '6.4.0',
        'author'      => 'TrapGuard Firewall',
        'fields'      => [
            'stats_url' => [
                'FriendlyName' => 'TrapGuard Stats API URL',
                'Type'         => 'text',
                'Size'         => '50',
                'Default'      => 'https://trapguardfirewall.com/api/stats',
            ],
        ],
    ];
}

function trapguard_output(array $vars): void
{
    $url  = (string)($vars['stats_url'] ?? 'https://trapguardfirewall.com/api/stats');
    $raw  = @file_get_contents($url);
    $data = is_string($raw) ? json_decode($raw, true) : null;
    echo '<h2>TrapGuard Firewall Protection Status</h2>';
    if (!is_array($data)) {
        echo '<div class="alert alert-warning">Unable to reach TrapGuard Stats API.</div>';
        return;
    }
    echo '<p><strong>Active Global Blocklist:</strong> ' . (int)($data['active_blacklisted'] ?? 0)
       . ' IPs &middot; <strong>Blocks Today:</strong> ' . (int)($data['today_blocks'] ?? 0)
       . ' &middot; <strong>Active Rules:</strong> ' . (int)($data['master_rules_count'] ?? 0) . '</p>';
}
