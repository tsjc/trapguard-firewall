<?php
/**
 * Plugin Name: TrapGuard Edge Shield
 * Description: Zero-root companion WordPress plugin blocking confirmed TrapGuard threat-intel IPs at the PHP edge (cached via WP Transients).
 * Version: 6.2.0
 * License: MIT
 */
if (!defined('ABSPATH')) { exit; }

add_action('init', static function (): void {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    if ($ip === '' || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return;
    }
    $list = get_transient('trapguard_edge_blocklist_v1');
    if (!is_array($list)) {
        $resp = wp_remote_get('https://trapguardfirewall.com/feeds/blocklist.txt', ['timeout' => 4]);
        $list = [];
        if (!is_wp_error($resp) && wp_remote_retrieve_response_code($resp) === 200) {
            foreach (preg_split('/\r?\n/', (string)wp_remote_retrieve_body($resp)) as $ln) {
                $ln = trim($ln);
                if ($ln !== '' && $ln[0] !== '#' && filter_var($ln, FILTER_VALIDATE_IP)) {
                    $list[$ln] = true;
                }
            }
        }
        set_transient('trapguard_edge_blocklist_v1', $list, 1800);
    }
    if (isset($list[$ip])) {
        status_header(403);
        header('X-TrapGuard-Edge: blocked');
        exit('Access denied by TrapGuard Edge Shield.');
    }
}, 1);
