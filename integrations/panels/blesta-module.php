<?php
/**
 * Blesta / HostBill Server Security Stats Helper for TrapGuard Firewall (#434, #580).
 * Reads local /var/lib/trapguard/status.json or remote Master /api/transparency.
 */
declare(strict_types=1);

function trapguard_blesta_server_stats(string $statusFile = '/var/lib/trapguard/status.json'): array
{
    if (!is_readable($statusFile)) {
        return ['ok' => false, 'error' => 'TrapGuard status.json not readable'];
    }
    $raw = file_get_contents($statusFile);
    $data = is_string($raw) ? json_decode($raw, true) : null;
    if (!is_array($data)) {
        return ['ok' => false, 'error' => 'Invalid TrapGuard telemetry JSON'];
    }
    return [
        'ok'             => true,
        'version'        => (string)($data['version'] ?? 'unknown'),
        'driver'         => (string)($data['driver'] ?? 'auto'),
        'watched_files'  => (int)($data['watched_files'] ?? 0),
        'blocks_session' => (int)($data['blocks_session'] ?? 0),
        'updated_at'     => (string)($data['updated_at'] ?? ''),
    ];
}
