<?php
declare(strict_types=1);

namespace TrapGuard\Middleware;

/**
 * Zero-dependency PHP middleware for Laravel / Symfony / PSR-15 apps.
 * Consumes cached /feeds/blocklist.txt to block active TrapGuard threat IPs at the app edge.
 */
final class EdgeBlocker
{
    public function __construct(
        private string $cacheFile = '/tmp/trapguard_blocklist.txt',
        private string $feedUrl = 'https://trapguardfirewall.com/feeds/blocklist.txt',
        private int $ttlSec = 1800,
    ) {}

    public function isBlocked(string $ip): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }
        $set = $this->loadSet();
        return isset($set[$ip]);
    }

    /** @return array<string, bool> */
    private function loadSet(): array
    {
        if (!is_file($this->cacheFile) || (time() - (int)@filemtime($this->cacheFile)) > $this->ttlSec) {
            $ctx = stream_context_create(['http' => ['timeout' => 4, 'user_agent' => 'TrapGuard-PHP-Middleware/6.4']]);
            $raw = @file_get_contents($this->feedUrl, false, $ctx);
            if (is_string($raw) && $raw !== '') {
                @file_put_contents($this->cacheFile . '.tmp', $raw);
                @rename($this->cacheFile . '.tmp', $this->cacheFile);
            }
        }
        if (!is_file($this->cacheFile)) return [];
        $out = [];
        foreach (@file($this->cacheFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $ln) {
            $ln = trim($ln);
            if ($ln !== '' && $ln[0] !== '#') $out[$ln] = true;
        }
        return $out;
    }
}
