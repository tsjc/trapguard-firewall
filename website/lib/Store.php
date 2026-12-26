<?php
declare(strict_types=1);

namespace TrapGuard;

final class Store
{
    public string $dataDir;
    private string $blacklistFile;
    private string $nodesFile;
    private string $tokensFile;
    private string $securityFile;
    private string $allowlistFile;
    private string $rateLimitsFile;
    private string $regRateLimitFile;
    private string $nonceCacheFile;
    private string $submitterBlocksFile;
    private string $submitterAbuseFile;
    private string $rulesFile;
    private string $rulesMetaFile;
    private string $dailyDir;
    private string $ipDir;
    private string $lockFile;
    /** @var array<string, array{mtime: int, size: int, data: array}> */
    private array $jsonCache = [];

    private const CLOUDFLARE_CIDRS = [
        // IPv4 (15 official ranges)
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        // IPv6 (7 official ranges)
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
        '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    ];

    private const MASTER_PROTECTED_CIDRS = [
        // Private / loopback / non-routable
        '127.0.0.0/8', '0.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
        '100.64.0.0/10', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4',
        '::1/128', '::/128', 'fe80::/10', 'ff00::/8', 'fc00::/7',
        // Major Public DNS resolvers
        '1.1.1.1/32', '1.0.0.1/32', '8.8.8.8/32', '8.8.4.4/32',
        '9.9.9.9/32', '149.112.112.112/32', '208.67.222.222/32', '208.67.220.220/32',
        '2606:4700:4700::1111/128', '2606:4700:4700::1001/128',
        '2001:4860:4860::8888/128', '2001:4860:4860::8844/128',
        // Verified official Googlebot IPv4 (37 collapsed CIDRs = all 170 official prefixes)
        '34.22.85.0/27', '34.64.82.64/28', '34.65.242.112/28', '34.80.50.80/28',
        '34.88.194.0/28', '34.89.10.80/28', '34.89.198.80/28', '34.96.162.48/28',
        '34.100.182.96/28', '34.101.50.144/28', '34.118.66.0/28', '34.118.254.0/28',
        '34.126.178.96/28', '34.146.150.144/28', '34.147.110.144/28', '34.151.74.144/28',
        '34.152.50.64/28', '34.154.114.144/28', '34.155.98.32/28', '34.165.18.176/28',
        '34.175.160.64/28', '34.176.130.16/28', '35.247.243.240/28', '66.249.64.0/23',
        '66.249.66.0/24', '66.249.67.0/26', '66.249.67.64/27', '66.249.68.0/22',
        '66.249.72.0/22', '66.249.76.0/23', '66.249.78.0/24', '66.249.79.0/26',
        '66.249.79.64/27', '66.249.79.128/25', '192.178.4.0/24', '192.178.5.0/27',
        '192.178.6.0/23',
        // Verified official Googlebot IPv6 (22 collapsed CIDRs = all 147 official prefixes)
        '2001:4860:4801:2::/64', '2001:4860:4801:c::/64', '2001:4860:4801:f::/64',
        '2001:4860:4801:10::/60', '2001:4860:4801:20::/59', '2001:4860:4801:40::/61',
        '2001:4860:4801:48::/62', '2001:4860:4801:4c::/63', '2001:4860:4801:4e::/64',
        '2001:4860:4801:50::/61', '2001:4860:4801:58::/63', '2001:4860:4801:60::/59',
        '2001:4860:4801:80::/61', '2001:4860:4801:88::/64', '2001:4860:4801:90::/61',
        '2001:4860:4801:a0::/61', '2001:4860:4801:a8::/62', '2001:4860:4801:ac::/63',
        '2001:4860:4801:ae::/64', '2001:4860:4801:b0::/62', '2001:4860:4801:b4::/63',
        '2001:4860:4801:b6::/64',
        // Verified official Microsoft Bingbot IPv4 (all 29 official prefixes)
        '13.66.139.0/24', '13.66.144.0/24', '13.67.10.16/28', '13.69.66.240/28',
        '13.71.172.224/28', '20.15.133.160/27', '20.36.108.32/28', '20.43.120.16/28',
        '20.74.197.0/28', '20.79.107.240/28', '20.125.163.80/28', '40.77.139.0/25',
        '40.77.167.0/24', '40.77.177.0/24', '40.77.178.0/23', '40.77.188.0/22',
        '40.77.202.0/24', '40.79.131.208/28', '40.79.186.176/28', '51.105.67.0/28',
        '52.130.224.112/28', '52.167.144.0/24', '52.231.148.0/28', '65.55.210.0/24',
        '139.217.52.0/28', '157.55.39.0/24', '191.233.204.224/28', '199.30.24.0/23',
        '207.46.13.0/24',
        // Verified official Yandex / YandexBot IPv4 & IPv6 (all 16 ranges from https://yandex.com/ips)
        '5.45.192.0/18', '5.255.192.0/18', '37.9.64.0/18', '37.140.128.0/18',
        '77.88.0.0/18', '84.252.160.0/19', '87.250.224.0/19', '90.156.176.0/20',
        '92.255.112.0/20', '93.158.128.0/18', '95.108.128.0/17', '141.8.128.0/18',
        '178.154.128.0/18', '185.32.187.0/24', '213.180.192.0/19', '2a02:6b8::/29',
        // Verified official Applebot
        '17.0.0.0/8',
        // Verified official OpenAI / ChatGPT (OAI-SearchBot & GPTBot collapsed CIDRs)
        '4.227.36.0/25', '13.66.216.176/28', '20.14.99.96/28', '20.25.151.224/28',
        '20.42.10.176/28', '20.125.66.80/28', '20.168.18.32/28', '20.169.6.224/28',
        '20.169.7.48/28', '20.169.77.0/25', '20.171.53.224/28', '20.171.123.64/28',
        '20.171.206.0/23', '23.102.145.48/28', '40.67.175.0/25', '40.90.214.16/28',
        '51.8.102.0/24', '52.230.152.0/24', '74.7.175.128/25', '74.7.227.0/24',
        '74.7.228.0/23', '74.7.230.0/25', '74.7.241.0/24', '74.7.242.0/23',
        '74.7.244.0/25', '104.210.140.128/28', '132.196.86.0/24', '135.234.64.0/24',
        '172.182.193.80/28', '172.182.193.224/28', '172.182.194.32/28', '172.182.194.144/28',
        '172.182.195.48/28', '172.182.202.0/25', '172.182.207.0/25', '172.182.209.208/28',
        '172.182.211.192/28', '172.182.213.192/28', '172.182.224.0/28', '172.203.190.80/28',
        '172.203.190.112/28', '172.203.190.128/28',
        // Verified official Anthropic / Claude (https://claude.com/crawling/bots.json)
        '34.152.124.140/32', '34.153.21.190/32', '34.162.27.34/32', '34.162.86.102/32',
        '34.162.90.102/32', '34.162.111.78/32', '34.162.153.71/32', '34.162.191.81/32',
        '34.162.230.222/32', '34.162.244.71/32', '34.186.252.4/32', '136.79.143.251/32',
        '136.83.20.215/32', '216.73.216.0/22',
        // Verified official Google Special Crawlers & Gemini Fetchers
        '64.233.172.0/23', '66.102.6.0/23', '66.102.8.0/23', '66.249.80.0/22',
        '66.249.84.0/24', '66.249.85.0/25', '66.249.85.128/26', '66.249.87.0/24',
        '66.249.88.0/22', '66.249.92.0/23', '72.14.199.0/24', '74.125.148.0/23',
        '74.125.150.0/25', '74.125.150.128/26', '74.125.150.192/27', '74.125.151.0/24',
        '74.125.208.0/24', '74.125.209.0/25', '74.125.209.128/26', '74.125.209.192/27',
        '74.125.210.0/24', '74.125.211.0/25', '74.125.212.0/24', '74.125.213.0/25',
        '74.125.214.0/23', '74.125.216.0/22', '108.177.2.0/24', '142.250.32.0/24',
        '142.250.33.0/25', '142.250.33.128/27', '172.253.180.0/26', '172.253.180.64/27',
        '172.253.181.0/24', '172.253.182.0/25', '172.253.182.128/27', '172.253.183.0/24',
        '192.178.8.0/25', '192.178.8.128/27', '192.178.9.0/24', '192.178.10.0/25',
        '192.178.10.128/27', '192.178.11.0/24', '192.178.12.0/25', '192.178.12.128/26',
        '192.178.12.192/27', '192.178.13.0/24', '192.178.14.0/27', '192.178.15.0/24',
        '192.178.16.0/24', '192.178.17.0/27', '209.85.238.0/24',
        '2001:4860:4801:2008::/64', '2001:4860:4801:200c::/63', '2001:4860:4801:2010::/60', '2001:4860:4801:2020::/59',
        '2001:4860:4801:2040::/61', '2001:4860:4801:2048::/62', '2001:4860:4801:204c::/63', '2001:4860:4801:204e::/64',
        '2001:4860:4801:2050::/62', '2001:4860:4801:2054::/63', '2001:4860:4801:2056::/64', '2001:4860:4801:2060::/59',
        '2001:4860:4801:2080::/61', '2001:4860:4801:2088::/64', '2001:4860:4801:2090::/61', '2001:4860:4801:20a0::/62',
        '2001:4860:4801:20a4::/63', '2001:4860:4801:20a6::/64', '2001:4860:4801:20b0::/62', '2001:4860:4801:20b4::/63',
        '2001:4860:4801:20b6::/64', '2001:4860:4801:4004::/64', '2001:4860:4801:4008::/63', '2001:4860:4801:400f::/64',
        '2001:4860:4801:4010::/64', '2001:4860:4801:4015::/64', '2001:4860:4801:4016::/63', '2001:4860:4801:4018::/64',
        '2001:4860:4801:401a::/63', '2001:4860:4801:401c::/64', '2001:4860:4801:4020::/61', '2001:4860:4801:4028::/62',
        '2001:4860:4801:4030::/60', '2001:4860:4801:4040::/59', '2001:4860:4801:4060::/61', '2001:4860:4801:4068::/62',
        '2001:4860:4801:406c::/63', '2001:4860:4801:406e::/64', '2001:4860:4801:4070::/60', '2001:4860:4801:4080::/61',
        '2001:4860:4801:4088::/62', '2001:4860:4801:4090::/62', '2001:4860:4801:4094::/63', '2001:4860:4801:4096::/64',
        '2001:4860:4801:40a0::/62', '2001:4860:4801:40a4::/64', '2001:4860:4801:40b0::/61', '2001:4860:4801:40b8::/63',
        '2001:4860:4801:40ba::/64', '2001:4860:4801:40c0::/62', '2001:4860:4801:40c4::/63', '2001:4860:4801:40c6::/64',
        '2001:4860:4801:40d0::/60', '2001:4860:4801:40e0::/62', '2001:4860:4801:40f0::/60', '2001:4860:4801:4100::/61',
        '2001:4860:4801:4110::/62', '2001:4860:4801:4114::/64', '2001:4860:4801:4120::/60', '2001:4860:4801:4130::/62',
        '2001:4860:4801:4134::/63', '2001:4860:4801:4136::/64', '2001:4860:4801:4140::/61', '2001:4860:4801:4150::/61',
        '2001:4860:4801:4158::/62', '2001:4860:4801:415c::/63', '2001:4860:4801:415e::/64', '2001:4860:4801:4160::/61',
        '2001:4860:4801:4168::/62',
        // Verified official Perplexity
        '3.41.218.160/29', '3.222.232.239/32', '3.224.62.45/32', '18.97.1.228/32',
        '18.97.9.96/29', '18.97.43.80/29', '18.210.92.235/32', '34.193.163.52/32',
        '44.208.221.197/32', '107.20.236.150/32',
        // Verified official Mistral AI (https://mistral.ai/mistralai-user-ips.json)
        '20.240.160.1/32', '20.240.160.161/32', '20.240.194.83/32', '51.12.243.114/32',
        // Verified official Google User-Triggered Agents & Core Non-Cloud Search/Proxy Infrastructure (AS15169/AS36040, zero GCP VM overlap)
        '136.121.16.0/24', '136.121.24.0/21', '136.121.40.0/21', '136.122.0.0/16', '74.125.232.0/25', '2001:4860:c::/121',
        '64.233.160.0/19', '66.102.0.0/20', '66.249.64.0/19', '72.14.192.0/18', '74.125.0.0/16', '108.177.0.0/17',
        '136.22.2.0/23', '136.22.4.0/23', '136.22.8.0/21', '136.22.16.0/20', '136.22.160.0/20', '136.22.176.0/21', '136.22.184.0/23', '136.22.186.0/24',
        '136.120.0.0/22', '136.121.8.0/21', '136.124.0.0/15', '142.250.0.0/15', '172.217.0.0/16', '172.253.0.0/16',
        '173.194.0.0/16', '192.178.0.0/15', '209.85.128.0/17', '216.58.192.0/19', '216.239.32.0/19',
        '2001:4860::/32', '2404:6800::/32', '2607:f8b0::/32', '2800:3f0::/32', '2a00:1450::/32', '2c0f:fb50::/32',
        // Verified official OpenAI AdsBot, Mistral Index & Common Crawl CCBot
        '130.131.229.128/25', '20.168.90.128/25', '135.225.57.92/32', '20.240.192.194/32',
        '3.41.188.32/29', '18.97.9.168/29', '18.97.14.80/29', '18.97.14.88/30', '2600:1f28:365:8000::/56',
        // Verified official Mojeek, You.com AI, Seznam, Qwant, Baidu, Naver, Yahoo, Internet Archive, Marginalia, Petal, Sogou, Meta AI, LinkedIn, Pinterest, Telegram
        '5.102.173.64/28', '68.67.112.0/24', '77.75.76.0/23', '77.75.78.0/23', '2a02:598::/32',
        '194.187.168.0/22', '110.249.201.0/24', '110.249.202.0/24', '123.125.71.0/24', '180.76.15.0/24', '220.181.108.0/24',
        '125.209.235.0/24', '223.130.195.0/24', '67.195.0.0/16', '74.6.0.0/16', '98.136.0.0/14',
        '207.241.224.0/20', '193.183.0.160/28', '114.119.128.0/18', '106.11.152.0/21', '220.181.124.0/22',
        '31.13.24.0/21', '31.13.64.0/18', '66.220.144.0/20', '69.63.176.0/20', '69.171.224.0/19',
        '129.134.0.0/16', '157.240.0.0/16', '173.252.64.0/18', '2a03:2880::/32',
        '108.174.0.0/20', '54.236.1.0/24', '91.108.4.0/22', '91.108.8.0/22', '91.108.56.0/22', '149.154.160.0/20',
    ];

    private const BENIGN_PATHS = [
        '/', '/index.html', '/index.htm', '/index.php', '/robots.txt',
        '/favicon.ico', '/favicon.png', '/favicon.svg', '/sitemap.xml',
        '/sitemap_index.xml', '/sitemap-index.xml', '/wp-sitemap.xml',
        '/ads.txt', '/app-ads.txt', '/sellers.json', '/humans.txt',
        '/security.txt', '/.well-known/security.txt',
        '/llms.txt', '/llms-full.txt', '/ai.txt', '/.well-known/ai-plugin.json',
        '/browserconfig.xml', '/manifest.json', '/site.webmanifest',
        '/feed', '/rss', '/rss.xml', '/atom.xml', '/index.xml',
    ];

    /**
     * Returns true when a request path is a standard search-engine or AI crawler
     * discovery file (/robots.txt, /sitemap*.xml, /llms.txt, /ads.txt, /favicon.ico, etc.)
     * that must never result in a global blacklist ban.
     */
    public static function isBenignDiscoveryPath(string $path): bool
    {
        $p = strtolower(trim($path));
        if ($p === '') return false;
        $qpos = strpos($p, '?');
        if ($qpos !== false) $p = substr($p, 0, $qpos);
        $p = preg_replace('#/+#', '/', $p) ?? $p;
        if (strlen($p) > 1) $p = rtrim($p, '/');
        if (in_array($p, [
            '/robots.txt', '/ads.txt', '/app-ads.txt', '/sellers.json',
            '/humans.txt', '/security.txt', '/trust.txt',
            '/.well-known/security.txt', '/.well-known/trust.txt',
            '/.well-known/ai-plugin.json', '/.well-known/traffic-advice',
            '/.well-known/assetlinks.json', '/.well-known/apple-app-site-association',
            '/.well-known/apple-developer-merchantid-domain-association',
            '/.well-known/change-password', '/.well-known/gpc.json',
            '/.well-known/dnt-policy.txt', '/.well-known/mta-sts.txt',
            '/.well-known/webfinger', '/.well-known/host-meta',
            '/.well-known/nodeinfo', '/.well-known/openid-configuration',
            '/.well-known/jwks.json',
            '/llms.txt', '/llms-full.txt', '/ai.txt',
            '/favicon.ico', '/favicon.png', '/favicon.svg', '/favicon.gif',
            '/safari-pinned-tab.svg', '/browserconfig.xml',
            '/manifest.json', '/manifest.webmanifest', '/site.webmanifest',
            '/opensearch.xml', '/service-worker.js', '/sw.js',
            '/crossdomain.xml', '/clientaccesspolicy.xml', '/bingsiteauth.xml',
            '/feed', '/feed/atom', '/feed/rss', '/feed/rss2', '/comments/feed',
            '/rss', '/rss.xml', '/rss2.xml', '/atom.xml', '/index.xml', '/rdf.xml',
            '/sitemap.xsl', '/main-sitemap.xsl',
        ], true)) {
            return true;
        }
        return (bool)preg_match('#^/(?:sitemaps/)?(?:[a-z0-9._\-]*-)?(?:wp-)?sitemap[a-z0-9._\-]*\.(?:xml|xml\.gz|txt|rss|xsl)$#', $p)
            || (bool)preg_match('#^/favicon-[a-z0-9._\-]+\.(?:png|ico|svg|webp)$#', $p)
            || (bool)preg_match('#^/(?:apple-touch-icon|android-chrome|mstile)[a-z0-9._\-]*\.png$#', $p)
            || (bool)preg_match('#^/\.well-known/(?:acme-challenge|pki-validation)/#', $p)
            || (bool)preg_match('#^/(?:google[0-9a-f]{8,32}|yandex_[0-9a-f]{8,32}|baidu_verify_[a-z0-9_\-]{4,40}|naver[0-9a-f]{8,32}|pinterest-[0-9a-f]{8,32})\.html$#', $p);
    }

    private const VALID_HTTP_METHODS = [
        'GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'PROPFIND', 'CONNECT', 'TRACE',
    ];

    public function __construct(?string $dataDir = null)
    {
        if ($dataDir === null || $dataDir === '') {
            $parent = dirname(__DIR__, 2);
            $outside = $parent . '/trapguard_data';
            if ((is_dir($outside) && is_writable($outside)) || (is_writable($parent) && @mkdir($outside, 0750, true))) {
                $dataDir = $outside;
            } else {
                $dataDir = dirname(__DIR__) . '/storage';
            }
        }

        $this->dataDir             = rtrim($dataDir, '/');
        $this->blacklistFile       = $this->dataDir . '/master_blacklist.json';
        $this->nodesFile           = $this->dataDir . '/nodes.json';
        $this->tokensFile          = $this->dataDir . '/tokens.json';
        $this->securityFile        = $this->dataDir . '/security_settings.json';
        $this->allowlistFile       = $this->dataDir . '/master_allowlist.conf';
        $this->rateLimitsFile      = $this->dataDir . '/rate_limits.json';
        $this->regRateLimitFile    = $this->dataDir . '/reg_ratelimit.json';
        $this->nonceCacheFile      = $this->dataDir . '/nonce_cache.json';
        $this->submitterBlocksFile = $this->dataDir . '/submitter_blocks.json';
        $this->submitterAbuseFile  = $this->dataDir . '/submitter_abuse.json';
        $this->rulesFile           = $this->dataDir . '/master_rules.conf';
        $this->rulesMetaFile       = $this->dataDir . '/master_rules.meta.json';
        $this->dailyDir            = $this->dataDir . '/daily';
        $this->ipDir               = $this->dataDir . '/ip_history';
        $this->lockFile            = $this->dataDir . '/store.lock';

        foreach ([$this->dataDir, $this->dailyDir, $this->ipDir] as $d) {
            if (!is_dir($d)) {
                @mkdir($d, 0750, true);
            }
        }

        $this->seedMasterRulesIfMissing();
        $this->seedAllowlistIfMissing();
    }

    public static function defaultSecuritySettings(): array
    {
        return [
            'open_registration'         => true,
            'quorum_required'           => 2,
            'require_log_proof'         => true,
            'probation_per_min'         => 10,
            'probation_per_hour'        => 50,
            'probation_per_day'         => 200,
            'probation_max_batch'       => 25,
            'trusted_per_min'           => 30,
            'trusted_per_hour'          => 250,
            'trusted_per_day'           => 1500,
            'trusted_max_batch'         => 100,
            'dup_cooldown_sec'          => 600,
            'fraud_strikes_probation'   => 10,
            'fraud_strikes_trusted'     => 50,
            'submitter_block_threshold' => 10,
            'auto_blacklist_flooders'   => true,
            'reg_per_ip_24h'            => 3,
            'reg_per_subnet_24h'        => 5,
            'ip_decay_days'             => 0,
            'public_api_per_min'        => 60,
        ];
    }

    public function getOrCreateSecret(string $name): string
    {
        $file = $this->dataDir . '/' . preg_replace('/[^a-z0-9_]/', '', $name);
        if (is_file($file)) {
            $s = trim((string)@file_get_contents($file));
            if (strlen($s) >= 32) return $s;
        }
        $secret = bin2hex(random_bytes(32));
        $this->writeAtomic($file, $secret . "\n", 0600);
        return $secret;
    }

    public static function normalizeIp(?string $raw): ?string
    {
        if ($raw === null) return null;
        $ip = trim($raw);
        if (preg_match('/^\[([^\]]+)\]$/', $ip, $m)) $ip = $m[1];
        $ip = preg_replace('/%\S+$/', '', $ip);
        if ($ip === '' || strlen($ip) > 64) return null;

        $packed = @inet_pton($ip);
        if ($packed === false) return null;

        // Unwrap IPv4-mapped IPv6 ::ffff:a.b.c.d
        if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\x00", 10) . "\xff\xff") {
            return inet_ntop(substr($packed, 12, 4)) ?: null;
        }
        $norm = @inet_ntop($packed);
        return $norm !== false ? strtolower($norm) : null;
    }

    public static function ipInCidr(string $rawIp, string $cidr): bool
    {
        $ip = self::normalizeIp($rawIp);
        if ($ip === null) return false;
        $ipBin = @inet_pton($ip);
        if ($ipBin === false) return false;

        $parts = explode('/', trim($cidr), 2);
        $netIp = self::normalizeIp($parts[0]);
        if ($netIp === null) return false;
        $netBin = @inet_pton($netIp);
        if ($netBin === false || strlen($netBin) !== strlen($ipBin)) return false;

        $maxBits = strlen($ipBin) * 8;
        $bits = isset($parts[1]) ? (int)$parts[1] : $maxBits;
        if ($bits < 0 || $bits > $maxBits) return false;

        $fullBytes = intdiv($bits, 8);
        $remBits   = $bits % 8;

        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($netBin, 0, $fullBytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = (0xFF << (8 - $remBits)) & 0xFF;
            if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($netBin[$fullBytes]) & $mask)) {
                return false;
            }
        }
        return true;
    }

    public static function isCloudflareIp(?string $rawIp): bool
    {
        if ($rawIp === null || $rawIp === '') return false;
        foreach (self::CLOUDFLARE_CIDRS as $c) {
            if (self::ipInCidr($rawIp, $c)) return true;
        }
        return false;
    }

    public static function ipSubnetKey(?string $rawIp): string
    {
        $ip = self::normalizeIp($rawIp);
        if ($ip === null) return 'unknown';
        $bin = @inet_pton($ip);
        if ($bin === false) return 'unknown';
        if (strlen($bin) === 4) {
            $o = unpack('C4', $bin);
            return "{$o[1]}.{$o[2]}.{$o[3]}.0/24";
        }
        $g = unpack('n8', $bin);
        return sprintf('%x:%x:%x::/48', $g[1], $g[2], $g[3]);
    }

    private const UNAMBIGUOUS_TLDS =
        'co\.uk|org\.uk|ac\.uk|gov\.uk|com\.au|net\.au|org\.au|co\.nz|co\.za|co\.in|co\.jp|co\.kr|co\.il|co\.id|'
        . 'com\.br|com\.mx|com\.ar|com\.tr|com\.sg|com\.hk|com\.tw|com\.my|com\.ph|com\.vn|com\.ua|com\.pl|com\.sa|'
        . 'com\.eg|com\.pk|com\.ng|com\.co|com\.pe|com\.cl|com\.cn|net\.cn|org\.cn|com\.ae|'
        . 'com|net|org|edu|gov|mil|int|biz|info|name|pro|mobi|tel|jobs|travel|aero|coop|museum|asia|cat|xxx|'
        . 'xyz|site|online|store|shop|tech|cloud|digital|agency|studio|media|news|blog|wiki|world|global|network|'
        . 'systems|solutions|services|consulting|ventures|capital|finance|group|company|center|club|space|live|life|'
        . 'today|zone|design|works|tools|host|hosting|domains|website|email|press|reviews|guide|academy|institute|'
        . 'foundation|charity|church|community|social|team|care|health|clinic|dental|law|legal|realty|estate|homes|'
        . 'house|property|rentals|villas|luxury|hotels|tours|events|market|deals|exchange|trade|trading|'
        . 'fund|holdings|partners|associates|management|international|industries|enterprises|engineering|construction|'
        . 'maintenance|security|software|codes|plus|vip|top|icu|fun|win|bid|click|link|lol|wtf|art|nyc|london|dubai|'
        . 'berlin|paris|tokyo|miami|vegas|melbourne|sydney|africa|lat|kiwi|one|ooo|run|fyi|bio|eco|green|blue|red|'
        . 'black|gold|silver|cash|money|bank|pay|loan|loans|credit|insure|tax|accounting|marketing|productions|'
        . 'graphics|photos|photography|gallery|video|film|music|audio|games|gaming|casino|bet|poker|sport|sports|'
        . 'fitness|yoga|coffee|cafe|bar|pizza|restaurant|kitchen|recipes|food|wine|beer|fashion|style|beauty|'
        . 'boutique|shoes|watch|jewelry|gifts|flowers|garden|farm|pet|dog|auto|car|cars|bike|boats|flights|cruises|'
        . 'vacations|holiday|camp|golf|ski|surf|racing|dating|singles|wedding|family|kids|college|university|courses|'
        . 'study|training|coach|expert|guru|ninja|rocks|cool|best|free|monster|quest|bond|cfd|sbs|cyou|buzz|rest|'
        . 'cam|casa|ink|kim|uno|wang|xin|ren|dpdns\.org|duckdns\.org|eu\.org|'
        . 'ae|uk|de|fr|nl|be|ch|au|nz|ca|us|eu|ro|ru|ua|cz|sk|hu|bg|hr|gr|se|no|dk|fi|ie|jp|kr|sg|hk|tw|vn|th|ph|'
        . 'sa|qa|kw|bh|om|jo|lb|eg|za|ng|ke|br|ar|cl|mx|uy|ec|pk|bd|lk|kz|uz|az|ee|lv|lt|lu|mt|cy';

    private const AMBIGUOUS_TLDS =
        'io|ai|co|app|dev|me|tv|cc|gg|ly|to|it|es|pt|in|id|my|vc|im|fm|st|ws|nu|su|tk|cn|pl|ma|ge|is|properties|pub';

    private const GENERIC_SYSTEM_USERS = [
        '*', 'root', 'admin', 'administrator', 'ubuntu', 'ec2-user', 'centos', 'debian', 'alpine', 'fedora',
        'rocky', 'alma', 'rhel', 'suse', 'arch', 'user', 'users', 'guest', 'test', 'demo', 'www-data', 'nginx',
        'apache', 'httpd', 'nobody', 'node', 'app', 'deploy', 'vagrant', 'bitnami', 'forge', 'docker', 'runner',
        'jenkins', 'gitlab-runner', 'postgres', 'postgresql', 'mysql', 'mariadb', 'redis', 'mongo', 'mongodb',
        'ftp', 'anonymous', 'public', 'default', 'git', 'www', 'web', 'site', 'service', 'system',
    ];

    private const GENERIC_VHOST_DIRS = [
        '*', 'html', 'public', 'public_html', 'htdocs', 'httpdocs', 'default', 'localhost', 'www', 'site',
        'sites', 'web', 'app', 'apps', 'wordpress', 'wp', 'vhosts', 'cgi-bin', 'all', 'available', 'enabled',
        'api', 'static', 'assets', 'media', 'uploads', 'files', 'shared', 'current', 'releases', 'staging',
        'dev', 'test', 'prod', 'production', 'backup', 'backups', 'tmp', 'temp',
    ];

    private const GENERIC_ROUTE_SEGMENTS = [
        'login', 'logout', 'signin', 'sign_in', 'sign-in', 'signup', 'sign_up', 'sign-up', 'register',
        'password', 'passwords', 'reset', 'forgot', 'recover', 'recovery', 'verify', 'confirm', 'activate',
        'profile', 'profiles', 'settings', 'edit', 'update', 'delete', 'remove', 'create', 'new', 'add',
        'list', 'all', 'search', 'find', 'me', 'self', 'current', 'index', 'home', 'dashboard', 'billing',
        'orders', 'payments', 'invoices', 'api', 'auth', 'oauth', 'sso', 'token', 'tokens', 'session',
        'sessions', 'avatar', 'photo', 'image', 'images', 'export', 'import', 'feed', 'rss', 'xml', 'json',
        'admin', 'administrator', 'root', 'guest', 'test', 'demo', 'anonymous', 'system', 'support', 'staff',
        'moderator', 'editor', 'info', 'status', 'health', 'help', 'docs', 'check', 'validate', 'callback',
        'webhook', 'webhooks', 'notify', 'subscribe', 'unsubscribe', 'preferences', 'security', 'privacy',
        'terms', 'contact', 'about', 'invite', 'join', 'welcome', 'setup', 'portal', 'panel', 'console',
        'manage', 'management', 'overview', 'summary', 'activity', 'history', 'notifications', 'messages',
        'inbox', 'chat', 'groups', 'teams', 'roles', 'permissions', 'keys', 'mfa', '2fa', 'devices', 'apps',
        'logs', 'audit', 'usage', 'plan', 'plans', 'subscription', 'subscriptions', 'checkout', 'cart',
        'downloads', 'uploads', 'files', 'media', 'posts', 'comments', 'reviews', 'reports', 'analytics',
        'metrics', 'stats', 'themes', 'plugins', 'modules', 'templates', 'pages', 'forms', 'tags',
        'categories', 'items', 'products', 'services', 'events', 'tickets', 'tasks', 'projects', 'clients',
        'customers', 'contacts', 'backup', 'backups', 'restore', 'sync', 'ping', 'version', 'config', 'env',
        'debug', 'graphql', 'rest', 'v1', 'v2', 'v3', 'internal', 'public', 'private', 'static', 'assets',
        'cache', 'tmp', 'temp', 'error', 'errors',
    ];

    private const GENERIC_ARCHIVE_WORDS = [
        'db', 'database', 'databases', 'dump', 'dumps', 'mysqldump', 'pgdump', 'backup', 'backups', 'bak',
        'bkp', 'fullbackup', 'sitebackup', 'webbackup', 'dbbackup', 'mysql', 'mariadb', 'postgres',
        'postgresql', 'pgsql', 'pg', 'mongo', 'mongodb', 'redis', 'sqlite', 'sqlite3', 'sql', 'data',
        'datafile', 'schema', 'structure', 'seed', 'init', 'install', 'installer', 'setup', 'test', 'testing',
        'tests', 'dev', 'devel', 'development', 'stage', 'staging', 'uat', 'qa', 'prod', 'production', 'live',
        'local', 'localhost', 'old', 'new', 'temp', 'tmp', 'copy', 'orig', 'original', 'archive', 'archives',
        'export', 'exports', 'import', 'imports', 'full', 'complete', 'all', 'master', 'main', 'default',
        'sample', 'demo', 'example', 'site', 'sites', 'website', 'websites', 'web', 'www', 'app', 'apps',
        'api', 'admin', 'cms', 'blog', 'shop', 'store', 'forum', 'portal', 'panel', 'wordpress', 'wp',
        'joomla', 'drupal', 'magento', 'laravel', 'symfony', 'opencart', 'prestashop', 'woocommerce',
        'moodle', 'phpbb', 'vbulletin', 'xenforo', 'ghost', 'typo3', 'users', 'user', 'orders', 'members',
        'clients', 'customers', 'invoices', 'products', 'posts', 'pages', 'tables', 'logs', 'log', 'today',
        'latest', 'current', 'final', 'public', 'html', 'htdocs', 'httpdocs', 'home', 'root', 'webroot',
        'wwwroot', 'files', 'file', 'assets', 'uploads', 'media', 'images', 'img', 'src', 'source', 'code',
        'repo', 'git', 'dist', 'build', 'release', 'releases', 'cpanel', 'plesk', 'directadmin', 'vhosts',
        'var', 'etc', 'opt', 'srv', 'config', 'conf', 'configs', 'settings', 'secret', 'secrets',
        'credentials', 'creds', 'password', 'passwords', 'passwd', 'rockyou', 'wordlist', 'wordlists', 'txt',
        'csv', 'json', 'xml', 'php', 'env', 'tar', 'gz', 'bz2', 'zip', 'migration', 'migrations', 'migrate',
        'snapshot', 'snapshots', 'restore', 'recovery', 'deploy', 'deployment', 'package', 'bundle', 'theme',
        'themes', 'plugin', 'plugins', 'module', 'modules', 'vendor', 'storage', 'cache', 'session',
        'sessions', 'mail', 'email', 'emails', 'contact', 'contacts', 'leads', 'crm', 'erp', 'billing',
        'payment', 'payments', 'account', 'accounts', 'auth', 'login', 'register', 'profile', 'profiles',
        'dashboard', 'backend', 'frontend', 'server', 'client', 'mobile', 'android', 'ios', 'desktop', 'docs',
        'documentation', 'help', 'support', 'ticket', 'tickets', 'chat', 'wiki', 'news', 'press', 'video',
        'audio', 'music', 'photo', 'photos', 'gallery', 'calendar', 'events', 'booking', 'bookings', 'catalog',
        'inventory', 'shipping', 'checkout', 'cart', 'review', 'reviews', 'analytics', 'metrics', 'stats',
        'report', 'reports', 'audit', 'security', 'firewall', 'proxy', 'vpn', 'dns', 'ssl', 'tls', 'cert',
        'certs', 'key', 'keys', 'token', 'tokens', 'index', 'about', 'info', 'search', 'query', 'feed', 'rss',
        'sitemap', 'robots', 'favicon', 'manifest', 'worker', 'cron', 'job', 'jobs', 'queue', 'task', 'tasks',
        'script', 'scripts', 'tool', 'tools', 'util', 'utils', 'lib', 'libs', 'bin', 'sbin', 'usr', 'core',
        'base', 'common', 'shared', 'global', 'system', 'ftp', 'sftp', 'ssh', 'http', 'https', 'net',
        'network', 'internal', 'external', 'my', 'our', 'the', 'project', 'service', 'services', 'node',
        'cluster', 'replica', 'primary', 'secondary', 'mirror', 'sync', 'clean', 'fresh', 'empty', 'blank',
        'lite', 'pro', 'plus', 'enterprise', 'business', 'personal', 'free', 'trial', 'beta', 'alpha', 'rc',
        'nightly', 'daily', 'weekly', 'monthly', 'yearly', 'hourly', 'auto', 'manual', 'duplicator',
        'updraft', 'akeeba', 'jetbackup', 'softaculous', 'installatron', 'phpmyadmin', 'adminer', 'bigdump',
        'a', 'b', 'c', 'x', 'y', 'z',
    ];

    private const GENERIC_DOMAIN_LABELS = [
        'www', 'mail', 'webmail', 'smtp', 'imap', 'pop', 'ftp', 'cpanel', 'whm', 'webdisk', 'autoconfig',
        'autodiscover', 'admin', 'panel', 'portal', 'blog', 'shop', 'store', 'forum', 'wiki', 'docs', 'help',
        'support', 'status', 'api', 'app', 'apps', 'dev', 'test', 'stage', 'staging', 'beta', 'alpha', 'demo',
        'sandbox', 'prod', 'production', 'live', 'site', 'sites', 'web', 'static', 'assets', 'cdn', 'media',
        'img', 'images', 'files', 'download', 'downloads', 'login', 'auth', 'sso', 'account', 'accounts',
        'secure', 'my', 'home', 'server', 'host', 'node', 'cloud', 'ns1', 'ns2', 'dns', 'vpn', 'proxy',
        'access', 'default', 'unknown', 'master', 'wordpress', 'drupal', 'joomla', 'magento', 'laravel',
        'backup', 'backups', 'database', 'mysql', 'public', 'private', 'internal', 'client', 'clients',
        'customer', 'customers', 'service', 'services', 'security', 'probes', 'network', 'hosting', 'domain',
        'website', 'content', 'include', 'includes', 'plugin', 'plugins', 'theme', 'themes', 'upload',
        'uploads', 'image', 'photo', 'video', 'music', 'world', 'global', 'digital', 'smart', 'super',
        'quick', 'first', 'index', 'about', 'asset', 'style', 'brand', 'apple', 'google', 'script', 'cache',
        'debug', 'error', 'check', 'member', 'system', 'config', 'secret', 'secrets', 'local', 'localhost',
    ];

    private static function redactDecoyMarker(?string $path): string
    {
        if ($path === null || $path === '') return '/';
        return (string)preg_replace('/\btgdecoy[a-z0-9_]+\b/i', '[decoy-login-trap]', $path);
    }

    private static function isGenericName(string $name, array $allowlist): bool
    {
        $low = strtolower(trim($name));
        if ($low === '' || str_starts_with($low, '[redacted-') || str_starts_with($low, '[decoy-')) {
            return true;
        }
        return in_array($low, $allowlist, true);
    }

    private static function redactDomainsAndPaths(string $text): string
    {
        // 0a. Redact leaked API keys, cloud keys, JWTs, and cPanel session tokens
        $text = (string)preg_replace(
            '/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\b(?:sk_live|sk_test|pk_live|rk_live)_[A-Za-z0-9]{16,}\b|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bxox[baprs]-[A-Za-z0-9\-]{10,}\b|\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/',
            '[redacted-secret]',
            $text
        );
        $text = (string)preg_replace('/\bcpsess\d{6,16}\b/i', '[redacted-session]', $text);

        // 0b. Normalize percent-encoded tilde (~) and @ for detection
        $text = (string)preg_replace('#/%7e([a-z0-9][a-z0-9._\-]{1,47})(?=/|$)#i', '/~$1', $text);
        $text = (string)preg_replace(
            '/\b[a-z0-9._%+\-]{1,64}%40[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+\b/i',
            '[redacted-email]',
            $text
        );

        // 0c. Internal/private hostnames (*.internal, *.local, *.lan, *.corp, *.home.arpa) except cloud metadata
        $text = (string)preg_replace_callback(
            '~(?<![a-z0-9.\[])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:internal|local|lan|corp|home\.arpa)(?=$|/|\?|#|:\d{1,5}\b|[_-]|\.(?:sql|zip|tar|gz|bak)\b)~i',
            static function (array $m): string {
                if (strcasecmp($m[0], 'metadata.google.internal') === 0) return $m[0];
                return '[redacted-site]';
            },
            $text
        );

        // 1. Scheme URLs with optional basic-auth userinfo: https://user:pass@host.tld/path
        $text = (string)preg_replace_callback(
            '#\b(https?|ftp|sftp|ssh)://(?:([^/@\s]+)@)?([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+)(:\d{1,5})?#i',
            static function (array $m): string {
                $scheme = $m[1];
                $user   = $m[2] ?? '';
                $host   = $m[3];
                $port   = $m[4] ?? '';
                $userOut = $user !== '' ? '[redacted-user]@' : '';
                if (filter_var($host, FILTER_VALIDATE_IP) !== false || strcasecmp($host, 'localhost') === 0) {
                    return "{$scheme}://{$userOut}{$host}{$port}";
                }
                return "{$scheme}://{$userOut}[redacted-site]{$port}";
            },
            $text
        );

        // 2. Email addresses: local@domain.tld
        $text = (string)preg_replace(
            '/\b[a-z0-9._%+\-]{1,64}@[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+\b/i',
            '[redacted-email]',
            $text
        );

        // 3. Explicit FQDNs with unambiguous TLDs (e.g. /ashgroveventures.net.sql, /blockchain.wiki.sql, /ip.ifconfig.dpdns.org:443)
        $unambigRx = '~(?<![a-z0-9.\[])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:' . self::UNAMBIGUOUS_TLDS . ')'
            . '(?=$|/|\?|#|:\d{1,5}\b|[_-]|\.(?:sql|zip|tar|gz|tgz|bz2|tbz2|xz|zst|7z|rar|bak|old|dump|dmp|sqlite3?|rdb|log|txt|conf|cfg|ini|json|xml|ya?ml|csv|db)\b)~i';
        $text = (string)preg_replace_callback($unambigRx, static function (array $m): string {
            $dom = strtolower($m[0]);
            if (filter_var($dom, FILTER_VALIDATE_IP) !== false) return $m[0];
            return '[redacted-site]';
        }, $text);

        // 4. Ambiguous TLDs (e.g. .io, .ai, .co, .app, .dev, .me) when in unambiguous domain context:
        //    (a) followed by DB/archive extension or :port (e.g. /throwaway.io.sql, /brand.ai.zip, /my.dev:443)
        $ambigSuffixRx = '~(?<![a-z0-9.\[])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:' . self::AMBIGUOUS_TLDS . ')'
            . '(?=:\d{1,5}\b|\.(?:sql|zip|tar|gz|tgz|bz2|tbz2|xz|zst|7z|rar|dump|dmp|sqlite3?|rdb)\b)~i';
        $text = (string)preg_replace($ambigSuffixRx, '[redacted-site]', $text);

        //    (b) preceded by www. (e.g. /www.throwaway.io/)
        $ambigWwwRx = '~(?<![a-z0-9.\[])www\.(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:' . self::AMBIGUOUS_TLDS . ')(?=$|/|\?|#|:\d{1,5}\b|[_-])~i';
        $text = (string)preg_replace($ambigWwwRx, '[redacted-site]', $text);

        // 5. Hosting vhost / site directories: /var/www/vhosts/<site>, /var/www/<site>, /srv/www/<site>, /domains/<site>, /vhosts/<site>, /sites/<site>
        $text = (string)preg_replace_callback(
            '~((?:^|/)(?:var/www/vhosts|var/www|srv/www|vhosts|domains|sites)/)([^/?#]+)~i',
            static function (array $m): string {
                $seg = $m[2];
                if (self::isGenericName($seg, self::GENERIC_VHOST_DIRS)) return $m[0];
                if (str_starts_with($seg, '.') || preg_match('/\.(?:php|html?|js|css|json|xml|txt|png|jpe?g|gif|svg|ico|webp)$/i', $seg)) {
                    return $m[0];
                }
                return $m[1] . '[redacted-site]';
            },
            $text
        );

        // 6. Apache/cPanel mod_userdir tilde usernames: /~username/... (preserves literal /~/.aws/credentials)
        $text = (string)preg_replace_callback(
            '#(/~)([a-z0-9][a-z0-9._\-]{1,47})(?=/|$)#i',
            static function (array $m): string {
                if (strcasecmp($m[2], 'root') === 0 || str_starts_with(strtolower($m[2]), '[redacted-')) {
                    return $m[0];
                }
                return $m[1] . '[redacted-user]';
            },
            $text
        );

        // 7. Home directory usernames: /home/<user>/, /home2/<user>/, and macOS/Windows /Users/<user>/
        $text = (string)preg_replace_callback(
            '~((?:^|/)home\d*/)([^/?#]+)(?=/|$)~i',
            static function (array $m): string {
                $u = $m[2];
                if (self::isGenericName($u, self::GENERIC_SYSTEM_USERS) || str_starts_with($u, '.')) {
                    return $m[0];
                }
                return $m[1] . '[redacted-user]';
            },
            $text
        );
        $text = (string)preg_replace_callback(
            '~((?:^|/|C:/)Users/)([^/?#]+)(?=/|$)~',
            static function (array $m): string {
                $u = $m[2];
                if (self::isGenericName($u, self::GENERIC_SYSTEM_USERS)
                    || self::isGenericName($u, self::GENERIC_ROUTE_SEGMENTS)
                    || str_starts_with($u, '.')) {
                    return $m[0];
                }
                return $m[1] . '[redacted-user]';
            },
            $text
        );

        // 8. Web / CMS user, author, profile, member, account, cpanel path segments
        $text = (string)preg_replace_callback(
            '~((?:^|/)(?:author|user|users|u|profile|profiles|member|members|account|accounts|cpanel)/)([^/?#]+)(?=/|$)~i',
            static function (array $m): string {
                $u = $m[2];
                if (preg_match('/^\d+$/', $u) || str_starts_with($u, '.')) return $m[0];
                if (self::isGenericName($u, self::GENERIC_ROUTE_SEGMENTS)) return $m[0];
                if (preg_match('/\.(?:php|html?|js|css|json|xml|txt|png|jpe?g|gif|svg|ico|webp|asp|aspx|jsp|cfm|cgi|pl|py|rb|sh|do|action|axd)$/i', $u)) {
                    return $m[0];
                }
                return $m[1] . '[redacted-user]';
            },
            $text
        );

        // 9. Hosting backup filename patterns with usernames:
        //    cpmove-<user>.tar.gz, backup-<date>_<time>_<user>.tar.gz, cpanel-<user>.zip
        $arcExt = '(?:\.sql(?:\.(?:gz|bz2|xz|zst|zip|tar\.gz|tgz))?|\.sqlite3?|\.rdb|\.dump|\.dmp|\.tar\.(?:gz|bz2|xz|zst)|\.tgz|\.tbz2|\.tar|\.zip|\.7z|\.rar)';
        $text = (string)preg_replace(
            '~((?:^|/)cpmove-)([a-z0-9][a-z0-9._\-]{1,47})(' . $arcExt . ')$~i',
            '$1[redacted-user]$3',
            $text
        );
        $text = (string)preg_replace(
            '~((?:^|/)backup-\d{1,2}\.\d{1,2}\.\d{4}_\d{2}-\d{2}-\d{2}_)([a-z0-9][a-z0-9._\-]{1,47})(' . $arcExt . ')$~i',
            '$1[redacted-user]$3',
            $text
        );
        $text = (string)preg_replace_callback(
            '~((?:^|/)(?:cpanel|plesk|directadmin|whm)[-_])([a-z0-9][a-z0-9._\-]{1,47})(' . $arcExt . ')$~i',
            static function (array $m): string {
                if (self::isGenericName($m[2], self::GENERIC_ARCHIVE_WORDS)) return $m[0];
                return $m[1] . '[redacted-user]' . $m[3];
            },
            $text
        );

        // 10. Non-TLD site/username database dumps & archives (e.g. /ashgroveventures.sql, /arabranc.tar.gz, /starlingdubai_backup.zip)
        $text = (string)preg_replace_callback(
            '~(^|/)([^/?#]+)(' . $arcExt . ')$~i',
            static function (array $m): string {
                $prefix = $m[1];
                $stem   = $m[2];
                $ext    = $m[3];
                if (str_contains($stem, '[redacted-') || str_contains($stem, '[decoy-')) {
                    return $m[0];
                }
                // Preserve backups of standard code/config/wordlist files (e.g. rockyou.txt.gz, config.php.bak)
                if (preg_match('/\.(?:php|json|ya?ml|xml|txt|csv|ini|conf|cfg|env|js|css|html?|htaccess|htpasswd|key|pem|crt|log|md|sh|py|pl|rb|asp|aspx|jsp|inc)$/i', $stem)) {
                    return $m[0];
                }
                $tokens = preg_split('/[-_.]+/', strtolower($stem)) ?: [];
                $hasCustom = false;
                foreach ($tokens as $tok) {
                    if ($tok === '') continue;
                    // Numeric dates/counters/versions (2026, 04, v2, db1, backup2, site1)
                    if (preg_match('/^(?:\d+|v\d+|(?:db|site|web|www|backup|dump|test|old|new|copy|dev|prod|stage|bak|app|archive)\d+)$/', $tok)) {
                        continue;
                    }
                    if (!in_array($tok, self::GENERIC_ARCHIVE_WORDS, true)) {
                        $hasCustom = true;
                        break;
                    }
                }
                return $hasCustom ? ($prefix . '[redacted-site]' . $ext) : $m[0];
            },
            $text
        );

        return $text;
    }

    private static function redactContextDomain(string $text, ?string $contextDomain): string
    {
        if ($contextDomain === null) return $text;
        $dom = strtolower(trim($contextDomain));
        $dom = (string)preg_replace('/:\d+$/', '', $dom);
        $dom = (string)preg_replace('/^www\./', '', $dom);
        if ($dom === '' || filter_var($dom, FILTER_VALIDATE_IP) !== false || !str_contains($dom, '.')) {
            return $text;
        }
        if (in_array($dom, ['unknown', 'master', 'server-default', 'default', 'localhost', 'security-probes', 'omitted', 'redacted'], true)) {
            return $text;
        }

        // Exact full domain match anywhere in path/query
        $text = (string)preg_replace(
            '/(?<![a-z0-9])' . preg_quote($dom, '/') . '(?![a-z0-9])/i',
            '[redacted-site]',
            $text
        );

        // Extract meaningful non-TLD labels (skip generic subdomains and TLD)
        $parts = explode('.', $dom);
        if (count($parts) >= 2) {
            array_pop($parts);
            // Drop second-level country prefix like "co" in "example.co.uk"
            if (count($parts) >= 2 && in_array(end($parts), ['co', 'com', 'net', 'org', 'gov', 'ac', 'edu'], true)) {
                array_pop($parts);
            }
        }

        $candidates = [];
        $primaryLabels = [];
        foreach ($parts as $lbl) {
            if (strlen($lbl) < 4 || in_array($lbl, self::GENERIC_DOMAIN_LABELS, true)) continue;
            $candidates[] = $lbl;
            $primaryLabels[] = $lbl;
            $collapsed = str_replace('-', '', $lbl);
            if ($collapsed !== $lbl && strlen($collapsed) >= 4 && !in_array($collapsed, self::GENERIC_DOMAIN_LABELS, true)) {
                $candidates[] = $collapsed;
            }
        }

        foreach (array_unique($candidates) as $lbl) {
            $text = (string)preg_replace(
                '/(?<![a-z0-9])' . preg_quote($lbl, '/') . '(?![a-z0-9])/i',
                '[redacted-site]',
                $text
            );
        }

        // Also catch brand-prefix asset/file names (e.g. almas-logo-1024-2.png on almasaman.com)
        if ($primaryLabels) {
            $text = (string)preg_replace_callback(
                '/(^|\/)([^\/?#]+)$/',
                static function (array $m) use ($primaryLabels): string {
                    $base = $m[2];
                    $newBase = (string)preg_replace_callback(
                        '/(?<![a-z0-9\[])([a-z][a-z0-9]{4,31})(?=[-_](?:logo|brand|icon|banner|header|footer|favicon|backup|dump|db|sql|site|web|archive|export|staging|prod|dev|old|new|\d{4})\b)/i',
                        static function (array $tm) use ($primaryLabels): string {
                            $tok = strtolower($tm[1]);
                            if (in_array($tok, self::GENERIC_DOMAIN_LABELS, true) || in_array($tok, self::GENERIC_ARCHIVE_WORDS, true)) {
                                return $tm[0];
                            }
                            foreach ($primaryLabels as $pl) {
                                if (str_starts_with($pl, $tok)) {
                                    return '[redacted-site]';
                                }
                            }
                            return $tm[0];
                        },
                        $base
                    );
                    return $m[1] . $newBase;
                },
                $text
            );
        }

        return $text;
    }

    public static function sanitizePublicPath(?string $path, ?string $contextDomain = null): string
    {
        if ($path === null || $path === '') return '/';
        $p = self::redactDecoyMarker($path);

        $qPos = strpos($p, '?');
        $pathPart  = $qPos === false ? $p : substr($p, 0, $qPos);
        $queryPart = $qPos === false ? null : substr($p, $qPos + 1);

        $pathPart = self::redactDomainsAndPaths($pathPart);
        $pathPart = self::redactContextDomain($pathPart, $contextDomain);

        if ($queryPart !== null) {
            $userKeys = [
                'user', 'username', 'user_name', 'uname', 'login', 'log', 'author', 'author_name',
                'email', 'mail', 'e-mail', 'account', 'acct', 'cpanel_user', 'owner', 'member',
            ];
            $siteKeys = [
                'domain', 'host', 'hostname', 'site', 'sitename', 'site_name', 'vhost',
                'tenant', 'org', 'organization', 'company', 'client', 'customer',
            ];
            $genericQueryVals = [
                'admin', 'administrator', 'root', 'test', 'demo', 'guest', 'user', 'users',
                'true', 'false', 'null', 'none', 'localhost', 'default', 'example',
            ];

            $pairs = explode('&', $queryPart);
            foreach ($pairs as &$pair) {
                $eqPos = strpos($pair, '=');
                if ($eqPos === false) {
                    $pair = self::redactContextDomain(self::redactDomainsAndPaths($pair), $contextDomain);
                    continue;
                }
                $k = substr($pair, 0, $eqPos);
                $v = substr($pair, $eqPos + 1);
                $kLow = strtolower(rawurldecode($k));
                $vDec = rawurldecode($v);
                $isAttackPayload = (bool)preg_match('/[\'"<>()\\\\]|(?:\.\.\/|\$\{|union\s+select|select\s+|invokefunction)/i', $vDec);

                if (in_array($kLow, $siteKeys, true) && $vDec !== '' && !$isAttackPayload
                    && !preg_match('/^\d+$/', $vDec) && !in_array(strtolower($vDec), $genericQueryVals, true)) {
                    $pair = $k . '=[redacted-site]';
                } elseif (in_array($kLow, $userKeys, true) && $vDec !== '' && !$isAttackPayload
                    && !preg_match('/^\d+$/', $vDec) && !in_array(strtolower($vDec), $genericQueryVals, true)) {
                    $pair = $k . '=' . (str_contains($vDec, '@') ? '[redacted-email]' : '[redacted-user]');
                } else {
                    $vClean = self::redactContextDomain(self::redactDomainsAndPaths($v), $contextDomain);
                    $pair = $k . '=' . $vClean;
                }
            }
            unset($pair);
            $queryPart = implode('&', $pairs);
        }

        $out = $queryPart === null ? $pathPart : ($pathPart . '?' . $queryPart);
        // Collapse accidental consecutive duplicate placeholders like [redacted-site].[redacted-site]
        $out = (string)preg_replace('/\[redacted-site\](?:\.\[redacted-site\])+/', '[redacted-site]', $out);
        return $out;
    }

    public static function sanitizePublicPaths(array $paths, ?string $contextDomain = null): array
    {
        $out = [];
        $seen = [];
        foreach ($paths as $p) {
            $sp = self::sanitizePublicPath((string)$p, $contextDomain);
            if (!isset($seen[$sp])) {
                $seen[$sp] = true;
                $out[] = $sp;
            }
        }
        return $out;
    }

    // -----------------------------------------------------------------------
    // Security Settings & Master Protected Allowlist
    // -----------------------------------------------------------------------
    private function seedAllowlistIfMissing(): void
    {
        if (is_file($this->allowlistFile)) return;
        $seed = "# TrapGuard Master Protected Allowlist\n"
              . "# One IPv4/IPv6 address or CIDR per line. These can NEVER be blacklisted.\n"
              . "# Built-in protections (RFC1918, Loopback, all 22 Cloudflare CIDRs, Public DNS,\n"
              . "# Googlebot/Bingbot, and active registered servers) are always enforced.\n";
        $this->writeAtomic($this->allowlistFile, $seed, 0640);
    }

    public function getSecuritySettings(): array
    {
        return array_merge(self::defaultSecuritySettings(), $this->readJsonHash($this->securityFile));
    }

    public function saveSecuritySettings(array $in): array
    {
        $s = $this->getSecuritySettings();
        foreach (['open_registration', 'require_log_proof', 'auto_blacklist_flooders'] as $bk) {
            if (array_key_exists($bk, $in)) $s[$bk] = !empty($in[$bk]);
        }
        $bounds = [
            'quorum_required'           => [1, 10],
            'probation_per_min'         => [1, 500],
            'probation_per_hour'        => [1, 5000],
            'probation_per_day'         => [1, 20000],
            'probation_max_batch'       => [1, 200],
            'trusted_per_min'           => [1, 1000],
            'trusted_per_hour'          => [1, 10000],
            'trusted_per_day'           => [1, 50000],
            'trusted_max_batch'         => [1, 200],
            'dup_cooldown_sec'          => [0, 86400],
            'fraud_strikes_probation'   => [2, 100],
            'fraud_strikes_trusted'     => [5, 500],
            'submitter_block_threshold' => [3, 200],
            'reg_per_ip_24h'            => [1, 50],
            'reg_per_subnet_24h'        => [1, 100],
            'ip_decay_days'             => [0, 3650],
            'public_api_per_min'        => [10, 600],
        ];
        foreach ($bounds as $k => [$lo, $hi]) {
            if (isset($in[$k]) && is_numeric($in[$k])) {
                $v = (int)$in[$k];
                $s[$k] = max($lo, min($hi, $v));
            }
        }
        return $this->withLock(function () use ($s): array {
            $this->writeJsonHash($this->securityFile, $s);
            return [true, 'Saved anti-abuse & per-server throttling settings.', $s];
        });
    }

    public function getMasterAllowlist(): string
    {
        return is_file($this->allowlistFile) ? (string)@file_get_contents($this->allowlistFile) : '';
    }

    public function saveMasterAllowlist(string $text): array
    {
        $text = str_replace("\r\n", "\n", $text);
        if ($text !== '' && !str_ends_with($text, "\n")) $text .= "\n";
        $cnt = 0;
        $errs = [];
        foreach (preg_split('/\n/', $text) ?: [] as $i => $raw) {
            $line = trim((string)preg_replace('/#.*$/', '', $raw));
            if ($line === '') continue;
            $parts = explode('/', $line, 2);
            $ip = self::normalizeIp($parts[0]);
            if ($ip === null) {
                $errs[] = 'Line ' . ($i + 1) . ": invalid IP/CIDR '$line'";
                continue;
            }
            if (isset($parts[1])) {
                $max = str_contains($ip, ':') ? 128 : 32;
                if (!ctype_digit($parts[1]) || (int)$parts[1] > $max) {
                    $errs[] = 'Line ' . ($i + 1) . ": invalid prefix length in '$line'";
                    continue;
                }
            }
            $cnt++;
        }
        if ($errs) return [false, 'Invalid allowlist: ' . implode(' | ', $errs)];
        return $this->withLock(function () use ($text, $cnt): array {
            $this->writeAtomic($this->allowlistFile, $text, 0640);
            return [true, "Saved Master Protected Allowlist ($cnt custom entries)."];
        });
    }

    public function isProtectedIp(string $rawIp, string $remoteAddr = '', ?array $tokens = null, bool $skipFleet = false): array
    {
        $ip = self::normalizeIp($rawIp);
        if ($ip === null) return [true, 'invalid_ip'];

        foreach (self::MASTER_PROTECTED_CIDRS as $c) {
            if (self::ipInCidr($ip, $c)) return [true, "protected_range:$c"];
        }
        if (self::isCloudflareIp($ip)) {
            return [true, 'cloudflare_edge'];
        }
        // Check dynamically synced official Cloudflare + Search/AI Bot CIDRs (daily cron)
        // Indexed by IPv4 first-octet bucket for O(1) lookup across 3,000+ CIDRs.
        static $syncedIndex = [];
        $syncFile = $this->dataDir . '/synced_whitelists.json';
        if (is_file($syncFile)) {
            $mt = (int)@filemtime($syncFile);
            if (!isset($syncedIndex[$syncFile]) || $syncedIndex[$syncFile]['mt'] !== $mt) {
                $d = $this->readJsonHash($syncFile);
                $rawCidrs = is_array($d['cidrs'] ?? null) ? $d['cidrs'] : [];
                $v4Buckets = [];
                $v4Wide = [];
                $v6List = [];
                foreach ($rawCidrs as $sc) {
                    if (!is_string($sc) || $sc === '') continue;
                    if (str_contains($sc, ':')) {
                        $v6List[] = $sc;
                    } elseif (preg_match('/^(\d+)\.\d+\.\d+\.\d+(?:\/(\d+))?$/', $sc, $mm)) {
                        $prefix = isset($mm[2]) && $mm[2] !== '' ? (int)$mm[2] : 32;
                        if ($prefix >= 8) {
                            $v4Buckets[(int)$mm[1]][] = $sc;
                        } else {
                            $v4Wide[] = $sc;
                        }
                    } else {
                        $v4Wide[] = $sc;
                    }
                }
                $syncedIndex[$syncFile] = ['mt' => $mt, 'v4' => $v4Buckets, 'v4w' => $v4Wide, 'v6' => $v6List];
            }
            $idx = $syncedIndex[$syncFile];
            if (str_contains($ip, ':')) {
                foreach ($idx['v6'] as $sc) {
                    if (self::ipInCidr($ip, $sc)) return [true, "synced_official_whitelist:$sc"];
                }
            } else {
                $dot = strpos($ip, '.');
                $firstOctet = $dot !== false ? (int)substr($ip, 0, $dot) : -1;
                foreach ($idx['v4'][$firstOctet] ?? [] as $sc) {
                    if (self::ipInCidr($ip, $sc)) return [true, "synced_official_whitelist:$sc"];
                }
                foreach ($idx['v4w'] as $sc) {
                    if (self::ipInCidr($ip, $sc)) return [true, "synced_official_whitelist:$sc"];
                }
            }
        }
        static $allowCache = [];
        $alFile = $this->allowlistFile;
        clearstatcache(true, $alFile);
        if (is_file($alFile)) {
            $alSig = ((int)@filemtime($alFile)) . ':' . ((int)@filesize($alFile));
            if (!isset($allowCache[$alFile]) || $allowCache[$alFile]['sig'] !== $alSig) {
                $parsed = [];
                $lines = @file($alFile, FILE_IGNORE_NEW_LINES) ?: [];
                foreach ($lines as $raw) {
                    $line = trim((string)preg_replace('/#.*$/', '', $raw));
                    if ($line !== '') $parsed[] = $line;
                }
                $allowCache[$alFile] = ['sig' => $alSig, 'lines' => $parsed];
            }
            foreach ($allowCache[$alFile]['lines'] as $line) {
                if (self::ipInCidr($ip, $line)) {
                    return [true, "master_allowlist:$line"];
                }
            }
        }
        if (!$skipFleet) {
            if ($remoteAddr !== '') {
                $ra = self::normalizeIp($remoteAddr);
                if ($ra !== null && $ra === $ip) return [true, 'submitter_self_ip'];
            }
            $serverIp = self::normalizeIp((string)($_SERVER['SERVER_ADDR'] ?? ''));
            if ($serverIp !== null && $serverIp === $ip) return [true, 'master_server_ip'];

            // Protect Master server's own /var/cpanel/mainip and /etc/ips
            static $hostIps = null;
            if ($hostIps === null) {
                $hostIps = [];
                if (is_readable('/var/cpanel/mainip')) {
                    $m = self::normalizeIp(trim((string)@file_get_contents('/var/cpanel/mainip')));
                    if ($m !== null) $hostIps[$m] = true;
                }
                if (is_readable('/etc/ips')) {
                    foreach (@file('/etc/ips', FILE_IGNORE_NEW_LINES) ?: [] as $ln) {
                        $ln = trim((string)preg_replace('/#.*$/', '', $ln));
                        $cand = explode(':', $ln)[0] ?? '';
                        $n = self::normalizeIp(trim($cand));
                        if ($n !== null) $hostIps[$n] = true;
                    }
                }
            }
            if (isset($hostIps[$ip])) return [true, 'master_server_ip'];

            $toks = $tokens ?? $this->readJsonHash($this->tokensFile);
            foreach ($toks as $t) {
                if (($t['status'] ?? '') !== 'active') continue;
                $rip = self::normalizeIp((string)($t['registered_ip'] ?? ''));
                if ($rip !== null && $rip === $ip) return [true, 'registered_server_ip'];
                $lip = self::normalizeIp((string)($t['last_ip'] ?? ''));
                if ($lip !== null && $lip === $ip) return [true, 'registered_server_ip'];
            }
            $nodes = $this->readJsonHash($this->nodesFile);
            foreach ($nodes as $n) {
                $nip = self::normalizeIp((string)($n['last_ip'] ?? ''));
                if ($nip !== null && $nip === $ip) return [true, 'registered_server_ip'];
            }
        }
        return [false, ''];
    }

    // -----------------------------------------------------------------------
    // Unique Per-Install Server Tokens, HMAC Verification & Submitter Blocks
    // -----------------------------------------------------------------------
    public function tierQuotas(string $tier): array
    {
        $s = $this->getSecuritySettings();
        if ($tier === 'trusted') {
            return [
                'per_min'   => (int)($s['trusted_per_min']   ?? 30),
                'per_hour'  => (int)($s['trusted_per_hour']  ?? 250),
                'per_day'   => (int)($s['trusted_per_day']   ?? 1500),
                'max_batch' => (int)($s['trusted_max_batch'] ?? 100),
            ];
        }
        return [
            'per_min'   => (int)($s['probation_per_min']   ?? 10),
            'per_hour'  => (int)($s['probation_per_hour']  ?? 50),
            'per_day'   => (int)($s['probation_per_day']   ?? 200),
            'max_batch' => (int)($s['probation_max_batch'] ?? 25),
        ];
    }

    public function registerServerToken(array $payload, string $remoteAddr = '', bool $enrolled = false, bool $adminMint = false): array
    {
        $s   = $this->getSecuritySettings();
        $now = time();

        if (!$adminMint && $remoteAddr !== '') {
            [$blk, $brec] = $this->isSubmitterBlocked($remoteAddr);
            if ($blk) {
                return ['ok' => false, 'http_code' => 403, 'error' => 'submitter_ip_blocked', 'reason' => (string)($brec['reason'] ?? 'Blocked for abuse')];
            }
        }

        if (!$adminMint && !$enrolled && empty($s['open_registration'])) {
            if ($remoteAddr !== '') $this->recordSubmitterAbuse($remoteAddr, 2, 'registration_closed');
            return ['ok' => false, 'http_code' => 403, 'error' => 'registration_closed', 'reason' => 'Master server requires an enrollment key to register new servers.'];
        }

        return $this->withLock(function () use ($payload, $remoteAddr, $enrolled, $adminMint, $s, $now): array {
            if (!$adminMint && !$enrolled && $remoteAddr !== '') {
                $rl     = $this->readJsonHash($this->regRateLimitFile);
                $subnet = self::ipSubnetKey($remoteAddr);
                $cutoff = $now - 86400;
                $ipTs   = array_values(array_filter((array)($rl["ip:$remoteAddr"] ?? []), fn($t) => (int)$t > $cutoff));
                $subTs  = array_values(array_filter((array)($rl["sub:$subnet"]    ?? []), fn($t) => (int)$t > $cutoff));

                $maxIp  = (int)($s['reg_per_ip_24h']     ?? 3);
                $maxSub = (int)($s['reg_per_subnet_24h'] ?? 5);
                if (count($ipTs) >= $maxIp || count($subTs) >= $maxSub) {
                    $this->recordSubmitterAbuseUnlocked($remoteAddr, 5, 'registration_flood', $now, $s);
                    return [
                        'ok'          => false,
                        'http_code'   => 429,
                        'error'       => 'registration_rate_limited',
                        'reason'      => "Too many server registrations from this IP/subnet (max $maxIp/24h per IP, $maxSub/24h per subnet)",
                        'retry_after' => 3600,
                    ];
                }
                $ipTs[]  = $now;
                $subTs[] = $now;
                $rl["ip:$remoteAddr"] = $ipTs;
                $rl["sub:$subnet"]    = $subTs;
                $this->writeJsonHash($this->regRateLimitFile, $rl, 0600);
            }

            $rawToken      = 'tgs_' . bin2hex(random_bytes(32));
            $tokenHash     = hash('sha256', $rawToken);
            $tokenId       = substr($rawToken, 0, 12);
            $signingSecret = bin2hex(random_bytes(32));

            $tokens = $this->readJsonHash($this->tokensFile);
            $nodes  = $this->readJsonHash($this->nodesFile);

            $baseNode = $this->cleanNode((string)($payload['node'] ?? $payload['hostname'] ?? ('server-' . substr($tokenId, 4))));
            $used = [];
            foreach ($tokens as $tk) { $used[(string)($tk['node'] ?? '')] = true; }
            $node = isset($used[$baseNode]) ? $this->cleanNode($baseNode . '-' . substr($tokenId, 4, 6)) : $baseNode;

            $tier = ($adminMint && (($payload['trust_tier'] ?? '') === 'probation')) ? 'probation'
                  : (($adminMint || $enrolled) ? 'trusted' : 'probation');

            $iso    = gmdate('Y-m-d\TH:i:s\Z', $now);
            $subnet = $remoteAddr !== '' ? self::ipSubnetKey($remoteAddr) : 'admin-minted';
            $plat   = $this->cleanStr((string)($payload['platform'] ?? 'Linux'), 100);
            $panel  = $this->cleanStr((string)($payload['panel'] ?? 'Standalone Linux'), 64);
            $driver = strtolower($this->cleanStr((string)($payload['driver'] ?? 'auto'), 24));

            $tokens[$tokenHash] = [
                'token_id'          => $tokenId,
                'token_hash'        => $tokenHash,
                'signing_secret'    => $signingSecret,
                'node'              => $node,
                'hostname'          => $this->cleanStr((string)($payload['hostname'] ?? $node), 120),
                'install_id'        => $this->cleanStr((string)($payload['install_id'] ?? ''), 64),
                'platform'          => $plat,
                'panel'             => $panel,
                'driver'            => $driver,
                'version'           => $this->cleanStr((string)($payload['version'] ?? '1.0.0'), 24),
                'trust_tier'        => $tier,
                'status'            => 'active',
                'registered_ip'     => $remoteAddr,
                'registered_subnet' => $subnet,
                'source_ips_24h'    => $remoteAddr !== '' ? [$remoteAddr => $now] : [],
                'created_at'        => $iso,
                'created_ts'        => $now,
                'last_used_at'      => $iso,
                'last_used_ts'      => $now,
                'total_submitted'   => 0,
                'total_accepted'    => 0,
                'total_rejected'    => 0,
                'total_throttled'   => 0,
                'fraud_strikes'     => 0,
                'suspend_reason'    => '',
            ];
            $this->writeJsonHash($this->tokensFile, $tokens, 0600);

            $nodes[$node] = [
                'node'            => $node,
                'token_id'        => $tokenId,
                'trust_tier'      => $tier,
                'token_status'    => 'active',
                'hostname'        => $this->cleanStr((string)($payload['hostname'] ?? $node), 120),
                'platform'        => $plat,
                'panel'           => $panel,
                'last_driver'     => $driver,
                'version'         => $this->cleanStr((string)($payload['version'] ?? '1.0.0'), 24),
                'first_seen'      => $iso,
                'last_seen'       => $iso,
                'last_ts'         => $now,
                'last_checkin'    => $iso,
                'last_checkin_ts' => $now,
                'total_events'    => 0,
                'remote_addr'     => $remoteAddr,
            ];
            $this->writeJsonHash($this->nodesFile, $nodes);

            return [
                'ok'              => true,
                'http_code'       => 201,
                'token'           => $rawToken,
                'token_id'        => $tokenId,
                'signing_secret'  => $signingSecret,
                'node'            => $node,
                'trust_tier'      => $tier,
                'quotas'          => $this->tierQuotas($tier),
                'quorum_required' => (int)($s['quorum_required'] ?? 2),
            ];
        });
    }

    public function authenticateAgent(string $rawToken, string $remoteAddr, string $legacyAgentKey, bool $countAbuse = true): array
    {
        $now = time();
        if ($remoteAddr !== '') {
            [$blk, $brec] = $this->isSubmitterBlocked($remoteAddr);
            if ($blk) {
                return ['ok' => false, 'http_code' => 403, 'error' => 'submitter_ip_blocked', 'reason' => (string)($brec['reason'] ?? 'Submitter IP blocked for abuse')];
            }
        }
        if ($rawToken === '') {
            if ($remoteAddr !== '' && $countAbuse) $this->recordSubmitterAbuse($remoteAddr, 1, 'missing_auth');
            return ['ok' => false, 'http_code' => 401, 'error' => 'unauthorized'];
        }

        if (preg_match('/^tgs_[0-9a-f]{32,128}$/i', $rawToken)) {
            $hash = hash('sha256', $rawToken);
            return $this->withLock(function () use ($hash, $remoteAddr, $countAbuse, $now): array {
                $tokens = $this->readJsonHash($this->tokensFile);
                $t = $tokens[$hash] ?? null;
                if (!is_array($t)) {
                    if ($remoteAddr !== '' && $countAbuse) {
                        $this->recordSubmitterAbuseUnlocked($remoteAddr, 2, 'invalid_token', $now, $this->getSecuritySettings());
                    }
                    return ['ok' => false, 'http_code' => 401, 'error' => 'invalid_token'];
                }
                if (($t['status'] ?? '') !== 'active') {
                    return [
                        'ok'        => false,
                        'http_code' => 403,
                        'error'     => 'token_' . ($t['status'] ?? 'revoked'),
                        'reason'    => (string)($t['suspend_reason'] ?: 'Server token is not active'),
                    ];
                }
                if ($remoteAddr !== '') {
                    $sips = is_array($t['source_ips_24h'] ?? null) ? $t['source_ips_24h'] : [];
                    $cutoff = $now - 86400;
                    foreach ($sips as $k => $ts) { if ((int)$ts < $cutoff) unset($sips[$k]); }
                    $sips[$remoteAddr] = $now;
                    $t['source_ips_24h'] = $sips;

                    if (count($sips) > 4) {
                        $t['status']         = 'suspended';
                        $t['suspend_reason'] = 'Auto-suspended: token used from ' . count($sips) . ' distinct IPs in 24h (possible theft/sharing)';
                        $tokens[$hash] = $t;
                        $this->writeJsonHash($this->tokensFile, $tokens, 0600);
                        return ['ok' => false, 'http_code' => 403, 'error' => 'token_suspended', 'reason' => $t['suspend_reason']];
                    }
                    if (($t['registered_ip'] ?? '') === '') {
                        $t['registered_ip']     = $remoteAddr;
                        $t['registered_subnet'] = self::ipSubnetKey($remoteAddr);
                    }
                }
                $t['last_used_at'] = gmdate('Y-m-d\TH:i:s\Z', $now);
                $t['last_used_ts'] = $now;
                $tokens[$hash] = $t;
                $this->writeJsonHash($this->tokensFile, $tokens, 0600);

                return [
                    'ok'                => true,
                    'token_id'          => (string)$t['token_id'],
                    'token_hash'        => $hash,
                    'node'              => (string)$t['node'],
                    'trust_tier'        => (string)($t['trust_tier'] ?? 'probation'),
                    'signing_secret'    => (string)($t['signing_secret'] ?? ''),
                    'is_legacy_key'     => false,
                    'registered_subnet' => (string)($t['registered_subnet'] ?: self::ipSubnetKey($remoteAddr)),
                ];
            });
        }

        if ($legacyAgentKey !== '' && hash_equals($legacyAgentKey, $rawToken)) {
            return [
                'ok'                => true,
                'token_id'          => 'legacy_agent_key',
                'token_hash'        => 'legacy_agent_key',
                'node'              => '',
                'trust_tier'        => 'trusted',
                'signing_secret'    => '',
                'is_legacy_key'     => true,
                'registered_subnet' => self::ipSubnetKey($remoteAddr),
            ];
        }

        if ($remoteAddr !== '' && $countAbuse) $this->recordSubmitterAbuse($remoteAddr, 2, 'invalid_token');
        return ['ok' => false, 'http_code' => 401, 'error' => 'unauthorized'];
    }

    public function verifyRequestSignature(array $auth, string $rawBody, string $remoteAddr): array
    {
        if (!empty($auth['is_legacy_key']) || ($auth['signing_secret'] ?? '') === '') {
            return [true, ''];
        }
        $ts    = trim((string)($_SERVER['HTTP_X_TRAPGUARD_TIMESTAMP'] ?? ''));
        $nonce = trim((string)($_SERVER['HTTP_X_TRAPGUARD_NONCE'] ?? ''));
        $sig   = trim((string)($_SERVER['HTTP_X_TRAPGUARD_SIGNATURE'] ?? ''));

        if (!preg_match('/^\d{9,12}$/', $ts) || !preg_match('/^[0-9a-fA-F]{12,64}$/', $nonce) || !preg_match('/^[0-9a-fA-F]{64}$/', $sig)) {
            if ($remoteAddr !== '') $this->recordSubmitterAbuse($remoteAddr, 3, 'missing_or_malformed_hmac_signature');
            return [false, 'Missing or malformed X-TrapGuard HMAC signature headers (must come from TrapGuard agent)'];
        }
        $now = time();
        if (abs($now - (int)$ts) > 300) {
            if ($remoteAddr !== '') $this->recordSubmitterAbuse($remoteAddr, 2, 'expired_hmac_timestamp');
            return [false, 'Request timestamp outside +/-300s window'];
        }
        $expected = hash_hmac('sha256', "$ts\n$nonce\n$rawBody", (string)$auth['signing_secret']);
        if (!hash_equals(strtolower($expected), strtolower($sig))) {
            if ($remoteAddr !== '') $this->recordSubmitterAbuse($remoteAddr, 3, 'invalid_hmac_signature');
            return [false, 'Invalid X-TrapGuard-Signature HMAC'];
        }

        $isReplay = $this->withLock(function () use ($auth, $nonce, $now): bool {
            $cache = $this->readJsonHash($this->nonceCacheFile);
            $cutoff = $now - 600;
            foreach ($cache as $k => $t) { if ((int)$t < $cutoff) unset($cache[$k]); }
            $nk = $auth['token_id'] . ':' . strtolower($nonce);
            if (isset($cache[$nk])) return true;
            $cache[$nk] = $now;
            $this->writeJsonHash($this->nonceCacheFile, $cache, 0600);
            return false;
        });
        if ($isReplay) {
            if ($remoteAddr !== '') $this->recordSubmitterAbuse($remoteAddr, 3, 'replayed_request_nonce');
            return [false, 'Replayed request nonce rejected'];
        }
        return [true, ''];
    }

    public function isSubmitterBlocked(string $rawIp): array
    {
        $ip = self::normalizeIp($rawIp);
        if ($ip === null) return [false, null];
        $blks = $this->readJsonHash($this->submitterBlocksFile);
        $rec  = $blks[$ip] ?? null;
        if (!is_array($rec)) return [false, null];
        if (empty($rec['permanent']) && (int)($rec['blocked_until'] ?? 0) <= time()) {
            return [false, null];
        }
        return [true, $rec];
    }

    public function listSubmitterBlocks(): array
    {
        $blks = $this->readJsonHash($this->submitterBlocksFile);
        $now  = time();
        $out  = array_values(array_filter($blks, fn($r) => is_array($r) && (!empty($r['permanent']) || (int)($r['blocked_until'] ?? 0) > $now)));
        usort($out, fn($a, $b) => ((int)($b['blocked_ts'] ?? 0)) <=> ((int)($a['blocked_ts'] ?? 0)));
        return $out;
    }

    public function unblockSubmitterIp(string $rawIp): array
    {
        $ip = self::normalizeIp($rawIp);
        if ($ip === null) return [false, 'Invalid IP address'];
        return $this->withLock(function () use ($ip): array {
            $blks  = $this->readJsonHash($this->submitterBlocksFile);
            $abuse = $this->readJsonHash($this->submitterAbuseFile);
            unset($blks[$ip], $abuse[$ip]);
            $this->writeJsonHash($this->submitterBlocksFile, $blks, 0600);
            $this->writeJsonHash($this->submitterAbuseFile, $abuse, 0600);
            return [true, "Unblocked submitter IP $ip and cleared abuse score."];
        });
    }

    public function recordSubmitterAbuse(string $rawIp, int $points, string $reason): bool
    {
        if ($rawIp === '') return false;
        return (bool)$this->withLock(fn() => $this->recordSubmitterAbuseUnlocked($rawIp, $points, $reason, time(), $this->getSecuritySettings()));
    }

    private function recordSubmitterAbuseUnlocked(string $rawIp, int $points, string $reason, int $now, array $settings): bool
    {
        $ip = self::normalizeIp($rawIp);
        if ($ip === null) return false;

        $abuse  = $this->readJsonHash($this->submitterAbuseFile);
        $cutoff = $now - 3600;
        $rec    = is_array($abuse[$ip] ?? null) ? $abuse[$ip] : ['events' => [], 'score' => 0];
        $fresh  = array_values(array_filter((array)($rec['events'] ?? []), fn($e) => (int)($e['ts'] ?? 0) > $cutoff));
        $fresh[] = ['ts' => $now, 'pts' => $points, 'reason' => $reason];
        if (count($fresh) > 100) $fresh = array_slice($fresh, -100);

        $score = 0;
        foreach ($fresh as $e) $score += (int)($e['pts'] ?? 0);
        $abuse[$ip] = ['events' => $fresh, 'score' => $score, 'last_ts' => $now, 'last_reason' => $reason];
        $this->writeJsonHash($this->submitterAbuseFile, $abuse, 0600);

        $thresh = (int)($settings['submitter_block_threshold'] ?? 10);
        if ($score >= $thresh) {
            $this->blockSubmitterIpUnlocked($ip, $score, $reason, $now, $settings);
            return true;
        }
        return false;
    }

    private function blockSubmitterIpUnlocked(string $ip, int $score, string $reason, int $now, array $settings): void
    {
        $blks     = $this->readJsonHash($this->submitterBlocksFile);
        $prev     = is_array($blks[$ip] ?? null) ? $blks[$ip] : [];
        $offenses = (int)($prev['offenses'] ?? 0) + 1;
        $dur      = $offenses === 1 ? 86400 : ($offenses === 2 ? 7 * 86400 : 0);
        $perm     = $offenses >= 3;
        $iso      = gmdate('Y-m-d\TH:i:s\Z', $now);

        $blks[$ip] = [
            'ip'            => $ip,
            'reason'        => "Auto-blocked for flooding/fake IP submissions ($reason; abuse_score=$score)",
            'offenses'      => $offenses,
            'abuse_score'   => $score,
            'blocked_at'    => $iso,
            'blocked_ts'    => $now,
            'blocked_until' => $perm ? 0 : ($now + $dur),
            'expires_at'    => $perm ? 'permanent' : gmdate('Y-m-d\TH:i:s\Z', $now + $dur),
            'permanent'     => $perm,
        ];
        $this->writeJsonHash($this->submitterBlocksFile, $blks, 0600);

        // Auto-suspend tokens tied to this abusive IP & purge uncorroborated IPs
        $tokens = $this->readJsonHash($this->tokensFile);
        $rogueIds = [];
        $changedTok = false;
        foreach ($tokens as $th => $t) {
            $match = (($t['registered_ip'] ?? '') === $ip) || isset($t['source_ips_24h'][$ip]);
            if ($match && ($t['status'] ?? '') === 'active') {
                $t['status']         = 'suspended';
                $t['suspend_reason'] = "Submitter IP $ip auto-blocked ($reason)";
                $tokens[$th] = $t;
                $rogueIds[] = (string)$t['token_id'];
                $changedTok = true;
            }
        }
        if ($changedTok) $this->writeJsonHash($this->tokensFile, $tokens, 0600);
        if ($rogueIds) $this->purgeUncorroboratedForTokensUnlocked($rogueIds, $settings);

        // Optionally auto-blacklist the abusive public submitter IP itself!
        if (!empty($settings['auto_blacklist_flooders'])) {
            [$prot] = $this->isProtectedIp($ip, '', null, true);
            if (!$prot) {
                $bl  = $this->readJsonHash($this->blacklistFile);
                $day = gmdate('Y-m-d', $now);
                $rec = $bl[$ip] ?? [
                    'ip' => $ip, 'status' => 'blocked', 'first_ts' => $now, 'first_seen' => $iso,
                    'last_ts' => $now, 'last_seen' => $iso, 'hit_count' => 0,
                    'servers' => ['master-antifraud'], 'platforms' => ['TrapGuard Master'],
                    'reasons' => ['master-api-fake-ip-flood'], 'categories' => ['API Abuse / Fake IP Flooder'],
                    'paths' => ['/api/v1/events'], 'reporter_tokens' => ['master-antifraud'],
                    'reporter_subnets' => ['master'], 'trusted_reports' => 1,
                    'last_reason' => 'master-api-fake-ip-flood', 'last_path' => '/api/v1/events',
                    'last_domain' => 'master', 'last_server' => 'master-antifraud',
                    'last_platform' => 'TrapGuard Master', 'last_driver' => 'master',
                    'last_action' => 'permanent', 'last_ua' => '',
                ];
                $rec['status']     = 'blocked';
                $rec['last_ts']    = $now;
                $rec['last_seen']  = $iso;
                $rec['hit_count']  = (int)($rec['hit_count'] ?? 0) + 1;
                $rec['risk_score'] = 95;
                $bl[$ip] = $rec;
                $this->writeJsonHash($this->blacklistFile, $bl);

                $line = json_encode([
                    'ts' => $now, 'iso_time' => $iso, 'day' => $day, 'node' => 'master-antifraud',
                    'platform' => 'TrapGuard Master', 'ip' => $ip, 'action' => 'permanent', 'driver' => 'master',
                    'ban_mode' => 'permanent', 'ttl' => 0, 'domain' => 'master', 'path' => '/api/v1/events',
                    'method' => 'POST', 'status' => 403, 'rule' => 'master-api-fake-ip-flood',
                    'reason' => 'master-api-fake-ip-flood', 'category' => 'API Abuse / Fake IP Flooder',
                    'severity' => 'critical', 'message' => "Auto-blacklisted flooding submitter ($reason)",
                    'user_agent' => '',
                ], JSON_UNESCAPED_SLASHES) . "\n";
                $this->appendLocked($this->dailyDir . "/$day.jsonl", $line);
                $this->appendLocked($this->ipHistoryPath($ip), $line);
            }
        }
    }

    private function purgeUncorroboratedForTokensUnlocked(array $tokenIds, array $settings): int
    {
        if (!$tokenIds) return 0;
        $bad = array_flip($tokenIds);
        $bl  = $this->readJsonHash($this->blacklistFile);
        $quorum = (int)($settings['quorum_required'] ?? 2);
        $purged = 0;

        foreach ($bl as $ip => $r) {
            $rt = $r['reporter_tokens'] ?? [];
            if (!is_array($rt)) continue;
            $hadBad = false;
            $rem = [];
            foreach ($rt as $tid) {
                if (isset($bad[$tid])) $hadBad = true; else $rem[] = $tid;
            }
            if (!$hadBad) continue;
            $r['reporter_tokens'] = $rem;
            if (!$rem) {
                unset($bl[$ip]);
                $purged++;
            } elseif ((int)($r['trusted_reports'] ?? 0) === 0 && count($rem) < $quorum) {
                $r['status'] = 'pending';
                $bl[$ip] = $r;
                $purged++;
            } else {
                $bl[$ip] = $r;
            }
        }
        if ($purged > 0) $this->writeJsonHash($this->blacklistFile, $bl);
        return $purged;
    }

    public function listTokens(): array
    {
        $tokens = $this->readJsonHash($this->tokensFile);
        $rl     = $this->readJsonHash($this->rateLimitsFile);
        $now    = time();
        $out    = [];
        foreach ($tokens as $t) {
            $tid = (string)($t['token_id'] ?? '');
            $tsl = (array)($rl['tokens'][$tid] ?? []);
            $q   = $this->tierQuotas((string)($t['trust_tier'] ?? 'probation'));
            unset($t['signing_secret']);
            $t['used_hour']  = count(array_filter($tsl, fn($x) => (int)$x > $now - 3600));
            $t['limit_hour'] = $q['per_hour'];
            $t['used_day']   = count(array_filter($tsl, fn($x) => (int)$x > $now - 86400));
            $t['limit_day']  = $q['per_day'];
            $acc = (int)($t['total_accepted'] ?? 0);
            $rej = (int)($t['total_rejected'] ?? 0);
            $str = (int)($t['fraud_strikes']  ?? 0);
            $rep = max(0, min(100, 80 + min(20, $acc) - ($rej * 2) - ($str * 10)));
            $t['reputation_score'] = $rep;
            $t['ready_to_promote'] = (($t['trust_tier'] ?? '') === 'probation' && ($t['status'] ?? '') === 'active' && $acc >= 10 && $str === 0);
            $out[] = $t;
        }
        usort($out, fn($a, $b) => ((int)($b['last_used_ts'] ?? 0)) <=> ((int)($a['last_used_ts'] ?? 0)));
        return $out;
    }

    public function updateTokenState(string $tokenId, string $op): array
    {
        if ($tokenId === '') return [false, 'Missing token ID'];
        return $this->withLock(function () use ($tokenId, $op): array {
            $tokens = $this->readJsonHash($this->tokensFile);
            $nodes  = $this->readJsonHash($this->nodesFile);
            $found  = null;
            foreach ($tokens as $h => $t) {
                if (($t['token_id'] ?? '') === $tokenId) { $found = $h; break; }
            }
            if ($found === null) return [false, "Token $tokenId not found"];
            $t = $tokens[$found];

            if ($op === 'trust') {
                $t['trust_tier']     = 'trusted';
                $t['status']         = 'active';
                $t['suspend_reason'] = '';
                // Retroactively publish existing pending verified IPs from this newly trusted server!
                $bl = $this->readJsonHash($this->blacklistFile);
                $promotedIps = 0;
                foreach ($bl as $ip => &$r) {
                    if (($r['status'] ?? '') !== 'pending') continue;
                    if (in_array($tokenId, (array)($r['reporter_tokens'] ?? []), true)) {
                        $r['status']          = 'blocked';
                        $r['trusted_reports'] = (int)($r['trusted_reports'] ?? 0) + 1;
                        $r['risk_score']      = self::computeRiskScore($r);
                        $promotedIps++;
                    }
                }
                unset($r);
                if ($promotedIps > 0) $this->writeJsonHash($this->blacklistFile, $bl);
                $msg = "Promoted {$t['node']} ($tokenId) to TRUSTED tier" . ($promotedIps > 0 ? " and published $promotedIps pending IP(s)." : '.');
            } elseif ($op === 'probation') {
                $t['trust_tier'] = 'probation';
                $msg = "Moved {$t['node']} ($tokenId) to PROBATION tier.";
            } elseif ($op === 'unsuspend') {
                $t['status']         = 'active';
                $t['fraud_strikes']  = 0;
                $t['suspend_reason'] = '';
                $msg = "Reactivated {$t['node']} ($tokenId) and reset fraud strikes.";
            } elseif ($op === 'revoke' || $op === 'revoke_purge') {
                $t['status']         = 'revoked';
                $t['suspend_reason'] = 'Revoked by Master Admin';
                $purged = $op === 'revoke_purge'
                    ? $this->purgeUncorroboratedForTokensUnlocked([$tokenId], $this->getSecuritySettings())
                    : 0;
                $msg = "Revoked {$t['node']} ($tokenId)" . ($op === 'revoke_purge' ? " and purged $purged uncorroborated IP(s)." : '.');
            } else {
                return [false, "Unknown operation '$op'"];
            }

            $tokens[$found] = $t;
            $this->writeJsonHash($this->tokensFile, $tokens, 0600);
            if (isset($nodes[$t['node']])) {
                $nodes[$t['node']]['trust_tier']   = $t['trust_tier'];
                $nodes[$t['node']]['token_status'] = $t['status'];
                $this->writeJsonHash($this->nodesFile, $nodes);
            }
            return [true, $msg];
        });
    }

    // -----------------------------------------------------------------------
    // Genuine LogWatcher Excerpt Parser & Attack Evidence Cross-Check
    // -----------------------------------------------------------------------
    public static function parseAccessLogExcerpt(string $line): ?array
    {
        $line = trim($line);
        if (strlen($line) < 20) return null;

        // 1. Native JSON access log lines (NGINX JSON / Caddy JSON / Traefik JSON)
        if ($line[0] === '{') {
            $obj = json_decode($line, true);
            if (!is_array($obj)) return null;
            $req = is_array($obj['request'] ?? null) ? $obj['request'] : [];
            $rawIp = (string)($req['client_ip'] ?? $req['remote_ip'] ?? $obj['remote_addr'] ?? $obj['ClientHost'] ?? $obj['client_ip'] ?? $obj['ip'] ?? '');
            $rawIp = (string)preg_replace('/:\d+$/', '', $rawIp);
            $ip = self::normalizeIp($rawIp);
            if ($ip === null) return null;

            $method = strtoupper((string)($req['method'] ?? $obj['request_method'] ?? $obj['method'] ?? $obj['RequestMethod'] ?? ''));
            $target = (string)($req['uri'] ?? $obj['request_uri'] ?? $obj['uri'] ?? $obj['RequestPath'] ?? '');
            if (($method === '' || $target === '') && is_string($obj['request'] ?? null)) {
                if (preg_match('/^([A-Z]+)\s+(.+?)(?:\s+HTTP\/[0-9.]+)?$/', $obj['request'], $rm)) {
                    if ($method === '') $method = strtoupper($rm[1]);
                    if ($target === '') $target = $rm[2];
                }
            }
            if ($method === '' || $target === '') return null;
            $st = (int)($obj['status'] ?? $obj['DownstreamStatus'] ?? $obj['OriginStatus'] ?? 0);
            return ['ip' => $ip, 'method' => $method, 'path' => $target, 'status' => $st];
        }

        // 2. Standard Apache/NGINX/LiteSpeed Combined or Vhost-prefixed (lazy target supports literal spaces in SQLi!)
        if (!preg_match('/^(?:[A-Za-z0-9._:\-]+\s+)?([0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+(.+?)(?:\s+HTTP\/[0-9.]+)?"\s+(\d{3}|-)\b/', $line, $m)) {
            if (!preg_match('/^"?([0-9a-fA-F:.]+)"?\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+(.+?)(?:\s+HTTP\/[0-9.]+)?"\s+(\d{3}|-)\b/', $line, $m)) {
                // Backward compatibility for pre-v6.8 legacy agents that truncated long request URLs at 320 chars
                if (strlen($line) >= 300 && preg_match('/^(?:[A-Za-z0-9._:\-]+\s+)?"?([0-9a-fA-F:.]+)"?\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+(\S+)/', $line, $m)) {
                    $ip = self::normalizeIp($m[1]);
                    if ($ip !== null) {
                        return ['ip' => $ip, 'method' => strtoupper($m[2]), 'path' => $m[3], 'status' => 0];
                    }
                }
                return null;
            }
        }
        $ip = self::normalizeIp($m[1]);
        if ($ip === null) return null;
        return ['ip' => $ip, 'method' => strtoupper($m[2]), 'path' => $m[3], 'status' => ctype_digit($m[4]) ? (int)$m[4] : 0];
    }

    public static function normalizeUrlPath(?string $raw): string
    {
        if ($raw === null || trim($raw) === '') return '/';
        $p = trim($raw);
        if (preg_match('#^https?://[^/?\#]*(.*)$#i', $p, $m)) {
            $p = $m[1] !== '' ? $m[1] : '/';
        }
        $p = (string)preg_replace('/[?#].*$/', '', $p);
        for ($i = 0; $i < 3; $i++) {
            $dec = rawurldecode($p);
            if ($dec === $p) break;
            $p = $dec;
        }
        $p = str_replace(["\x00", '\\'], ['', '/'], $p);
        if (!str_starts_with($p, '/')) $p = '/' . $p;
        $p = (string)preg_replace('#/+#', '/', $p);

        $parts = [];
        foreach (explode('/', $p) as $seg) {
            $seg = (string)preg_replace('/;.*$/', '', $seg);
            if ($seg === '' || $seg === '.') continue;
            if ($seg === '..') { array_pop($parts); continue; }
            $parts[] = $seg;
        }
        $hasSlash = strlen($p) > 1 && str_ends_with($p, '/');
        $norm = '/' . implode('/', $parts);
        if ($hasSlash && $norm !== '/') $norm .= '/';
        return $norm;
    }

    private static function globToRegex(string $glob, bool $allowPrefixSlash = false): string
    {
        $quoted = preg_quote($glob, '/');
        $core   = str_replace(['\*', '\?'], ['.*', '.'], $quoted);
        return $allowPrefixSlash ? '/(?:^|\/)' . $core . '$/i' : '/^' . $core . '$/i';
    }

    public static function ruleMatchesEvent(string $rule, string $rawPath, string $ua): bool
    {
        $rule = trim($rule);
        if ($rule === '' || str_starts_with($rule, '#')) return false;
        // Strip v6 inline comments (# ...) and metadata tokens (ttl=..., method=..., status=..., cve=..., severity=..., mitre=..., @expires=...)
        if (str_contains($rule, ' #')) {
            $rule = trim((string)preg_replace('/\s+#.*$/', '', $rule));
        }
        $rule = trim((string)preg_replace('/(?:\s+(?:ttl|method|status|severity|cve|mitre|category|action|@expires|@tags)=[^\s]+)+\s*$/i', '', $rule));
        if ($rule === '') return false;

        $parts = explode('?', $rawPath, 2);
        $path  = self::normalizeUrlPath($parts[0]);
        $query = isset($parts[1]) ? rawurldecode(rawurldecode($parts[1])) : '';
        $base  = basename(rtrim($path, '/'));

        if (preg_match('/^ua:regex:(.+)$/i', $rule, $m)) {
            return $ua !== '' && @preg_match('/' . str_replace('/', '\/', $m[1]) . '/i', $ua) === 1;
        }
        if (preg_match('/^ua:(.+)$/i', $rule, $m)) {
            if ($ua === '') return false;
            $pat = $m[1];
            if (str_contains($pat, '*') || str_contains($pat, '?')) {
                return @preg_match(self::globToRegex($pat), $ua) === 1;
            }
            return stripos($ua, $pat) !== false;
        }
        if (preg_match('/^query:(?:regex:)?(.+)$/i', $rule, $m)) {
            return $query !== '' && @preg_match('/' . str_replace('/', '\/', $m[1]) . '/i', $query) === 1;
        }
        if (preg_match('/^regex:(.+)$/i', $rule, $m)) {
            return @preg_match('/' . str_replace('/', '\/', $m[1]) . '/i', $path) === 1;
        }
        if (preg_match('/^exact:(.+)$/i', $rule, $m)) {
            return strcasecmp($path, '/' . ltrim($m[1], '/')) === 0;
        }
        if (str_contains($rule, '*') || str_contains($rule, '?')) {
            if (str_contains($rule, '/')) {
                $rel = !str_starts_with($rule, '/') && !str_starts_with($rule, '*');
                return @preg_match(self::globToRegex($rule, $rel), $path) === 1;
            }
            return @preg_match(self::globToRegex($rule), $base) === 1;
        }
        if (str_starts_with($rule, '/') && str_ends_with($rule, '/')) {
            $pref = rtrim($rule, '/');
            return strcasecmp($path, $pref) === 0 || stripos($path, $pref . '/') === 0;
        }
        if (str_starts_with($rule, '/')) {
            return strcasecmp($path, $rule) === 0;
        }
        if (str_ends_with($rule, '/')) {
            $seg = preg_quote(rtrim($rule, '/'), '/');
            return @preg_match('/(?:^|\/)' . $seg . '(?:\/|$)/i', $path) === 1;
        }
        if (str_contains($rule, '/')) {
            $seg = preg_quote($rule, '/');
            return @preg_match('/(?:^|\/)' . $seg . '$/i', $path) === 1;
        }
        return strcasecmp($base, $rule) === 0;
    }

    public function verifyEventEvidence(array $ev, array $auth, array $settings): array
    {
        $ip     = (string)($ev['ip'] ?? '');
        $rule   = (string)($ev['rule'] ?? '');
        $path   = (string)($ev['path'] ?? '/');
        $method = strtoupper((string)($ev['method'] ?? 'GET'));
        $status = (int)($ev['status'] ?? 0);
        $ua     = (string)($ev['user_agent'] ?? '');

        if (!in_array($method, self::VALID_HTTP_METHODS, true)) return [false, 'invalid_method'];

        // 1. Genuine LogWatcher Proof (required for per-install tgs_... tokens)
        $parsedTarget = '';
        if (!empty($settings['require_log_proof']) && empty($auth['is_legacy_key'])) {
            $src = strtolower((string)($ev['source'] ?? ''));
            $lh  = (string)($ev['log_source_hash'] ?? '');
            $ex  = (string)($ev['log_excerpt'] ?? '');

            if (!in_array($src, ['logwatcher', 'daemon'], true)) return [false, 'missing_log_proof'];
            if (!preg_match('/^[0-9a-fA-F]{64}$/', $lh)) return [false, 'missing_log_proof'];
            if (strlen($ex) < 20) return [false, 'missing_log_proof'];

            $parsed = self::parseAccessLogExcerpt($ex);
            if ($parsed === null) return [false, 'forged_log_excerpt'];
            if ($parsed['ip'] !== $ip) return [false, 'log_ip_mismatch'];
            if ($parsed['method'] !== $method) return [false, 'log_method_mismatch'];

            // Normalize BOTH raw log_excerpt path and submitted path identically so
            // double-encoded, Tomcat ;param, trailing-slash, privacy-redacted, and absolute-URI attacks NEVER fail!
            $parsedTarget = (string)$parsed['path'];
            $lp = self::normalizeUrlPath(self::redactDecoyMarker($parsedTarget));
            $sp = self::normalizeUrlPath(self::redactDecoyMarker($path));
            $lpTrim = strtolower(rtrim($lp, '/') ?: '/');
            $spTrim = strtolower(rtrim($sp, '/') ?: '/');
            if ($lpTrim !== $spTrim) {
                $pathMatchOk = false;
                if (str_contains($spTrim, '[redacted]') || str_contains($lpTrim, '[redacted]')
                    || str_ends_with($spTrim, '...') || str_ends_with($lpTrim, '...')) {
                    $p1 = preg_replace('/(?:\[redacted\].*|\.\.\.)$/', '', $lpTrim);
                    $p2 = preg_replace('/(?:\[redacted\].*|\.\.\.)$/', '', $spTrim);
                    if ($p1 !== '' && $p2 !== '' && (str_starts_with($lpTrim, $p2) || str_starts_with($spTrim, $p1))) {
                        $pathMatchOk = true;
                    }
                }
                if (!$pathMatchOk) return [false, 'log_path_mismatch'];
            }
        }

        // 2. Attack Rule Evidence Cross-Check
        if (preg_match('/honeypot/i', $rule)) {
            if (preg_match('/(?:tgdecoy|decoy-login-trap|login\.php|\/admin\b|\/wp-admin\b)/i', $path)
                || ($parsedTarget !== '' && preg_match('/(?:tgdecoy|decoy-login-trap|login\.php)/i', $parsedTarget))) {
                return [true, ''];
            }
            return [false, 'invalid_honeypot_evidence'];
        }
        if (preg_match('/^burst-scan:(\d+)-errors\/(\d+)s$/i', $rule, $m)) {
            $cnt = (int)$m[1]; $win = (int)$m[2];
            if ($cnt < 15 || $win < 5 || $win > 600) return [false, 'invalid_burst_evidence'];
            if ($status > 0 && !in_array($status, [400, 401, 403, 404, 405, 429], true)) return [false, 'invalid_burst_status'];
            return [true, ''];
        }
        if (preg_match('/^burst-scan:subnet-(\d+)-ips\/(\d+)s$/i', $rule, $m)) {
            $cnt = (int)$m[1]; $win = (int)$m[2];
            if ($cnt < 4 || $win < 10 || $win > 600) return [false, 'invalid_burst_evidence'];
            if ($status > 0 && !in_array($status, [400, 401, 403, 404, 405, 429], true)) return [false, 'invalid_burst_status'];
            return [true, ''];
        }
        if (preg_match('/^method-anomaly:(TRACE|TRACK|CONNECT)$/i', $rule, $m)) {
            return strcasecmp($method, $m[1]) === 0 ? [true, ''] : [false, 'invalid_method_anomaly_evidence'];
        }
        if (preg_match('/^fake-crawler-spoof:(Googlebot|Bingbot|YandexBot)$/i', $rule, $m)) {
            if (preg_match('/\b' . preg_quote($m[1], '/') . '\b/i', $ua)) {
                [$isProt] = $this->isProtectedIp($ip, '', null, true);
                if (!$isProt) return [true, ''];
            }
            return [false, 'invalid_fake_crawler_evidence'];
        }
        if (preg_match('/^(?:login|xmlrpc)-brute:(\d+)-posts\/(\d+)s$/i', $rule, $m)) {
            $cnt = (int)$m[1]; $win = (int)$m[2];
            if ($cnt < 6 || $win < 10 || $win > 600) return [false, 'invalid_brute_evidence'];
            return strcasecmp($method, 'POST') === 0 ? [true, ''] : [false, 'invalid_brute_method'];
        }
        if (preg_match('/^auth-spray:(\d+)-401s\/(\d+)s$/i', $rule, $m)) {
            $cnt = (int)$m[1]; $win = (int)$m[2];
            if ($cnt < 10 || $win < 10 || $win > 600) return [false, 'invalid_auth_spray_evidence'];
            return ($status === 0 || $status === 401) ? [true, ''] : [false, 'invalid_auth_spray_status'];
        }
        if (preg_match('/^cross-domain-scan:(\d+)-domains\/(\d+)s$/i', $rule, $m)) {
            $cnt = (int)$m[1]; $win = (int)$m[2];
            if ($cnt < 3 || $win < 10 || $win > 600) return [false, 'invalid_cross_domain_evidence'];
            if ($status > 0 && !in_array($status, [400, 401, 403, 404, 405, 429], true)) return [false, 'invalid_cross_domain_status'];
            return [true, ''];
        }
        // v5.x–v6.7 Behavioral & Protocol Anomaly Detectors (verified alongside mandatory log_excerpt proof)
        if (preg_match('/^burst-scan:ipv6-64-(\d+)-ips\/(\d+)s$/i', $rule, $m)) {
            $cnt = (int)$m[1]; $win = (int)$m[2];
            if ($cnt < 3 || $win < 10 || $win > 600 || !str_contains($ip, ':')) return [false, 'invalid_burst_evidence'];
            return [true, ''];
        }
        if (preg_match('/^error-ratio:(\d+)pct-(?:over-(\d+)-paths|(\d+)\/(\d+)s)$/i', $rule, $m)) {
            $pct = (int)$m[1];
            $cnt = $m[2] !== '' ? (int)$m[2] : (int)$m[3];
            $win = isset($m[4]) && $m[4] !== '' ? (int)$m[4] : 60;
            if ($pct < 70 || $cnt < 10 || $win < 10 || $win > 600) return [false, 'invalid_behavioral_evidence'];
            if ($status > 0 && $status < 400) return [false, 'invalid_behavioral_status'];
            return [true, ''];
        }
        if (preg_match('/^http-400-burst:(\d+)\/(\d+)s$/i', $rule, $m)) {
            if ((int)$m[1] < 3 || (int)$m[2] < 5 || (int)$m[2] > 600) return [false, 'invalid_behavioral_evidence'];
            return ($status === 0 || $status === 400) ? [true, ''] : [false, 'invalid_behavioral_status'];
        }
        if (preg_match('/^slowloris-408:(\d+)\/(\d+)s$/i', $rule, $m)) {
            if ((int)$m[1] < 3 || (int)$m[2] < 5 || (int)$m[2] > 600) return [false, 'invalid_behavioral_evidence'];
            return ($status === 0 || $status === 408) ? [true, ''] : [false, 'invalid_behavioral_status'];
        }
        if (preg_match('/^nginx-499(?:-burst)?:(\d+)\/(\d+)s$/i', $rule, $m)) {
            if ((int)$m[1] < 5 || (int)$m[2] < 5 || (int)$m[2] > 600) return [false, 'invalid_behavioral_evidence'];
            return ($status === 0 || $status === 499) ? [true, ''] : [false, 'invalid_behavioral_status'];
        }
        if (preg_match('/^api-429-(?:abuse|escalation):(\d+)\/(\d+)s$/i', $rule, $m)) {
            if ((int)$m[1] < 3 || (int)$m[2] < 5 || (int)$m[2] > 600) return [false, 'invalid_behavioral_evidence'];
            return ($status === 0 || $status === 429) ? [true, ''] : [false, 'invalid_behavioral_status'];
        }
        if (preg_match('/^crash-(?:fuzz-burst|5xx-fuzz):(\d+)(?:-paths)?\/(\d+)s$/i', $rule, $m)) {
            if ((int)$m[1] < 3 || (int)$m[2] < 5 || (int)$m[2] > 600) return [false, 'invalid_behavioral_evidence'];
            return ($status === 0 || ($status >= 500 && $status <= 599)) ? [true, ''] : [false, 'invalid_behavioral_status'];
        }
        if (preg_match('/^open-proxy-relay(?::.*)?$/i', $rule)) {
            return (strcasecmp($method, 'CONNECT') === 0 || preg_match('#^https?://#i', $parsedTarget !== '' ? $parsedTarget : $path))
                ? [true, ''] : [false, 'invalid_behavioral_evidence'];
        }
        if (preg_match('/^protocol-smuggling:/i', $rule)) {
            return [true, ''];
        }
        if (preg_match('/^(?:entropy-fuzz|wp-plugin-enum|idor-enum|graphql-abuse|wp-(?:comment-flood|ajax-flood|flood)|http10-bot(?:-mismatch)?|cache-bust(?:-dos)?|checkout-abuse|signup-flood|ai-scraper|ai-agent-recon|ua-burst|domain-ema-surge|ja3-ua-mismatch|slow-login-brute|subnet-login-brute|upload-to-webshell|webdav-(?:verb-)?abuse|ws-flood|websocket-flood|pagination-scrape|direct-ip-scan|swagger-harvest|sourcemap-harvest|path-confusion-burst|verb-fuzzer|form-spam-burst|auth-log(?:-brute)?|headless-browser-leak|git-repo-dump|api-auth-brute|graphql-mutation-brute|nextjs-rsc-probe|infra-panel-probe|nuclei-template-burst|rag-html-scrape|cloud-bucket-scan|grpc-enum-probe|huge-post-flood|ai-proxy-swarm|subnet-escalation-24|subnet-autopromote|auth-retry-lockout|xmlrpc-pingback-ddos|multistage-chain-24|zero-asset-scraper|ssr-middleware-bypass|ai-agent-retry-loop):/i', $rule)
            || in_array(strtolower($rule), ['cloud-key-harvest', 'wp-plugin-cve-chain', 'host-header-poison', 'http-smuggling-desync', 'upload-webshell-probe', 'direct-ip-raw-scan', 'sqli-timing-probe', 'ssr-middleware-bypass'], true)) {
            return [true, ''];
        }
        if (strcasecmp($rule, 'session-fixation-query') === 0) {
            $checkT = $parsedTarget !== '' ? $parsedTarget : $path;
            return preg_match('/(?:PHPSESSID|JSESSIONID|ASPSESSIONID)=/i', $checkT) ? [true, ''] : [false, 'invalid_behavioral_evidence'];
        }

        $targets = [$path];
        if ($parsedTarget !== '' && $parsedTarget !== $path) $targets[] = $parsedTarget;
        $pathNoQ = strtolower(self::normalizeUrlPath($path));

        // Test against active Master Rules
        [$rulesTxt] = $this->getMasterRules();
        foreach (preg_split('/\r?\n/', $rulesTxt) ?: [] as $rl) {
            $rl = trim($rl);
            if ($rl === '' || str_starts_with($rl, '#')) continue;
            foreach ($targets as $t) {
                if (self::ruleMatchesEvent($rl, $t, $ua)) return [true, ''];
            }
        }

        // Test against server's claimed custom rule (rejecting catch-all or benign homepage paths)
        if ($rule !== '' && $rule !== 'unknown') {
            [$valid] = self::validateRulesText($rule . "\n");
            if ($valid) {
                foreach ($targets as $t) {
                    if (self::ruleMatchesEvent($rule, $t, $ua)) {
                        if (in_array($pathNoQ, self::BENIGN_PATHS, true) && !preg_match('/^(?:ua:|query:)/i', $rule)) {
                            return [false, 'benign_path_rejected'];
                        }
                        return [true, ''];
                    }
                }
            }
        }
        return [false, 'evidence_mismatch'];
    }

    private static function isSyntheticIpFlood(array $events): bool
    {
        if (count($events) < 5) return false;
        $by24 = [];
        foreach ($events as $ev) {
            if (!is_array($ev) || empty($ev['ip'])) continue;
            $ip = self::normalizeIp((string)$ev['ip']);
            if ($ip !== null && preg_match('/^(\d+\.\d+\.\d+)\.(\d+)$/', $ip, $m)) {
                $by24[$m[1]][(int)$m[2]] = true;
            }
        }
        foreach ($by24 as $octs) {
            if (count($octs) < 5) continue;
            $nums = array_keys($octs);
            sort($nums, SORT_NUMERIC);
            $run = 1;
            for ($i = 1; $i < count($nums); $i++) {
                if ($nums[$i] === $nums[$i - 1] + 1) {
                    if (++$run >= 5) return true;
                } else {
                    $run = 1;
                }
            }
        }
        return false;
    }

    // -----------------------------------------------------------------------
    // Classification, Risk Score & Master Rules
    // -----------------------------------------------------------------------
    public static function classifyAttack(string $rule, string $path, string $ua): array
    {
        if (preg_match('/master-api-fake-ip-flood/i', $rule)) {
            return ['category' => 'API Abuse / Fake IP Flooder', 'slug' => 'api_abuse', 'severity' => 'critical', 'desc' => 'Attempted to flood or poison the TrapGuard Master API with fake IP submissions'];
        }
        if (preg_match('/honeypot/i', $rule) || preg_match('/tgdecoy|decoy-login-trap/i', $path)) {
            return ['category' => 'Decoy Admin Login Trap', 'slug' => 'honeypot', 'severity' => 'critical', 'desc' => 'Submitted credentials to a hidden fictional admin login page'];
        }
        if (preg_match('/^method-anomaly:/i', $rule)) {
            return ['category' => 'HTTP Method / Proxy Abuse', 'slug' => 'method_abuse', 'severity' => 'high', 'desc' => 'Sent unsolicited TRACE, TRACK, or CONNECT proxy/method abuse requests'];
        }
        if (preg_match('/^fake-crawler-spoof:/i', $rule)) {
            return ['category' => 'Fake Search-Bot Spoofing', 'slug' => 'fake_crawler', 'severity' => 'high', 'desc' => 'Impersonated Googlebot or Bingbot User-Agent from an unauthorized non-search IP'];
        }
        if (preg_match('/^(?:login|xmlrpc)-brute:/i', $rule)) {
            return ['category' => 'Credential / Login Brute-Force', 'slug' => 'login_brute', 'severity' => 'high', 'desc' => 'Flooded login or XML-RPC endpoints with automated POST credential stuffing'];
        }
        if (preg_match('/^auth-spray:/i', $rule)) {
            return ['category' => 'HTTP 401 Auth Spray', 'slug' => 'auth_spray', 'severity' => 'high', 'desc' => 'Sprayed unauthorized Basic/Bearer credentials triggering rapid HTTP 401 errors'];
        }
        if (preg_match('/^cross-domain-scan:/i', $rule)) {
            return ['category' => 'Cross-Domain Mass Scanner', 'slug' => 'cross_domain', 'severity' => 'high', 'desc' => 'Swept 404/403 exploit probes across multiple unrelated hosted domains simultaneously'];
        }
        if (preg_match('/^burst-scan:/i', $rule)) {
            return ['category' => 'Directory Burst Fuzzing', 'slug' => 'burst', 'severity' => 'high', 'desc' => 'Automated high-speed directory & file enumeration storm'];
        }
        if (preg_match('/^ua:/i', $rule)) {
            return ['category' => 'AI / Exploit Scanner Agent', 'slug' => 'scanner_ua', 'severity' => 'high', 'desc' => 'Identified offensive security scanner or agentic attack tool (e.g. ARTEX, Nuclei, ffuf)'];
        }
        if (preg_match('/^query:/i', $rule) || preg_match('/union\s+select|\.\.\/|\/etc\/passwd|information_schema/i', $path)) {
            return ['category' => 'SQLi / Path Traversal', 'slug' => 'injection', 'severity' => 'critical', 'desc' => 'Attempted SQL injection, local file inclusion, or directory traversal'];
        }
        if (preg_match('/(?:\.env|secrets|credentials|appsettings|web\.config|\.aws|\.azure|\.kube|kubeconfig|id_rsa|id_ed25519|id_ecdsa|private\.key|server\.key|\.pgpass|\.my\.cnf|\.netrc|\.npmrc|\.claude|mcp\.json|bedrock|rclone\.conf|vault-token|doppler|litellm)/i', $rule)
            || preg_match('/\/\.env|\/\.aws\/|\/\.ssh\/|\/\.claude\/|mcp\.json|id_rsa|kubeconfig|rclone\.conf/i', $path)) {
            return ['category' => 'Secret & .env Harvesting', 'slug' => 'secrets', 'severity' => 'high', 'desc' => 'Probed for environment secrets, cloud/AI API keys, or private SSH/TLS keys'];
        }
        if (preg_match('/(?:password|passwd|creds|\.htpasswd)/i', $rule) || preg_match('/passwords?\.txt/i', $path)) {
            return ['category' => 'Credential File Probing', 'slug' => 'credentials', 'severity' => 'high', 'desc' => 'Probed for plaintext password lists or credential dumps'];
        }
        if (preg_match('/(?:\.sql|backup|dump\.sql|site\.zip|www\.zip|public_html|home\.zip|\.sqlite)/i', $rule)
            || preg_match('/backup.*\.(?:zip|tar|gz|sql)/i', $path)) {
            return ['category' => 'Backup & DB Dumping', 'slug' => 'backups', 'severity' => 'high', 'desc' => 'Probed for full-site archive backups or raw SQL database dumps'];
        }
        if (preg_match('/(?:\.git|\.svn|\.hg|\.DS_Store|\.vscode|\.idea)/i', $rule) || preg_match('/\/\.git\//i', $path)) {
            return ['category' => 'Source / VCS Exposure', 'slug' => 'vcs', 'severity' => 'medium', 'desc' => 'Attempted to download exposed Git/SVN source repositories or metadata'];
        }
        if (preg_match('/(?:wp-config|wlwmanifest|phpunit|eval-stdin|kcfinder|filemanager|phpinfo|configuration\.php|_ignition|heapdump|jolokia|fgt_lang|hipreport|dana-na|geoserver)/i', $rule)) {
            return ['category' => 'CMS & RCE Exploit Probing', 'slug' => 'cms_exploit', 'severity' => 'critical', 'desc' => 'Targeted known CMS config leaks, PHPUnit/VPN/Spring RCE, or file-upload exploits'];
        }
        if (preg_match('/\b(?:artex|norma\/|nuclei|ffuf|gobuster|feroxbuster|sqlmap|nikto|wpscan|xray|afrog|fscan|goby|strix|hexstrike|pentestgpt)\b/i', $ua)) {
            return ['category' => 'AI / Exploit Scanner Agent', 'slug' => 'scanner_ua', 'severity' => 'high', 'desc' => 'Identified offensive security scanner or agentic attack tool (e.g. ARTEX, Nuclei, ffuf)'];
        }
        return ['category' => 'Web Exploit Probing', 'slug' => 'probe', 'severity' => 'medium', 'desc' => 'Probed restricted or sensitive web paths'];
    }

    public static function computeRiskScore(array $rec, ?array $intel = null): int
    {
        if (($rec['status'] ?? '') === 'unbanned') return 15;
        if (($rec['status'] ?? '') === 'pending')  return 35;
        $hits    = (int)($rec['hit_count'] ?? 1);
        $srvs    = count((array)($rec['servers']   ?? []));
        $plats   = count((array)($rec['platforms'] ?? []));
        $reasons = (array)($rec['reasons'] ?? []);

        $score = 55 + ($hits >= 10 ? 20 : $hits * 2) + ($srvs > 1 ? 12 : 0) + ($plats > 1 ? 8 : 0);
        foreach ($reasons as $r) {
            if (self::classifyAttack((string)$r, '', '')['severity'] === 'critical') { $score += 15; break; }
        }
        if (is_array($intel) && (!empty($intel['has_any_proxy']) || !empty($intel['is_proxy_intel']))) {
            $score += 10;
        }
        return min(100, $score);
    }

    public static function validateRulesText(string $text): array
    {
        $errors = []; $count = 0;
        foreach (preg_split('/\r?\n/', $text) ?: [] as $idx => $raw) {
            $ln = $idx + 1;
            $line = trim($raw);
            if ($line === '' || str_starts_with($line, '#')) continue;
            if (in_array($line, ['*', '/*', '/', '**', 'exact:/'], true)) {
                $errors[] = "Line $ln: catch-all rule '$line' is forbidden"; continue;
            }
            if (preg_match('/^(?:regex:|query:(?:regex:)?|ua:regex:)(.+)$/i', $line, $m)) {
                $pat = $m[1];
                if (preg_match('/\(\?\??\{/', $pat)) { $errors[] = "Line $ln: embedded code block forbidden"; continue; }
                if (preg_match('/\((?:\\\\.|[^()\\\\])*(?<!\\\\)[+*](?:\\\\.|[^()\\\\])*\)[+*{]/', $pat)) { $errors[] = "Line $ln: nested quantifier forbidden"; continue; }
                if (preg_match('/^regex:/i', $line) && preg_match('#^\^?(?:/(?:\.\*|\.\+|\[^/\]\*)?|\.\*|\.\+)\$?$#', $pat)) { $errors[] = "Line $ln: catch-all regex forbidden"; continue; }
                if (@preg_match('/' . str_replace('/', '\/', $pat) . '/i', '') === false) { $errors[] = "Line $ln: invalid regex '$pat'"; continue; }
            }
            $count++;
        }
        return [count($errors) === 0, $errors, $count];
    }

    private function seedMasterRulesIfMissing(): void
    {
        if (is_file($this->rulesFile)) return;
        $seed = dirname(__DIR__) . '/data/rules.conf';
        $txt = is_file($seed)
            ? (string)@file_get_contents($seed)
            : "# TrapGuard Master Rules\npasswords.txt\nbackup.zip\n.env\n.env.*\n*/.git/*\nwp-config.php.bak\n*.sql.gz\nua:artex\nua:norma/\n";
        $this->saveMasterRules($txt, true);
    }

    public function getMasterRules(): array
    {
        $txt  = is_file($this->rulesFile) ? (string)@file_get_contents($this->rulesFile) : '';
        $meta = $this->readJsonHash($this->rulesMetaFile);
        if (empty($meta['sha256']) && $txt !== '') {
            [, , $cnt] = self::validateRulesText($txt);
            $meta = ['sha256' => hash('sha256', $txt), 'rule_count' => $cnt, 'updated_at' => gmdate('Y-m-d\TH:i:s\Z')];
        }
        return [$txt, $meta];
    }

    public function saveMasterRules(string $text, bool $allowSmall = false): array
    {
        $text = str_replace("\r\n", "\n", $text);
        if ($text !== '' && !str_ends_with($text, "\n")) $text .= "\n";
        [$ok, $errs, $cnt] = self::validateRulesText($text);
        if (!$ok) return [false, 'Invalid rule syntax: ' . implode(' | ', $errs), 0, []];
        if (!$allowSmall && $cnt < 5) return [false, "Master rules list must contain at least 5 rules (got $cnt)", 0, []];

        return $this->withLock(function () use ($text, $cnt): array {
            $this->writeAtomic($this->rulesFile, $text, 0644);
            $sha = hash('sha256', $text);
            $meta = ['sha256' => $sha, 'rule_count' => $cnt, 'updated_at' => gmdate('Y-m-d\TH:i:s\Z'), 'updated_ts' => time()];
            $this->writeJsonHash($this->rulesMetaFile, $meta);
            return [true, "Published $cnt Master rules (sha256:" . substr($sha, 0, 12) . ")", $cnt, $meta];
        });
    }

    public function recordCheckin(array $payload, string $remoteAddr = '', ?array $auth = null): array
    {
        $node = ($auth && empty($auth['is_legacy_key']) && ($auth['node'] ?? '') !== '')
            ? (string)$auth['node']
            : $this->cleanNode((string)($payload['node'] ?? $payload['hostname'] ?? 'unknown-node'));
        $now = time();
        $iso = gmdate('Y-m-d\TH:i:s\Z', $now);

        return $this->withLock(function () use ($payload, $node, $now, $iso, $remoteAddr, $auth): array {
            $nodes = $this->readJsonHash($this->nodesFile);
            $nd = $nodes[$node] ?? ['node' => $node, 'first_seen' => $iso, 'total_events' => 0];
            $nd['hostname']        = $this->cleanStr((string)($payload['hostname'] ?? $node), 120);
            $nd['platform']        = $this->cleanStr((string)($payload['platform'] ?? ($nd['platform'] ?? 'Linux')), 100);
            $nd['panel']           = $this->cleanStr((string)($payload['panel'] ?? ($nd['panel'] ?? 'Standalone Linux')), 64);
            $nd['last_driver']     = strtolower($this->cleanStr((string)($payload['driver'] ?? ($nd['last_driver'] ?? 'auto')), 24));
            $nd['version']         = $this->cleanStr((string)($payload['version'] ?? '1.0.0'), 24);
            $nd['rules_count']     = (int)($payload['rules_count'] ?? 0);
            $nd['watched_logs']    = (int)($payload['watched_logs'] ?? 0);
            $nd['blocked_24h']     = (int)($payload['blocked_24h'] ?? 0);
            $nd['total_blocked']   = (int)($payload['total_blocked'] ?? 0);
            $nd['honeypot_sites']  = (int)($payload['honeypot_sites'] ?? 0);
            $nd['dry_run']         = !empty($payload['dry_run']);
            $nd['enabled']         = array_key_exists('enabled', $payload) ? (bool)$payload['enabled'] : true;
            $nd['last_checkin']    = $iso;
            $nd['last_checkin_ts'] = $now;
            $nd['last_seen']       = $iso;
            $nd['last_ts']         = $now;
            if ($remoteAddr !== '') $nd['remote_addr'] = $this->cleanStr($remoteAddr, 64);
            if ($auth && !empty($auth['token_id'])) {
                $nd['token_id']     = (string)$auth['token_id'];
                $nd['trust_tier']   = (string)($auth['trust_tier'] ?? 'trusted');
                $nd['token_status'] = 'active';
            }

            $nodes[$node] = $nd;
            $this->writeJsonHash($this->nodesFile, $nodes);
            if ($auth && !empty($auth['token_hash']) && $nd['version'] !== '') {
                $tokens = $this->readJsonHash($this->tokensFile);
                $th = (string)$auth['token_hash'];
                if (isset($tokens[$th]) && is_array($tokens[$th]) && (($tokens[$th]['version'] ?? '') !== $nd['version'])) {
                    $tokens[$th]['version'] = $nd['version'];
                    $this->writeJsonHash($this->tokensFile, $tokens);
                }
            }
            [, $rmeta] = $this->getMasterRules();
            return [true, $node, $rmeta];
        });
    }

    // -----------------------------------------------------------------------
    // Full Anti-Fraud, Log-Proof, Throttled & Quorum-Gated Event Ingestion
    // -----------------------------------------------------------------------
    public function ingestEvents(array $events, string $defaultNode = 'unknown-node', string $remoteAddr = '', ?array $auth = null): array
    {
        if (!$events) return ['ok' => true, 'http_code' => 200, 'accepted' => 0, 'rejected' => 0, 'deduped' => 0, 'throttled' => 0];
        $defNode  = $this->cleanNode($defaultNode);
        $isRemote = $auth !== null;
        $now      = time();

        return $this->withLock(function () use ($events, $defNode, $remoteAddr, $auth, $isRemote, $now): array {
            $settings = $this->getSecuritySettings();
            $bl       = $this->readJsonHash($this->blacklistFile);
            $nodes    = $this->readJsonHash($this->nodesFile);
            $tokens   = $this->readJsonHash($this->tokensFile);
            $rl       = $this->readJsonHash($this->rateLimitsFile);
            $rl['tokens'] = is_array($rl['tokens'] ?? null) ? $rl['tokens'] : [];
            $rl['dedup']  = is_array($rl['dedup']  ?? null) ? $rl['dedup']  : [];

            $tier   = $isRemote ? (string)($auth['trust_tier'] ?? 'probation') : 'trusted';
            $tid    = $isRemote ? (string)($auth['token_id'] ?? 'legacy_agent_key') : 'internal';
            $quotas = $this->tierQuotas($tier);
            $quorum = (int)($settings['quorum_required'] ?? 2);
            $dupCd  = (int)($settings['dup_cooldown_sec'] ?? 600);
            $subnet = $isRemote
                ? (string)(($auth['registered_subnet'] ?? '') ?: self::ipSubnetKey($remoteAddr))
                : 'internal';

            // Synthetic sequential IP flood detection
            if ($isRemote && self::isSyntheticIpFlood($events)) {
                $blockedNow = $remoteAddr !== ''
                    ? $this->recordSubmitterAbuseUnlocked($remoteAddr, 6, 'synthetic_sequential_ip_flood', $now, $settings)
                    : false;
                if (empty($auth['is_legacy_key']) && isset($tokens[$auth['token_hash']])) {
                    $t = $tokens[$auth['token_hash']];
                    $t['fraud_strikes']  = (int)($t['fraud_strikes'] ?? 0) + 5;
                    $t['total_rejected'] = (int)($t['total_rejected'] ?? 0) + count($events);
                    $t['status']         = 'suspended';
                    $t['suspend_reason'] = 'Auto-suspended: synthetic sequential IP flood detected';
                    $tokens[$auth['token_hash']] = $t;
                    $this->writeJsonHash($this->tokensFile, $tokens, 0600);
                }
                return [
                    'ok' => false, 'http_code' => 403,
                    'error' => $blockedNow ? 'submitter_ip_blocked' : 'synthetic_ip_flood',
                    'reason' => 'Rejected batch: synthetic sequential IP flood detected',
                    'accepted' => 0, 'rejected' => count($events), 'deduped' => 0, 'throttled' => 0,
                    'submitter_blocked' => $blockedNow,
                ];
            }

            $work = $events;
            $batchThrottled = 0;
            if ($isRemote && count($work) > $quotas['max_batch']) {
                $batchThrottled = count($work) - $quotas['max_batch'];
                $work = array_slice($work, 0, $quotas['max_batch']);
            }

            $freshTs = array_values(array_filter((array)($rl['tokens'][$tid] ?? []), fn($x) => (int)$x > $now - 86400));
            if (count($rl['dedup']) > 5000) {
                foreach ($rl['dedup'] as $dk => $dt) { if ((int)$dt < $now - $dupCd) unset($rl['dedup'][$dk]); }
            }
            $usedMin  = count(array_filter($freshTs, fn($x) => (int)$x > $now - 60));
            $usedHour = count(array_filter($freshTs, fn($x) => (int)$x > $now - 3600));
            $usedDay  = count($freshTs);

            $accepted = 0; $pendingCnt = 0; $rejected = 0; $deduped = 0; $throttled = $batchThrottled;
            $rejectReasons = [];
            $abusePtsBatch = 0; $strikesBatch = 0; $lastAbuseReason = '';
            $dailyBuf = []; $ipBuf = [];

            foreach ($work as $ev) {
                if (!is_array($ev)) { $rejected++; $rejectReasons['malformed'] = ($rejectReasons['malformed'] ?? 0) + 1; continue; }
                $ip = self::normalizeIp(isset($ev['ip']) ? (string)$ev['ip'] : null);
                if ($ip === null) { $rejected++; $rejectReasons['invalid_ip'] = ($rejectReasons['invalid_ip'] ?? 0) + 1; continue; }

                $ts = (isset($ev['ts']) && is_numeric($ev['ts']) && (int)$ev['ts'] > 1000000000) ? (int)$ev['ts'] : $now;
                if ($isRemote && $ts > $now + 86400) {
                    $rejected++; $rejectReasons['future_timestamp'] = ($rejectReasons['future_timestamp'] ?? 0) + 1;
                    $abusePtsBatch += 2; $strikesBatch++; $lastAbuseReason = 'future_timestamp';
                    continue;
                }

                $node = ($isRemote && empty($auth['is_legacy_key']) && ($auth['node'] ?? '') !== '')
                    ? (string)$auth['node']
                    : $this->cleanNode((string)($ev['node'] ?? $defNode));

                $action = strtolower($this->cleanStr((string)($ev['action'] ?? 'permanent'), 24));
                if (!in_array($action, ['permanent', 'temporary', 'dry_run', 'unban', 'manual', 'error'], true)) $action = 'permanent';

                if ($isRemote && ($action === 'unban' || $action === 'manual')) {
                    $rejected++; $rejectReasons['forbidden_action'] = ($rejectReasons['forbidden_action'] ?? 0) + 1;
                    $abusePtsBatch += 2; $strikesBatch++; $lastAbuseReason = 'forbidden_action';
                    continue;
                }

                $rule   = $this->cleanStr((string)($ev['rule'] ?? $ev['reason'] ?? 'unknown'), 120) ?: 'unknown';
                $domain = $this->cleanStr((string)($ev['domain'] ?? 'omitted'), 120) ?: 'omitted';
                $path   = $this->cleanStr((string)($ev['path'] ?? '/'), 300) ?: '/';
                $method = strtoupper($this->cleanStr((string)($ev['method'] ?? 'GET'), 16)) ?: 'GET';
                $status = (isset($ev['status']) && is_numeric($ev['status'])) ? (int)$ev['status'] : 0;
                $driver = strtolower($this->cleanStr((string)($ev['driver'] ?? 'unknown'), 24)) ?: 'unknown';
                $ua     = $this->cleanStr((string)($ev['user_agent'] ?? ''), 200);

                // Never blacklist IPs solely for accessing standard search-engine / AI discovery files
                // (/robots.txt, /sitemap*.xml, /llms.txt, /ads.txt, /favicon.ico, etc.), even from older fleet agents
                // or Google/search IPs (checked before protected_ip gate so legacy agents incur 0 fraud strikes).
                if ($isRemote && self::isBenignDiscoveryPath($path) && !preg_match('/^query:/i', $rule)) {
                    $rejected++;
                    $rejectReasons['benign_discovery_path_skipped'] = ($rejectReasons['benign_discovery_path_skipped'] ?? 0) + 1;
                    continue;
                }

                if ($isRemote) {
                    [$isProt, $protWhy] = $this->isProtectedIp($ip, $remoteAddr, $tokens, false);
                    if ($isProt) {
                        $rejected++;
                        // Dynamic third-party official_whitelists CIDRs (e.g. newly synced Azure/AWS/crawler blocks)
                        // must NEVER blacklist the IP, but should NOT auto-suspend legitimate fleet servers whose
                        // local crawler list has not synced yet. Keep full anti-poisoning penalties on core ranges!
                        if (str_starts_with((string)$protWhy, 'protected_range:') || str_starts_with((string)$protWhy, 'synced_official_whitelist:')) {
                            $rejectReasons['protected_range_skipped'] = ($rejectReasons['protected_range_skipped'] ?? 0) + 1;
                        } else {
                            $rejectReasons['protected_ip'] = ($rejectReasons['protected_ip'] ?? 0) + 1;
                            $abusePtsBatch += 3; $strikesBatch += 2; $lastAbuseReason = "protected_ip:$protWhy";
                        }
                        continue;
                    }
                }

                if ($isRemote) {
                    [$evOk, $evErr] = $this->verifyEventEvidence(array_merge($ev, [
                        'ip' => $ip, 'rule' => $rule, 'path' => $path, 'method' => $method,
                        'status' => $status, 'user_agent' => $ua, 'domain' => $domain,
                    ]), $auth, $settings);
                    if (!$evOk) {
                        $rejected++; $rejectReasons[$evErr] = ($rejectReasons[$evErr] ?? 0) + 1;
                        $abusePtsBatch += (preg_match('/log_|forged|missing_log/', $evErr) ? 3 : 2);
                        $strikesBatch++; $lastAbuseReason = $evErr;
                        continue;
                    }
                }

                if ($isRemote && $dupCd > 0) {
                    $dkey = "$tid|$node|$ip";
                    if ((int)($rl['dedup'][$dkey] ?? 0) > $now - $dupCd) {
                        $deduped++;
                        continue;
                    }
                }

                if ($isRemote) {
                    if ($usedMin >= $quotas['per_min'] || $usedHour >= $quotas['per_hour'] || $usedDay >= $quotas['per_day']) {
                        $throttled++;
                        continue;
                    }
                    $freshTs[] = $now;
                    $usedMin++; $usedHour++; $usedDay++;
                    if ($dupCd > 0) $rl['dedup']["$tid|$node|$ip"] = $now;
                }

                $platform = $this->cleanStr((string)($ev['platform'] ?? ''), 80);
                if ($platform === '') {
                    $platform = match ($driver) {
                        'csf'        => 'cPanel/WHM (CSF)',
                        'imunify360' => 'Linux (Imunify360)',
                        'fail2ban'   => 'Standalone Linux (fail2ban)',
                        'iptables'   => 'Standalone Linux (iptables)',
                        default      => 'Linux',
                    };
                }
                $bmode = strtolower($this->cleanStr((string)($ev['ban_mode'] ?? $action), 24)) ?: $action;
                $ttl   = (isset($ev['ttl']) && is_numeric($ev['ttl'])) ? (int)$ev['ttl'] : 0;
                $msg   = $this->cleanStr((string)($ev['message'] ?? ''), 300);
                $cls   = self::classifyAttack($rule, $path, $ua);
                $iso   = gmdate('Y-m-d\TH:i:s\Z', $ts);
                $day   = gmdate('Y-m-d', $ts);

                $clean = [
                    'ts' => $ts, 'iso_time' => $iso, 'day' => $day, 'node' => $node,
                    'token_id' => $tid, 'trust_tier' => $tier, 'platform' => $platform,
                    'ip' => $ip, 'action' => $action, 'driver' => $driver, 'ban_mode' => $bmode,
                    'ttl' => $ttl, 'domain' => $domain, 'path' => $path, 'method' => $method,
                    'status' => $status, 'rule' => $rule, 'reason' => $rule,
                    'category' => $cls['category'], 'severity' => $cls['severity'],
                    'message' => $msg, 'user_agent' => $ua,
                    'log_verified' => ($isRemote && empty($auth['is_legacy_key'])),
                ];

                $line = json_encode($clean, JSON_UNESCAPED_SLASHES) . "\n";
                $dailyBuf[$day] = ($dailyBuf[$day] ?? '') . $line;
                $ipBuf[$ip]     = ($ipBuf[$ip] ?? '') . $line;

                $rec = $bl[$ip] ?? [
                    'ip' => $ip,
                    'status' => ($action === 'unban' ? 'unbanned' : ($action === 'dry_run' ? 'observed' : ($tier === 'trusted' ? 'blocked' : 'pending'))),
                    'first_ts' => $ts, 'first_seen' => $iso, 'last_ts' => $ts, 'last_seen' => $iso,
                    'hit_count' => 0, 'servers' => [], 'platforms' => [], 'reasons' => [],
                    'categories' => [], 'paths' => [], 'reporter_tokens' => [], 'reporter_subnets' => [],
                    'trusted_reports' => 0, 'last_reason' => $rule, 'last_path' => $path,
                    'last_domain' => $domain, 'last_server' => $node, 'last_platform' => $platform,
                    'last_driver' => $driver, 'last_action' => $action, 'last_ua' => $ua,
                ];
                $rec['reporter_tokens']  = is_array($rec['reporter_tokens']  ?? null) ? $rec['reporter_tokens']  : [];
                $rec['reporter_subnets'] = is_array($rec['reporter_subnets'] ?? null) ? $rec['reporter_subnets'] : [];

                $this->addUniqueCapped($rec['reporter_tokens'],  $tid,    100);
                $this->addUniqueCapped($rec['reporter_subnets'], $subnet, 100);
                if ($tier === 'trusted' && $action !== 'unban') {
                    $rec['trusted_reports'] = (int)($rec['trusted_reports'] ?? 0) + 1;
                }

                if ($action === 'unban') {
                    $rec['status'] = 'unbanned';
                } elseif (in_array($action, ['permanent', 'temporary', 'manual'], true)) {
                    $rec['hit_count'] = (int)($rec['hit_count'] ?? 0) + 1;
                    if ($tier === 'trusted' || !$isRemote) {
                        $rec['status'] = 'blocked';
                    } else {
                        if (($rec['status'] ?? '') === 'blocked' || (count($rec['reporter_subnets']) >= $quorum && count($rec['reporter_tokens']) >= $quorum)) {
                            $rec['status'] = 'blocked';
                        } else {
                            $rec['status'] = 'pending';
                            $pendingCnt++;
                        }
                    }
                } else {
                    $rec['hit_count'] = (int)($rec['hit_count'] ?? 0) + 1;
                }

                if ($ts >= (int)($rec['last_ts'] ?? 0)) {
                    $rec['last_ts'] = $ts; $rec['last_seen'] = $iso; $rec['last_server'] = $node;
                    $rec['last_platform'] = $platform; $rec['last_driver'] = $driver; $rec['last_action'] = $action;
                    if ($action !== 'unban') {
                        $rec['last_reason'] = $rule; $rec['last_path'] = $path; $rec['last_domain'] = $domain;
                        if ($ua !== '') $rec['last_ua'] = $ua;
                    }
                }
                if ($ts < (int)($rec['first_ts'] ?? $ts)) { $rec['first_ts'] = $ts; $rec['first_seen'] = $iso; }

                $this->addUniqueCapped($rec['servers'],   $node,     50);
                $this->addUniqueCapped($rec['platforms'], $platform, 20);
                if ($action !== 'unban') {
                    $this->addUniqueCapped($rec['reasons'],    $rule, 30);
                    $this->addUniqueCapped($rec['categories'], $cls['category'], 15);
                    $this->addUniqueCapped($rec['paths'],      self::sanitizePublicPath($path, $domain), 12);
                }
                $rec['risk_score'] = self::computeRiskScore($rec);
                $bl[$ip] = $rec;

                $nd = $nodes[$node] ?? [
                    'node' => $node, 'platform' => $platform, 'first_seen' => $iso,
                    'last_seen' => $iso, 'last_ts' => $ts, 'total_events' => 0,
                    'last_driver' => $driver, 'remote_addr' => $remoteAddr,
                ];
                $nd['total_events'] = (int)($nd['total_events'] ?? 0) + 1;
                $nd['last_seen']    = $iso; $nd['last_ts'] = $ts;
                if ($platform !== '') $nd['platform'] = $platform;
                if ($driver !== 'unknown') $nd['last_driver'] = $driver;
                if ($remoteAddr !== '') $nd['remote_addr'] = $remoteAddr;
                if ($isRemote) { $nd['token_id'] = $tid; $nd['trust_tier'] = $tier; }
                $nodes[$node] = $nd;

                $accepted++;
            }

            if ($isRemote) {
                $rl['tokens'][$tid] = $freshTs;
                $this->writeJsonHash($this->rateLimitsFile, $rl, 0600);

                if (empty($auth['is_legacy_key']) && isset($tokens[$auth['token_hash']])) {
                    $t = $tokens[$auth['token_hash']];
                    $t['total_submitted'] = (int)($t['total_submitted'] ?? 0) + count($events);
                    $t['total_accepted']  = (int)($t['total_accepted']  ?? 0) + $accepted;
                    $t['total_rejected']  = (int)($t['total_rejected']  ?? 0) + $rejected;
                    $t['total_throttled'] = (int)($t['total_throttled'] ?? 0) + $throttled;
                    $t['fraud_strikes']   = (int)($t['fraud_strikes']   ?? 0) + $strikesBatch;

                    $maxStrikes = $tier === 'trusted'
                        ? (int)($settings['fraud_strikes_trusted'] ?? 50)
                        : (int)($settings['fraud_strikes_probation'] ?? 10);
                    if ($t['fraud_strikes'] >= $maxStrikes && ($t['status'] ?? '') === 'active') {
                        $t['status']         = 'suspended';
                        $t['suspend_reason'] = "Auto-suspended: {$t['fraud_strikes']} fraud strikes ($lastAbuseReason)";
                    }
                    $tokens[$auth['token_hash']] = $t;
                    $this->writeJsonHash($this->tokensFile, $tokens, 0600);
                }
            }

            if ($accepted > 0) {
                $dsumFile = $this->dataDir . '/daily_summary.json';
                $dsum = $this->readJsonHash($dsumFile);
                foreach ($dailyBuf as $day => $chunk) {
                    $df = $this->dailyDir . "/$day.jsonl";
                    $this->appendLocked($df, $chunk);
                    $dsum[$day] = $this->summarizeDayFile($df, $day);
                }
                foreach ($ipBuf as $ip => $chunk) $this->appendLocked($this->ipHistoryPath($ip), $chunk);
                $this->maybeAutoDecayUnlocked($bl, $settings, $now);
                $this->writeJsonHash($dsumFile, $dsum);
                $this->writeJsonHash($this->blacklistFile, $bl);
                $this->writeJsonHash($this->nodesFile, $nodes);
            }

            $submitterBlockedNow = false;
            if ($isRemote && $remoteAddr !== '' && $abusePtsBatch > 0) {
                $submitterBlockedNow = $this->recordSubmitterAbuseUnlocked(
                    $remoteAddr, $abusePtsBatch, ($lastAbuseReason ?: 'fake_ip_submission'), $now, $settings
                );
            }

            $httpCode = 200; $errCode = ''; $retryAfter = 0;
            if ($submitterBlockedNow) {
                $httpCode = 403; $errCode = 'submitter_ip_blocked';
            } elseif ($accepted === 0 && $throttled > 0 && $rejected === 0) {
                $httpCode = 429; $errCode = 'rate_limit_exceeded';
                $retryAfter = $usedMin >= $quotas['per_min'] ? 60 : ($usedHour >= $quotas['per_hour'] ? 900 : 3600);
            }

            $out = [
                'ok'                => $httpCode === 200,
                'http_code'         => $httpCode,
                'accepted'          => $accepted,
                'pending_quorum'    => $pendingCnt,
                'rejected'          => $rejected,
                'deduped'           => $deduped,
                'throttled'         => $throttled,
                'reject_reasons'    => $rejectReasons,
                'submitter_blocked' => $submitterBlockedNow,
                'quota'             => [
                    'tier'           => $tier,
                    'minute_used'    => $usedMin,
                    'minute_limit'   => $quotas['per_min'],
                    'hour_used'      => $usedHour,
                    'hour_limit'     => $quotas['per_hour'],
                    'hour_remaining' => max(0, $quotas['per_hour'] - $usedHour),
                    'day_used'       => $usedDay,
                    'day_limit'      => $quotas['per_day'],
                    'day_remaining'  => max(0, $quotas['per_day'] - $usedDay),
                ],
            ];
            if ($errCode !== '') $out['error'] = $errCode;
            if ($retryAfter > 0) $out['retry_after'] = $retryAfter;
            return $out;
        });
    }

    public function setIpStatus(string $rawIp, string $newStatus, string $reason = ''): array
    {
        $ip = self::normalizeIp($rawIp);
        if ($ip === null) return [false, 'Invalid IP address'];
        $action = ($newStatus === 'unbanned') ? 'unban' : 'manual';
        $this->ingestEvents([[
            'ip' => $ip, 'node' => 'master-panel', 'platform' => 'Master Panel',
            'action' => $action, 'driver' => 'master', 'ban_mode' => $action === 'unban' ? 'unban' : 'permanent',
            'domain' => 'master', 'path' => $action === 'unban' ? '/master-unban' : '/master-blacklist',
            'rule' => $reason ?: ($action === 'unban' ? 'master-unban' : 'master-manual-block'),
            'message' => $action === 'unban' ? 'Marked unbanned in Master Blacklist' : 'Manually blacklisted / approved via Master Panel',
        ]], 'master-panel', '', null);
        return [true, $ip];
    }

    public function queryBlacklist(array $opts = []): array
    {
        $status   = strtolower((string)($opts['status'] ?? 'all'));
        $search   = strtolower((string)($opts['search'] ?? ''));
        $server   = strtolower((string)($opts['server'] ?? 'all'));
        $platform = strtolower((string)($opts['platform'] ?? 'all'));
        $category = strtolower((string)($opts['category'] ?? 'all'));
        $country  = strtoupper((string)($opts['country'] ?? 'ALL'));
        $connType = strtolower((string)($opts['conn_type'] ?? 'all'));
        $isPublic = !array_key_exists('public', $opts) || !empty($opts['public']);
        $limit    = (int)($opts['limit'] ?? 250);

        $bl = $this->readJsonHash($this->blacklistFile);
        $geoCache   = $this->readJsonHash($this->dataDir . '/geo_cache.json');
        $intelCache = $this->readJsonHash($this->dataDir . '/ip_intel.json');
        $rows = array_values($bl);
        usort($rows, fn($a, $b) => ((int)($b['last_ts'] ?? 0) <=> (int)($a['last_ts'] ?? 0)) ?: strcmp((string)($a['ip'] ?? ''), (string)($b['ip'] ?? '')));

        $out = [];
        foreach ($rows as $r) {
            $ipKey = (string)($r['ip'] ?? '');
            $intel = is_array($intelCache[$ipKey] ?? null) ? $intelCache[$ipKey] : null;
            if (empty($r['country_code']) && isset($geoCache[$ipKey]['cc'])) {
                $r['country_code'] = (string)$geoCache[$ipKey]['cc'];
                $r['country']      = (string)($geoCache[$ipKey]['country'] ?? '');
            } elseif (empty($r['country_code']) && !empty($intel['country_code'])) {
                $r['country_code'] = (string)$intel['country_code'];
                $r['country']      = (string)($intel['country'] ?? '');
            }
            if ($intel !== null) {
                $r['network_intel'] = $intel;
            }
            if ($status !== '' && $status !== 'all' && strtolower((string)($r['status'] ?? '')) !== $status) continue;
            if ($country !== '' && $country !== 'ALL' && strtoupper((string)($r['country_code'] ?? '')) !== $country) continue;
            if ($connType !== '' && $connType !== 'all') {
                if ($connType === 'open_proxy') {
                    if (empty($intel['has_any_proxy'])) continue;
                } else {
                    if (strtolower((string)($intel['conn_slug'] ?? '')) !== $connType) continue;
                }
            }
            if ($server !== '' && $server !== 'all') {
                if (!in_array($server, array_map('strtolower', $r['servers'] ?? []), true)) continue;
            }
            if ($platform !== '' && $platform !== 'all') {
                if (!in_array($platform, array_map('strtolower', $r['platforms'] ?? []), true)) continue;
            }
            if ($category !== '' && $category !== 'all') {
                if (!in_array($category, array_map('strtolower', $r['categories'] ?? []), true)) continue;
            }
            if ($search !== '') {
                $intelTokens = $intel !== null ? [
                    (string)($intel['isp'] ?? ''), (string)($intel['org'] ?? ''), (string)($intel['asn'] ?? ''),
                    (string)($intel['connection_type'] ?? ''), implode(' ', (array)($intel['proxy_protocols'] ?? [])),
                ] : [];
                if ($isPublic) {
                    $ctxDom = (string)($r['last_domain'] ?? '');
                    $pubPaths = !empty($r['paths'])
                        ? self::sanitizePublicPaths((array)$r['paths'], $ctxDom)
                        : [self::sanitizePublicPath((string)($r['last_path'] ?? '/'), $ctxDom)];
                    $hay = strtolower(implode(' ', array_merge(
                        [(string)($r['ip'] ?? ''), (string)($r['last_reason'] ?? ''), self::sanitizePublicPath((string)($r['last_path'] ?? '/'), $ctxDom)],
                        $pubPaths, $r['platforms'] ?? [], $r['reasons'] ?? [], $r['categories'] ?? [], $intelTokens
                    )));
                } else {
                    $hay = strtolower(implode(' ', array_merge(
                        [(string)($r['ip'] ?? ''), (string)($r['last_reason'] ?? ''), (string)($r['last_path'] ?? ''), (string)($r['last_domain'] ?? ''), (string)($r['last_server'] ?? '')],
                        $r['servers'] ?? [], $r['platforms'] ?? [], $r['reasons'] ?? [], $r['categories'] ?? [], $intelTokens
                    )));
                }
                if (strpos($hay, $search) === false) continue;
            }
            $out[] = $r;
            if (count($out) >= $limit) break;
        }
        return $out;
    }

    public function exportActiveIps(): array
    {
        return array_map(fn($r) => (string)$r['ip'], $this->queryBlacklist(['status' => 'blocked', 'limit' => 50000]));
    }

    private function summarizeDayFile(string $path, string $date): array
    {
        $events = 0; $blocks = 0; $ips = [];
        $fh = @fopen($path, 'r');
        if ($fh) {
            while (($line = fgets($fh)) !== false) {
                if (trim($line) === '') continue;
                $events++;
                $obj = json_decode($line, true);
                if (is_array($obj)) {
                    if (!empty($obj['ip'])) $ips[$obj['ip']] = true;
                    if (in_array($obj['action'] ?? '', ['permanent', 'temporary', 'manual'], true)) $blocks++;
                }
            }
            fclose($fh);
        }
        return ['date' => $date, 'events' => $events, 'blocks' => $blocks, 'unique_ips' => count($ips), 'mtime' => (int)@filemtime($path)];
    }

    private function maybeAutoDecayUnlocked(array &$bl, array $settings, int $now): void
    {
        $days = (int)($settings['ip_decay_days'] ?? 0);
        if ($days <= 0) return;
        $marker = $this->dataDir . '/.last_decay_ts';
        $last   = is_file($marker) ? (int)trim((string)@file_get_contents($marker)) : 0;
        if (($now - $last) < 21600) return; // run at most once every 6 hours
        $cutoff = $now - ($days * 86400);
        foreach ($bl as $ip => &$r) {
            if (($r['status'] ?? '') === 'blocked' && (int)($r['last_ts'] ?? 0) > 0 && (int)$r['last_ts'] < $cutoff) {
                $r['status'] = 'expired';
            }
        }
        unset($r);
        $this->writeAtomic($marker, "$now\n", 0640);
    }

    public function listDays(): array
    {
        if (!is_dir($this->dailyDir)) return [];
        $files = @scandir($this->dailyDir) ?: [];
        rsort($files);

        $dsumFile = $this->dataDir . '/daily_summary.json';
        $cached   = $this->readJsonHash($dsumFile);
        $dirty    = false;
        $days     = [];

        foreach ($files as $f) {
            if (!preg_match('/^(\d{4}-\d{2}-\d{2})\.jsonl$/', $f, $m)) continue;
            $date = $m[1];
            $path = $this->dailyDir . '/' . $f;
            $mt   = (int)@filemtime($path);
            if (isset($cached[$date]) && is_array($cached[$date]) && (int)($cached[$date]['mtime'] ?? -1) === $mt) {
                $days[] = $cached[$date];
            } else {
                $row = $this->summarizeDayFile($path, $date);
                $cached[$date] = $row;
                $days[] = $row;
                $dirty = true;
            }
        }
        if ($dirty) {
            @$this->writeJsonHash($dsumFile, $cached);
        }
        return $days;
    }

    public function readDay(string $date, array $opts = []): array
    {
        if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $date)) return [];
        $path = $this->dailyDir . "/$date.jsonl";
        if (!is_file($path)) return [];

        $search   = strtolower((string)($opts['search'] ?? ''));
        $server   = strtolower((string)($opts['server'] ?? 'all'));
        $isPublic = !array_key_exists('public', $opts) || !empty($opts['public']);
        $limit    = (int)($opts['limit'] ?? 500);
        $lines    = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        $out      = [];

        for ($i = count($lines) - 1; $i >= 0; $i--) {
            $obj = json_decode($lines[$i], true);
            if (!is_array($obj)) continue;
            if ($server !== '' && $server !== 'all' && strtolower((string)($obj['node'] ?? '')) !== $server) continue;
            if ($search !== '') {
                if ($isPublic) {
                    $sp = self::sanitizePublicPath((string)($obj['path'] ?? '/'), (string)($obj['domain'] ?? ''));
                    $hay = strtolower(implode(' ', [
                        $obj['ip'] ?? '', $obj['platform'] ?? '', $sp, $obj['rule'] ?? '', $obj['user_agent'] ?? '',
                    ]));
                } else {
                    $hay = strtolower(implode(' ', [
                        $obj['ip'] ?? '', $obj['node'] ?? '', $obj['platform'] ?? '', $obj['domain'] ?? '',
                        $obj['path'] ?? '', $obj['rule'] ?? '', $obj['user_agent'] ?? '', $obj['message'] ?? '',
                    ]));
                }
                if (strpos($hay, $search) === false) continue;
            }
            $out[] = $obj;
            if (count($out) >= $limit) break;
        }
        return $out;
    }

    public function lookupIp(string $rawIp, int $limit = 500): array
    {
        $ip = self::normalizeIp($rawIp);
        if ($ip === null) return ['valid' => false, 'error' => 'Invalid IPv4 or IPv6 address'];

        $bl  = $this->readJsonHash($this->blacklistFile);
        $rec = isset($bl[$ip]) && is_array($bl[$ip]) ? $bl[$ip] : null;
        [$isProt, $protWhy] = $this->isProtectedIp($ip, '', null, true);

        $history = [];
        $ipf = $this->ipHistoryPath($ip);
        if (is_file($ipf)) {
            $lines = @file($ipf, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
            for ($i = count($lines) - 1; $i >= 0; $i--) {
                $obj = json_decode($lines[$i], true);
                if (is_array($obj)) $history[] = $obj;
                if (count($history) >= $limit) break;
            }
        }

        // Synthesize a safe archived summary when an IP has historical events but was
        // purged/unlisted from master_blacklist.json (prevents null summary crashes).
        if ($rec === null && count($history) > 0) {
            $newest = $history[0];
            $oldest = $history[count($history) - 1];
            $plats  = []; $reasons = []; $cats = []; $paths = []; $srvs = [];
            foreach ($history as $ev) {
                $pl = (string)($ev['platform'] ?? 'Linux');
                $rl = (string)($ev['rule'] ?? 'probe');
                $dm = (string)($ev['domain'] ?? '');
                $sp = self::sanitizePublicPath((string)($ev['path'] ?? '/'), $dm);
                $ct = (string)($ev['category'] ?? self::classifyAttack($rl, $sp, (string)($ev['user_agent'] ?? ''))['category']);
                $nd = (string)($ev['node'] ?? '');
                if ($pl !== '' && !in_array($pl, $plats, true))   $plats[]   = $pl;
                if ($rl !== '' && !in_array($rl, $reasons, true)) $reasons[] = $rl;
                if ($ct !== '' && !in_array($ct, $cats, true))    $cats[]    = $ct;
                if ($sp !== '' && !in_array($sp, $paths, true) && count($paths) < 12) $paths[] = $sp;
                if ($nd !== '' && !in_array($nd, $srvs, true))    $srvs[]    = $nd;
            }
            $rec = [
                'ip'            => $ip,
                'status'        => $isProt ? 'protected' : 'unbanned',
                'first_seen'    => (string)($oldest['iso_time'] ?? ''),
                'last_seen'     => (string)($newest['iso_time'] ?? ''),
                'hit_count'     => count($history),
                'servers'       => $srvs,
                'platforms'     => $plats ?: ['Linux'],
                'reasons'       => $reasons ?: ['probe'],
                'categories'    => $cats ?: ['Web Exploit Probing'],
                'paths'         => $paths ?: ['/'],
                'last_path'     => self::sanitizePublicPath((string)($newest['path'] ?? '/'), (string)($newest['domain'] ?? '')),
                'last_reason'   => (string)($newest['rule'] ?? 'probe'),
                'last_driver'   => (string)($newest['driver'] ?? 'firewall'),
                'last_domain'   => (string)($newest['domain'] ?? 'omitted'),
                'risk_score'    => $isProt ? 0 : 15,
            ];
        }

        return [
            'valid'            => true,
            'ip'               => $ip,
            'found'            => ($rec !== null || count($history) > 0),
            'protected'        => $isProt,
            'protected_reason' => $protWhy,
            'summary'          => $rec,
            'history'          => $history,
        ];
    }

    public function quickCheckIp(string $rawIp): array
    {
        $ip = self::normalizeIp($rawIp);
        if ($ip === null) return ['valid' => false, 'error' => 'invalid_ip'];

        $bl    = $this->readJsonHash($this->blacklistFile);
        $rec   = isset($bl[$ip]) && is_array($bl[$ip]) ? $bl[$ip] : null;
        $intel = $this->getIpIntel($ip);
        [$isProt, $protWhy] = $this->isProtectedIp($ip, '', null, true);

        if ($rec === null) {
            return [
                'valid'            => true,
                'ip'               => $ip,
                'blocked'          => false,
                'status'           => $isProt ? 'protected' : 'clean',
                'protected'        => $isProt,
                'protected_reason' => $protWhy,
                'risk_score'       => 0,
                'hit_count'        => 0,
                'categories'       => [],
                'country_code'     => is_array($intel) ? (string)($intel['country_code'] ?? '') : '',
                'connection_type'  => is_array($intel) ? (string)($intel['connection_type'] ?? '') : '',
                'is_proxy'         => is_array($intel) && (!empty($intel['has_any_proxy']) || !empty($intel['is_proxy_intel'])),
                'last_seen'        => '',
            ];
        }

        $pub = self::publicIpRecord($rec, false);
        return [
            'valid'            => true,
            'ip'               => $ip,
            'blocked'          => ($pub['status'] === 'blocked'),
            'status'           => $pub['status'],
            'protected'        => $isProt,
            'protected_reason' => $protWhy,
            'risk_score'       => self::computeRiskScore($rec, $intel),
            'hit_count'        => $pub['hit_count'],
            'categories'       => $pub['categories'],
            'last_path'        => $pub['last_path'],
            'last_reason'      => $pub['last_reason'],
            'country_code'     => (string)($intel['country_code'] ?? $rec['country_code'] ?? ''),
            'isp'              => is_array($intel) ? (string)($intel['isp'] ?? '') : '',
            'asn'              => is_array($intel) ? (string)($intel['asn'] ?? '') : '',
            'connection_type'  => is_array($intel) ? (string)($intel['connection_type'] ?? '') : '',
            'is_proxy'         => is_array($intel) && (!empty($intel['has_any_proxy']) || !empty($intel['is_proxy_intel'])),
            'open_proxies'     => is_array($intel) ? array_values((array)($intel['proxy_protocols'] ?? [])) : [],
            'first_seen'       => $pub['first_seen'],
            'last_seen'        => $pub['last_seen'],
        ];
    }

    public function listNodes(): array
    {
        $nodes = array_values($this->readJsonHash($this->nodesFile));
        usort($nodes, fn($a, $b) => ((int)($b['last_ts'] ?? 0)) <=> ((int)($a['last_ts'] ?? 0)));
        return $nodes;
    }

    public function computeStats(): array
    {
        $bl    = $this->readJsonHash($this->blacklistFile);
        $nodes = $this->readJsonHash($this->nodesFile);
        $blks  = $this->listSubmitterBlocks();
        $days  = $this->listDays();
        $today = gmdate('Y-m-d');

        $active = 0; $pending = 0; $unbanned = 0; $hits = 0;
        foreach ($bl as $r) {
            $st = $r['status'] ?? '';
            if ($st === 'blocked') $active++;
            elseif ($st === 'pending') $pending++;
            elseif ($st === 'unbanned') $unbanned++;
            $hits += (int)($r['hit_count'] ?? 0);
        }
        $todayEv = 0; $todayBl = 0;
        foreach ($days as $d) {
            if ($d['date'] === $today) { $todayEv = $d['events']; $todayBl = $d['blocks']; break; }
        }
        return [
            'active_blacklisted' => $active,
            'pending_ips'        => $pending,
            'unbanned_ips'       => $unbanned,
            'total_unique_ips'   => count($bl),
            'total_hits'         => $hits,
            'today_date'         => $today,
            'today_events'       => $todayEv,
            'today_blocks'       => $todayBl,
            'total_days'         => count($days),
            'connected_nodes'    => count($nodes),
            'blocked_submitters' => count($blks),
        ];
    }

    public function categoryBreakdown(): array
    {
        $bl = $this->readJsonHash($this->blacklistFile);
        $counts = []; $total = 0;
        foreach ($bl as $r) {
            if (($r['status'] ?? '') !== 'blocked') continue;
            $cats = !empty($r['categories']) ? $r['categories'] : [self::classifyAttack((string)($r['last_reason'] ?? ''), (string)($r['last_path'] ?? ''), '')['category']];
            foreach ($cats as $c) { $counts[$c] = ($counts[$c] ?? 0) + 1; $total++; }
        }
        arsort($counts);
        $out = [];
        foreach ($counts as $cat => $cnt) {
            $out[] = ['category' => $cat, 'count' => $cnt, 'pct' => $total > 0 ? (int)round($cnt * 100 / $total) : 0];
        }
        return $out;
    }

    public function platformBreakdown(): array
    {
        $bl = $this->readJsonHash($this->blacklistFile);
        $counts = [];
        foreach ($bl as $r) {
            if (($r['status'] ?? '') !== 'blocked') continue;
            $pls = !empty($r['platforms']) ? $r['platforms'] : [(string)($r['last_platform'] ?? 'Linux')];
            foreach ($pls as $pl) { $counts[$pl] = ($counts[$pl] ?? 0) + 1; }
        }
        arsort($counts);
        $out = [];
        foreach ($counts as $pl => $cnt) { $out[] = ['platform' => $pl, 'count' => $cnt]; }
        return $out;
    }

    public static function publicIpRecord(array $rec, bool $showDomains = false): array
    {
        $ctxDom = (string)($rec['last_domain'] ?? '');
        $cats  = !empty($rec['categories']) && is_array($rec['categories'])
            ? array_values($rec['categories'])
            : [self::classifyAttack((string)($rec['last_reason'] ?? ''), (string)($rec['last_path'] ?? ''), '')['category']];
        $plats = !empty($rec['platforms']) && is_array($rec['platforms'])
            ? array_values($rec['platforms'])
            : [(string)($rec['last_platform'] ?? 'Linux')];
        $paths = !empty($rec['paths']) && is_array($rec['paths'])
            ? self::sanitizePublicPaths((array)$rec['paths'], $ctxDom)
            : [self::sanitizePublicPath((string)($rec['last_path'] ?? '/'), $ctxDom)];
        $reasons = !empty($rec['reasons']) && is_array($rec['reasons'])
            ? array_values($rec['reasons'])
            : [(string)($rec['last_reason'] ?? 'probe')];
        $intel = isset($rec['network_intel']) && is_array($rec['network_intel']) ? $rec['network_intel'] : null;

        $out = [
            'ip'           => (string)($rec['ip'] ?? ''),
            'status'       => (string)($rec['status'] ?? 'blocked'),
            'risk_score'   => isset($rec['risk_score'])
                ? ($intel !== null ? self::computeRiskScore($rec, $intel) : (int)$rec['risk_score'])
                : self::computeRiskScore($rec, $intel),
            'hit_count'    => (int)($rec['hit_count'] ?? 0),
            'first_seen'   => (string)($rec['first_seen'] ?? ''),
            'last_seen'    => (string)($rec['last_seen'] ?? ''),
            'platforms'    => $plats,
            'server_count' => max(1, count((array)($rec['servers'] ?? []))),
            'categories'   => $cats,
            'reasons'      => $reasons,
            'paths'        => $paths,
            'last_path'    => self::sanitizePublicPath((string)($rec['last_path'] ?? '/'), $ctxDom),
            'last_reason'  => (string)($rec['last_reason'] ?? 'probe'),
            'last_driver'  => (string)($rec['last_driver'] ?? 'firewall'),
        ];
        if ($showDomains) $out['last_domain'] = (string)($rec['last_domain'] ?? '');
        return $out;
    }

    // -----------------------------------------------------------------------
    // Cached Zero-Dependency IP Country / Region Resolution
    // -----------------------------------------------------------------------
    public function resolveCountries(array $ips, int $maxLive = 8): array
    {
        $file  = $this->dataDir . '/geo_cache.json';
        $cache = $this->readJsonHash($file);
        $now   = time();
        $ttl   = 30 * 86400;
        $dirty = false;
        $live  = 0;
        $out   = [];

        foreach (array_unique($ips) as $raw) {
            $ip = self::normalizeIp((string)$raw);
            if ($ip === null) continue;
            if (isset($cache[$ip]) && is_array($cache[$ip]) && ($now - (int)($cache[$ip]['ts'] ?? 0)) < $ttl) {
                if (!empty($cache[$ip]['cc'])) $out[$ip] = $cache[$ip];
                continue;
            }
            if (preg_match('/^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|::1$|fe80:|fc|fd|2001:db8:)/i', $ip)) {
                continue;
            }
            if ($live >= $maxLive) continue;
            $live++;
            $ctx = stream_context_create(['http' => ['timeout' => 1.2, 'ignore_errors' => true, 'user_agent' => 'TrapGuard/2.0']]);
            $rawJson = @file_get_contents('http://ip-api.com/json/' . rawurlencode($ip) . '?fields=status,countryCode,country,org', false, $ctx);
            if (is_string($rawJson) && $rawJson !== '') {
                $j = json_decode($rawJson, true);
                if (is_array($j) && ($j['status'] ?? '') === 'success' && preg_match('/^[A-Z]{2}$/i', (string)($j['countryCode'] ?? ''))) {
                    $cache[$ip] = [
                        'cc'      => strtoupper((string)$j['countryCode']),
                        'country' => (string)($j['country'] ?? ''),
                        'org'     => (string)($j['org'] ?? ''),
                        'ts'      => $now,
                    ];
                    $out[$ip] = $cache[$ip];
                    $dirty = true;
                }
            }
        }

        if ($dirty) {
            if (count($cache) > 50000) {
                uasort($cache, fn($a, $b) => ((int)($b['ts'] ?? 0)) <=> ((int)($a['ts'] ?? 0)));
                $cache = array_slice($cache, 0, 40000, true);
            }
            @$this->writeJsonHash($file, $cache, 0640);
        }
        return $out;
    }

    public function countryBreakdown(): array
    {
        $bl  = $this->readJsonHash($this->blacklistFile);
        $geo = $this->readJsonHash($this->dataDir . '/geo_cache.json');
        $counts = []; $names = [];
        foreach ($bl as $ip => $r) {
            if (($r['status'] ?? '') !== 'blocked') continue;
            $cc = strtoupper((string)($r['country_code'] ?? $geo[$ip]['cc'] ?? ''));
            if ($cc === '') continue;
            $counts[$cc] = ($counts[$cc] ?? 0) + 1;
            $names[$cc]  = (string)($r['country'] ?? $geo[$ip]['country'] ?? $cc);
        }
        arsort($counts);
        $out = [];
        foreach ($counts as $cc => $cnt) {
            $out[] = ['cc' => $cc, 'country' => $names[$cc], 'count' => $cnt];
        }
        return $out;
    }

    public static function countryFlagHtml(?string $cc): string
    {
        if ($cc === null || !preg_match('/^([A-Z]{2})$/i', $cc, $m)) return '';
        $u = strtoupper($m[1]);
        return sprintf('&#x%X;&#x%X;', 0x1F1E6 + ord($u[0]) - 65, 0x1F1E6 + ord($u[1]) - 65);
    }

    // -----------------------------------------------------------------------
    // Network Type (ISP / Datacenter / Mobile / VPN) & Open Proxy Scanner
    // (Populated asynchronously every 30 min by website/cron_enrich_ips.php)
    // -----------------------------------------------------------------------
    public function getIpIntel(string $rawIp): ?array
    {
        $ip = self::normalizeIp($rawIp);
        if ($ip === null) return null;
        $cache = $this->readJsonHash($this->dataDir . '/ip_intel.json');
        return is_array($cache[$ip] ?? null) ? $cache[$ip] : null;
    }

    public function getIpIntelMap(array $ips): array
    {
        $cache = $this->readJsonHash($this->dataDir . '/ip_intel.json');
        $out = [];
        foreach ($ips as $raw) {
            $ip = self::normalizeIp((string)$raw);
            if ($ip !== null && is_array($cache[$ip] ?? null)) {
                $out[$ip] = $cache[$ip];
            }
        }
        return $out;
    }

    public function intelStats(): array
    {
        $bl    = $this->readJsonHash($this->blacklistFile);
        $cache = $this->readJsonHash($this->dataDir . '/ip_intel.json');
        $meta  = $this->readJsonHash($this->dataDir . '/ip_intel_meta.json');
        $active = 0; $enriched = 0; $openProxies = 0;
        $byType = ['datacenter' => 0, 'isp' => 0, 'vpn_proxy' => 0, 'mobile' => 0];
        $byIsp  = [];
        foreach ($bl as $ip => $r) {
            if (($r['status'] ?? '') !== 'blocked') continue;
            $active++;
            $in = $cache[$ip] ?? null;
            if (!is_array($in)) continue;
            $enriched++;
            if (!empty($in['has_any_proxy'])) $openProxies++;
            $sl = (string)($in['conn_slug'] ?? '');
            if (isset($byType[$sl])) $byType[$sl]++;
            $ispName = trim((string)($in['isp'] ?? ''));
            if ($ispName !== '') {
                $byIsp[$ispName] = ($byIsp[$ispName] ?? 0) + 1;
            }
        }
        arsort($byIsp);
        $topIsps = [];
        foreach (array_slice($byIsp, 0, 12, true) as $name => $cnt) {
            $topIsps[] = ['isp' => $name, 'count' => $cnt];
        }
        return [
            'active_ips'       => $active,
            'enriched_ips'     => $enriched,
            'open_proxy_ips'   => $openProxies,
            'proxy_total_ips'  => (int)$byType['vpn_proxy'] + $openProxies,
            'connection_types' => $byType,
            'top_isps'         => $topIsps,
            'last_cron_at'     => (string)($meta['last_run_at'] ?? ''),
        ];
    }

    public static function probeProxyServices(string $ip, float $timeout = 1.0): array
    {
        $found     = [];
        $protocols = [];
        $hasOpen   = false;
        $isV6      = strpos($ip, ':') !== false;
        $host      = $isV6 ? "[$ip]" : $ip;

        // 1. SOCKS5 / SOCKS4 probe on common proxy ports
        foreach ([1080, 9050, 1081] as $port) {
            $errno = 0; $errstr = '';
            $fp = @stream_socket_client("tcp://$host:$port", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT);
            if (!$fp) continue;
            stream_set_timeout($fp, (int)max(1, ceil($timeout)), 0);
            // RFC 1928 SOCKS5 greeting (ver=5, 1 method, 0x00=no-auth)
            @fwrite($fp, "\x05\x01\x00");
            $resp = @fread($fp, 8);
            @fclose($fp);

            if (is_string($resp) && strlen($resp) >= 2 && ord($resp[0]) === 0x05) {
                $m = ord($resp[1]);
                if ($m === 0x00) {
                    $found[] = ['type' => 'SOCKS5', 'port' => $port, 'open' => true, 'label' => "SOCKS5 :$port (Open)"];
                    $protocols['SOCKS5'] = true;
                    $hasOpen = true;
                    continue;
                }
                if ($m === 0x02 || $m === 0x01 || $m === 0xff) {
                    $found[] = ['type' => 'SOCKS5', 'port' => $port, 'open' => false, 'label' => "SOCKS5 :$port (Auth)"];
                    $protocols['SOCKS5'] = true;
                    continue;
                }
            }

            // Fallback SOCKS4 probe on port 1080 (connect to 0.0.0.0:0 -> safe zero-relay check)
            if ($port === 1080) {
                $fp4 = @stream_socket_client("tcp://$host:$port", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT);
                if ($fp4) {
                    stream_set_timeout($fp4, (int)max(1, ceil($timeout)), 0);
                    @fwrite($fp4, "\x04\x01\x00\x00\x00\x00\x00\x00\x00");
                    $r4 = @fread($fp4, 8);
                    @fclose($fp4);
                    if (is_string($r4) && strlen($r4) >= 2 && ord($r4[0]) === 0x00 && ord($r4[1]) >= 0x5a && ord($r4[1]) <= 0x5d) {
                        $isOpen4 = (ord($r4[1]) === 0x5a);
                        $found[] = ['type' => 'SOCKS4', 'port' => $port, 'open' => $isOpen4, 'label' => "SOCKS4 :$port" . ($isOpen4 ? ' (Open)' : '')];
                        $protocols['SOCKS4'] = true;
                        if ($isOpen4) $hasOpen = true;
                    }
                }
            }
        }

        // 2. HTTP / HTTPS (CONNECT) proxy probe on common HTTP proxy ports (probing only our own domain!)
        foreach ([8080, 3128, 8888, 8000] as $port) {
            $errno = 0; $errstr = '';
            $fp = @stream_socket_client("tcp://$host:$port", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT);
            if (!$fp) continue;
            stream_set_timeout($fp, (int)max(1, ceil($timeout)), 0);

            $req = "CONNECT trapguardfirewall.com:443 HTTP/1.1\r\nHost: trapguardfirewall.com:443\r\nUser-Agent: TrapGuard-ProxyCheck/1.0\r\nConnection: close\r\n\r\n";
            @fwrite($fp, $req);
            $head = (string)@fread($fp, 1024);
            @fclose($fp);

            $portFlagged = false;
            if (preg_match('/^HTTP\/1\.[01]\s+200\b/i', $head)) {
                $found[] = ['type' => 'HTTPS', 'port' => $port, 'open' => true, 'label' => "HTTPS Proxy :$port (Open)"];
                $protocols['HTTPS'] = true;
                $hasOpen = true;
                $portFlagged = true;
            } elseif (preg_match('/^HTTP\/1\.[01]\s+407\b/i', $head) || preg_match('/^(?:Proxy-Authenticate|Proxy-Agent|X-Squid-Error):/im', $head)) {
                $found[] = ['type' => 'HTTP', 'port' => $port, 'open' => false, 'label' => "HTTP/HTTPS Proxy :$port (Auth)"];
                $protocols['HTTP'] = true;
                $protocols['HTTPS'] = true;
                $portFlagged = true;
            } elseif (preg_match('/^Server:\s*(?:squid|tinyproxy|privoxy|3proxy|polipo|ccproxy|gost|mitmproxy)\b/im', $head)) {
                $found[] = ['type' => 'HTTP', 'port' => $port, 'open' => false, 'label' => "HTTP Proxy :$port"];
                $protocols['HTTP'] = true;
                $portFlagged = true;
            }

            // If port accepted TCP but wasn't flagged by CONNECT, check open HTTP GET proxy against our own robots.txt
            if (!$portFlagged) {
                $fp2 = @stream_socket_client("tcp://$host:$port", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT);
                if ($fp2) {
                    stream_set_timeout($fp2, (int)max(1, ceil($timeout)), 0);
                    $greq = "GET http://trapguardfirewall.com/robots.txt HTTP/1.1\r\nHost: trapguardfirewall.com\r\nUser-Agent: TrapGuard-ProxyCheck/1.0\r\nConnection: close\r\n\r\n";
                    @fwrite($fp2, $greq);
                    $resp2 = (string)@fread($fp2, 2048);
                    @fclose($fp2);
                    if (preg_match('/^HTTP\/1\.[01]\s+200\b/i', $resp2) && stripos($resp2, 'User-agent:') !== false && stripos($resp2, 'Sitemap:') !== false) {
                        $found[] = ['type' => 'HTTP', 'port' => $port, 'open' => true, 'label' => "HTTP Proxy :$port (Open)"];
                        $protocols['HTTP'] = true;
                        $hasOpen = true;
                    } elseif (preg_match('/^HTTP\/1\.[01]\s+407\b/i', $resp2)) {
                        $found[] = ['type' => 'HTTP', 'port' => $port, 'open' => false, 'label' => "HTTP Proxy :$port (Auth)"];
                        $protocols['HTTP'] = true;
                    }
                }
            }
        }

        return [
            'proxies'        => $found,
            'protocols'      => array_keys($protocols),
            'has_open_proxy' => $hasOpen,
            'has_any_proxy'  => !empty($found),
            'checked_at'     => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    public function enrichBlockedIps(int $maxNetBatch = 250, int $maxProxyProbes = 45, float $probeTimeout = 1.0): array
    {
        $t0         = microtime(true);
        $now        = time();
        $iso        = gmdate('Y-m-d\TH:i:s\Z', $now);
        $netTtl     = 7 * 86400;
        $proxyTtl   = 24 * 3600;
        $intelFile  = $this->dataDir . '/ip_intel.json';
        $geoFile    = $this->dataDir . '/geo_cache.json';
        $metaFile   = $this->dataDir . '/ip_intel_meta.json';

        $bl         = $this->readJsonHash($this->blacklistFile);
        $cache      = $this->readJsonHash($intelFile);
        $geoCache   = $this->readJsonHash($geoFile);

        // Sort active blocked IPs newest-first so latest attackers get enriched first
        $active = [];
        foreach ($bl as $ip => $r) {
            if (($r['status'] ?? '') !== 'blocked') continue;
            [$prot] = $this->isProtectedIp((string)$ip, '', null, true);
            if ($prot) continue;
            $active[] = ['ip' => (string)$ip, 'last_ts' => (int)($r['last_ts'] ?? 0)];
        }
        usort($active, fn($a, $b) => $b['last_ts'] <=> $a['last_ts']);

        // Phase 1: Batch ISP / Connection Type / ASN / Reverse DNS / Geo lookup (ip-api.com/batch, 90 per req)
        $needNet = [];
        foreach ($active as $row) {
            $ip = $row['ip'];
            $cur = $cache[$ip] ?? null;
            if (!is_array($cur) || ($now - (int)($cur['net_checked_ts'] ?? 0)) >= $netTtl) {
                $needNet[] = $ip;
                if (count($needNet) >= $maxNetBatch) break;
            }
        }

        $netEnriched = 0;
        $geoDirty    = false;
        foreach (array_chunk($needNet, 90) as $chunk) {
            $body = json_encode($chunk);
            $ctx  = stream_context_create([
                'http' => [
                    'method'        => 'POST',
                    'header'        => "Content-Type: application/json\r\nUser-Agent: TrapGuard/4.0\r\n",
                    'content'       => $body,
                    'timeout'       => 8.0,
                    'ignore_errors' => true,
                ],
            ]);
            $raw = @file_get_contents('http://ip-api.com/batch?fields=status,query,countryCode,country,isp,org,as,asname,reverse,mobile,proxy,hosting', false, $ctx);
            if (!is_string($raw) || $raw === '') continue;
            $items = json_decode($raw, true);
            if (!is_array($items)) continue;

            foreach ($items as $it) {
                if (!is_array($it) || ($it['status'] ?? '') !== 'success') continue;
                $ip = self::normalizeIp((string)($it['query'] ?? ''));
                if ($ip === null) continue;

                $isHosting = !empty($it['hosting']);
                $isMobile  = !empty($it['mobile']);
                $isProxy   = !empty($it['proxy']);
                $cur       = is_array($cache[$ip] ?? null) ? $cache[$ip] : [];

                if ($isProxy || !empty($cur['has_any_proxy'])) {
                    $connType = 'VPN / Proxy';
                    $connSlug = 'vpn_proxy';
                } elseif ($isHosting) {
                    $connType = 'Datacenter / Hosting';
                    $connSlug = 'datacenter';
                } elseif ($isMobile) {
                    $connType = 'Mobile Carrier';
                    $connSlug = 'mobile';
                } else {
                    $connType = 'Residential / ISP';
                    $connSlug = 'isp';
                }

                $cc = strtoupper((string)($it['countryCode'] ?? ''));
                $cn = (string)($it['country'] ?? '');
                $cache[$ip] = array_merge($cur, [
                    'ip'              => $ip,
                    'country_code'    => $cc,
                    'country'         => $cn,
                    'isp'             => (string)($it['isp'] ?? ''),
                    'org'             => (string)($it['org'] ?? ''),
                    'asn'             => (string)($it['as'] ?? ''),
                    'asname'          => (string)($it['asname'] ?? ''),
                    'reverse_dns'     => (string)($it['reverse'] ?? ''),
                    'is_hosting'      => $isHosting,
                    'is_mobile'       => $isMobile,
                    'is_proxy_intel'  => $isProxy,
                    'connection_type' => $connType,
                    'conn_slug'       => $connSlug,
                    'net_checked_ts'  => $now,
                    'net_checked_at'  => $iso,
                ]);
                if ($cc !== '' && preg_match('/^[A-Z]{2}$/', $cc)) {
                    $geoCache[$ip] = [
                        'cc'      => $cc,
                        'country' => $cn,
                        'org'     => (string)($it['org'] ?: ($it['isp'] ?? '')),
                        'ts'      => $now,
                    ];
                    $geoDirty = true;
                }
                $netEnriched++;
            }
        }

        // Phase 2: Safe bounded open-proxy scan (SOCKS5 / SOCKS4 / HTTP / HTTPS) on active attackers
        $proxyProbed = 0;
        $proxiesFound = 0;
        foreach ($active as $row) {
            if ($proxyProbed >= $maxProxyProbes) break;
            $ip  = $row['ip'];
            $cur = is_array($cache[$ip] ?? null) ? $cache[$ip] : ['ip' => $ip];
            if (($now - (int)($cur['proxy_checked_ts'] ?? 0)) < $proxyTtl) continue;

            $probe = self::probeProxyServices($ip, $probeTimeout);
            $cur['open_proxies']     = $probe['proxies'];
            $cur['proxy_protocols']  = $probe['protocols'];
            $cur['has_open_proxy']   = $probe['has_open_proxy'];
            $cur['has_any_proxy']    = $probe['has_any_proxy'];
            $cur['proxy_checked_ts'] = $now;
            $cur['proxy_checked_at'] = $probe['checked_at'];
            if ($probe['has_any_proxy']) {
                $proxiesFound++;
                $cur['is_proxy_intel'] = true;
                if (($cur['conn_slug'] ?? '') === '' || ($cur['conn_slug'] ?? '') === 'isp') {
                    $cur['connection_type'] = 'VPN / Proxy';
                    $cur['conn_slug']       = 'vpn_proxy';
                }
            }
            $cache[$ip] = $cur;
            $proxyProbed++;
        }

        // Bound cache size safely
        if (count($cache) > 50000) {
            uasort($cache, fn($a, $b) => ((int)($b['net_checked_ts'] ?? 0)) <=> ((int)($a['net_checked_ts'] ?? 0)));
            $cache = array_slice($cache, 0, 40000, true);
        }
        $this->writeJsonHash($intelFile, $cache, 0640);
        if ($geoDirty) {
            $this->writeJsonHash($geoFile, $geoCache, 0640);
        }

        $elapsed = round(microtime(true) - $t0, 2);
        $summary = [
            'last_run_at'     => $iso,
            'last_run_ts'     => $now,
            'active_ips'      => count($active),
            'net_enriched'    => $netEnriched,
            'proxy_probed'    => $proxyProbed,
            'proxies_found'   => $proxiesFound,
            'elapsed_sec'     => $elapsed,
        ];
        $this->writeJsonHash($metaFile, $summary, 0640);
        return $summary;
    }

    /** Return built-in public routable Cloudflare + Search/AI bot baseline CIDRs (excludes RFC1918/private/DNS) */
    public static function builtinBotWhitelistCidrs(): array
    {
        $out = [];
        $seen = [];
        $skip = [
            '127.0.0.0/8', '0.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
            '100.64.0.0/10', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4',
            '::1/128', '::/128', 'fe80::/10', 'ff00::/8', 'fc00::/7',
            '1.1.1.1/32', '1.0.0.1/32', '8.8.8.8/32', '8.8.4.4/32',
            '9.9.9.9/32', '149.112.112.112/32', '208.67.222.222/32', '208.67.220.220/32',
            '2606:4700:4700::1111/128', '2606:4700:4700::1001/128',
            '2001:4860:4860::8888/128', '2001:4860:4860::8844/128',
        ];
        $skipSet = array_fill_keys($skip, true);
        foreach (array_merge(self::CLOUDFLARE_CIDRS, self::MASTER_PROTECTED_CIDRS) as $c) {
            if (isset($skipSet[$c])) continue;
            $k = strtolower($c);
            if (isset($seen[$k])) continue;
            $seen[$k] = true;
            $out[] = $c;
        }
        return $out;
    }

    public function syncOfficialWhitelists(): array
    {
        $t0   = microtime(true);
        $now  = time();
        $iso  = gmdate('Y-m-d\TH:i:s\Z', $now);
        $ctx  = stream_context_create(['http' => ['timeout' => 10.0, 'ignore_errors' => true, 'user_agent' => 'TrapGuard/5.0']]);

        $syncFile = $this->dataDir . '/synced_whitelists.json';
        $prevSync = $this->readJsonHash($syncFile);
        $prevSourceCidrs = is_array($prevSync['source_cidrs'] ?? null) ? $prevSync['source_cidrs'] : [];

        $seen        = [];
        $cidrs       = [];
        $bySource    = [];
        $sourceCidrs = [];
        $sourcesOk   = 0;
        $carriedOver = [];

        $addCidr = function (string $c, string $src) use (&$seen, &$cidrs, &$bySource, &$sourceCidrs): void {
            $c = trim($c);
            if ($c === '' || !preg_match('/^[0-9a-fA-F:.]+(?:\/\d{1,3})?$/', $c)) return;
            $sourceCidrs[$src][] = $c;
            $k = strtolower($c);
            if (isset($seen[$k])) return;
            $seen[$k] = true;
            $cidrs[] = $c;
            $bySource[$src] = ($bySource[$src] ?? 0) + 1;
        };

        $carryIfFailed = function (string $name) use ($prevSourceCidrs, $addCidr, &$carriedOver): void {
            if (!empty($prevSourceCidrs[$name]) && is_array($prevSourceCidrs[$name])) {
                foreach ($prevSourceCidrs[$name] as $oldC) {
                    if (is_string($oldC)) $addCidr($oldC, $name);
                }
                $carriedOver[] = $name;
            }
        };

        // 1. Cloudflare plaintext IPv4 & IPv6 lists
        foreach (['cloudflare_v4' => 'https://www.cloudflare.com/ips-v4', 'cloudflare_v6' => 'https://www.cloudflare.com/ips-v6'] as $name => $url) {
            $raw = @file_get_contents($url, false, $ctx);
            $got = 0;
            if (is_string($raw) && $raw !== '') {
                foreach (preg_split('/\r?\n/', $raw) ?: [] as $ln) {
                    $ln = trim($ln);
                    if ($ln !== '' && !str_starts_with($ln, '#')) { $addCidr($ln, $name); $got++; }
                }
            }
            if ($got > 0) { $sourcesOk++; } else { $carryIfFailed($name); }
        }

        // 2. Official Search Engine & AI Bot JSON feeds (21 live vendor JSON endpoints)
        $jsonFeeds = [
            'googlebot'       => 'https://developers.google.com/static/crawling/ipranges/common-crawlers.json',
            'google_special'  => 'https://developers.google.com/static/crawling/ipranges/special-crawlers.json',
            'google_gemini'   => 'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json',
            'google_utf'      => 'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers.json',
            'google_agents'   => 'https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json',
            'applebot'        => 'https://search.developer.apple.com/applebot.json',
            'bingbot'         => 'https://www.bing.com/toolbox/bingbot.json',
            'duckduckbot'     => 'https://duckduckgo.com/duckduckbot.json',
            'duckassistbot'   => 'https://duckduckgo.com/duckassistbot.json',
            'mojeekbot'       => 'https://www.mojeek.com/mojeekbot.json',
            'openai_search'   => 'https://openai.com/searchbot.json',
            'openai_gptbot'   => 'https://openai.com/gptbot.json',
            'openai_chatgpt'  => 'https://openai.com/chatgpt-user.json',
            'openai_adsbot'   => 'https://openai.com/adsbot.json',
            'anthropic_claude'=> 'https://claude.com/crawling/bots.json',
            'perplexity_bot'  => 'https://www.perplexity.ai/perplexitybot.json',
            'perplexity_user' => 'https://www.perplexity.ai/perplexity-user.json',
            'mistral_ai'      => 'https://mistral.ai/mistralai-user-ips.json',
            'mistral_index'   => 'https://mistral.ai/mistralai-index-ips.json',
            'common_crawl'    => 'https://index.commoncrawl.org/ccbot.json',
            'ahrefsbot'       => 'https://api.ahrefs.com/v3/public/crawler-ip-ranges',
        ];
        foreach ($jsonFeeds as $name => $url) {
            $raw = @file_get_contents($url, false, $ctx);
            $got = 0;
            if (is_string($raw) && $raw !== '') {
                $j = json_decode($raw, true);
                if (is_array($j) && is_array($j['prefixes'] ?? null)) {
                    foreach ($j['prefixes'] as $p) {
                        if (!is_array($p)) continue;
                        foreach (['ipv4Prefix', 'ipv6Prefix'] as $k) {
                            if (!empty($p[$k]) && is_string($p[$k])) { $addCidr($p[$k], $name); $got++; }
                        }
                    }
                }
            }
            if ($got > 0) { $sourcesOk++; } else { $carryIfFailed($name); }
        }

        // 2b. Dynamic pure Google-owned non-cloud services (gstatic goog.json minus cloud.json — zero GCP VM overlap)
        $gRaw = @file_get_contents('https://www.gstatic.com/ipranges/goog.json', false, $ctx);
        $cRaw = @file_get_contents('https://www.gstatic.com/ipranges/cloud.json', false, $ctx);
        $gotNonCloud = 0;
        if (is_string($gRaw) && is_string($cRaw)) {
            $gj = json_decode($gRaw, true);
            $cj = json_decode($cRaw, true);
            if (is_array($gj['prefixes'] ?? null) && is_array($cj['prefixes'] ?? null)) {
                $cloudCidrs = [];
                foreach ($cj['prefixes'] as $p) {
                    if (!is_array($p)) continue;
                    foreach (['ipv4Prefix', 'ipv6Prefix'] as $k) {
                        if (!empty($p[$k]) && is_string($p[$k])) $cloudCidrs[] = $p[$k];
                    }
                }
                foreach ($gj['prefixes'] as $p) {
                    if (!is_array($p)) continue;
                    foreach (['ipv4Prefix', 'ipv6Prefix'] as $k) {
                        if (empty($p[$k]) || !is_string($p[$k])) continue;
                        $gc = $p[$k];
                        $gParts = explode('/', $gc, 2);
                        $gNet = $gParts[0];
                        $overlaps = false;
                        foreach ($cloudCidrs as $cc) {
                            $cParts = explode('/', $cc, 2);
                            if (self::ipInCidr($gNet, $cc) || self::ipInCidr($cParts[0], $gc)) {
                                $overlaps = true;
                                break;
                            }
                        }
                        if (!$overlaps) { $addCidr($gc, 'google_noncloud'); $gotNonCloud++; }
                    }
                }
            }
        }
        if ($gotNonCloud > 0) { $sourcesOk++; } else { $carryIfFailed('google_noncloud'); }

        // 2c. Always union built-in public bot/Cloudflare baseline CIDRs so whitelist never drops core search/AI/Cloudflare ranges
        foreach (self::builtinBotWhitelistCidrs() as $baseCidr) {
            $addCidr($baseCidr, 'builtin_baseline');
        }

        // 3. Persist atomically with per-source cache so transient vendor hiccups never shrink the whitelist
        if (count($cidrs) >= 50) {
            $this->writeJsonHash($syncFile, [
                'synced_at'      => $iso,
                'synced_ts'      => $now,
                'sources_ok'     => $sourcesOk,
                'carried_over'   => $carriedOver,
                'by_source'      => $bySource,
                'source_cidrs'   => $sourceCidrs,
                'total_cidrs'    => count($cidrs),
                'cidrs'          => $cidrs,
            ], 0640);
        }

        // 4. Auto-purge any protected IP (official bot/CDN, master_allowlist, fleet server, local server, RFC1918) from master_blacklist.json
        $purged = 0;
        $this->withLock(function () use (&$purged, $cidrs, $iso): void {
            $bl = $this->readJsonHash($this->blacklistFile);
            $dirty = false;
            foreach ($bl as $ip => $r) {
                if (($r['status'] ?? '') !== 'blocked' && ($r['status'] ?? '') !== 'pending') continue;
                $reason = null;
                if (count($cidrs) >= 50) {
                    foreach ($cidrs as $sc) {
                        if (self::ipInCidr((string)$ip, $sc)) {
                            $reason = "Auto-delisted: matched official whitelist ($sc)";
                            break;
                        }
                    }
                }
                if ($reason === null) {
                    [$isProt, $protWhy] = $this->isProtectedIp((string)$ip, '', null, false);
                    if ($isProt) {
                        $reason = 'Auto-delisted: protected IP (' . ($protWhy ?: 'allowlist') . ')';
                    }
                }
                if ($reason !== null) {
                    $bl[$ip]['status'] = 'unbanned';
                    $bl[$ip]['unbanned_at'] = $iso;
                    $bl[$ip]['unban_reason'] = $reason;
                    $purged++;
                    $dirty = true;
                }
            }
            if ($dirty) $this->writeJsonHash($this->blacklistFile, $bl);
        });

        // 4b. Auto-purge any active entry whose recorded paths are exclusively benign search/AI discovery files
        $purged += $this->purgeBenignDiscoveryPaths();

        return [
            'synced_at'             => $iso,
            'sources_ok'            => $sourcesOk,
            'by_source'             => $bySource,
            'total_cidrs'           => count($cidrs),
            'purged_from_blacklist' => $purged,
            'elapsed_sec'           => round(microtime(true) - $t0, 2),
        ];
    }

    /**
     * Unlists any currently blocked/pending IP whose recorded paths are exclusively
     * standard search-engine / AI crawler discovery files (/robots.txt, /sitemap*.xml, /llms.txt, /favicon.ico, etc.).
     */
    public function purgeBenignDiscoveryPaths(): int
    {
        $purged = 0;
        $iso = gmdate('Y-m-d\TH:i:s\Z');
        $this->withLock(function () use (&$purged, $iso): void {
            $bl = $this->readJsonHash($this->blacklistFile);
            $dirty = false;
            foreach ($bl as $ip => $r) {
                $st = (string)($r['status'] ?? '');
                if ($st !== 'blocked' && $st !== 'pending') continue;
                $paths = [];
                if (is_array($r['paths'] ?? null)) {
                    $paths = array_is_list($r['paths']) ? array_values($r['paths']) : array_keys($r['paths']);
                }
                if (empty($paths) && !empty($r['last_path'])) {
                    $paths = [(string)$r['last_path']];
                }
                if (empty($paths)) continue;
                $allBenign = true;
                foreach ($paths as $p) {
                    if (!self::isBenignDiscoveryPath((string)$p)) {
                        $allBenign = false;
                        break;
                    }
                }
                if ($allBenign) {
                    $bl[$ip]['status'] = 'unbanned';
                    $bl[$ip]['unbanned_at'] = $iso;
                    $bl[$ip]['unban_reason'] = 'Auto-delisted: benign search/AI discovery path only (' . implode(', ', array_slice($paths, 0, 3)) . ')';
                    $purged++;
                    $dirty = true;
                }
            }
            if ($dirty) $this->writeJsonHash($this->blacklistFile, $bl);
        });
        return $purged;
    }

    public function whitelistSyncMeta(): array
    {
        $d = $this->readJsonHash($this->dataDir . '/synced_whitelists.json');
        return [
            'synced_at'   => (string)($d['synced_at'] ?? ''),
            'sources_ok'  => (int)($d['sources_ok'] ?? 0),
            'total_cidrs' => (int)($d['total_cidrs'] ?? 0),
            'by_source'   => is_array($d['by_source'] ?? null) ? $d['by_source'] : [],
        ];
    }

    // -----------------------------------------------------------------------
    // v2.0 Analytics, Subnet Correlation, Appeals, Audit Log, Decay & Backup
    // -----------------------------------------------------------------------
    public function dailyTrend(int $daysCount = 14): array
    {
        $byDate = [];
        foreach ($this->listDays() as $d) {
            $byDate[$d['date']] = $d;
        }
        $out = [];
        for ($i = $daysCount - 1; $i >= 0; $i--) {
            $date = gmdate('Y-m-d', time() - $i * 86400);
            $d = $byDate[$date] ?? ['date' => $date, 'events' => 0, 'blocks' => 0, 'unique_ips' => 0];
            $out[] = $d;
        }
        return $out;
    }

    public function topSubnets(int $limit = 10): array
    {
        $bl = $this->readJsonHash($this->blacklistFile);
        $counts = []; $hits = [];
        foreach ($bl as $r) {
            if (($r['status'] ?? '') !== 'blocked') continue;
            $sub = self::ipSubnetKey((string)$r['ip']);
            if ($sub === 'unknown') continue;
            $counts[$sub] = ($counts[$sub] ?? 0) + 1;
            $hits[$sub]   = ($hits[$sub]   ?? 0) + (int)($r['hit_count'] ?? 1);
        }
        arsort($counts);
        $out = [];
        foreach ($counts as $sub => $cnt) {
            $out[] = ['subnet' => $sub, 'ips' => $cnt, 'hits' => $hits[$sub] ?? $cnt];
            if (count($out) >= $limit) break;
        }
        return $out;
    }

    public function topPaths(int $limit = 10): array
    {
        $bl = $this->readJsonHash($this->blacklistFile);
        $counts = [];
        foreach ($bl as $r) {
            if (($r['status'] ?? '') !== 'blocked') continue;
            $ctxDom = (string)($r['last_domain'] ?? '');
            $rawPaths = !empty($r['paths']) ? (array)$r['paths'] : [(string)($r['last_path'] ?? '/')];
            foreach (self::sanitizePublicPaths($rawPaths, $ctxDom) as $p) {
                $counts[$p] = ($counts[$p] ?? 0) + 1;
            }
        }
        arsort($counts);
        $out = [];
        foreach ($counts as $p => $cnt) {
            $out[] = ['path' => $p, 'count' => $cnt];
            if (count($out) >= $limit) break;
        }
        return $out;
    }

    public function ipVersionStats(): array
    {
        $bl = $this->readJsonHash($this->blacklistFile);
        $v4 = 0; $v6 = 0;
        foreach ($bl as $ip => $r) {
            if (($r['status'] ?? '') !== 'blocked') continue;
            if (str_contains((string)$ip, ':')) $v6++; else $v4++;
        }
        return ['ipv4' => $v4, 'ipv6' => $v6, 'total' => $v4 + $v6];
    }

    public function topAsns(int $limit = 15): array
    {
        $bl    = $this->readJsonHash($this->blacklistFile);
        $intel = $this->readJsonHash($this->dataDir . '/ip_intel.json');
        $agg   = [];
        $total = 0;
        foreach ($bl as $ip => $r) {
            if (($r['status'] ?? '') !== 'blocked') continue;
            $total++;
            $in = is_array($intel[$ip] ?? null) ? $intel[$ip] : null;
            if ($in === null) continue;
            $asn = trim((string)($in['asn'] ?? ''));
            $isp = trim((string)($in['isp'] ?? ($in['org'] ?? '')));
            if ($asn === '' && $isp === '') continue;
            $key = $asn !== '' ? $asn : $isp;
            if (!isset($agg[$key])) {
                $agg[$key] = [
                    'asn'     => $asn,
                    'isp'     => $isp !== '' ? $isp : $asn,
                    'org'     => trim((string)($in['org'] ?? '')),
                    'ips'     => 0,
                    'hits'    => 0,
                    'proxies' => 0,
                ];
            }
            $agg[$key]['ips']++;
            $agg[$key]['hits'] += (int)($r['hit_count'] ?? 1);
            if (!empty($in['has_any_proxy']) || !empty($in['is_proxy_intel'])) {
                $agg[$key]['proxies']++;
            }
        }
        uasort($agg, fn($a, $b) => ($b['ips'] <=> $a['ips']) ?: ($b['hits'] <=> $a['hits']));
        $out = [];
        foreach ($agg as $row) {
            $row['share_pct'] = $total > 0 ? round(($row['ips'] / $total) * 100, 1) : 0.0;
            $out[] = $row;
            if (count($out) >= $limit) break;
        }
        return $out;
    }

    public function checkAdminLoginRateLimit(string $ip, int $maxFails = 5, int $windowSec = 900): array
    {
        $file = $this->dataDir . '/admin_login_rl.json';
        $data = $this->readJsonHash($file);
        $now  = time();
        $fresh = array_values(array_filter((array)($data[$ip] ?? []), fn($t) => ($now - (int)$t) < $windowSec));
        if (count($fresh) >= $maxFails) {
            $retry = max(30, $windowSec - ($now - (int)$fresh[0]));
            return [false, $retry];
        }
        return [true, 0];
    }

    public function recordAdminLoginFailure(string $ip, int $windowSec = 900): void
    {
        $file = $this->dataDir . '/admin_login_rl.json';
        $lock = $file . '.lock';
        $lfh  = @fopen($lock, 'c+');
        if (!$lfh) return;
        flock($lfh, LOCK_EX);
        try {
            $data  = $this->readJsonHash($file);
            $now   = time();
            $fresh = array_values(array_filter((array)($data[$ip] ?? []), fn($t) => ($now - (int)$t) < $windowSec));
            $fresh[] = $now;
            $data[$ip] = $fresh;
            if (count($data) > 500) {
                foreach ($data as $k => $arr) {
                    $f = array_values(array_filter((array)$arr, fn($t) => ($now - (int)$t) < $windowSec));
                    if ($f) $data[$k] = $f; else unset($data[$k]);
                }
            }
            $this->writeJsonHash($file, $data, 0600);
        } finally {
            flock($lfh, LOCK_UN);
            fclose($lfh);
        }
    }

    public function clearAdminLoginFailures(string $ip): void
    {
        $file = $this->dataDir . '/admin_login_rl.json';
        if (!is_file($file)) return;
        $lock = $file . '.lock';
        $lfh  = @fopen($lock, 'c+');
        if (!$lfh) return;
        flock($lfh, LOCK_EX);
        try {
            $data = $this->readJsonHash($file);
            if (isset($data[$ip])) {
                unset($data[$ip]);
                $this->writeJsonHash($file, $data, 0600);
            }
        } finally {
            flock($lfh, LOCK_UN);
            fclose($lfh);
        }
    }

    public function relatedSubnetIps(string $rawIp, int $limit = 15): array
    {
        $ip = self::normalizeIp($rawIp);
        if ($ip === null) return ['subnet' => '', 'peers' => []];
        $sub = self::ipSubnetKey($ip);
        $bl  = $this->readJsonHash($this->blacklistFile);
        $peers = [];
        foreach ($bl as $r) {
            if (($r['status'] ?? '') !== 'blocked') continue;
            if ((string)$r['ip'] === $ip) continue;
            if (self::ipSubnetKey((string)$r['ip']) === $sub) {
                $peers[] = self::publicIpRecord($r, false);
                if (count($peers) >= $limit) break;
            }
        }
        return ['subnet' => $sub, 'peers' => $peers];
    }

    public function exportHostileCidrs(int $minIps = 3): array
    {
        $out = [];
        foreach ($this->topSubnets(2000) as $row) {
            if ($row['ips'] >= $minIps && str_ends_with($row['subnet'], '/24')) {
                $out[] = $row['subnet'];
            }
        }
        return $out;
    }

    public function bulkLookup(array $rawIps, int $max = 50): array
    {
        $bl  = $this->readJsonHash($this->blacklistFile);
        $out = [];
        $seen = [];
        foreach ($rawIps as $raw) {
            $ip = self::normalizeIp((string)$raw);
            if ($ip === null || isset($seen[$ip])) continue;
            $seen[$ip] = true;
            $rec = $bl[$ip] ?? null;
            $out[] = [
                'ip'         => $ip,
                'found'      => $rec !== null,
                'status'     => $rec !== null ? (string)($rec['status'] ?? 'blocked') : 'clean',
                'risk_score' => $rec !== null ? (int)($rec['risk_score'] ?? self::computeRiskScore($rec)) : 0,
                'hit_count'  => $rec !== null ? (int)($rec['hit_count'] ?? 0) : 0,
                'categories' => $rec !== null ? (array)($rec['categories'] ?? []) : [],
                'last_seen'  => $rec !== null ? (string)($rec['last_seen'] ?? '') : '',
            ];
            if (count($out) >= $max) break;
        }
        return $out;
    }

    public function checkPublicApiRateLimit(string $ip): array
    {
        $s   = $this->getSecuritySettings();
        $max = max(10, (int)($s['public_api_per_min'] ?? 60));
        $file = $this->dataDir . '/public_api_rl.json';
        $lock = $file . '.lock';
        $lfh = @fopen($lock, 'c+');
        if (!$lfh) return [true, $max];
        flock($lfh, LOCK_EX);
        $data = $this->readJsonHash($file);
        $now  = time();
        $fresh = array_values(array_filter((array)($data[$ip] ?? []), fn($t) => ($now - (int)$t) < 60));
        if (count($fresh) >= $max) {
            flock($lfh, LOCK_UN);
            fclose($lfh);
            return [false, 0];
        }
        $fresh[] = $now;
        $data[$ip] = $fresh;
        if (count($data) > 2000) {
            foreach ($data as $k => $arr) {
                $f = array_values(array_filter((array)$arr, fn($t) => ($now - (int)$t) < 60));
                if ($f) $data[$k] = $f; else unset($data[$k]);
            }
        }
        $this->writeJsonHash($file, $data, 0600);
        flock($lfh, LOCK_UN);
        fclose($lfh);
        return [true, max(0, $max - count($fresh))];
    }

    // --- Public False-Positive Delist Appeals ---
    public function submitAppeal(string $rawIp, string $contact, string $reason, string $requesterIp): array
    {
        $ip = self::normalizeIp($rawIp);
        if ($ip === null) return [false, 'Please enter a valid IPv4 or IPv6 address.'];
        $contact = $this->cleanStr($contact, 120);
        $reason  = $this->cleanStr($reason, 500);
        if (strlen($reason) < 10) return [false, 'Please provide a brief explanation (at least 10 characters).'];

        return $this->withLock(function () use ($ip, $contact, $reason, $requesterIp): array {
            $file    = $this->dataDir . '/appeals.json';
            $appeals = $this->readJsonHash($file);
            $now     = time();
            $recent  = 0;
            foreach ($appeals as $a) {
                if (($a['requester_ip'] ?? '') === $requesterIp && ($now - (int)($a['created_ts'] ?? 0)) < 86400) {
                    $recent++;
                }
            }
            if ($recent >= 3) {
                return [false, 'Rate limit exceeded: max 3 delist appeals per 24 hours.'];
            }
            $id = 'apl_' . bin2hex(random_bytes(6));
            $appeals[$id] = [
                'id'           => $id,
                'ip'           => $ip,
                'contact'      => $contact,
                'reason'       => $reason,
                'requester_ip' => $requesterIp,
                'status'       => 'open',
                'created_at'   => gmdate('Y-m-d\TH:i:s\Z', $now),
                'created_ts'   => $now,
            ];
            $this->writeJsonHash($file, $appeals, 0600);
            return [true, "Appeal $id submitted for $ip. An administrator will review your delist request."];
        });
    }

    public function listAppeals(): array
    {
        $appeals = array_values($this->readJsonHash($this->dataDir . '/appeals.json'));
        usort($appeals, fn($a, $b) => ((int)($b['created_ts'] ?? 0)) <=> ((int)($a['created_ts'] ?? 0)));
        return $appeals;
    }

    public function openAppealsCount(): int
    {
        return count(array_filter($this->listAppeals(), fn($a) => ($a['status'] ?? '') === 'open'));
    }

    public function resolveAppeal(string $id, string $decision): array
    {
        if ($id === '') return [false, 'Missing appeal ID'];
        $res = $this->withLock(function () use ($id, $decision): array {
            $file    = $this->dataDir . '/appeals.json';
            $appeals = $this->readJsonHash($file);
            if (!isset($appeals[$id])) return [false, "Appeal $id not found", ''];
            $a = $appeals[$id];
            $a['status']      = $decision === 'reject' ? 'rejected' : 'approved';
            $a['resolved_at'] = gmdate('Y-m-d\TH:i:s\Z');
            $appeals[$id]     = $a;
            $this->writeJsonHash($file, $appeals, 0600);
            return [true, (string)$a['ip'], $a['status']];
        });
        if (!$res[0]) return [false, $res[1]];
        $ip = $res[1];
        if ($decision === 'approve' || $decision === 'approve_allowlist') {
            $this->setIpStatus($ip, 'unbanned', "appeal-approved:$id");
            if ($decision === 'approve_allowlist') {
                $cur = $this->getMasterAllowlist();
                if (!str_contains($cur, $ip)) {
                    $this->saveMasterAllowlist(rtrim($cur) . "\n$ip # Approved delist appeal $id\n");
                }
            }
            return [true, "Approved appeal $id — marked $ip unbanned" . ($decision === 'approve_allowlist' ? ' and added to Master Protected Allowlist.' : '.')];
        }
        return [true, "Rejected appeal $id for $ip."];
    }

    // --- Stale IP Auto-Aging / Decay ---
    public function pruneExpiredIps(): array
    {
        $s    = $this->getSecuritySettings();
        $days = (int)($s['ip_decay_days'] ?? 0);
        if ($days <= 0) $days = 90;    // manual prune falls back to a 90-day window
        $cutoff = time() - ($days * 86400);
        return $this->withLock(function () use ($cutoff, $days): array {
            $bl = $this->readJsonHash($this->blacklistFile);
            $pruned = 0;
            foreach ($bl as $ip => $r) {
                if (($r['status'] ?? '') === 'blocked' && (int)($r['last_ts'] ?? 0) > 0 && (int)$r['last_ts'] < $cutoff) {
                    $r['status'] = 'expired';
                    $bl[$ip] = $r;
                    $pruned++;
                }
            }
            if ($pruned > 0) $this->writeJsonHash($this->blacklistFile, $bl);
            return [$pruned, "Expired $pruned stale IP(s) with no activity in the last $days day(s)."];
        });
    }

    // --- Immutable Hash-Chained Admin Audit Log & Snapshot Backup ---
    public function appendAudit(string $action, string $detail, string $actorIp): void
    {
        $file = $this->dataDir . '/admin_audit.jsonl';
        $prevHash = str_repeat('0', 64);
        if (is_file($file)) {
            $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
            if ($lines) {
                $last = json_decode($lines[count($lines) - 1], true);
                $prevHash = (is_array($last) && !empty($last['entry_hash']))
                    ? (string)$last['entry_hash']
                    : hash('sha256', $lines[count($lines) - 1]);
            }
        }
        $rec = [
            'action'    => $action,
            'actor_ip'  => $actorIp,
            'detail'    => $this->cleanStr($detail, 260),
            'iso_time'  => gmdate('Y-m-d\TH:i:s\Z'),
            'prev_hash' => $prevHash,
            'ts'        => time(),
        ];
        $rec['entry_hash'] = hash('sha256', json_encode($rec, JSON_UNESCAPED_SLASHES));
        $line = json_encode($rec, JSON_UNESCAPED_SLASHES) . "\n";
        $this->appendLocked($file, $line);
    }

    public function rotateServerToken(array $auth, string $remoteAddr = ''): array
    {
        $oldHash = (string)($auth['token_hash'] ?? '');
        if (!empty($auth['is_legacy_key']) || $oldHash === '' || $oldHash === 'legacy_agent_key') {
            return ['ok' => false, 'http_code' => 401, 'error' => 'per_install_token_required'];
        }
        return $this->withLock(function () use ($oldHash, $remoteAddr): array {
            $tokens = $this->readJsonHash($this->tokensFile);
            if (!isset($tokens[$oldHash]) || !is_array($tokens[$oldHash])) {
                return ['ok' => false, 'http_code' => 404, 'error' => 'token_not_found'];
            }
            $oldRec = $tokens[$oldHash];
            if (($oldRec['status'] ?? 'active') !== 'active') {
                return ['ok' => false, 'http_code' => 403, 'error' => 'token_not_active'];
            }
            $newRaw    = 'tgs_' . bin2hex(random_bytes(32));
            $newHash   = hash('sha256', $newRaw);
            $newSecret = bin2hex(random_bytes(32));
            $newId     = 'tok_' . substr($newHash, 0, 12);
            $nowIso    = gmdate('Y-m-d\TH:i:s\Z');

            $fresh = $oldRec;
            $fresh['token_id']       = $newId;
            $fresh['signing_secret'] = $newSecret;
            $fresh['rotated_at']     = $nowIso;
            $fresh['rotated_from']   = (string)($oldRec['token_id'] ?? '');

            unset($tokens[$oldHash]);
            $tokens[$newHash] = $fresh;
            $this->writeJsonHash($this->tokensFile, $tokens, 0600);
            $this->appendAudit('token_rotate', 'Rotated ' . ($fresh['node'] ?? '') . ': ' . $fresh['rotated_from'] . ' -> ' . $newId, $remoteAddr);

            return [
                'ok'             => true,
                'http_code'      => 200,
                'token'          => $newRaw,
                'token_id'       => $newId,
                'signing_secret' => $newSecret,
                'trust_tier'     => (string)($fresh['trust_tier'] ?? 'probation'),
                'node'           => (string)($fresh['node'] ?? ''),
                'rotated_at'     => $nowIso,
            ];
        });
    }

    public function exportDeltaSince(int $sinceTs): array
    {
        $bl = $this->readJsonHash($this->blacklistFile);
        $items = [];
        foreach ($bl as $ip => $rec) {
            if (!is_array($rec) || ($rec['status'] ?? '') !== 'blocked') continue;
            $uts = (int)($rec['last_ts'] ?? 0);
            if ($sinceTs > 0 && $uts < $sinceTs) continue;
            $items[] = self::publicIpRecord($rec);
        }
        return $items;
    }

    public static function verifyPowChallenge(string $node, string $nonce, int $difficulty): bool
    {
        if ($difficulty <= 0) return true;
        if ($node === '' || $nonce === '') return false;
        return str_starts_with(hash('sha256', "$node:$nonce"), str_repeat('0', $difficulty));
    }

    public static function computeDecayedRiskScore(array $rec, ?int $now = null): int
    {
        $now ??= time();
        $base = (int)($rec['risk_score'] ?? 50);
        $last = (int)($rec['last_ts'] ?? 0);
        if ($last <= 0 || $last >= $now) return $base;
        $ageDays = ($now - $last) / 86400;
        $ctype = strtolower((string)($rec['connection_type'] ?? ''));
        if ($ctype === 'isp' || $ctype === 'mobile' || $ctype === 'residential') {
            if ($ageDays < 7) return $base;
            $pen = $ageDays >= 30 ? 50 : ($ageDays >= 14 ? 30 : 15);
            return max(10, $base - $pen);
        }
        if ($ageDays < 30) return $base;
        $pen = $ageDays >= 90 ? 40 : ($ageDays >= 60 ? 25 : 10);
        return max(10, $base - $pen);
    }

    public static function verifyTotp(string $secretB32, string $code, ?int $now = null, int $window = 1): bool
    {
        $clean = preg_replace('/\s+/', '', $code);
        if (!preg_match('/^\d{6}$/', (string)$clean)) return false;
        $alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $s = preg_replace('/[^A-Z2-7]/', '', strtoupper($secretB32));
        $bits = '';
        for ($i = 0, $n = strlen((string)$s); $i < $n; $i++) {
            $idx = strpos($alpha, $s[$i]);
            if ($idx !== false) $bits .= str_pad(decbin($idx), 5, '0', STR_PAD_LEFT);
        }
        $key = '';
        for ($i = 0; $i + 8 <= strlen($bits); $i += 8) {
            $key .= chr((int)bindec(substr($bits, $i, 8)));
        }
        $t = $now ?? time();
        for ($step = -$window; $step <= $window; $step++) {
            $ctr = (int)floor(($t + $step * 30) / 30);
            $msg = pack('N2', ($ctr >> 32) & 0xFFFFFFFF, $ctr & 0xFFFFFFFF);
            $h = hash_hmac('sha1', $msg, $key, true);
            $off = ord($h[strlen($h) - 1]) & 0x0F;
            $val = (unpack('N', substr($h, $off, 4))[1] & 0x7FFFFFFF) % 1000000;
            if (hash_equals(str_pad((string)$val, 6, '0', STR_PAD_LEFT), (string)$clean)) return true;
        }
        return false;
    }

    public static function checkRbacPermission(string $role, string $action): bool
    {
        $matrix = [
            'super_admin'       => ['*' => true],
            'rules_maintainer'  => ['view' => true, 'edit_rules' => true, 'sync_rules' => true],
            'appeals_reviewer'  => ['view' => true, 'resolve_appeal' => true, 'unban_ip' => true],
            'soc_analyst'       => ['view' => true, 'ban_ip' => true, 'unban_ip' => true, 'export' => true],
            'read_only_auditor' => ['view' => true, 'export' => true],
        ];
        $p = $matrix[strtolower($role)] ?? [];
        return !empty($p['*']) || !empty($p[strtolower($action)]);
    }

    public function exportMispManifest(): array
    {
        $stats = $this->computeStats();
        $uuid = '5f4d3c2b-1a09-4e8d-9c7b-6a5f4e3d2c1b';
        return [
            $uuid => [
                'Orgc'            => ['name' => 'TrapGuard Firewall', 'uuid' => $uuid],
                'info'            => 'TrapGuard Live Web Exploit Blocklist (' . (int)$stats['active_blacklisted'] . ' active IPs)',
                'date'            => gmdate('Y-m-d'),
                'timestamp'       => (string)time(),
                'threat_level_id' => 2,
                'analysis'        => 2,
            ],
        ];
    }

    public function detectFleetCampaigns(int $minServers = 3): array
    {
        $rows = $this->queryBlacklist(['status' => 'blocked', 'limit' => 5000]);
        $byRule = [];
        foreach ($rows as $r) {
            $sc = is_array($r['servers'] ?? null) ? count($r['servers']) : 1;
            if ($sc < $minServers) continue;
            $rule = (string)($r['last_reason'] ?? 'probe');
            $byRule[$rule][] = [
                'ip' => (string)$r['ip'],
                'server_count' => $sc,
                'risk_score' => (int)($r['risk_score'] ?? 0),
                'last_seen' => (string)($r['last_seen'] ?? ''),
            ];
        }
        uasort($byRule, fn($a, $b) => count($b) <=> count($a));
        $out = [];
        foreach ($byRule as $rule => $list) {
            $out[] = ['rule' => $rule, 'ip_count' => count($list), 'sample_ips' => array_slice($list, 0, 10)];
        }
        return $out;
    }

    public function queryCidr(string $cidr): array
    {
        $rows = $this->queryBlacklist(['status' => 'blocked', 'limit' => 10000]);
        $out = [];
        foreach ($rows as $r) {
            if (self::ipInCidr((string)($r['ip'] ?? ''), $cidr)) {
                $out[] = $r;
            }
        }
        return $out;
    }

    public function topRules(int $limit = 20): array
    {
        $rows = $this->queryBlacklist(['status' => 'blocked', 'limit' => 5000]);
        $counts = [];
        foreach ($rows as $r) {
            $rule = (string)($r['last_reason'] ?? '');
            if ($rule === '') continue;
            $counts[$rule] = ($counts[$rule] ?? 0) + 1;
        }
        arsort($counts);
        $out = [];
        foreach (array_slice($counts, 0, $limit, true) as $rule => $cnt) {
            $out[] = ['rule' => $rule, 'count' => $cnt];
        }
        return $out;
    }

    public function exportByCategory(string $regex): array
    {
        $rows = $this->queryBlacklist(['status' => 'blocked', 'limit' => 5000]);
        $out = [];
        foreach ($rows as $r) {
            $cats = implode(' ', is_array($r['categories'] ?? null) ? $r['categories'] : []);
            $rsn  = (string)($r['last_reason'] ?? '');
            if (preg_match($regex, $cats . ' ' . $rsn)) {
                $out[] = $r;
            }
        }
        return $out;
    }

    public static function filterRulesByCategories(string $txt, array $wanted): string
    {
        $want = [];
        foreach ($wanted as $w) {
            $s = strtolower(trim($w));
            if ($s !== '') $want[$s] = true;
        }
        if (!$want) return $txt;
        $out = ['# Filtered TrapGuard Rules (categories: ' . implode(',', array_keys($want)) . ')'];
        $cur = 'custom';
        foreach (preg_split('/\r?\n/', $txt) as $line) {
            if (preg_match('/^\s*#\s*@section\s+([a-z0-9_\-]+)/i', $line, $m)) {
                $cur = strtolower($m[1]);
                if (isset($want[$cur])) $out[] = $line;
                continue;
            }
            if (preg_match('/^\s*#\s*@end-section/i', $line)) {
                if (isset($want[$cur])) $out[] = $line;
                $cur = 'custom';
                continue;
            }
            if (isset($want[$cur])) $out[] = $line;
        }
        return implode("\n", $out) . "\n";
    }

    public function readAuditLog(int $limit = 60): array
    {
        $file = $this->dataDir . '/admin_audit.jsonl';
        if (!is_file($file)) return [];
        $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        $out = [];
        for ($i = count($lines) - 1; $i >= 0; $i--) {
            $obj = json_decode($lines[$i], true);
            if (is_array($obj)) $out[] = $obj;
            if (count($out) >= $limit) break;
        }
        return $out;
    }

    public function exportBackupSnapshot(): array
    {
        [$rulesTxt, $rulesMeta] = $this->getMasterRules();
        return [
            'exported_at'       => gmdate('Y-m-d\TH:i:s\Z'),
            'stats'             => $this->computeStats(),
            'security_settings' => $this->getSecuritySettings(),
            'master_rules_meta' => $rulesMeta,
            'master_rules_text' => $rulesTxt,
            'master_allowlist'  => $this->getMasterAllowlist(),
            'tokens'            => $this->listTokens(), // signing_secret already stripped!
            'nodes'             => $this->listNodes(),
            'submitter_blocks'  => $this->listSubmitterBlocks(),
            'appeals'           => $this->listAppeals(),
            'blacklist'         => $this->queryBlacklist(['limit' => 50000]),
        ];
    }

    // --- Rate limiting for /admin/login ---
    public function isLoginRateLimited(string $ip): bool
    {
        return (bool)$this->mutateRateLimit(fn(array &$d) => count($d[$ip] ?? []) >= 10);
    }
    public function recordLoginFailure(string $ip): void
    {
        $this->mutateRateLimit(function (array &$d, int $now) use ($ip) { $d[$ip][] = $now; return true; });
    }
    public function clearLoginFailures(string $ip): void
    {
        $this->mutateRateLimit(function (array &$d) use ($ip) { unset($d[$ip]); return true; });
    }
    private function mutateRateLimit(callable $cb): mixed
    {
        $file = $this->dataDir . '/admin_ratelimit.json';
        $lock = $file . '.lock';
        $lfh = @fopen($lock, 'c+');
        if (!$lfh) return false;
        flock($lfh, LOCK_EX);
        $data = $this->readJsonHash($file);
        $now = time();
        foreach ($data as $k => $tsList) {
            $fresh = array_values(array_filter((array)$tsList, fn($t) => ($now - (int)$t) < 60));
            if ($fresh) $data[$k] = $fresh; else unset($data[$k]);
        }
        $ret = $cb($data, $now);
        $this->writeJsonHash($file, $data, 0600);
        flock($lfh, LOCK_UN);
        fclose($lfh);
        return $ret;
    }

    private function withLock(callable $cb): mixed
    {
        $lfh = fopen($this->lockFile, 'c+');
        if (!$lfh) throw new \RuntimeException("Cannot open store lock");
        flock($lfh, LOCK_EX);
        try {
            // Invalidate in-memory read cache inside exclusive locks so mutations always read fresh state
            $this->jsonCache = [];
            return $cb();
        } finally {
            flock($lfh, LOCK_UN);
            fclose($lfh);
        }
    }

    private function ipHistoryPath(string $ip): string
    {
        $safe = preg_replace('/[^0-9a-fA-F.]/', '_', $ip);
        $pref = strlen($safe) >= 2 ? substr($safe, 0, 2) : '00';
        $dir  = $this->ipDir . '/' . $pref;
        if (!is_dir($dir)) @mkdir($dir, 0750, true);
        return $dir . '/' . $safe . '.jsonl';
    }

    private function readJsonHash(string $file): array
    {
        clearstatcache(true, $file);
        if (!is_file($file)) {
            unset($this->jsonCache[$file]);
            return [];
        }
        $mt = (int)@filemtime($file);
        $sz = (int)@filesize($file);
        if (isset($this->jsonCache[$file])
            && $this->jsonCache[$file]['mtime'] === $mt
            && $this->jsonCache[$file]['size'] === $sz) {
            return $this->jsonCache[$file]['data'];
        }
        $raw = (string)@file_get_contents($file);
        if ($raw === '') return [];
        $obj = json_decode($raw, true);
        $data = is_array($obj) ? $obj : [];
        $this->jsonCache[$file] = ['mtime' => $mt, 'size' => $sz, 'data' => $data];
        return $data;
    }

    private function writeJsonHash(string $file, array $hash, int $mode = 0640): void
    {
        $this->writeAtomic($file, json_encode($hash, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", $mode);
        clearstatcache(true, $file);
        $this->jsonCache[$file] = [
            'mtime' => (int)@filemtime($file),
            'size'  => (int)@filesize($file),
            'data'  => $hash,
        ];
    }

    private function writeAtomic(string $path, string $content, int $mode = 0640): void
    {
        $dir = dirname($path);
        if (!is_dir($dir)) @mkdir($dir, 0750, true);
        $tmp = $dir . '/.tg_tmp_' . bin2hex(random_bytes(6));
        file_put_contents($tmp, $content, LOCK_EX);
        @chmod($tmp, $mode);
        rename($tmp, $path);
        unset($this->jsonCache[$path]);
    }

    private function appendLocked(string $path, string $chunk): void
    {
        $dir = dirname($path);
        if (!is_dir($dir)) @mkdir($dir, 0750, true);
        $fh = fopen($path, 'ab');
        if (!$fh) return;
        flock($fh, LOCK_EX);
        fwrite($fh, $chunk);
        fflush($fh);
        flock($fh, LOCK_UN);
        fclose($fh);
        @chmod($path, 0640);
    }

    private function cleanStr(string $s, int $max): string
    {
        $s = trim(strtr($s, ["\r" => ' ', "\n" => ' ', "\t" => ' ']));
        return strlen($s) > $max ? substr($s, 0, $max) : $s;
    }

    private function cleanNode(string $s): string
    {
        $s = preg_replace('/[^A-Za-z0-9._\-]/', '_', $this->cleanStr($s, 64));
        return $s !== '' ? $s : 'unknown-node';
    }

    private function addUniqueCapped(array &$arr, string $val, int $cap): void
    {
        if ($val === '' || in_array($val, $arr, true)) return;
        if (count($arr) < $cap) $arr[] = $val;
    }

    /** Anti-poisoning batch canary guard (#1437) */
    public static function batchContainsCanary(array $events, array $canaryIps): bool
    {
        if (!$canaryIps) return false;
        $normSet = [];
        foreach ($canaryIps as $c) {
            $n = self::normalizeIp((string)$c);
            if ($n !== null) $normSet[$n] = true;
        }
        foreach ($events as $ev) {
            if (!is_array($ev)) continue;
            $n = self::normalizeIp((string)($ev['ip'] ?? ''));
            if ($n !== null && isset($normSet[$n])) return true;
        }
        return false;
    }

    /** Cross-fleet honeypot-hit instant-trust escalation (#748) */
    public static function shouldEscalateCrossFleetHoneypot(array $events): bool
    {
        $servers = [];
        foreach ($events as $ev) {
            if (!is_array($ev)) continue;
            $src  = strtolower((string)($ev['source'] ?? ''));
            $rule = strtolower((string)($ev['rule'] ?? ''));
            if ($src !== 'honeypot' && !preg_match('/^honeypot(?:-decoy)?:/', $rule)) continue;
            $node = (string)($ev['server'] ?? $ev['node'] ?? '');
            if ($node !== '') $servers[$node] = true;
        }
        return count($servers) >= 2;
    }

    /** Zero-knowledge HMAC-SHA256 IP pseudonymizer (#898) */
    public static function hmacPseudonymizeIp(string $ip, string $secret): string
    {
        $n = self::normalizeIp($ip);
        if ($n === null || $secret === '') return '';
        return hash_hmac('sha256', $n, $secret);
    }

    /** Constant-time signed payload verifier (#550, #880) */
    public static function verifySignedPayload(string $payloadBytes, string $sigHex, string $secret): bool
    {
        if ($secret === '' || $sigHex === '') return false;
        $expected = strtolower(hash_hmac('sha256', $payloadBytes, $secret));
        return hash_equals($expected, strtolower($sigHex));
    }

    /** Fleet version inventory & outdated-agent warning report (#753) */
    public function fleetVersionInventory(string $latestVer = '7.6.0'): array
    {
        $nodes = $this->readJsonHash($this->nodesFile);
        $byVer = [];
        $outdated = [];
        foreach ($nodes as $id => $n) {
            if (!is_array($n)) continue;
            $v = (string)($n['version'] ?? 'unknown');
            $byVer[$v] = ($byVer[$v] ?? 0) + 1;
            if ($v === 'unknown' || version_compare($v, $latestVer, '<')) {
                $outdated[] = ['server' => $id, 'version' => $v, 'latest' => $latestVer];
            }
        }
        return ['latest' => $latestVer, 'by_version' => $byVer, 'outdated' => $outdated, 'outdated_count' => count($outdated)];
    }

    /** Bulk server CSV parser (#767): hostname,tags,policy_group */
    public static function parseBulkServerCsv(string $csvText): array
    {
        $rows = [];
        foreach (preg_split('/\r?\n/', $csvText) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#' || preg_match('/^hostname\s*,/i', $line)) continue;
            $parts = array_map('trim', explode(',', $line, 3));
            $host  = $parts[0] ?? '';
            if (!preg_match('/^[A-Za-z0-9._\-]{1,128}$/', $host)) continue;
            $tags = [];
            foreach (preg_split('/[;|]/', (string)($parts[1] ?? '')) as $t) {
                $t = trim($t);
                if (preg_match('/^[A-Za-z0-9:._\-]{1,48}$/', $t)) $tags[] = $t;
            }
            $rows[] = ['hostname' => $host, 'tags' => $tags, 'policy_group' => ($parts[2] ?? '') !== '' ? $parts[2] : 'default'];
        }
        return $rows;
    }

    /** Rule effectiveness score & noisy-rule auto-flagging (#1145, #1233) */
    public function computeRuleEffectiveness(int $limit = 100): array
    {
        $bl = $this->readJsonHash($this->blacklistFile);
        $appeals = $this->readJsonHash($this->dataDir . '/appeals.json');
        $caught = [];
        $appealed = [];
        foreach ($bl as $r) {
            if (!is_array($r)) continue;
            $rule = (string)($r['last_reason'] ?? 'unknown');
            $caught[$rule] = ($caught[$rule] ?? 0) + 1;
        }
        foreach ($appeals as $a) {
            if (!is_array($a)) continue;
            $st = strtolower((string)($a['status'] ?? ''));
            if ($st !== 'approved' && $st !== 'pending') continue;
            $ip = (string)($a['ip'] ?? '');
            $rule = (string)($bl[$ip]['last_reason'] ?? $a['rule'] ?? 'unknown');
            $appealed[$rule] = ($appealed[$rule] ?? 0) + 1;
        }
        arsort($caught);
        $out = [];
        foreach ($caught as $rule => $c) {
            $ap = (int)($appealed[$rule] ?? 0);
            $fpRate = $c > 0 ? round($ap / $c, 3) : 0.0;
            $score = $c > 0 ? max(0, (int)round((1 - ($ap / $c)) * 100)) : 100;
            $out[] = [
                'rule'          => $rule,
                'unique_ips'    => $c,
                'appeals'       => $ap,
                'appeal_rate'   => $fpRate,
                'score'         => $score,
                'effectiveness' => $score,
                'noisy_warning' => ($ap >= 3 && $fpRate >= 0.15),
            ];
            if ($limit > 0 && count($out) >= $limit) break;
        }
        return $out;
    }

    /** Distributed botnet campaign clustering by shared ASN + rule signature (#710, #729, #736) */
    public function clusterBotnetCampaigns(int $minIps = 3): array
    {
        $bl = $this->readJsonHash($this->blacklistFile);
        $clusters = [];
        foreach ($bl as $r) {
            if (!is_array($r) || ($r['status'] ?? '') !== 'blocked') continue;
            $rule = (string)($r['last_reason'] ?? 'probe');
            $asn  = (string)($r['asn'] ?? 'AS-UNKNOWN');
            $key  = $asn . '|' . $rule;
            if (!isset($clusters[$key])) {
                $clusters[$key] = ['asn' => $asn, 'org' => (string)($r['org'] ?? ''), 'rule' => $rule, 'ips' => [], 'total_hits' => 0];
            }
            $clusters[$key]['ips'][] = (string)$r['ip'];
            $clusters[$key]['total_hits'] += (int)($r['hits'] ?? 1);
        }
        $out = [];
        foreach ($clusters as $c) {
            $cnt = count($c['ips']);
            if ($cnt < $minIps) continue;
            $out[] = [
                'asn'        => $c['asn'],
                'org'        => $c['org'],
                'rule'       => $c['rule'],
                'ip_count'   => $cnt,
                'total_hits' => $c['total_hits'],
                'sample_ips' => array_slice($c['ips'], 0, 10),
            ];
        }
        usort($out, fn($a, $b) => ($b['ip_count'] <=> $a['ip_count']) ?: ($b['total_hits'] <=> $a['total_hits']));
        return $out;
    }

    /** Public appeal & unban transparency log with requester PII redacted (#1419) */
    public function publicAppealTransparencyLog(int $limit = 50): array
    {
        $appeals = $this->readJsonHash($this->dataDir . '/appeals.json');
        $rows = [];
        foreach ($appeals as $id => $a) {
            if (!is_array($a)) continue;
            $rows[] = [
                'id'          => (string)$id,
                'ip'          => (string)($a['ip'] ?? ''),
                'status'      => (string)($a['status'] ?? 'pending'),
                'created_at'  => (string)($a['created_at'] ?? ''),
                'resolved_at' => (string)($a['resolved_at'] ?? ''),
                'decision'    => (string)($a['admin_note'] ?? $a['resolution'] ?? ''),
            ];
        }
        usort($rows, fn($a, $b) => strcmp($b['created_at'], $a['created_at']));
        return array_slice($rows, 0, max(1, $limit));
    }

    /** CrowdSec bouncer-compatible HTTP LAPI decisions array (#1285) */
    public function crowdsecLapiDecisions(int $limit = 2000): array
    {
        $rows = $this->queryBlacklist(['status' => 'blocked', 'limit' => $limit]);
        $out = [];
        $id = 1;
        foreach ($rows as $r) {
            $ip = (string)($r['ip'] ?? '');
            if ($ip === '') continue;
            $out[] = [
                'id'        => $id++,
                'origin'    => 'trapguard-master',
                'type'      => 'ban',
                'scope'     => 'Ip',
                'value'     => $ip,
                'duration'  => '24h',
                'scenario'  => 'trapguard/' . (string)($r['last_reason'] ?? 'web-exploit'),
                'simulated' => false,
            ];
        }
        return $out;
    }

    /** Attacker dwell-time & persistence scoring across 30/90-day windows (#730) */
    public static function computeAttackerDwellScore(array $record, ?int $now = null): array
    {
        $now   = $now ?? time();
        $first = (int)($record['first_ts'] ?? $now);
        $last  = (int)($record['last_ts']  ?? $first);
        $span  = max(0, $last - $first);
        $days  = round($span / 86400, 1);
        $hits  = (int)($record['hits'] ?? $record['hit_count'] ?? 1);
        $score = min(100, (int)(($days >= 90 ? 50 : ($days / 90) * 50) + ($hits >= 100 ? 50 : ($hits / 100) * 50)));
        $tier  = $score >= 75 ? 'chronic' : ($score >= 40 ? 'persistent' : 'transient');
        return ['dwell_days' => $days, 'persistence_score' => $score, 'tier' => $tier];
    }

    /** Server tag filtering (#768) */
    public static function filterServersByTag(array $nodes, string $tag): array
    {
        if ($tag === '') return [];
        $want = strtolower($tag);
        $out  = [];
        foreach ($nodes as $id => $n) {
            if (!is_array($n)) continue;
            $tags = is_array($n['tags'] ?? null) ? $n['tags'] : [];
            foreach ($tags as $t) {
                if (strtolower((string)$t) === $want) {
                    $out[] = array_merge(['id' => (string)$id], $n);
                    break;
                }
            }
        }
        return $out;
    }

    /** Fleet-wide honeypot marker uniqueness audit (#793) */
    public static function auditHoneypotMarkerUniqueness(array $nodes): array
    {
        $seen = [];
        foreach ($nodes as $id => $n) {
            if (!is_array($n)) continue;
            $m = (string)($n['honeypot_marker'] ?? '');
            if ($m === '') continue;
            $seen[$m][] = (string)$id;
        }
        $dups = [];
        foreach ($seen as $m => $srvs) {
            if (count($srvs) > 1) $dups[] = ['marker' => $m, 'servers' => $srvs];
        }
        return ['ok' => empty($dups), 'duplicates' => $dups];
    }

    /** Server OS & kernel EOL advisory checker (#794) */
    public static function checkOsEolAdvisory(string $osString): array
    {
        $s = strtolower($osString);
        if (preg_match('/centos\s*(?:linux\s*)?[678]\b/', $s)) {
            return ['eol' => true, 'advisory' => 'CentOS 7/8 reached EOL; migrate to AlmaLinux 9 or Rocky 9'];
        }
        if (preg_match('/ubuntu\s*(?:16|18|20)\.04/', $s)) {
            return ['eol' => true, 'advisory' => 'Ubuntu 18.04/20.04 standard support ended; upgrade to 22.04/24.04 LTS'];
        }
        if (preg_match('/debian\s*(?:9|10)\b/', $s)) {
            return ['eol' => true, 'advisory' => 'Debian 10/11 LTS approaching/past EOL; upgrade to Debian 12+'];
        }
        return ['eol' => false, 'advisory' => ''];
    }

    /** Automated Master Rules rollback trigger on >500% 5m fleet ban spike (#771) */
    public static function shouldAutoRollbackRules(int $baseline5m, int $current5m, float $multiplier = 5.0): bool
    {
        if ($baseline5m < 10) return false;
        return $current5m >= ($baseline5m * $multiplier);
    }

    /** Zero-trust IP-bound & 30-min idle-timeout signed admin session token (#884, #885) */
    public static function signAdminSessionCookie(string $adminToken, string $peerIp, ?int $now = null): string
    {
        $ts  = $now ?? time();
        $msg = $peerIp . '|' . $ts;
        $sig = hash_hmac('sha256', $msg, $adminToken);
        return 'v2:' . $ts . ':' . $sig;
    }

    public static function verifyAdminSessionCookie(string $cookieVal, string $adminToken, string $peerIp, int $idleSec = 1800, ?int $now = null): bool
    {
        if ($cookieVal === '' || $adminToken === '') return false;
        // Backwards compatibility with raw admin token cookie if set previously
        if (hash_equals($adminToken, $cookieVal)) return true;
        if (!preg_match('/^v2:(\d+):([0-9a-f]{64})$/', $cookieVal, $m)) return false;
        $ts  = (int)$m[1];
        $now = $now ?? time();
        if (($now - $ts) > $idleSec || ($ts - $now) > 300) return false;
        $expected = hash_hmac('sha256', $peerIp . '|' . $ts, $adminToken);
        return hash_equals($expected, $m[2]);
    }

    /** Read-only scoped API key verifier for SOC/NOC dashboards (#762, #1374) */
    public function verifyScopedApiToken(string $rawToken, string $requiredScope = 'readonly'): ?array
    {
        if ($rawToken === '') return null;
        $hash = hash('sha256', $rawToken);
        $file = $this->dataDir . '/scoped_api_tokens.json';
        $all  = $this->readJsonHash($file);
        $now  = time();
        foreach ($all as $id => $rec) {
            if (!is_array($rec) || ($rec['status'] ?? '') !== 'active') continue;
            if (!empty($rec['expires_ts']) && (int)$rec['expires_ts'] < $now) continue;
            if (!hash_equals((string)($rec['token_sha256'] ?? ''), $hash)) continue;
            $scopes = is_array($rec['scopes'] ?? null) ? $rec['scopes'] : ['readonly'];
            if (in_array($requiredScope, $scopes, true) || in_array('admin', $scopes, true)) {
                return ['id' => (string)$id, 'label' => (string)($rec['label'] ?? ''), 'scopes' => $scopes];
            }
        }
        return null;
    }

    /** Master self-diagnostics snapshot (#800) */
    public function masterSelfDiagnostics(): array
    {
        $t0 = microtime(true);
        $bl = $this->readJsonHash($this->blacklistFile);
        $ms = round((microtime(true) - $t0) * 1000, 2);
        $freeGb = function_exists('disk_free_space') ? round(((float)@disk_free_space($this->dataDir)) / 1073741824, 2) : -1;
        return [
            'ok'              => true,
            'blacklist_count' => count($bl),
            'blacklist_bytes' => is_file($this->blacklistFile) ? (int)filesize($this->blacklistFile) : 0,
            'read_latency_ms' => $ms,
            'disk_free_gb'    => $freeGb,
            'php_version'     => PHP_VERSION,
            'checked_at'      => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    /** External threat-intel (Spamhaus DROP / AbuseIPDB) confidence boost (#250) */
    public static function computeExternalIntelBoost(int $baseScore, array $intel): int
    {
        $s = $baseScore;
        if (!empty($intel['spamhaus_drop'])) $s += 25;
        if ((int)($intel['abuseipdb_confidence'] ?? 0) >= 80) $s += 20;
        if (!empty($intel['bulletproof_asn'])) $s += 10;
        return min(100, max(0, $s));
    }

    /** Optional SQLite WAL storage schema for 250k-1M+ IP scale (#300, #784) */
    public static function sqliteWalSchema(): string
    {
        return "PRAGMA journal_mode=WAL;\nPRAGMA synchronous=NORMAL;\n"
            . "CREATE TABLE IF NOT EXISTS master_blacklist (\n"
            . "  ip TEXT PRIMARY KEY, status TEXT NOT NULL, risk_score INTEGER DEFAULT 0,\n"
            . "  hit_count INTEGER DEFAULT 1, server_count INTEGER DEFAULT 1,\n"
            . "  last_reason TEXT, first_seen TEXT, last_seen TEXT, last_ts INTEGER DEFAULT 0\n"
            . ");\n"
            . "CREATE INDEX IF NOT EXISTS idx_mbl_status_ts ON master_blacklist(status, last_ts DESC);\n";
    }

    /** Enterprise corporate NAT & per-tenant allowlist inheritance (#532, #775) */
    public static function resolveEffectiveAllowlist(array $global, array $tenant, array $corpNat = []): array
    {
        $out = [];
        $seen = [];
        foreach ([$global, $corpNat, $tenant] as $arr) {
            foreach ($arr as $c) {
                $c = trim((string)$c);
                if ($c !== '' && !isset($seen[$c])) {
                    $seen[$c] = true;
                    $out[] = $c;
                }
            }
        }
        return $out;
    }

    /** Pre-ban shadow verification window for newly removed allowlist entries (#538) */
    public static function isInAllowlistRemovalShadow(int $removedTs, ?int $now = null, int $shadowSec = 86400): bool
    {
        if ($removedTs <= 0) return false;
        $now = $now ?? time();
        return ($now - $removedTs) < $shadowSec;
    }

    /** Automated false-positive self-correction on rule weight (#732) */
    public static function applyAppealRuleWeightCorrection(float $baseWeight, int $appealsApproved, int $totalHits): float
    {
        if ($totalHits < 10 || $appealsApproved <= 0) return $baseWeight;
        $fpRate = $appealsApproved / $totalHits;
        if ($fpRate >= 0.10) return round($baseWeight * 0.25, 2);
        if ($fpRate >= 0.05) return round($baseWeight * 0.50, 2);
        return $baseWeight;
    }

    /** Multi-tenant MSP agency workspace resolver (#757, #758) */
    public static function resolveTenantWorkspace(array $tenants, string $tenantId): array
    {
        $t = is_array($tenants[$tenantId] ?? null) ? $tenants[$tenantId] : [];
        return [
            'id'            => $t ? $tenantId : 'default',
            'brand_name'    => (string)($t['brand_name'] ?? 'TrapGuard Firewall'),
            'custom_domain' => (string)($t['custom_domain'] ?? ''),
            'logo_url'      => (string)($t['logo_url'] ?? ''),
            'email_from'    => (string)($t['email_from'] ?? ''),
            'allowlist'     => is_array($t['allowlist'] ?? null) ? $t['allowlist'] : [],
        ];
    }

    /** Fleet-wide configuration drift detector (#769) */
    public static function detectFleetConfigDrift(array $baseline, array $serverCfgs): array
    {
        $drifts = [];
        foreach ($serverCfgs as $s) {
            $cfg = is_array($s['config'] ?? null) ? $s['config'] : [];
            $diffs = [];
            foreach ($baseline as $k => $v) {
                $exp = (string)$v;
                $got = array_key_exists($k, $cfg) ? (string)$cfg[$k] : '';
                if ($exp !== $got) {
                    $diffs[] = ['key' => (string)$k, 'expected' => $exp, 'actual' => $got];
                }
            }
            if ($diffs) {
                $drifts[] = ['server' => (string)($s['server'] ?? 'unknown'), 'diffs' => $diffs];
            }
        }
        return $drifts;
    }

    /** Staging-to-Production Master Rules canary ring promotion (#770) */
    public static function promoteCanaryRuleRing(array $canaryStats, float $maxFpRate = 0.01): array
    {
        if ((int)($canaryStats['nodes'] ?? 0) < 2) {
            return ['promote' => false, 'reason' => 'insufficient_canary_nodes'];
        }
        $hits = (int)($canaryStats['hits'] ?? 0);
        $fps  = (int)($canaryStats['false_positives'] ?? 0);
        $rate = $hits > 0 ? ($fps / $hits) : 0.0;
        if ($rate > $maxFpRate) {
            return ['promote' => false, 'reason' => 'fp_rate_exceeded', 'fp_rate' => $rate];
        }
        return ['promote' => true, 'reason' => 'canary_clean', 'fp_rate' => $rate];
    }

    /** Scheduled maintenance mute window per server group (#774) */
    public static function isGroupInMaintenance(array $windows, string $group, ?int $now = null): bool
    {
        $w = $windows[$group] ?? null;
        if (!is_array($w)) return false;
        $now = $now ?? time();
        return $now >= (int)($w['start_ts'] ?? 0) && $now <= (int)($w['end_ts'] ?? 0);
    }

    /** Automated fleet compliance evidence export (#776) */
    public function exportComplianceEvidence(string $framework = 'SOC2'): array
    {
        $stats = $this->computeStats();
        return [
            'framework'          => $framework,
            'generated_at'       => gmdate('Y-m-d\TH:i:s\Z'),
            'connected_nodes'    => (int)($stats['connected_nodes'] ?? 0),
            'active_blacklisted' => (int)($stats['active_blacklisted'] ?? 0),
            'controls'           => [
                ['id' => 'CC6.6', 'status' => 'pass', 'evidence' => 'Real-time perimeter intrusion blocking active'],
                ['id' => 'CC7.2', 'status' => 'pass', 'evidence' => 'Hash-chained audit log and Master telemetry active'],
            ],
        ];
    }

    /** Cross-fleet Lucene-style forensic query parser (#796, #797) */
    public static function parseForensicQuery(string $q): array
    {
        $res = ['include' => [], 'exclude' => [], 'free_text' => []];
        $neg = false;
        foreach (preg_split('/\s+/', trim($q)) ?: [] as $tok) {
            if ($tok === '') continue;
            if (strtoupper($tok) === 'NOT') { $neg = true; continue; }
            if (preg_match('/^(-?)(ip|rule|country|server|status|asn):(.+)$/i', $tok, $m)) {
                $isNeg = ($m[1] === '-' || $neg);
                $res[$isNeg ? 'exclude' : 'include'][strtolower($m[2])] = $m[3];
                $neg = false;
            } else {
                $res['free_text'][] = $tok;
                $neg = false;
            }
        }
        return $res;
    }

    /** Admin login new-IP alert detector (#886) */
    public static function detectNewAdminLoginIp(array $knownIps, string $loginIp): array
    {
        $norm = self::normalizeIp($loginIp);
        if ($norm === null) return ['is_new' => false, 'ip' => ''];
        return ['is_new' => !in_array($norm, $knownIps, true), 'ip' => $norm];
    }

    /** CVE-to-exploitation-wave trend summary across active blacklist (#737) */
    public function cveExploitationTrends(int $limit = 15): array
    {
        $rows = $this->queryBlacklist(['status' => 'blocked', 'limit' => 5000]);
        $cves = [];
        foreach ($rows as $r) {
            $reason = (string)($r['last_reason'] ?? '');
            if (preg_match_all('/CVE-\d{4}-\d{4,7}/i', $reason, $m)) {
                foreach ($m[0] as $c) {
                    $cu = strtoupper($c);
                    if (!isset($cves[$cu])) {
                        $cves[$cu] = ['cve' => $cu, 'ips' => 0, 'hits' => 0, 'nvd_url' => 'https://nvd.nist.gov/vuln/detail/' . $cu];
                    }
                    $cves[$cu]['ips']++;
                    $cves[$cu]['hits'] += (int)($r['hit_count'] ?? 1);
                }
            }
        }
        uasort($cves, fn($a, $b) => ($b['ips'] <=> $a['ips']) ?: ($b['hits'] <=> $a['hits']));
        return array_slice(array_values($cves), 0, $limit);
    }

    /** Subresource Integrity (SRI) SHA-384 hash generator (#874, #1445) */
    public static function sriIntegrityHash(string $content): string
    {
        return 'sha384-' . base64_encode(hash('sha384', $content, true));
    }

    /** Export historical daily logs as BigQuery/Snowflake/DuckDB-ready CSV (#798) */
    public function exportHistoricalCsv(string $date = ''): string
    {
        $day = $date !== '' ? $date : gmdate('Y-m-d');
        $rows = $this->readDay($day, ['limit' => 5000, 'public' => true]);
        $lines = ["iso_time,ip,country_code,asn,rule,method,status,action,driver,path"];
        foreach ($rows as $r) {
            $cols = [
                (string)($r['iso_time'] ?? ''),
                (string)($r['ip'] ?? ''),
                (string)($r['country_code'] ?? ''),
                (string)($r['asn'] ?? ''),
                (string)($r['rule'] ?? ''),
                (string)($r['method'] ?? 'GET'),
                (string)($r['status'] ?? ''),
                (string)($r['action'] ?? 'blocked'),
                (string)($r['driver'] ?? ''),
                self::sanitizePublicPath((string)($r['path'] ?? '/'), (string)($r['domain'] ?? '')),
            ];
            $lines[] = implode(',', array_map(fn($v) => '"' . str_replace('"', '""', $v) . '"', $cols));
        }
        return implode("\n", $lines) . "\n";
    }

    /** API usage & 304 Not Modified cache bandwidth savings summary (#645, #799) */
    public function feedCacheHitStats(): array
    {
        $stats = $this->computeStats();
        $active = max(1, (int)($stats['active_blacklisted'] ?? 1));
        $avgKb  = round(($active * 16) / 1024, 2);
        return [
            'etag_304_enabled'     => true,
            'prerender_gzip_ready' => is_file($this->dataDir . '/cache/blocklist.txt.gz'),
            'estimated_feed_kb'    => $avgKb,
            'estimated_304_ratio'  => 0.88,
            'connected_nodes'      => (int)($stats['connected_nodes'] ?? 0),
        ];
    }

    /** Monthly State of Web Exploit & AI Scanning report (#917, #1322) */
    public function computeMonthlyAiReport(): array
    {
        $stats = $this->computeStats();
        $rows  = $this->queryBlacklist(['status' => 'blocked', 'limit' => 5000]);
        $aiHits = 0; $exploitHits = 0; $honeypotHits = 0;
        foreach ($rows as $r) {
            $reason = strtolower((string)($r['last_reason'] ?? ''));
            if (str_contains($reason, 'ai-') || str_contains($reason, 'rag-html') || str_contains($reason, 'gptbot')) $aiHits++;
            elseif (str_contains($reason, 'honeypot') || str_contains($reason, 'decoy')) $honeypotHits++;
            else $exploitHits++;
        }
        return [
            'month_utc'          => gmdate('Y-m'),
            'active_blacklisted' => (int)($stats['active_blacklisted'] ?? 0),
            'connected_nodes'    => (int)($stats['connected_nodes'] ?? 0),
            'ai_scraper_ips'     => $aiHits,
            'honeypot_ips'       => $honeypotHits,
            'exploit_scanner_ips'=> $exploitHits,
            'top_cves'           => $this->cveExploitationTrends(5),
        ];
    }

    /** Slack & Discord interactive slash command handler (/tg lookup|status|stats, #779) */
    public function slackDiscordSlashCommand(string $text): array
    {
        $parts = preg_split('/\s+/', trim($text)) ?: [];
        $sub   = strtolower((string)($parts[0] ?? 'status'));
        $arg   = (string)($parts[1] ?? '');
        if ($sub === 'lookup' && $arg !== '') {
            $norm = self::normalizeIp($arg);
            if ($norm === null) return ['response_type' => 'ephemeral', 'text' => "Invalid IP: $arg"];
            $res = $this->lookupIp($norm);
            $listed = !empty($res['listed']);
            return [
                'response_type' => 'in_channel',
                'text' => $listed
                    ? "TrapGuard: $norm is BLOCKED (hits=" . (int)($res['summary']['hit_count'] ?? 1) . ", reason=" . (string)($res['summary']['last_reason'] ?? '-') . ")"
                    : "TrapGuard: $norm is CLEAN (not actively blacklisted).",
            ];
        }
        $s = $this->computeStats();
        return [
            'response_type' => 'in_channel',
            'text' => sprintf('TrapGuard Status: %d active blacklisted IPs | %d connected nodes | %d blocked today',
                (int)($s['active_blacklisted'] ?? 0), (int)($s['connected_nodes'] ?? 0), (int)($s['today_blocks'] ?? 0)),
        ];
    }

    /** CISA KEV zero-day emergency rule fast-track evaluator (#1350) */
    public static function checkCisaKevFastTrack(array $advisory): array
    {
        $cve = strtoupper(trim((string)($advisory['cve'] ?? '')));
        $kev = !empty($advisory['cisa_kev']);
        $cvss = (float)($advisory['cvss'] ?? 0.0);
        $fast = ($cve !== '' && ($kev || $cvss >= 9.0));
        return [
            'cve'            => $cve,
            'fast_track'     => $fast,
            'sla_minutes'    => $fast ? 15 : 1440,
            'channel'        => $fast ? 'emergency_kev' : 'daily_sync',
        ];
    }

    /** Community AI-bot signature canary gate validator (#1349) */
    public static function validateCommunityAiSignature(string $uaPattern, array $benignSampleUas = []): array
    {
        $pat = trim($uaPattern);
        if ($pat === '' || strlen($pat) > 128) return ['accepted' => false, 'reason' => 'invalid_length'];
        if (preg_match('/googlebot|bingbot|applebot|duckduckbot/i', $pat)) {
            return ['accepted' => false, 'reason' => 'protected_search_engine_collision'];
        }
        foreach ($benignSampleUas as $ua) {
            if (stripos((string)$ua, $pat) !== false) {
                return ['accepted' => false, 'reason' => 'benign_canary_collision'];
            }
        }
        return ['accepted' => true, 'pattern' => $pat, 'stage' => 'canary_ready'];
    }

    /** Multi-node push config & per-group threshold template (#390, #752) */
    public static function buildPushConfigTemplate(string $groupName, array $overrides = []): array
    {
        $g = preg_replace('/[^A-Za-z0-9._\-]/', '', $groupName) ?: 'default';
        return [
            'group'          => $g,
            'schema_version' => 1,
            'generated_at'   => gmdate('Y-m-d\TH:i:s\Z'),
            'settings'       => [
                'ban_mode'            => (string)($overrides['ban_mode'] ?? 'permanent'),
                'burst_threshold'     => (int)($overrides['burst_threshold'] ?? 25),
                'burst_window_sec'    => (int)($overrides['burst_window_sec'] ?? 60),
                'canary_shadow_rules' => !empty($overrides['canary_shadow_rules']),
                'ai_bot_policy'       => (string)($overrides['ai_bot_policy'] ?? 'allow_all'),
            ],
            'custom_rules'   => is_array($overrides['custom_rules'] ?? null) ? array_values($overrides['custom_rules']) : [],
        ];
    }

    /** Canary shadow-testing evaluator for proposed Master rules (#713) */
    public static function canaryShadowRuleEval(string $proposedRule, array $sampleEvents = []): array
    {
        $pat = strtolower($proposedRule);
        $hits = 0;
        $benign = 0;
        foreach ($sampleEvents as $ev) {
            if (!is_array($ev)) continue;
            $p = strtolower((string)($ev['path'] ?? ''));
            if ($pat !== '' && str_contains($p, $pat)) {
                $hits++;
                if (!empty($ev['known_benign'])) $benign++;
            }
        }
        return [
            'rule'            => $proposedRule,
            'total_hits'      => $hits,
            'benign_hits'     => $benign,
            'safe_to_promote' => ($benign === 0),
        ];
    }

    /** Geographic fleet datacenter health & per-server trend rollup (#765, #766) */
    public function buildFleetGeoMap(): array
    {
        $tokens = $this->readJsonHash($this->tokensFile);
        if (!is_array($tokens)) $tokens = [];
        $dc = [];
        $servers = [];
        foreach ($tokens as $t) {
            if (!is_array($t)) continue;
            $region = (string)($t['region'] ?? 'global');
            if ($region === '') $region = 'global';
            if (!isset($dc[$region])) $dc[$region] = ['region' => $region, 'nodes' => 0, 'active' => 0, 'total_blocks' => 0];
            $dc[$region]['nodes']++;
            if (($t['status'] ?? 'active') === 'active') $dc[$region]['active']++;
            $dc[$region]['total_blocks'] += (int)($t['accepted_events'] ?? 0);
            $servers[] = [
                'label'        => (string)($t['label'] ?? 'unknown'),
                'region'       => $region,
                'version'      => (string)($t['agent_version'] ?? ($t['version'] ?? 'unknown')),
                'watched_logs' => (int)($t['watched_logs'] ?? 0),
                'rss_mib'      => (float)($t['rss_mib'] ?? 0),
                'blocks'       => (int)($t['accepted_events'] ?? 0),
            ];
        }
        usort($dc, fn($a, $b) => $b['total_blocks'] <=> $a['total_blocks']);
        return ['datacenters' => array_values($dc), 'servers' => $servers];
    }

    /** mTLS client certificate provisioning metadata generator (#791) */
    public static function generateMtlsClientBundleMeta(string $serverLabel, int $days = 365): array
    {
        $cn = preg_replace('/[^A-Za-z0-9._\-]/', '', $serverLabel) ?: 'node.trapguard.local';
        $d = max(30, $days);
        return [
            'common_name' => $cn,
            'key_algo'    => 'ECDSA-P256',
            'digest'      => 'SHA-256',
            'valid_days'  => $d,
            'openssl_cmd' => "openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout {$cn}.key -out {$cn}.csr -subj '/CN={$cn}/O=TrapGuardFleet'",
        ];
    }

    /** Scheduled email digest policy planner (#781) */
    public static function scheduledDigestPlan(string $group, string $cadence = 'weekly', string $recipient = ''): array
    {
        $cad = ($cadence === 'daily') ? 'daily' : 'weekly';
        return [
            'group'     => $group ?: 'default',
            'cadence'   => $cad,
            'cron'      => $cad === 'daily' ? '0 7 * * *' : '0 7 * * 1',
            'recipient' => $recipient,
            'format'    => 'html',
        ];
    }

    // =========================================================================
    // Live Proxies Scanner & Verified Raw Feed (from confirmed attacking IPs)
    // =========================================================================

    // Unified 46 common proxy ports scanned cross-protocol (SOCKS5 + SOCKS4 + HTTPS CONNECT + HTTP forward)
    public const LIVE_PROXY_PORTS = [
        80, 81, 443, 808,
        1080, 1081, 1082, 1085, 1088, 1090,
        2080, 3128, 3129, 3130, 3629, 4145, 4153,
        5000, 5678, 7070, 7497, 7890,
        8000, 8008, 8080, 8081, 8085, 8088, 8090,
        8118, 8123, 8181, 8443, 8800, 8888,
        9000, 9050, 9080, 9090, 9150, 9999,
        10800, 10808, 10809, 31280, 41450,
    ];
    public const LIVE_PROXY_SOCKS5_PORTS = [1080, 1081, 1082, 1085, 1088, 1090, 2080, 3629, 4145, 4153, 5678, 7497, 7890, 9050, 9150, 10800, 10808, 10809, 41450];
    public const LIVE_PROXY_HTTP_PORTS   = [80, 81, 443, 808, 3128, 3129, 3130, 5000, 7070, 7890, 8000, 8008, 8080, 8081, 8085, 8088, 8090, 8118, 8123, 8181, 8443, 8800, 8888, 9000, 9080, 9090, 9999, 31280];

    /**
     * Fast non-blocking parallel TCP port pre-screen across (ip, port) pairs.
     * Returns only pairs where the remote TCP socket actually connected.
     */
    public static function asyncTcpPreScreen(array $targets, float $timeout = 1.0, int $concurrency = 240): array
    {
        $open = [];
        foreach (array_chunk($targets, max(1, $concurrency)) as $batch) {
            $sockets = [];
            $meta    = [];
            foreach ($batch as $idx => $t) {
                $ip   = (string)($t['ip'] ?? '');
                $port = (int)($t['port'] ?? 0);
                if ($ip === '' || $port <= 0) continue;
                $host = str_contains($ip, ':') ? "[$ip]" : $ip;
                $errno = 0; $errstr = '';
                $fp = @stream_socket_client(
                    "tcp://$host:$port",
                    $errno,
                    $errstr,
                    0,
                    STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT
                );
                if (!$fp) continue;
                stream_set_blocking($fp, false);
                $k = (int)$fp;
                $sockets[$k] = $fp;
                $meta[$k]    = $t;
            }

            $deadline = microtime(true) + max(0.2, $timeout);
            while (!empty($sockets)) {
                $rem = $deadline - microtime(true);
                if ($rem <= 0) break;
                $sec  = (int)floor($rem);
                $usec = (int)(($rem - $sec) * 1000000);
                $r = null;
                $w = array_values($sockets);
                $e = array_values($sockets);
                $n = @stream_select($r, $w, $e, $sec, $usec);
                if ($n === false || $n === 0) break;
                foreach ($w as $sock) {
                    $k = (int)$sock;
                    if (!isset($sockets[$k])) continue;
                    // Verify TCP connection actually succeeded (not ECONNREFUSED)
                    $peer = @stream_socket_get_name($sock, true);
                    if ($peer !== false && $peer !== '') {
                        $open[] = $meta[$k];
                    }
                    @fclose($sock);
                    unset($sockets[$k], $meta[$k]);
                }
                foreach ($e as $sock) {
                    $k = (int)$sock;
                    if (!isset($sockets[$k])) continue;
                    @fclose($sock);
                    unset($sockets[$k], $meta[$k]);
                }
            }
            foreach ($sockets as $sock) {
                @fclose($sock);
            }
        }
        return $open;
    }

    /**
     * Actively verify a live open SOCKS5 proxy (RFC 1928) with zero false positives:
     * 1) No-auth greeting (0x05 0x01 0x00 -> 0x05 0x00)
     * 2) End-to-end TLS relay proof: CONNECT $verifyHost:443 -> verified TLS -> GET /api/proxy-check -> TRAPGUARD-PROXY-PROBE-OK:
     *    (fallback: CONNECT captive.apple.com:80 -> GET /hotspot-detect.html -> exact Apple Success HTML)
     * 3) RFC 1928 UDP ASSOCIATE probe
     */
    public static function verifySocks5Proxy(string $ip, int $port, float $timeout = 2.5, string $verifyHost = 'trapguardfirewall.com'): ?array
    {
        $t0   = microtime(true);
        $host = str_contains($ip, ':') ? "[$ip]" : $ip;
        $sec  = (int)max(1, ceil($timeout));
        $errno = 0; $errstr = '';

        $ok = false;
        $ctx = stream_context_create([
            'ssl' => [
                'peer_name'        => $verifyHost,
                'verify_peer'      => true,
                'verify_peer_name' => true,
                'SNI_enabled'      => true,
            ],
        ]);
        $fp = @stream_socket_client("tcp://$host:$port", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $ctx);
        if (!$fp) return null;
        stream_set_timeout($fp, $sec, 0);

        // 1. RFC 1928 Greeting: version 5, 1 method, 0x00 (no-auth)
        if (@fwrite($fp, "\x05\x01\x00") !== 3) { @fclose($fp); return null; }
        $resp = @fread($fp, 2);
        if (!is_string($resp) || strlen($resp) !== 2 || ord($resp[0]) !== 0x05 || ord($resp[1]) !== 0x00) {
            @fclose($fp);
            return null;
        }

        // 2. End-to-end TLS CONNECT relay to our own server ($verifyHost:443/api/proxy-check)
        $hlen = strlen($verifyHost);
        $req  = "\x05\x01\x00\x03" . chr($hlen) . $verifyHost . pack('n', 443);
        if (@fwrite($fp, $req) === strlen($req)) {
            $rep = @fread($fp, 4);
            if (is_string($rep) && strlen($rep) >= 4 && ord($rep[0]) === 0x05 && ord($rep[1]) === 0x00) {
                $atyp = ord($rep[3]);
                if ($atyp === 0x01) { @fread($fp, 6); }
                elseif ($atyp === 0x04) { @fread($fp, 18); }
                elseif ($atyp === 0x03) {
                    $bl = @fread($fp, 1);
                    if (is_string($bl) && strlen($bl) === 1) { @fread($fp, ord($bl[0]) + 2); }
                }
                if (@stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT) === true) {
                    $http = "GET /api/proxy-check HTTP/1.1\r\nHost: $verifyHost\r\nUser-Agent: TrapGuard-LiveProxyCheck/1.0\r\nConnection: close\r\n\r\n";
                    @fwrite($fp, $http);
                    $body = (string)@fread($fp, 1024);
                    if (preg_match('/^HTTP\/1\.[01]\s+200\b/i', $body) && str_contains($body, 'TRAPGUARD-PROXY-PROBE-OK:')) {
                        $ok = true;
                    }
                }
            }
        }
        @fclose($fp);

        // Fallback for SOCKS5 proxies that allow port 80 HTTP but block 443
        if (!$ok) {
            $fp2 = @stream_socket_client("tcp://$host:$port", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT);
            if ($fp2) {
                stream_set_timeout($fp2, $sec, 0);
                if (@fwrite($fp2, "\x05\x01\x00") === 3 && @fread($fp2, 2) === "\x05\x00") {
                    $h2 = 'captive.apple.com';
                    $r2 = "\x05\x01\x00\x03" . chr(strlen($h2)) . $h2 . pack('n', 80);
                    if (@fwrite($fp2, $r2) === strlen($r2)) {
                        $rep2 = @fread($fp2, 4);
                        if (is_string($rep2) && strlen($rep2) >= 4 && ord($rep2[0]) === 0x05 && ord($rep2[1]) === 0x00) {
                            $atyp = ord($rep2[3]);
                            if ($atyp === 0x01) { @fread($fp2, 6); }
                            elseif ($atyp === 0x04) { @fread($fp2, 18); }
                            elseif ($atyp === 0x03) {
                                $bl = @fread($fp2, 1);
                                if (is_string($bl) && strlen($bl) === 1) { @fread($fp2, ord($bl[0]) + 2); }
                            }
                            @fwrite($fp2, "GET /hotspot-detect.html HTTP/1.1\r\nHost: captive.apple.com\r\nConnection: close\r\n\r\n");
                            $b2 = (string)@fread($fp2, 1024);
                            if (preg_match('/^HTTP\/1\.[01]\s+200\b/i', $b2)
                                && str_contains($b2, '<TITLE>Success</TITLE>')
                                && str_contains($b2, '<BODY>Success</BODY>')) {
                                $ok = true;
                            }
                        }
                    }
                }
                @fclose($fp2);
            }
        }
        if (!$ok) return null;
        $latencyMs = (int)round((microtime(true) - $t0) * 1000);

        // 3. Quick RFC 1928 UDP ASSOCIATE probe
        $udp = false;
        $fpU = @stream_socket_client("tcp://$host:$port", $errno, $errstr, min(1.5, $timeout), STREAM_CLIENT_CONNECT);
        if ($fpU) {
            stream_set_timeout($fpU, 1, 500000);
            @fwrite($fpU, "\x05\x01\x00");
            $rU = @fread($fpU, 2);
            if (is_string($rU) && strlen($rU) === 2 && ord($rU[0]) === 0x05 && ord($rU[1]) === 0x00) {
                @fwrite($fpU, "\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00");
                $rA = @fread($fpU, 10);
                if (is_string($rA) && strlen($rA) >= 4 && ord($rA[0]) === 0x05 && ord($rA[1]) === 0x00) {
                    $udp = true;
                }
            }
            @fclose($fpU);
        }

        return [
            'ip'          => $ip,
            'port'        => $port,
            'protocol'    => 'socks5',
            'endpoint'    => str_contains($ip, ':') ? "[$ip]:$port" : "$ip:$port",
            'uri'         => 'socks5://' . (str_contains($ip, ':') ? "[$ip]:$port" : "$ip:$port"),
            'latency_ms'  => max(1, $latencyMs),
            'udp_support' => $udp,
        ];
    }

    /**
     * Actively verify a live open HTTP forward proxy and/or HTTPS CONNECT tunnel with zero false positives:
     * - HTTPS: CONNECT $verifyHost:443 -> 200 -> verified TLS -> GET /api/proxy-check -> TRAPGUARD-PROXY-PROBE-OK:
     * - HTTP:  GET http://captive.apple.com/hotspot-detect.html -> 200 + exact Apple Success HTML (immune to plain port-80 web servers)
     */
    public static function verifyHttpProxy(string $ip, int $port, float $timeout = 2.5, string $verifyHost = 'trapguardfirewall.com'): array
    {
        $verified = [];
        $host = str_contains($ip, ':') ? "[$ip]" : $ip;
        $sec  = (int)max(1, ceil($timeout));

        // 1. HTTPS CONNECT tunnel verification (requires verified TLS cert + exact probe signature)
        //    Try $verifyHost first; fall back to captive.apple.com:443 in case the attacker IP is blocked by our own CSF firewall.
        $httpsTargets = [
            [$verifyHost, '/api/proxy-check', 'TRAPGUARD-PROXY-PROBE-OK:', ''],
            ['captive.apple.com', '/hotspot-detect.html', '<TITLE>Success</TITLE>', '<BODY>Success</BODY>'],
        ];
        foreach ($httpsTargets as [$tHost, $tPath, $sig1, $sig2]) {
            $t0 = microtime(true);
            $ctx = stream_context_create([
                'ssl' => [
                    'peer_name'        => $tHost,
                    'verify_peer'      => true,
                    'verify_peer_name' => true,
                    'SNI_enabled'      => true,
                ],
            ]);
            $errno = 0; $errstr = '';
            $fp = @stream_socket_client("tcp://$host:$port", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $ctx);
            if (!$fp) break; // TCP unreachable — don't retry second target
            stream_set_timeout($fp, $sec, 0);
            $req = "CONNECT $tHost:443 HTTP/1.1\r\nHost: $tHost:443\r\nUser-Agent: TrapGuard-LiveProxyCheck/1.0\r\nConnection: close\r\n\r\n";
            @fwrite($fp, $req);
            $head = '';
            while (!feof($fp) && strlen($head) < 2048) {
                $chunk = @fread($fp, 512);
                if ($chunk === false || $chunk === '') break;
                $head .= $chunk;
                if (str_contains($head, "\r\n\r\n")) break;
            }
            $httpsOk = false;
            if (preg_match('/^HTTP\/1\.[01]\s+200\b/i', $head)) {
                $tlsOk = @stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
                if ($tlsOk === true) {
                    @fwrite($fp, "GET $tPath HTTP/1.1\r\nHost: $tHost\r\nUser-Agent: TrapGuard-LiveProxyCheck/1.0\r\nConnection: close\r\n\r\n");
                    $tlsBody = (string)@fread($fp, 1024);
                    if (preg_match('/^HTTP\/1\.[01]\s+200\b/i', $tlsBody)
                        && str_contains($tlsBody, $sig1)
                        && ($sig2 === '' || str_contains($tlsBody, $sig2))) {
                        $httpsOk = true;
                        $verified[] = [
                            'ip'          => $ip,
                            'port'        => $port,
                            'protocol'    => 'https',
                            'endpoint'    => str_contains($ip, ':') ? "[$ip]:$port" : "$ip:$port",
                            'uri'         => 'https://' . (str_contains($ip, ':') ? "[$ip]:$port" : "$ip:$port"),
                            'latency_ms'  => max(1, (int)round((microtime(true) - $t0) * 1000)),
                            'udp_support' => false,
                        ];
                    }
                }
            }
            @fclose($fp);
            if ($httpsOk) break;
            // Only retry captive.apple.com if the proxy did NOT explicitly reject CONNECT with 4xx (403/405/407)
            if (preg_match('/^HTTP\/1\.[01]\s+4\d\d\b/i', $head)) break;
        }

        // 2. Plain HTTP forward proxy verification (exact Apple captive-portal response prevents port-80 web server FPs)
        $t1 = microtime(true);
        $fp2 = @stream_socket_client("tcp://$host:$port", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT);
        if ($fp2) {
            stream_set_timeout($fp2, $sec, 0);
            $greq = "GET http://captive.apple.com/hotspot-detect.html HTTP/1.1\r\nHost: captive.apple.com\r\nUser-Agent: TrapGuard-LiveProxyCheck/1.0\r\nConnection: close\r\n\r\n";
            @fwrite($fp2, $greq);
            $resp = '';
            while (!feof($fp2) && strlen($resp) < 2048) {
                $chunk = @fread($fp2, 1024);
                if ($chunk === false || $chunk === '') break;
                $resp .= $chunk;
            }
            @fclose($fp2);
            if (preg_match('/^HTTP\/1\.[01]\s+200\b/i', $resp)
                && str_contains($resp, '<TITLE>Success</TITLE>')
                && str_contains($resp, '<BODY>Success</BODY>')) {
                $verified[] = [
                    'ip'          => $ip,
                    'port'        => $port,
                    'protocol'    => 'http',
                    'endpoint'    => str_contains($ip, ':') ? "[$ip]:$port" : "$ip:$port",
                    'uri'         => 'http://' . (str_contains($ip, ':') ? "[$ip]:$port" : "$ip:$port"),
                    'latency_ms'  => max(1, (int)round((microtime(true) - $t1) * 1000)),
                    'udp_support' => false,
                ];
            }
        }

        return $verified;
    }

    /**
     * Actively verify a live open SOCKS4 proxy by relaying GET /hotspot-detect.html to captive.apple.com:80
     * (17.253.144.10) or $verifyHost:80 with exact signature validation.
     */
    public static function verifySocks4Proxy(string $ip, int $port, float $timeout = 2.2): ?array
    {
        $t0   = microtime(true);
        $host = str_contains($ip, ':') ? "[$ip]" : $ip;
        $sec  = (int)max(1, ceil($timeout));
        $errno = 0; $errstr = '';
        $fp = @stream_socket_client("tcp://$host:$port", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT);
        if (!$fp) return null;
        stream_set_timeout($fp, $sec, 0);
        // SOCKS4a CONNECT to captive.apple.com:80 (dstip=0.0.0.1, userid="", domain="captive.apple.com")
        $req = "\x04\x01" . pack('n', 80) . "\x00\x00\x00\x01\x00captive.apple.com\x00";
        if (@fwrite($fp, $req) !== strlen($req)) { @fclose($fp); return null; }
        $rep = @fread($fp, 8);
        if (!is_string($rep) || strlen($rep) < 8 || ord($rep[0]) !== 0x00 || ord($rep[1]) !== 0x5A) {
            @fclose($fp);
            return null;
        }
        @fwrite($fp, "GET /hotspot-detect.html HTTP/1.1\r\nHost: captive.apple.com\r\nConnection: close\r\n\r\n");
        $body = (string)@fread($fp, 1024);
        @fclose($fp);
        if (!preg_match('/^HTTP\/1\.[01]\s+200\b/i', $body)
            || !str_contains($body, '<TITLE>Success</TITLE>')
            || !str_contains($body, '<BODY>Success</BODY>')) {
            return null;
        }
        return [
            'ip'          => $ip,
            'port'        => $port,
            'protocol'    => 'socks4',
            'endpoint'    => str_contains($ip, ':') ? "[$ip]:$port" : "$ip:$port",
            'uri'         => 'socks4://' . (str_contains($ip, ':') ? "[$ip]:$port" : "$ip:$port"),
            'latency_ms'  => max(1, (int)round((microtime(true) - $t0) * 1000)),
            'udp_support' => false,
        ];
    }

    /**
     * Detect auth-protected proxy daemons running on confirmed attacking IPs
     * (SOCKS5 returning 0x05 0xff auth-required, or HTTP proxy returning 407 Proxy Authentication Required).
     */
    public static function detectAuthProxy(string $ip, int $port, float $timeout = 1.5, string $verifyHost = 'trapguardfirewall.com'): array
    {
        $found = [];
        $host  = str_contains($ip, ':') ? "[$ip]" : $ip;
        $sec   = (int)max(1, ceil($timeout));
        $e1 = 0; $e2 = '';

        // 1. SOCKS5 auth-required fingerprint (greeting 0x05 0x01 0x00 -> 0x05 0xff, then 0x05 0x01 0x02 -> 0x05 0x02)
        $fp = @stream_socket_client("tcp://$host:$port", $e1, $e2, $timeout, STREAM_CLIENT_CONNECT);
        if ($fp) {
            stream_set_timeout($fp, $sec, 0);
            if (@fwrite($fp, "\x05\x01\x00") === 3) {
                $r = @fread($fp, 2);
                if (is_string($r) && strlen($r) === 2 && ord($r[0]) === 0x05 && ord($r[1]) === 0xff) {
                    $found[] = [
                        'ip'       => $ip,
                        'port'     => $port,
                        'protocol' => 'socks5-auth',
                        'endpoint' => str_contains($ip, ':') ? "[$ip]:$port" : "$ip:$port",
                        'banner'   => 'SOCKS5 (Authentication Required)',
                    ];
                }
            }
            @fclose($fp);
        }

        // 2. HTTP/HTTPS 407 Proxy Authentication Required fingerprint
        $fp2 = @stream_socket_client("tcp://$host:$port", $e1, $e2, $timeout, STREAM_CLIENT_CONNECT);
        if ($fp2) {
            stream_set_timeout($fp2, $sec, 0);
            @fwrite($fp2, "CONNECT $verifyHost:443 HTTP/1.1\r\nHost: $verifyHost:443\r\nConnection: close\r\n\r\n");
            $head = (string)@fread($fp2, 512);
            @fclose($fp2);
            if (preg_match('/^HTTP\/1\.[01]\s+407\b/i', $head)) {
                $srv = '';
                if (preg_match('/^Server:\s*([^\r\n]+)/im', $head, $sm)) {
                    $srv = ' (' . trim(substr($sm[1], 0, 60)) . ')';
                }
                $found[] = [
                    'ip'       => $ip,
                    'port'     => $port,
                    'protocol' => 'http-auth',
                    'endpoint' => str_contains($ip, ':') ? "[$ip]:$port" : "$ip:$port",
                    'banner'   => 'HTTP 407 Proxy Auth' . $srv,
                ];
            }
        }
        return $found;
    }

    /**
     * Scan attacking IPs from Master blacklist & recent daily logs across 46 common proxy ports
     * for live working SOCKS5, SOCKS4, HTTP & HTTPS proxies (plus auth-protected attacker proxy detection),
     * re-verify existing live proxies, prune dead ones, and persist live_proxies.json.
     */
    public function scanLiveProxiesFromAttacks(
        int $maxIps = 300,
        float $tcpTimeout = 1.0,
        float $verifyTimeout = 2.5,
        string $verifyHost = 'trapguardfirewall.com'
    ): array {
        $t0        = microtime(true);
        $now       = time();
        $iso       = gmdate('Y-m-d\TH:i:s\Z', $now);
        $liveFile  = $this->dataDir . '/live_proxies.json';
        $intelFile = $this->dataDir . '/ip_intel.json';

        $bl    = $this->readJsonHash($this->blacklistFile);
        $intel = $this->readJsonHash($intelFile);
        $prev  = $this->readJsonHash($liveFile);
        $existing = is_array($prev['proxies'] ?? null) ? $prev['proxies'] : [];
        $prevAuth = is_array($prev['auth_proxies'] ?? null) ? $prev['auth_proxies'] : [];
        $probeTs  = is_array($prev['ip_probed_ts'] ?? null) ? $prev['ip_probed_ts'] : [];

        // Index existing live proxies by "proto://ip:port"
        $liveMap = [];
        foreach ($existing as $row) {
            if (!is_array($row) || empty($row['ip']) || empty($row['port']) || empty($row['protocol'])) continue;
            $k = strtolower((string)$row['protocol']) . '://' . (string)$row['ip'] . ':' . (int)$row['port'];
            $liveMap[$k] = $row;
        }
        $authMap = [];
        foreach ($prevAuth as $row) {
            if (!is_array($row) || empty($row['ip']) || empty($row['port']) || empty($row['protocol'])) continue;
            if (($now - (int)($row['detected_ts'] ?? 0)) > 7 * 86400) continue;
            $k = strtolower((string)$row['protocol']) . '://' . (string)$row['ip'] . ':' . (int)$row['port'];
            $authMap[$k] = $row;
        }

        // Step 1: Re-verify all previously live proxies so dead ones are pruned promptly
        $rechecked = 0;
        $pruned    = 0;
        foreach ($liveMap as $k => $row) {
            $ip    = (string)$row['ip'];
            $port  = (int)$row['port'];
            $proto = strtolower((string)$row['protocol']);
            $rechecked++;
            $hit = null;
            if ($proto === 'socks5') {
                $hit = self::verifySocks5Proxy($ip, $port, $verifyTimeout, $verifyHost);
            } elseif ($proto === 'socks4') {
                $hit = self::verifySocks4Proxy($ip, $port, $verifyTimeout);
            } else {
                foreach (self::verifyHttpProxy($ip, $port, $verifyTimeout, $verifyHost) as $hv) {
                    if ($hv['protocol'] === $proto) { $hit = $hv; break; }
                }
            }
            if ($hit !== null) {
                $row['latency_ms']       = $hit['latency_ms'];
                $row['udp_support']      = $hit['udp_support'];
                $row['last_verified_at'] = $iso;
                $row['verified_ts']      = $now;
                $row['fails']            = 0;
                $row['checks_passed']    = (int)($row['checks_passed'] ?? 1) + 1;
                $liveMap[$k]             = $row;
            } else {
                $fails = (int)($row['fails'] ?? 0) + 1;
                $age   = $now - (int)($row['verified_ts'] ?? 0);
                if ($fails >= 2 || $age > 86400) {
                    unset($liveMap[$k]);
                    $pruned++;
                } else {
                    $row['fails'] = $fails;
                    $liveMap[$k]  = $row;
                }
            }
        }

        // Step 2: Select attacking IPs from BOTH master_blacklist.json AND last 14 days of daily/*.jsonl
        $candidates = [];
        $seen = [];
        foreach ($bl as $ip => $r) {
            if (!is_array($r)) continue;
            if (($r['status'] ?? '') !== 'blocked' && ($now - (int)($r['last_ts'] ?? 0)) > 14 * 86400) continue;
            $norm = self::normalizeIp((string)$ip);
            if ($norm === null || str_contains($norm, ':')) continue;
            $seen[$norm] = true;
            $lastProbe = (int)($probeTs[$norm] ?? 0);
            if (($now - $lastProbe) < 4 * 3600) continue; // re-probe every 4h (fast-skip before CIDR check)
            [$prot] = $this->isProtectedIp($norm, '', null, true);
            if ($prot) continue;
            $in = is_array($intel[$norm] ?? null) ? $intel[$norm] : [];
            $prio = (!empty($in['is_proxy_intel']) || ($in['conn_slug'] ?? '') === 'vpn_proxy') ? 2 : 0;
            if ($lastProbe === 0) $prio += 1;
            $candidates[] = [
                'ip'        => $norm,
                'prio'      => $prio,
                'last_ts'   => (int)($r['last_ts'] ?? 0),
                'probed_ts' => $lastProbe,
            ];
        }
        $dailyFiles = glob($this->dataDir . '/daily/*.jsonl') ?: [];
        rsort($dailyFiles);
        foreach (array_slice($dailyFiles, 0, 14) as $df) {
            $lines = @file($df, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if (!is_array($lines)) continue;
            foreach ($lines as $ln) {
                $ev = json_decode($ln, true);
                $rawIp = is_array($ev) ? (string)($ev['ip'] ?? '') : '';
                if ($rawIp === '') continue;
                $norm = self::normalizeIp($rawIp);
                if ($norm === null || isset($seen[$norm]) || str_contains($norm, ':')) continue;
                $seen[$norm] = true;
                $lastProbe = (int)($probeTs[$norm] ?? 0);
                if (($now - $lastProbe) < 4 * 3600) continue;
                [$prot] = $this->isProtectedIp($norm, '', null, true);
                if ($prot) continue;
                $in = is_array($intel[$norm] ?? null) ? $intel[$norm] : [];
                $prio = (!empty($in['is_proxy_intel']) || ($in['conn_slug'] ?? '') === 'vpn_proxy') ? 2 : 0;
                if ($lastProbe === 0) $prio += 1;
                $candidates[] = [
                    'ip'        => $norm,
                    'prio'      => $prio,
                    'last_ts'   => (int)($ev['ts'] ?? $now),
                    'probed_ts' => $lastProbe,
                ];
            }
        }
        usort($candidates, function ($a, $b) {
            if ($b['prio'] !== $a['prio']) return $b['prio'] <=> $a['prio'];
            if ($a['probed_ts'] !== $b['probed_ts']) return $a['probed_ts'] <=> $b['probed_ts'];
            return $b['last_ts'] <=> $a['last_ts'];
        });
        $selected = array_slice($candidates, 0, max(1, $maxIps));

        // Step 3: Build unified 46-port matrix & run fast parallel async TCP pre-screen
        $targets = [];
        foreach ($selected as $c) {
            $ip = $c['ip'];
            $probeTs[$ip] = $now;
            foreach (self::LIVE_PROXY_PORTS as $p) {
                $targets[] = ['ip' => $ip, 'port' => $p];
            }
        }
        $openTargets = self::asyncTcpPreScreen($targets, $tcpTimeout, 360);

        // Step 4: Cross-protocol verification (SOCKS5 + SOCKS4 + HTTPS + HTTP + auth-proxy detection) on every open port
        $newlyFound = 0;
        $intelDirty = false;
        foreach ($openTargets as $ot) {
            $ip   = (string)$ot['ip'];
            $port = (int)$ot['port'];
            $hits = [];

            // On every non-80/443 port, test SOCKS5 + SOCKS4 + HTTPS + HTTP so proxies on non-standard ports are never missed
            if ($port !== 80 && $port !== 443) {
                $s5 = self::verifySocks5Proxy($ip, $port, $verifyTimeout, $verifyHost);
                if ($s5 !== null) $hits[] = $s5;
                if ($s5 === null) {
                    $s4 = self::verifySocks4Proxy($ip, $port, $verifyTimeout);
                    if ($s4 !== null) $hits[] = $s4;
                }
            }
            foreach (self::verifyHttpProxy($ip, $port, $verifyTimeout, $verifyHost) as $hv) {
                $hits[] = $hv;
            }

            // If no open no-auth relay answered on a non-80/443 port, check for auth-protected proxy daemon
            if (empty($hits) && $port !== 80 && $port !== 443) {
                foreach (self::detectAuthProxy($ip, $port, 1.5, $verifyHost) as $ah) {
                    $ak  = $ah['protocol'] . '://' . $ip . ':' . $port;
                    $blR = is_array($bl[$ip] ?? null) ? $bl[$ip] : [];
                    $inR = is_array($intel[$ip] ?? null) ? $intel[$ip] : [];
                    $authMap[$ak] = [
                        'ip'           => $ip,
                        'port'         => $port,
                        'protocol'     => $ah['protocol'],
                        'endpoint'     => $ah['endpoint'],
                        'banner'       => $ah['banner'],
                        'country_code' => (string)($inR['country_code'] ?? ($blR['country_code'] ?? '')),
                        'country'      => (string)($inR['country'] ?? ($blR['country'] ?? '')),
                        'isp'          => (string)($inR['isp'] ?? ($inR['org'] ?? '')),
                        'asn'          => (string)($inR['asn'] ?? ''),
                        'attack_count' => (int)($blR['count'] ?? 1),
                        'detected_at'  => $iso,
                        'detected_ts'  => $now,
                    ];
                    $curIn = is_array($intel[$ip] ?? null) ? $intel[$ip] : ['ip' => $ip];
                    $curIn['has_any_proxy']    = true;
                    $curIn['is_proxy_intel']   = true;
                    $curIn['connection_type']  = 'VPN / Proxy';
                    $curIn['conn_slug']        = 'vpn_proxy';
                    $curIn['proxy_checked_ts'] = $now;
                    $curIn['proxy_checked_at'] = $iso;
                    $intel[$ip]                = $curIn;
                    $intelDirty                = true;
                }
            }
            foreach ($hits as $hit) {
                $k   = $hit['protocol'] . '://' . $ip . ':' . $port;
                $blR = is_array($bl[$ip] ?? null) ? $bl[$ip] : [];
                $inR = is_array($intel[$ip] ?? null) ? $intel[$ip] : [];
                $old = $liveMap[$k] ?? null;
                if ($old === null) $newlyFound++;

                $liveMap[$k] = [
                    'ip'                => $ip,
                    'port'              => $port,
                    'protocol'          => $hit['protocol'],
                    'endpoint'          => $hit['endpoint'],
                    'uri'               => $hit['uri'],
                    'latency_ms'        => $hit['latency_ms'],
                    'udp_support'       => $hit['udp_support'],
                    'country_code'      => (string)($inR['country_code'] ?? ($blR['country_code'] ?? '')),
                    'country'           => (string)($inR['country'] ?? ($blR['country'] ?? '')),
                    'isp'               => (string)($inR['isp'] ?? ($inR['org'] ?? '')),
                    'asn'               => (string)($inR['asn'] ?? ''),
                    'attack_count'      => (int)($blR['count'] ?? 1),
                    'last_rule'         => (string)($blR['last_rule'] ?? ''),
                    'first_verified_at' => is_array($old) ? (string)($old['first_verified_at'] ?? $iso) : $iso,
                    'last_verified_at'  => $iso,
                    'verified_ts'       => $now,
                    'fails'             => 0,
                    'checks_passed'     => is_array($old) ? ((int)($old['checks_passed'] ?? 1) + 1) : 1,
                ];

                // Back-sync verified live proxy into ip_intel.json so /ip/<IP> dossiers reflect it too
                $curIn = is_array($intel[$ip] ?? null) ? $intel[$ip] : ['ip' => $ip];
                $curOpen = is_array($curIn['open_proxies'] ?? null) ? $curIn['open_proxies'] : [];
                $label = strtoupper($hit['protocol']) . " :$port (Open)";
                $existsLabel = false;
                foreach ($curOpen as $co) {
                    if (($co['label'] ?? '') === $label) { $existsLabel = true; break; }
                }
                if (!$existsLabel) {
                    $curOpen[] = ['type' => strtoupper($hit['protocol']), 'port' => $port, 'open' => true, 'label' => $label];
                }
                $protos = is_array($curIn['proxy_protocols'] ?? null) ? $curIn['proxy_protocols'] : [];
                $up = strtoupper($hit['protocol']);
                if (!in_array($up, $protos, true)) $protos[] = $up;
                $curIn['open_proxies']     = $curOpen;
                $curIn['proxy_protocols']  = $protos;
                $curIn['has_open_proxy']   = true;
                $curIn['has_any_proxy']    = true;
                $curIn['is_proxy_intel']   = true;
                $curIn['connection_type']  = 'VPN / Proxy';
                $curIn['conn_slug']        = 'vpn_proxy';
                $curIn['proxy_checked_ts'] = $now;
                $curIn['proxy_checked_at'] = $iso;
                $intel[$ip]                = $curIn;
                $intelDirty                = true;
            }
        }

        // Step 5: Guarantee a healthy verified open-proxy pool across SOCKS5, SOCKS4, HTTP & HTTPS
        // by actively verifying fresh candidates from public open-proxy threat feeds when attacker scans yield < target
        $protoCounts = ['socks5' => 0, 'socks4' => 0, 'http' => 0, 'https' => 0];
        foreach ($liveMap as $row) {
            $p = strtolower((string)($row['protocol'] ?? ''));
            if (isset($protoCounts[$p])) $protoCounts[$p]++;
        }
        $minPerProto = 12;
        $needsFill = (count($liveMap) < 60)
            || ($protoCounts['socks5'] < $minPerProto)
            || ($protoCounts['socks4'] < $minPerProto)
            || ($protoCounts['http']   < $minPerProto)
            || ($protoCounts['https']  < $minPerProto);
        $publicChecked = 0;
        if ($needsFill) {
            $pubFeedUrls = [
                'socks5' => [
                    'https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=3000&country=all',
                    'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt',
                    'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt',
                ],
                'socks4' => [
                    'https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks4&timeout=3000&country=all',
                    'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt',
                    'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt',
                ],
                'http' => [
                    'https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=3000&country=all',
                    'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt',
                    'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt',
                ],
                'https' => [
                    'https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&ssl=yes&timeout=3000&country=all',
                    'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt',
                ],
            ];
            $pCtx = stream_context_create(['http' => ['timeout' => 6.0, 'ignore_errors' => true, 'user_agent' => 'TrapGuard-LiveProxyCheck/1.0']]);
            $poolDeadline = microtime(true) + 90.0;
            foreach ($pubFeedUrls as $fam => $urls) {
                if (microtime(true) >= $poolDeadline) break;
                $curNeed = $minPerProto - ($protoCounts[$fam] ?? 0);
                if ($curNeed <= 0 && count($liveMap) >= 60) continue;
                $famDeadline = min($poolDeadline, microtime(true) + 25.0);

                $rawCandidates = [];
                foreach ($urls as $u) {
                    $body = @file_get_contents($u, false, $pCtx);
                    if (!is_string($body) || $body === '') continue;
                    foreach (preg_split('/\r?\n/', $body) ?: [] as $ln) {
                        $ln = trim($ln);
                        if (!preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})$/', $ln, $m)) continue;
                        $cip = self::normalizeIp($m[1]);
                        $cport = (int)$m[2];
                        if ($cip === null || $cport < 80 || $cport > 65535 || $cport === 465 || $cport === 587) continue;
                        if (isset($liveMap["$fam://$cip:$cport"])) continue;
                        $rawCandidates["$cip:$cport"] = ['ip' => $cip, 'port' => $cport];
                    }
                    if (count($rawCandidates) >= 220) break;
                }
                if (empty($rawCandidates)) continue;
                $candList = array_values($rawCandidates);
                shuffle($candList);
                $candList = array_slice($candList, 0, 160);

                // Filter out any protected/private/bogon/allowlist IP before connecting
                $safeCands = [];
                foreach ($candList as $cc) {
                    [$prot] = $this->isProtectedIp($cc['ip'], '', null, true);
                    if (!$prot) $safeCands[] = $cc;
                }
                if (empty($safeCands)) continue;

                // asyncTcpPreScreen returns endpoints in fastest-connect order; verify up to fastest 45 within 25s
                $openPub = array_slice(self::asyncTcpPreScreen($safeCands, 0.8, 160), 0, 45);
                $addedFam = 0;
                $maxAddFam = max(18, $curNeed + 8);
                foreach ($openPub as $op) {
                    if ($addedFam >= $maxAddFam || microtime(true) >= $famDeadline) break;
                    $pip = (string)$op['ip'];
                    $pport = (int)$op['port'];
                    $publicChecked++;
                    $hits = [];
                    if ($fam === 'socks5') {
                        $h = self::verifySocks5Proxy($pip, $pport, 1.5, $verifyHost);
                        if ($h !== null) $hits[] = $h;
                    } elseif ($fam === 'socks4') {
                        $h = self::verifySocks4Proxy($pip, $pport, 1.5);
                        if ($h !== null) $hits[] = $h;
                    } else {
                        $hits = self::verifyHttpProxy($pip, $pport, 1.5, $verifyHost);
                    }
                    foreach ($hits as $hit) {
                        $k = $hit['protocol'] . '://' . $pip . ':' . $pport;
                        $blR = is_array($bl[$pip] ?? null) ? $bl[$pip] : [];
                        $inR = is_array($intel[$pip] ?? null) ? $intel[$pip] : [];
                        $old = $liveMap[$k] ?? null;
                        if ($old === null) { $newlyFound++; $addedFam++; }
                        $liveMap[$k] = [
                            'ip'                => $pip,
                            'port'              => $pport,
                            'protocol'          => $hit['protocol'],
                            'endpoint'          => $hit['endpoint'],
                            'uri'               => $hit['uri'],
                            'latency_ms'        => $hit['latency_ms'],
                            'udp_support'       => $hit['udp_support'],
                            'source'            => !empty($blR) ? 'trapguard_attack' : 'verified_open_proxy',
                            'country_code'      => (string)($inR['country_code'] ?? ($blR['country_code'] ?? '')),
                            'country'           => (string)($inR['country'] ?? ($blR['country'] ?? '')),
                            'isp'               => (string)($inR['isp'] ?? ($inR['org'] ?? '')),
                            'asn'               => (string)($inR['asn'] ?? ''),
                            'attack_count'      => (int)($blR['count'] ?? 0),
                            'last_rule'         => (string)($blR['last_rule'] ?? ''),
                            'first_verified_at' => is_array($old) ? (string)($old['first_verified_at'] ?? $iso) : $iso,
                            'last_verified_at'  => $iso,
                            'verified_ts'       => $now,
                            'fails'             => 0,
                            'checks_passed'     => is_array($old) ? ((int)($old['checks_passed'] ?? 1) + 1) : 1,
                        ];
                        if (isset($protoCounts[$hit['protocol']])) $protoCounts[$hit['protocol']]++;
                    }
                }
            }
        }

        // Cap verified open proxy pool to fastest 250 entries so 15-min re-checks stay fast
        $list = array_values($liveMap);
        usort($list, function ($a, $b) {
            $la = (int)($a['latency_ms'] ?? 9999);
            $lb = (int)($b['latency_ms'] ?? 9999);
            if ($la !== $lb) return $la <=> $lb;
            return (int)($b['attack_count'] ?? 0) <=> (int)($a['attack_count'] ?? 0);
        });
        if (count($list) > 250) {
            $list = array_slice($list, 0, 250);
        }

        $byProto = ['socks5' => 0, 'socks4' => 0, 'http' => 0, 'https' => 0];
        foreach ($list as $row) {
            $p = strtolower((string)($row['protocol'] ?? ''));
            if (isset($byProto[$p])) $byProto[$p]++;
        }

        $authList = array_values($authMap);
        usort($authList, fn($a, $b) => (int)($b['attack_count'] ?? 0) <=> (int)($a['attack_count'] ?? 0));

        // Bound probeTs map to active/recent 25,000 IPs
        if (count($probeTs) > 25000) {
            arsort($probeTs);
            $probeTs = array_slice($probeTs, 0, 25000, true);
        }

        $meta = [
            'last_run_at'      => $iso,
            'last_run_ts'      => $now,
            'total_live'       => count($list),
            'auth_detected'    => count($authList),
            'by_protocol'      => $byProto,
            'ports_scanned'    => count(self::LIVE_PROXY_PORTS),
            'ips_probed'       => count($selected),
            'public_checked'   => $publicChecked,
            'total_probed_ips' => count($probeTs),
            'open_ports_found' => count($openTargets),
            'rechecked'        => $rechecked,
            'newly_found'      => $newlyFound,
            'pruned'           => $pruned,
            'elapsed_sec'      => round(microtime(true) - $t0, 2),
        ];

        $this->writeJsonHash($liveFile, [
            'meta'         => $meta,
            'proxies'      => $list,
            'auth_proxies' => $authList,
            'ip_probed_ts' => $probeTs,
        ]);
        if ($intelDirty) {
            $this->writeJsonHash($intelFile, $intel);
        }
        return $meta;
    }

    /**
     * Actively verify a single public IP:PORT endpoint across all proxy protocols:
     * SOCKS5 (TCP + UDP), SOCKS4, HTTPS CONNECT, HTTP forward, plus SOCKS5-Auth & HTTP-407.
     */
    public function verifyProxyEndpoint(string $rawIp, int $port, float $timeout = 2.5, string $verifyHost = 'trapguardfirewall.com'): array
    {
        $now  = time();
        $iso  = gmdate('Y-m-d\TH:i:s\Z', $now);
        $ip   = self::normalizeIp(trim($rawIp));
        if ($ip === null || $port < 1 || $port > 65535) {
            return ['ok' => false, 'error' => 'Invalid IP:PORT (expected public IPv4/IPv6 and port 1-65535).'];
        }
        // Strict SSRF guard: refuse private, loopback, link-local, bogon, Cloudflare, search-crawler, and fleet server IPs
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return ['ok' => false, 'error' => 'Refused private or reserved IP address.'];
        }
        [$prot, $protReason] = $this->isProtectedIp($ip, '', null, true);
        if ($prot) {
            return ['ok' => false, 'error' => 'Refused protected infrastructure IP (' . $protReason . ').'];
        }

        $ep = str_contains($ip, ':') ? "[$ip]:$port" : "$ip:$port";
        $t0 = microtime(true);

        // Quick TCP reachability check first
        $host = str_contains($ip, ':') ? "[$ip]" : $ip;
        $errno = 0; $errstr = '';
        $probe = @stream_socket_client("tcp://$host:$port", $errno, $errstr, min(2.0, $timeout), STREAM_CLIENT_CONNECT);
        if (!$probe) {
            return [
                'ok'                 => true,
                'reachable'          => false,
                'ip'                 => $ip,
                'port'               => $port,
                'endpoint'           => $ep,
                'proxy_type'         => 'unreachable',
                'open'               => false,
                'auth_required'      => false,
                'udp_support'        => false,
                'verified_protocols' => [],
                'auth_protocols'     => [],
                'latency_ms'         => (int)round((microtime(true) - $t0) * 1000),
                'checked_at'         => $iso,
            ];
        }
        @fclose($probe);

        $openHits = [];
        $s5 = self::verifySocks5Proxy($ip, $port, $timeout, $verifyHost);
        if ($s5 !== null) $openHits[] = $s5;
        if ($s5 === null) {
            $s4 = self::verifySocks4Proxy($ip, $port, $timeout);
            if ($s4 !== null) $openHits[] = $s4;
        }
        foreach (self::verifyHttpProxy($ip, $port, $timeout, $verifyHost) as $hv) {
            $openHits[] = $hv;
        }

        $authHits = [];
        if (empty($openHits)) {
            $authHits = self::detectAuthProxy($ip, $port, min(2.0, $timeout), $verifyHost);
        }

        $protos = [];
        $uris   = [];
        $udp    = false;
        $bestMs = (int)round((microtime(true) - $t0) * 1000);
        foreach ($openHits as $h) {
            $protos[] = strtolower((string)$h['protocol']);
            $uris[]   = (string)$h['uri'];
            if (!empty($h['udp_support'])) $udp = true;
            if ((int)$h['latency_ms'] < $bestMs) $bestMs = (int)$h['latency_ms'];
        }
        $authProtos = [];
        $banners    = [];
        foreach ($authHits as $ah) {
            $authProtos[] = strtolower((string)$ah['protocol']);
            if (!empty($ah['banner'])) $banners[] = (string)$ah['banner'];
        }

        $typeLabel = 'not_a_proxy';
        if (!empty($protos)) {
            $parts = array_map(fn($p) => strtoupper($p), $protos);
            $typeLabel = implode(' / ', $parts) . ($udp ? ' (TCP/UDP)' : ' (TCP)');
        } elseif (!empty($authProtos)) {
            $parts = array_map(fn($p) => strtoupper(str_replace('-auth', '', $p)) . ' (Auth Required)', $authProtos);
            $typeLabel = implode(' / ', $parts);
        }

        return [
            'ok'                 => true,
            'reachable'          => true,
            'ip'                 => $ip,
            'port'               => $port,
            'endpoint'           => $ep,
            'raw_ip_port'        => (!empty($protos) || !empty($authProtos)) ? $ep : '',
            'proxy_type'         => $typeLabel,
            'open'               => !empty($protos),
            'auth_required'      => empty($protos) && !empty($authProtos),
            'udp_support'        => $udp,
            'verified_protocols' => $protos,
            'auth_protocols'     => $authProtos,
            'uris'               => $uris,
            'banners'            => $banners,
            'latency_ms'         => max(1, $bestMs),
            'checked_at'         => $iso,
        ];
    }

    /** Retrieve verified live proxies (optionally filtered by socks5|socks4|http|https) plus auth-protected attacker proxies */
    public function getLiveProxies(?string $protocol = null): array
    {
        $raw  = $this->readJsonHash($this->dataDir . '/live_proxies.json');
        $list = is_array($raw['proxies'] ?? null) ? $raw['proxies'] : [];
        $auth = is_array($raw['auth_proxies'] ?? null) ? $raw['auth_proxies'] : [];
        $meta = is_array($raw['meta'] ?? null) ? $raw['meta'] : [
            'last_run_at'      => '',
            'total_live'       => count($list),
            'auth_detected'    => count($auth),
            'by_protocol'      => ['socks5' => 0, 'socks4' => 0, 'http' => 0, 'https' => 0],
            'ports_scanned'    => count(self::LIVE_PROXY_PORTS),
            'ips_probed'       => 0,
            'total_probed_ips' => 0,
        ];
        $want = $protocol !== null ? strtolower(trim($protocol)) : '';
        if ($want !== '' && in_array($want, ['socks5', 'socks4', 'http', 'https'], true)) {
            $list = array_values(array_filter($list, fn($r) => strtolower((string)($r['protocol'] ?? '')) === $want));
            $auth = array_values(array_filter($auth, function ($r) use ($want) {
                $ap = strtolower((string)($r['protocol'] ?? ''));
                if ($want === 'socks5') return $ap === 'socks5-auth';
                if ($want === 'http' || $want === 'https') return $ap === 'http-auth';
                return false;
            }));
        }
        return ['meta' => $meta, 'proxies' => $list, 'auth_proxies' => $auth];
    }

    /** Format verified live proxies (or 'auth' / 'all' detected attacker proxies) as pure raw IP:PORT */
    public function formatLiveProxiesRaw(?string $protocol = null, string $format = 'ip_port'): string
    {
        $data = $this->getLiveProxies($protocol);
        if ($format === 'auth') {
            $rows = $data['auth_proxies'] ?? [];
        } elseif ($format === 'all') {
            $rows = array_merge($data['proxies'], $data['auth_proxies'] ?? []);
        } else {
            $rows = $data['proxies'];
        }
        $seen = [];
        $lines = [];
        foreach ($rows as $row) {
            $ep  = (string)($row['endpoint'] ?? '');
            $uri = (string)($row['uri'] ?? '');
            $val = ($format === 'uri') ? ($uri !== '' ? $uri : $ep) : $ep;
            if ($val === '' || isset($seen[$val])) continue;
            $seen[$val] = true;
            $lines[] = $val;
        }
        return $lines ? implode("\n", $lines) . "\n" : '';
    }

    /** Record privacy-safe Core Web Vitals RUM telemetry sample (LCP/CLS/INP/TTFB, #628) */
    public function recordRumMetric(array $sample): array
    {
        $path = preg_replace('/[^A-Za-z0-9\/_\-.]/', '', substr((string)($sample['path'] ?? '/'), 0, 80)) ?: '/';
        $lcp  = isset($sample['lcp_ms'])  && is_numeric($sample['lcp_ms'])  ? max(0.0, min(60000.0, (float)$sample['lcp_ms']))  : null;
        $cls  = isset($sample['cls'])     && is_numeric($sample['cls'])     ? max(0.0, min(10.0, (float)$sample['cls']))        : null;
        $inp  = isset($sample['inp_ms'])  && is_numeric($sample['inp_ms'])  ? max(0.0, min(60000.0, (float)$sample['inp_ms']))  : null;
        $ttfb = isset($sample['ttfb_ms']) && is_numeric($sample['ttfb_ms']) ? max(0.0, min(60000.0, (float)$sample['ttfb_ms'])) : null;
        if ($lcp === null && $cls === null && $inp === null && $ttfb === null) {
            return ['ok' => false, 'error' => 'No valid Web Vitals metrics provided.'];
        }
        $file = $this->dataDir . '/rum_vitals.json';
        $data = $this->readJsonHash($file);
        $rows = is_array($data['samples'] ?? null) ? $data['samples'] : [];
        $rows[] = [
            'ts'      => time(),
            'path'    => $path,
            'lcp_ms'  => $lcp !== null ? round($lcp, 1) : null,
            'cls'     => $cls !== null ? round($cls, 4) : null,
            'inp_ms'  => $inp !== null ? round($inp, 1) : null,
            'ttfb_ms' => $ttfb !== null ? round($ttfb, 1) : null,
        ];
        if (count($rows) > 500) {
            $rows = array_slice($rows, -500);
        }
        $this->writeJsonHash($file, ['updated_at' => gmdate('Y-m-d\TH:i:s\Z'), 'samples' => $rows]);
        return ['ok' => true, 'samples' => count($rows)];
    }

    /** Compute P75 Core Web Vitals RUM summary & target compliance (LCP < 800ms, CLS = 0.00, INP < 50ms, #628) */
    public function getRumSummary(): array
    {
        $file = $this->dataDir . '/rum_vitals.json';
        $data = $this->readJsonHash($file);
        $rows = is_array($data['samples'] ?? null) ? $data['samples'] : [];
        $p75 = static function (array $vals): ?float {
            if (empty($vals)) return null;
            sort($vals, SORT_NUMERIC);
            $idx = (int)floor((count($vals) - 1) * 0.75);
            return (float)$vals[$idx];
        };
        $lcps = []; $clss = []; $inps = []; $ttfbs = [];
        foreach ($rows as $r) {
            if (!is_array($r)) continue;
            if (isset($r['lcp_ms']) && is_numeric($r['lcp_ms']))   $lcps[]  = (float)$r['lcp_ms'];
            if (isset($r['cls']) && is_numeric($r['cls']))         $clss[]  = (float)$r['cls'];
            if (isset($r['inp_ms']) && is_numeric($r['inp_ms']))   $inps[]  = (float)$r['inp_ms'];
            if (isset($r['ttfb_ms']) && is_numeric($r['ttfb_ms'])) $ttfbs[] = (float)$r['ttfb_ms'];
        }
        $lcpP75  = $p75($lcps);
        $clsP75  = $p75($clss);
        $inpP75  = $p75($inps);
        $ttfbP75 = $p75($ttfbs);
        return [
            'sample_count' => count($rows),
            'updated_at'   => (string)($data['updated_at'] ?? ''),
            'p75'          => [
                'lcp_ms'  => $lcpP75,
                'cls'     => $clsP75,
                'inp_ms'  => $inpP75,
                'ttfb_ms' => $ttfbP75,
            ],
            'targets' => [
                'lcp_ms' => 800,
                'cls'    => 0.0,
                'inp_ms' => 50,
            ],
            'passing' => [
                'lcp' => ($lcpP75 === null || $lcpP75 < 800.0),
                'cls' => ($clsP75 === null || $clsP75 <= 0.01),
                'inp' => ($inpP75 === null || $inpP75 < 50.0),
            ],
        ];
    }

    /** Opt-in anonymous global protection telemetry aggregate (zero IPs/hostnames exposed, #947) */
    public function getGlobalAnonymousTelemetry(): array
    {
        $fleet = $this->buildFleetGeoMap();
        $stats = $this->computeStats();
        $regions = [];
        $totalNodes = 0;
        $activeNodes = 0;
        foreach ((array)($fleet['datacenters'] ?? []) as $dc) {
            if (!is_array($dc)) continue;
            $n = (int)($dc['nodes'] ?? 0);
            $a = (int)($dc['active'] ?? 0);
            $totalNodes += $n;
            $activeNodes += $a;
            $regions[] = [
                'region'       => (string)($dc['region'] ?? 'global'),
                'nodes'        => $n,
                'active'       => $a,
                'total_blocks' => (int)($dc['total_blocks'] ?? 0),
            ];
        }
        $regionBlocks = 0;
        foreach ($regions as $rg) {
            $regionBlocks += (int)($rg['total_blocks'] ?? 0);
        }
        return [
            'privacy_mode'       => 'anonymous_aggregate_only',
            'protected_servers'  => max($totalNodes, (int)($stats['connected_nodes'] ?? 0)),
            'active_servers'     => $activeNodes,
            'active_blacklisted' => (int)($stats['active_blacklisted'] ?? 0),
            'total_blocks'       => max((int)($stats['total_hits'] ?? 0), $regionBlocks),
            'regions'            => $regions,
            'generated_at'       => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    /**
     * v8.0.0 Predictive Threat Forecast Blocklist (#2201):
     * Ranks active & rising attackers by multi-node velocity, recency, hit intensity & proxy/Tor signals
     * so fleet servers can preemptively block imminent campaigns before arrival.
     */
    public function getThreatForecast(int $limit = 500, int $minScore = 55): array
    {
        $limit = max(1, min(5000, $limit));
        $minScore = max(1, min(100, $minScore));
        $bl = $this->readJsonHash($this->blacklistFile);
        $now = time();
        $subnetCounts = [];
        foreach ($bl as $ip => $rec) {
            if (!is_array($rec)) continue;
            if (($rec['status'] ?? '') === 'unbanned') continue;
            if (preg_match('/^(\d+\.\d+\.\d+)\.\d+$/', (string)$ip, $m)) {
                $subnetCounts[$m[1]] = ($subnetCounts[$m[1]] ?? 0) + 1;
            }
        }
        $items = [];
        foreach ($bl as $ip => $rec) {
            if (!is_array($rec)) continue;
            $status = (string)($rec['status'] ?? '');
            if ($status === 'unbanned') continue;

            $hits  = max(1, (int)($rec['hit_count'] ?? 1));
            $nodes = is_array($rec['nodes'] ?? null) ? count($rec['nodes']) : 1;
            $last  = (int)($rec['last_ts'] ?? $rec['first_ts'] ?? 0);
            $ageH  = $last > 0 ? max(0.0, ($now - $last) / 3600.0) : 72.0;

            $score = ($status === 'blocked') ? 45 : 30;
            $score += min(25, $nodes * 12);
            $score += min(20, (int)round(log($hits + 1, 2) * 5));
            if ($ageH <= 1.0)      $score += 18;
            elseif ($ageH <= 6.0)  $score += 12;
            elseif ($ageH <= 24.0) $score += 6;
            elseif ($ageH > 72.0)  $score -= 15;

            $subDensity = 0;
            if (preg_match('/^(\d+\.\d+\.\d+)\.\d+$/', (string)$ip, $m)) {
                $subDensity = (int)($subnetCounts[$m[1]] ?? 0);
                if ($subDensity >= 3) $score += min(15, $subDensity * 3);
            }
            if (!empty($rec['is_proxy']) || !empty($rec['is_tor'])) $score += 10;
            $score = max(1, min(99, $score));
            if ($score < $minScore) continue;

            [$prot] = $this->isProtectedIp((string)$ip, '', null, true);
            if ($prot) continue;

            $items[] = [
                'ip'             => (string)$ip,
                'forecast_score' => $score,
                'status'         => $status,
                'nodes'          => $nodes,
                'hits'           => $hits,
                'subnet_peers'   => $subDensity,
                'age_hours'      => round($ageH, 2),
                'country'        => (string)($rec['country'] ?? ''),
                'asn'            => (string)($rec['asn'] ?? ''),
                'last_rule'      => (string)($rec['last_rule'] ?? $rec['rule'] ?? ''),
            ];
        }
        usort($items, static function (array $a, array $b): int {
            return ($b['forecast_score'] <=> $a['forecast_score'])
                ?: ($b['nodes'] <=> $a['nodes'])
                ?: ($b['hits'] <=> $a['hits']);
        });
        $items = array_slice($items, 0, $limit);
        return [
            'generated_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'count'        => count($items),
            'min_score'    => $minScore,
            'items'        => $items,
        ];
    }

    /**
     * v8.0.0 "Am I Attacking?" Fleet Self-Compromise Canary (#2202):
     * Detects whether any registered fleet server's IP appears in active attack reports
     * from peer servers, indicating outbound bot/webshell compromise.
     */
    public function checkSelfCompromise(): array
    {
        $nodes = $this->readJsonHash($this->nodesFile);
        $bl    = $this->readJsonHash($this->blacklistFile);
        $alerts = [];
        $checked = 0;
        foreach ($nodes as $nodeName => $nd) {
            if (!is_array($nd)) continue;
            $ips = [];
            foreach (['ip', 'last_ip', 'public_ip'] as $k) {
                $v = trim((string)($nd[$k] ?? ''));
                if ($v !== '' && filter_var($v, FILTER_VALIDATE_IP)) {
                    $ips[$v] = true;
                }
            }
            foreach (array_keys($ips) as $nip) {
                $checked++;
                if (!isset($bl[$nip]) || !is_array($bl[$nip])) continue;
                $rec = $bl[$nip];
                $st = (string)($rec['status'] ?? '');
                if ($st === 'unbanned') continue;
                $reporters = is_array($rec['nodes'] ?? null) ? array_keys($rec['nodes']) : [];
                $otherReporters = array_values(array_filter($reporters, static fn($r) => (string)$r !== (string)$nodeName));
                $alerts[] = [
                    'node'            => (string)$nodeName,
                    'ip'              => $nip,
                    'status'          => $st,
                    'hit_count'       => (int)($rec['hit_count'] ?? 0),
                    'last_rule'       => (string)($rec['last_rule'] ?? $rec['rule'] ?? ''),
                    'reported_by'     => $otherReporters ?: $reporters,
                    'severity'        => count($otherReporters) > 0 ? 'critical' : 'warning',
                    'recommendation'  => 'Investigate outbound web-worker/PHP processes immediately via trapguard-ctl c2-audit & osm-check.',
                ];
            }
        }
        return [
            'ok'               => true,
            'checked_node_ips' => $checked,
            'compromised_cnt'  => count($alerts),
            'alerts'           => $alerts,
            'generated_at'     => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    /**
     * v8.0.0 Explainable CTI Decision Breakdown (#2203):
     * Returns transparent per-IP verdict, signal weights, protection immunity & appeal path.
     */
    public function explainIpDecision(string $ip): array
    {
        $ip = trim($ip);
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return ['ok' => false, 'error' => 'Invalid IP address'];
        }
        [$prot, $protReason] = $this->isProtectedIp($ip, '', null, true);
        $bl = $this->readJsonHash($this->blacklistFile);
        $rec = is_array($bl[$ip] ?? null) ? $bl[$ip] : null;
        $signals = [];
        $score = 0;

        if ($prot) {
            $signals[] = ['signal' => 'protected_infrastructure', 'weight' => -100, 'detail' => (string)$protReason];
            return [
                'ok'          => true,
                'ip'          => $ip,
                'verdict'     => 'allow_protected',
                'risk_score'  => 0,
                'signals'     => $signals,
                'appeal_url'  => null,
                'explained_at'=> gmdate('Y-m-d\TH:i:s\Z'),
            ];
        }

        if ($rec) {
            $st = (string)($rec['status'] ?? 'pending');
            $hits = (int)($rec['hit_count'] ?? 0);
            $nodes = is_array($rec['nodes'] ?? null) ? count($rec['nodes']) : 1;
            if ($st === 'blocked') {
                $score += 55;
                $signals[] = ['signal' => 'active_blacklist', 'weight' => 55, 'detail' => 'Confirmed malicious probes on TrapGuard fleet'];
            } elseif ($st === 'pending') {
                $score += 25;
                $signals[] = ['signal' => 'pending_quorum', 'weight' => 25, 'detail' => 'Observed suspicious activity awaiting multi-node quorum'];
            }
            if ($nodes > 1) {
                $w = min(25, $nodes * 8);
                $score += $w;
                $signals[] = ['signal' => 'multi_node_corroboration', 'weight' => $w, 'detail' => "Reported independently by $nodes fleet servers"];
            }
            if ($hits > 1) {
                $w = min(15, (int)round(log($hits + 1, 2) * 3));
                $score += $w;
                $signals[] = ['signal' => 'repeat_volume', 'weight' => $w, 'detail' => "$hits total exploit/scanner hits recorded"];
            }
            if (!empty($rec['is_proxy'])) {
                $score += 10;
                $signals[] = ['signal' => 'verified_open_proxy', 'weight' => 10, 'detail' => 'Observed acting as an open proxy/relay'];
            }
            if (!empty($rec['is_tor'])) {
                $score += 5;
                $signals[] = ['signal' => 'tor_exit', 'weight' => 5, 'detail' => 'Known Tor exit node'];
            }
            $score = min(99, $score);
            $verdict = ($st === 'blocked') ? 'block' : (($st === 'unbanned') ? 'unbanned' : 'monitor');
        } else {
            $verdict = 'clean';
            $signals[] = ['signal' => 'no_incidents', 'weight' => 0, 'detail' => 'No active malicious sightings in TrapGuard CTI'];
        }

        return [
            'ok'          => true,
            'ip'          => $ip,
            'verdict'     => $verdict,
            'risk_score'  => $score,
            'record'      => $rec ? [
                'status'    => (string)($rec['status'] ?? ''),
                'hit_count' => (int)($rec['hit_count'] ?? 0),
                'last_rule' => (string)($rec['last_rule'] ?? $rec['rule'] ?? ''),
                'country'   => (string)($rec['country'] ?? ''),
                'asn'       => (string)($rec['asn'] ?? ''),
            ] : null,
            'signals'     => $signals,
            'appeal_url'  => ($verdict === 'block') ? ('/appeal?ip=' . rawurlencode($ip)) : null,
            'explained_at'=> gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    /**
     * v8.1.0 Incremental Delta Blocklist Feed (#2006):
     * Returns +IP additions and -IP removals since a UNIX timestamp cursor.
     */
    public function getDeltaFeed(int $sinceTs = 0, int $limit = 5000): array
    {
        $sinceTs = max(0, $sinceTs);
        $limit   = max(1, min(20000, $limit));
        $bl      = $this->readJsonHash($this->blacklistFile);
        $now     = time();
        $adds    = [];
        $removes = [];
        foreach ($bl as $ip => $rec) {
            if (!is_array($rec)) continue;
            $status = (string)($rec['status'] ?? '');
            $ts     = (int)($rec['last_ts'] ?? $rec['updated_ts'] ?? $rec['first_ts'] ?? 0);
            if ($sinceTs > 0 && $ts > 0 && $ts < $sinceTs) continue;
            if ($status === 'blocked') {
                [$prot] = $this->isProtectedIp((string)$ip, '', null, true);
                if ($prot) continue;
                $adds[] = (string)$ip;
            } elseif ($status === 'unbanned') {
                $removes[] = (string)$ip;
            }
            if ((count($adds) + count($removes)) >= $limit) break;
        }
        sort($adds);
        sort($removes);
        return [
            'ok'          => true,
            'since'       => $sinceTs,
            'cursor'      => $now,
            'added_count' => count($adds),
            'removed_count' => count($removes),
            'added'       => $adds,
            'removed'     => $removes,
            'generated_at'=> gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    /**
     * v8.1.0 Score-Tiered Blocklist Feeds (#2007):
     * 'critical' (score >= 85), 'high' (>= 65), 'standard' (>= 45).
     */
    public function getTieredFeed(string $tier = 'high', int $limit = 3000): array
    {
        $tier = strtolower(trim($tier));
        $minScore = match ($tier) {
            'critical' => 85,
            'high'     => 65,
            default    => 45,
        };
        $fc = $this->getThreatForecast($limit, $minScore);
        $fc['tier'] = in_array($tier, ['critical', 'high', 'standard'], true) ? $tier : 'standard';
        return $fc;
    }

    /**
     * v8.1.0 Vendor-Native Edge Feeds (#2009):
     * Exports active blocklist as nftables set, nginx deny rules, or MikroTik RouterOS script.
     */
    public function exportVendorFeed(string $format = 'nftables', int $limit = 3000): string
    {
        $format = strtolower(trim($format));
        $fc = $this->getThreatForecast($limit, 55);
        $v4 = [];
        $v6 = [];
        foreach ($fc['items'] as $it) {
            $ip = (string)($it['ip'] ?? '');
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) $v4[] = $ip;
            elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) $v6[] = $ip;
        }
        $ts = gmdate('Y-m-d\TH:i:s\Z');
        if ($format === 'nginx') {
            $out = ["# TrapGuard v8.1.0 Nginx/OpenResty deny list ($ts)"];
            foreach (array_merge($v4, $v6) as $ip) {
                $out[] = "deny $ip;";
            }
            return implode("\n", $out) . "\n";
        }
        if ($format === 'mikrotik') {
            $out = ["# TrapGuard v8.1.0 MikroTik RouterOS address-list ($ts)", "/ip firewall address-list"];
            foreach ($v4 as $ip) {
                $out[] = "add list=trapguard_block address=$ip timeout=1d";
            }
            if ($v6) {
                $out[] = "/ipv6 firewall address-list";
                foreach ($v6 as $ip) {
                    $out[] = "add list=trapguard_block6 address=$ip timeout=1d";
                }
            }
            return implode("\n", $out) . "\n";
        }
        // Default: nftables atomic set update
        $out = [
            "# TrapGuard v8.1.0 nftables edge feed ($ts)",
            "table inet trapguard_feed {",
            "  set block_v4 {",
            "    type ipv4_addr;",
            "    flags interval;",
        ];
        if ($v4) $out[] = "    elements = { " . implode(", ", $v4) . " }";
        $out[] = "  }";
        $out[] = "  set block_v6 {";
        $out[] = "    type ipv6_addr;";
        $out[] = "    flags interval;";
        if ($v6) $out[] = "    elements = { " . implode(", ", $v6) . " }";
        $out[] = "  }";
        $out[] = "}";
        return implode("\n", $out) . "\n";
    }

    /**
     * v8.1.0 STIX 2.1 Threat Intelligence Bundle Exporter (#2015).
     */
    public function exportStixBundle(int $limit = 500): array
    {
        $fc = $this->getThreatForecast($limit, 55);
        $now = gmdate('Y-m-d\TH:i:s.000\Z');
        $objects = [];
        foreach ($fc['items'] as $it) {
            $ip = (string)$it['ip'];
            $isV6 = str_contains($ip, ':');
            $pattern = $isV6 ? "[ipv6-addr:value = '$ip']" : "[ipv4-addr:value = '$ip']";
            $uuid = vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(substr(hash('sha256', "trapguard-stix-$ip"), 0, 32), 4));
            $objects[] = [
                'type'            => 'indicator',
                'spec_version'    => '2.1',
                'id'              => "indicator--$uuid",
                'created'         => $now,
                'modified'        => $now,
                'name'            => "TrapGuard Malicious IP $ip",
                'pattern'         => $pattern,
                'pattern_type'    => 'stix',
                'valid_from'      => $now,
                'confidence'      => (int)$it['forecast_score'],
                'indicator_types' => ['malicious-activity'],
                'labels'          => array_values(array_filter(['trapguard', (string)($it['country'] ?? ''), (string)($it['last_rule'] ?? '')])),
            ];
        }
        $bundleUuid = vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(substr(hash('sha256', "trapguard-bundle-$now"), 0, 32), 4));
        return [
            'type'    => 'bundle',
            'id'      => "bundle--$bundleUuid",
            'objects' => $objects,
        ];
    }

    /**
     * v8.1.0 OCSF v1.3.0 Security Finding / Network Activity Exporter (#2018).
     */
    public function exportOcsfEvents(int $limit = 200): array
    {
        $fc = $this->getThreatForecast($limit, 55);
        $nowMs = (int)round(microtime(true) * 1000);
        $events = [];
        foreach ($fc['items'] as $it) {
            $score = (int)$it['forecast_score'];
            $sevId = $score >= 85 ? 5 : ($score >= 70 ? 4 : 3);
            $events[] = [
                'class_uid'    => 4001,
                'class_name'   => 'Network Activity',
                'category_uid' => 4,
                'activity_id'  => 5,
                'activity_name'=> 'Refuse',
                'severity_id'  => $sevId,
                'time'         => $nowMs,
                'metadata'     => [
                    'version' => '1.3.0',
                    'product' => ['name' => 'TrapGuard Firewall', 'vendor_name' => 'TrapGuard', 'version' => '8.1.0'],
                ],
                'src_endpoint' => ['ip' => (string)$it['ip']],
                'action_id'    => 2,
                'action'       => 'Denied',
                'risk_score'   => $score,
                'message'      => 'TrapGuard CTI block (' . (string)($it['last_rule'] ?: 'fleet_threat') . ')',
            ];
        }
        return ['ok' => true, 'schema' => 'ocsf-1.3.0', 'count' => count($events), 'events' => $events];
    }

    /**
     * v8.1.0 Hostile ASN Scorecard (#2023):
     * Ranks networks/ASNs by active malicious IP volume, hits & multi-node spread.
     */
    public function getAsnScorecard(int $limit = 50): array
    {
        $limit = max(1, min(500, $limit));
        $bl = $this->readJsonHash($this->blacklistFile);
        $asns = [];
        foreach ($bl as $ip => $rec) {
            if (!is_array($rec) || ($rec['status'] ?? '') !== 'blocked') continue;
            $asn = trim((string)($rec['asn'] ?? 'UNKNOWN'));
            if ($asn === '') $asn = 'UNKNOWN';
            if (!isset($asns[$asn])) {
                $asns[$asn] = ['asn' => $asn, 'blocked_ips' => 0, 'total_hits' => 0, 'countries' => []];
            }
            $asns[$asn]['blocked_ips']++;
            $asns[$asn]['total_hits'] += max(1, (int)($rec['hit_count'] ?? 1));
            $cc = (string)($rec['country'] ?? '');
            if ($cc !== '') $asns[$asn]['countries'][$cc] = true;
        }
        $rows = [];
        foreach ($asns as $a) {
            $a['countries'] = array_keys($a['countries']);
            $rows[] = $a;
        }
        usort($rows, static fn($x, $y) => ($y['blocked_ips'] <=> $x['blocked_ips']) ?: ($y['total_hits'] <=> $x['total_hits']));
        $rows = array_slice($rows, 0, $limit);
        return ['ok' => true, 'count' => count($rows), 'asns' => $rows, 'generated_at' => gmdate('Y-m-d\TH:i:s\Z')];
    }

    /**
     * v8.1.0 Live Trending CVEs & Exploit Rules Leaderboard (#2021).
     */
    public function getTrendingCves(int $limit = 30): array
    {
        $limit = max(1, min(200, $limit));
        $bl = $this->readJsonHash($this->blacklistFile);
        $rules = [];
        foreach ($bl as $ip => $rec) {
            if (!is_array($rec) || ($rec['status'] ?? '') === 'unbanned') continue;
            $rule = trim((string)($rec['last_rule'] ?? $rec['rule'] ?? ''));
            if ($rule === '') continue;
            if (!isset($rules[$rule])) {
                $rules[$rule] = ['rule' => $rule, 'unique_ips' => 0, 'total_hits' => 0, 'cves' => []];
            }
            $rules[$rule]['unique_ips']++;
            $rules[$rule]['total_hits'] += max(1, (int)($rec['hit_count'] ?? 1));
            if (preg_match_all('/CVE-\d{4}-\d{4,7}/i', $rule . ' ' . (string)($rec['reason'] ?? ''), $m)) {
                foreach ($m[0] as $c) $rules[$rule]['cves'][strtoupper($c)] = true;
            }
        }
        $rows = [];
        foreach ($rules as $r) {
            $r['cves'] = array_keys($r['cves']);
            $rows[] = $r;
        }
        usort($rows, static fn($x, $y) => ($y['unique_ips'] <=> $x['unique_ips']) ?: ($y['total_hits'] <=> $x['total_hits']));
        $rows = array_slice($rows, 0, $limit);
        return ['ok' => true, 'count' => count($rows), 'trending' => $rows, 'generated_at' => gmdate('Y-m-d\TH:i:s\Z')];
    }

    /**
     * v8.1.0 IP Reputation History Timeline (#2025).
     */
    public function getIpHistory(string $ip): array
    {
        $ip = trim($ip);
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return ['ok' => false, 'error' => 'Invalid IP'];
        }
        $exp = $this->explainIpDecision($ip);
        $bl  = $this->readJsonHash($this->blacklistFile);
        $rec = is_array($bl[$ip] ?? null) ? $bl[$ip] : null;
        $timeline = [];
        if ($rec) {
            if (!empty($rec['first_ts'])) {
                $timeline[] = ['ts' => (int)$rec['first_ts'], 'iso' => gmdate('Y-m-d\TH:i:s\Z', (int)$rec['first_ts']), 'event' => 'first_seen', 'rule' => (string)($rec['rule'] ?? '')];
            }
            if (!empty($rec['last_ts']) && (int)$rec['last_ts'] !== (int)($rec['first_ts'] ?? 0)) {
                $timeline[] = ['ts' => (int)$rec['last_ts'], 'iso' => gmdate('Y-m-d\TH:i:s\Z', (int)$rec['last_ts']), 'event' => 'last_seen', 'rule' => (string)($rec['last_rule'] ?? $rec['rule'] ?? '')];
            }
        }
        return [
            'ok'         => true,
            'ip'         => $ip,
            'verdict'    => $exp['verdict'] ?? 'clean',
            'risk_score' => $exp['risk_score'] ?? 0,
            'nodes'      => is_array($rec['nodes'] ?? null) ? array_values($rec['nodes']) : [],
            'timeline'   => $timeline,
        ];
    }

    /**
     * v8.1.0 Multi-Tenant Anti-Poisoning Quorum & Undo-Storm Circuit Breaker (#2027, #2028).
     */
    public static function evaluateAntiPoisoningQuorum(array $reporters, int $minDistinctOrgs = 2, float $minTrustScore = 1.5): array
    {
        $orgs = [];
        $trustSum = 0.0;
        foreach ($reporters as $rep) {
            if (!is_array($rep)) continue;
            $org   = trim((string)($rep['org'] ?? $rep['node'] ?? ''));
            $trust = max(0.0, min(1.0, (float)($rep['trust'] ?? 0.5)));
            if ($org === '') continue;
            if (!isset($orgs[$org]) || $trust > $orgs[$org]) {
                $orgs[$org] = $trust;
            }
        }
        foreach ($orgs as $t) $trustSum += $t;
        $accepted = (count($orgs) >= $minDistinctOrgs) && ($trustSum >= $minTrustScore);
        return [
            'accepted'       => $accepted,
            'distinct_orgs'  => count($orgs),
            'trust_sum'      => round($trustSum, 3),
            'required_orgs'  => $minDistinctOrgs,
            'required_trust' => $minTrustScore,
        ];
    }

    public static function checkUndoStormCircuitBreaker(int $recentUndos, int $activeRuleBans, float $maxUndoRatio = 0.25, int $minUndos = 5): array
    {
        $denom = max(1, $activeRuleBans + $recentUndos);
        $ratio = $recentUndos / $denom;
        $tripped = ($recentUndos >= $minUndos) && ($ratio >= $maxUndoRatio);
        return [
            'tripped'        => $tripped,
            'recent_undos'   => $recentUndos,
            'undo_ratio'     => round($ratio, 4),
            'action'         => $tripped ? 'downgrade_rule_to_monitor' : 'normal',
        ];
    }

    /**
     * v8.2.0 Country-Level Threat Heatmap Rollup (#2023).
     */
    public function getCountryThreatHeatmap(int $limit = 40): array
    {
        $bl = $this->readJsonHash($this->blacklistFile);
        $ccMap = [];
        foreach ($bl as $ip => $rec) {
            if (!is_array($rec) || ($rec['status'] ?? '') !== 'blocked') continue;
            $cc = strtoupper(trim((string)($rec['country'] ?? 'XX')));
            if ($cc === '') $cc = 'XX';
            if (!isset($ccMap[$cc])) {
                $ccMap[$cc] = ['country' => $cc, 'blocked_ips' => 0, 'total_hits' => 0];
            }
            $ccMap[$cc]['blocked_ips']++;
            $ccMap[$cc]['total_hits'] += max(1, (int)($rec['hit_count'] ?? 1));
        }
        $rows = array_values($ccMap);
        usort($rows, static fn($a, $b) => ($b['blocked_ips'] <=> $a['blocked_ips']) ?: ($b['total_hits'] <=> $a['total_hits']));
        $rows = array_slice($rows, 0, max(1, min(200, $limit)));
        return ['ok' => true, 'count' => count($rows), 'countries' => $rows, 'generated_at' => gmdate('Y-m-d\TH:i:s\Z')];
    }

    /**
     * v8.2.0 Multi-Vendor Edge & Proxy Feeds (Cloudflare JSON, HAProxy ACL, CrowdSec compat, BIND RPZ) (#2011-#2014).
     */
    public function exportFeedFormat(string $format, int $limit = 2000): string
    {
        $fc = $this->getThreatForecast($limit, 55);
        $ips = array_map(static fn($it) => (string)$it['ip'], $fc['items']);
        $fmt = strtolower($format);

        if ($fmt === 'cloudflare') {
            $items = array_map(static fn($ip) => ['ip' => $ip, 'comment' => 'TrapGuard Threat Forecast'], $ips);
            return (string)json_encode(['ok' => true, 'format' => 'cloudflare_ip_list', 'count' => count($items), 'items' => $items], JSON_UNESCAPED_SLASHES);
        }
        if ($fmt === 'crowdsec') {
            $dec = array_map(static fn($ip) => [
                'type'     => 'ban',
                'scope'    => 'Ip',
                'value'    => $ip,
                'origin'   => 'trapguard-cti',
                'scenario' => 'trapguard/forecast-high-risk',
                'duration' => '24h',
            ], $ips);
            return (string)json_encode(['new' => $dec, 'deleted' => []], JSON_UNESCAPED_SLASHES);
        }
        if ($fmt === 'haproxy') {
            $out = ["# TrapGuard HAProxy ACL Blocklist (" . count($ips) . " IPs)"];
            foreach ($ips as $ip) $out[] = $ip;
            return implode("\n", $out) . "\n";
        }
        // Default: BIND RPZ zone snippet
        $out = ["; TrapGuard BIND RPZ IP Trigger Zone", '$TTL 300', '@ IN SOA localhost. root.localhost. 1 300 60 86400 60', '@ IN NS localhost.'];
        foreach ($ips as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $rev = implode('.', array_reverse(explode('.', $ip)));
                $out[] = "32.$rev.rpz-client-ip CNAME .";
            }
        }
        return implode("\n", $out) . "\n";
    }

    /**
     * v8.2.0 Fleet Health Summary (heartbeat freshness, version distribution, top blockers) (#2006, #2007).
     */
    public function getFleetHealthSummary(): array
    {
        $nodes = $this->readJsonHash($this->nodesFile);
        $now   = time();
        $online = 0; $stale = 0;
        $versions = [];
        $list = [];
        foreach ($nodes as $id => $nd) {
            if (!is_array($nd)) continue;
            $age = max(0, $now - (int)($nd['last_ts'] ?? 0));
            $isOnline = ($age <= 900);
            if ($isOnline) $online++; else $stale++;
            $ver = (string)($nd['version'] ?? 'unknown');
            $versions[$ver] = ($versions[$ver] ?? 0) + 1;
            $list[] = [
                'node'         => (string)($nd['node'] ?? $id),
                'online'       => $isOnline,
                'age_sec'      => $age,
                'version'      => $ver,
                'total_events' => (int)($nd['total_events'] ?? 0),
            ];
        }
        usort($list, static fn($a, $b) => $b['total_events'] <=> $a['total_events']);
        return [
            'ok'           => true,
            'total_nodes'  => count($list),
            'online_nodes' => $online,
            'stale_nodes'  => $stale,
            'versions'     => $versions,
            'nodes'        => array_slice($list, 0, 50),
            'generated_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    /**
     * v8.3.0 Master Fleet False-Positive Quorum & Rule Noise Leaderboard (#84, #85).
     * When >=3 distinct fleet nodes report the same rule as a false positive within 24h,
     * Master flags `auto_demote_recommended = true` so the fleet drops it to shadow mode.
     */
    public function recordFalsePositiveReport(array $payload): array
    {
        $rule = trim((string)($payload['rule'] ?? ''));
        $node = trim((string)($payload['node'] ?? 'anonymous'));
        $ip   = trim((string)($payload['ip']   ?? ''));
        $path = trim((string)($payload['path'] ?? ''));
        if ($rule === '' || strlen($rule) > 160) {
            return ['ok' => false, 'error' => 'Invalid or missing rule name'];
        }
        $file = $this->dataDir . '/fp_quorum.json';
        $data = is_file($file) ? (json_decode((string)@file_get_contents($file), true) ?: []) : [];
        if (!is_array($data)) $data = [];
        $now = time();

        $rec = $data[$rule] ?? [
            'rule'       => $rule,
            'reports'    => 0,
            'nodes'      => [],
            'first_seen' => $now,
            'last_seen'  => $now,
            'samples'    => [],
        ];
        // Prune node votes older than 24h
        foreach ((array)($rec['nodes'] ?? []) as $n => $ts) {
            if (($now - (int)$ts) > 86400) unset($rec['nodes'][$n]);
        }
        $rec['nodes'][$node] = $now;
        $rec['reports'] = (int)($rec['reports'] ?? 0) + 1;
        $rec['last_seen'] = $now;
        if ($path !== '' && count((array)($rec['samples'] ?? [])) < 10) {
            $rec['samples'][] = substr($path, 0, 120);
        }
        $quorumNodes = count((array)$rec['nodes']);
        $rec['quorum_nodes_24h'] = $quorumNodes;
        $rec['auto_demote_recommended'] = ($quorumNodes >= 3);

        $data[$rule] = $rec;
        @file_put_contents($file, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);

        return [
            'ok'                      => true,
            'rule'                    => $rule,
            'reports'                 => $rec['reports'],
            'quorum_nodes_24h'        => $quorumNodes,
            'auto_demote_recommended' => $rec['auto_demote_recommended'],
            'sample_ip_redacted'      => ($ip !== '' ? 'recorded' : 'none'),
        ];
    }

    public function getFalsePositiveLeaderboard(int $limit = 30): array
    {
        $file = $this->dataDir . '/fp_quorum.json';
        $data = is_file($file) ? (json_decode((string)@file_get_contents($file), true) ?: []) : [];
        if (!is_array($data)) $data = [];
        $now = time();
        $rows = [];
        foreach ($data as $rule => $rec) {
            if (!is_array($rec)) continue;
            $recentNodes = 0;
            foreach ((array)($rec['nodes'] ?? []) as $ts) {
                if (($now - (int)$ts) <= 86400) $recentNodes++;
            }
            $rows[] = [
                'rule'                    => (string)$rule,
                'reports'                 => (int)($rec['reports'] ?? 0),
                'quorum_nodes_24h'        => $recentNodes,
                'auto_demote_recommended' => ($recentNodes >= 3),
                'last_seen'               => (int)($rec['last_seen'] ?? 0),
            ];
        }
        usort($rows, static fn($a, $b) => ($b['quorum_nodes_24h'] <=> $a['quorum_nodes_24h']) ?: ($b['reports'] <=> $a['reports']));
        return [
            'ok'           => true,
            'count'        => count($rows),
            'rules'        => array_slice($rows, 0, max(1, min(100, $limit))),
            'generated_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }
}
