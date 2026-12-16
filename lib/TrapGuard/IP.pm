package TrapGuard::IP;

use strict;
use warnings;
use Socket qw(AF_INET AF_INET6 inet_pton inet_ntop);

# Always-protected non-routable / local ranges
my @ALWAYS_PROTECTED_CIDRS = (
    '127.0.0.0/8',     # IPv4 loopback
    '0.0.0.0/8',       # Unspecified / "this" network
    '169.254.0.0/16',  # IPv4 link-local
    '224.0.0.0/4',     # IPv4 multicast
    '240.0.0.0/4',     # IPv4 reserved / broadcast
    '::1/128',         # IPv6 loopback
    '::/128',          # IPv6 unspecified
    'fe80::/10',       # IPv6 link-local
    'ff00::/8',        # IPv6 multicast
);

# Private / RFC1918 / CGNAT / ULA ranges (protected when ignore_private_ips is enabled)
my @PRIVATE_CIDRS = (
    '10.0.0.0/8',
    '172.16.0.0/12',
    '192.168.0.0/16',
    '100.64.0.0/10',
    'fc00::/7',
);

# Official Googlebot IPv4 & IPv6 ranges (exact collapsed set from
# https://developers.google.com/static/search/apis/ipranges/googlebot.json)
my @GOOGLEBOT_CIDRS = (
    # IPv4 (37 exact collapsed CIDRs covering all 170 official Googlebot prefixes)
    '34.22.85.0/27',       '34.64.82.64/28',      '34.65.242.112/28',   '34.80.50.80/28',
    '34.88.194.0/28',      '34.89.10.80/28',      '34.89.198.80/28',    '34.96.162.48/28',
    '34.100.182.96/28',    '34.101.50.144/28',    '34.118.66.0/28',     '34.118.254.0/28',
    '34.126.178.96/28',    '34.146.150.144/28',   '34.147.110.144/28',  '34.151.74.144/28',
    '34.152.50.64/28',     '34.154.114.144/28',   '34.155.98.32/28',    '34.165.18.176/28',
    '34.175.160.64/28',    '34.176.130.16/28',    '35.247.243.240/28',  '66.249.64.0/23',
    '66.249.66.0/24',      '66.249.67.0/26',      '66.249.67.64/27',    '66.249.68.0/22',
    '66.249.72.0/22',      '66.249.76.0/23',      '66.249.78.0/24',     '66.249.79.0/26',
    '66.249.79.64/27',     '66.249.79.128/25',    '192.178.4.0/24',     '192.178.5.0/27',
    '192.178.6.0/23',
    # IPv6 (22 exact collapsed CIDRs covering all 147 official Googlebot prefixes)
    '2001:4860:4801:2::/64',  '2001:4860:4801:c::/64',  '2001:4860:4801:f::/64',
    '2001:4860:4801:10::/60', '2001:4860:4801:20::/59', '2001:4860:4801:40::/61',
    '2001:4860:4801:48::/62', '2001:4860:4801:4c::/63', '2001:4860:4801:4e::/64',
    '2001:4860:4801:50::/61', '2001:4860:4801:58::/63', '2001:4860:4801:60::/59',
    '2001:4860:4801:80::/61', '2001:4860:4801:88::/64', '2001:4860:4801:90::/61',
    '2001:4860:4801:a0::/61', '2001:4860:4801:a8::/62', '2001:4860:4801:ac::/63',
    '2001:4860:4801:ae::/64', '2001:4860:4801:b0::/62', '2001:4860:4801:b4::/63',
    '2001:4860:4801:b6::/64',
);

# Official Microsoft Bingbot IPv4 ranges (all 29 prefixes from
# https://www.bing.com/toolbox/bingbot.json)
my @BINGBOT_CIDRS = (
    '13.66.139.0/24',      '13.66.144.0/24',      '13.67.10.16/28',     '13.69.66.240/28',
    '13.71.172.224/28',    '20.15.133.160/27',    '20.36.108.32/28',    '20.43.120.16/28',
    '20.74.197.0/28',      '20.79.107.240/28',    '20.125.163.80/28',   '40.77.139.0/25',
    '40.77.167.0/24',      '40.77.177.0/24',      '40.77.178.0/23',     '40.77.188.0/22',
    '40.77.202.0/24',      '40.79.131.208/28',    '40.79.186.176/28',   '51.105.67.0/28',
    '52.130.224.112/28',   '52.167.144.0/24',     '52.231.148.0/28',    '65.55.210.0/24',
    '139.217.52.0/28',     '157.55.39.0/24',      '191.233.204.224/28', '199.30.24.0/23',
    '207.46.13.0/24',
);

# Official Yandex / YandexBot IPv4 & IPv6 ranges (all 16 ranges from
# https://yandex.com/ips)
my @YANDEXBOT_CIDRS = (
    # IPv4 (15 official Yandex ranges)
    '5.45.192.0/18',       '5.255.192.0/18',      '37.9.64.0/18',        '37.140.128.0/18',
    '77.88.0.0/18',        '84.252.160.0/19',     '87.250.224.0/19',     '90.156.176.0/20',
    '92.255.112.0/20',     '93.158.128.0/18',     '95.108.128.0/17',     '141.8.128.0/18',
    '178.154.128.0/18',    '185.32.187.0/24',     '213.180.192.0/19',
    # IPv6 (1 official Yandex range)
    '2a02:6b8::/29',
);

# Official OpenAI / ChatGPT ranges (collapsed from https://openai.com/searchbot.json
# & https://openai.com/gptbot.json; chatgpt-user.json also refreshed via sync-crawlers)
my @OPENAI_CIDRS = (
    '4.227.36.0/25',       '13.66.216.176/28',    '20.14.99.96/28',      '20.25.151.224/28',
    '20.42.10.176/28',     '20.125.66.80/28',     '20.168.18.32/28',     '20.169.6.224/28',
    '20.169.7.48/28',      '20.169.77.0/25',      '20.171.53.224/28',    '20.171.123.64/28',
    '20.171.206.0/23',     '23.102.145.48/28',    '40.67.175.0/25',      '40.90.214.16/28',
    '51.8.102.0/24',       '52.230.152.0/24',     '74.7.175.128/25',     '74.7.227.0/24',
    '74.7.228.0/23',       '74.7.230.0/25',       '74.7.241.0/24',       '74.7.242.0/23',
    '74.7.244.0/25',       '104.210.140.128/28',  '132.196.86.0/24',     '135.234.64.0/24',
    '172.182.193.80/28',   '172.182.193.224/28',  '172.182.194.32/28',   '172.182.194.144/28',
    '172.182.195.48/28',   '172.182.202.0/25',    '172.182.207.0/25',    '172.182.209.208/28',
    '172.182.211.192/28',  '172.182.213.192/28',  '172.182.224.0/28',    '172.203.190.80/28',
    '172.203.190.112/28',  '172.203.190.128/28',
);

# Official Anthropic / Claude crawler ranges (all 14 prefixes from https://claude.com/crawling/bots.json)
my @CLAUDE_CIDRS = (
    '34.152.124.140/32',   '34.153.21.190/32',    '34.162.27.34/32',     '34.162.86.102/32',
    '34.162.90.102/32',    '34.162.111.78/32',    '34.162.153.71/32',    '34.162.191.81/32',
    '34.162.230.222/32',   '34.162.244.71/32',    '34.186.252.4/32',     '136.79.143.251/32',
    '136.83.20.215/32',    '216.73.216.0/22',
);

# Official Google Special Crawlers & Gemini / User-Triggered Google Fetchers
# (collapsed from special-crawlers.json & user-triggered-fetchers-google.json)
my @GOOGLE_GEMINI_CIDRS = (
    '64.233.172.0/23',     '66.102.6.0/23',       '66.102.8.0/23',       '66.249.80.0/22',
    '66.249.84.0/24',      '66.249.85.0/25',      '66.249.85.128/26',    '66.249.87.0/24',
    '66.249.88.0/22',      '66.249.92.0/23',      '72.14.199.0/24',      '74.125.148.0/23',
    '74.125.150.0/25',     '74.125.150.128/26',   '74.125.150.192/27',   '74.125.151.0/24',
    '74.125.208.0/24',     '74.125.209.0/25',     '74.125.209.128/26',   '74.125.209.192/27',
    '74.125.210.0/24',     '74.125.211.0/25',     '74.125.212.0/24',     '74.125.213.0/25',
    '74.125.214.0/23',     '74.125.216.0/22',     '108.177.2.0/24',      '142.250.32.0/24',
    '142.250.33.0/25',     '142.250.33.128/27',   '172.253.180.0/26',    '172.253.180.64/27',
    '172.253.181.0/24',    '172.253.182.0/25',    '172.253.182.128/27',  '172.253.183.0/24',
    '192.178.8.0/25',      '192.178.8.128/27',    '192.178.9.0/24',      '192.178.10.0/25',
    '192.178.10.128/27',   '192.178.11.0/24',     '192.178.12.0/25',     '192.178.12.128/26',
    '192.178.12.192/27',   '192.178.13.0/24',     '192.178.14.0/27',     '192.178.15.0/24',
    '192.178.16.0/24',     '192.178.17.0/27',     '209.85.238.0/24',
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
);

# Official Perplexity ranges (from perplexitybot.json & perplexity-user.json)
my @PERPLEXITY_CIDRS = (
    '3.41.218.160/29',     '3.222.232.239/32',    '3.224.62.45/32',      '18.97.1.228/32',
    '18.97.9.96/29',       '18.97.43.80/29',      '18.210.92.235/32',    '34.193.163.52/32',
    '44.208.221.197/32',   '107.20.236.150/32',
);

# Official Mistral AI ranges (all 4 prefixes from https://mistral.ai/mistralai-user-ips.json)
my @MISTRAL_CIDRS = (
    '20.240.160.1/32',     '20.240.160.161/32',   '20.240.194.83/32',    '51.12.243.114/32',
);

# Official additional Search Engines & AI Crawlers (verified operator-published CIDRs & dedicated ASNs):
#   Google LLC Search/Proxy/Agent (AS15169/AS36040 non-cloud), OpenAI AdsBot, Mistral Index, Common Crawl,
#   Mojeek, You.com AI, Seznam, Qwant, Baidu, Naver, Yahoo, Internet Archive, Marginalia,
#   Petal Search, Sogou, Meta AI/Search, LinkedIn, Pinterest, Telegram
my @ADDITIONAL_SEARCH_AI_CIDRS = (
    # Google Official User-Triggered Agents (https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json)
    '136.121.16.0/24',     '136.121.24.0/21',     '136.121.40.0/21',     '136.122.0.0/16',
    '74.125.232.0/25',     '2001:4860:c::/121',
    # Google LLC Core Non-Cloud Search, Proxy & Fetcher Infrastructure (gstatic goog.json minus cloud.json — zero GCP VM overlap)
    '64.233.160.0/19',     '66.102.0.0/20',       '66.249.64.0/19',      '72.14.192.0/18',
    '74.125.0.0/16',       '108.177.0.0/17',      '136.22.2.0/23',       '136.22.4.0/23',
    '136.22.8.0/21',       '136.22.16.0/20',      '136.22.160.0/20',     '136.22.176.0/21',
    '136.22.184.0/23',     '136.22.186.0/24',     '136.120.0.0/22',      '136.121.8.0/21',
    '136.124.0.0/15',      '142.250.0.0/15',      '172.217.0.0/16',      '172.253.0.0/16',
    '173.194.0.0/16',      '192.178.0.0/15',      '209.85.128.0/17',     '216.58.192.0/19',
    '216.239.32.0/19',
    '2001:4860::/32',      '2404:6800::/32',      '2607:f8b0::/32',      '2800:3f0::/32',
    '2a00:1450::/32',      '2c0f:fb50::/32',
    # OpenAI AdsBot (https://openai.com/adsbot.json) & Mistral Index (https://mistral.ai/mistralai-index-ips.json)
    '130.131.229.128/25',  '20.168.90.128/25',    '135.225.57.92/32',    '20.240.192.194/32',
    # Common Crawl CCBot (https://index.commoncrawl.org/ccbot.json)
    '3.41.188.32/29',      '18.97.9.168/29',      '18.97.14.80/29',      '18.97.14.88/30',
    '2600:1f28:365:8000::/56',
    # MojeekBot (https://www.mojeek.com/mojeekbot.json)
    '5.102.173.64/28',
    # You.com AI (YouBot — https://you.com/docs/youbot)
    '68.67.112.0/24',
    # SeznamBot (AS43037)
    '77.75.76.0/23',       '77.75.78.0/23',       '2a02:598::/32',
    # Qwantbot (AS203478)
    '194.187.168.0/22',
    # Baiduspider (Baidu Search)
    '110.249.201.0/24',    '110.249.202.0/24',    '123.125.71.0/24',     '180.76.15.0/24',
    '220.181.108.0/24',
    # Naver Yeti (Naver Search)
    '125.209.235.0/24',    '223.130.195.0/24',
    # Yahoo Slurp (AS36647 / AS26101)
    '67.195.0.0/16',       '74.6.0.0/16',         '98.136.0.0/14',
    # Internet Archive (ia_archiver / Wayback Machine AS7941)
    '207.241.224.0/20',
    # Marginalia Search
    '193.183.0.160/28',
    # Petal Search (Huawei)
    '114.119.128.0/18',
    # Sogou Search
    '106.11.152.0/21',     '220.181.124.0/22',
    # Meta AI & Search / Link Preview (AS32934 — Meta-ExternalAgent, FacebookBot)
    '31.13.24.0/21',       '31.13.64.0/18',       '66.220.144.0/20',     '69.63.176.0/20',
    '69.171.224.0/19',     '129.134.0.0/16',      '157.240.0.0/16',      '173.252.64.0/18',
    '2a03:2880::/32',
    # LinkedIn Search & Link Preview (AS14413)
    '108.174.0.0/20',
    # Pinterest Search
    '54.236.1.0/24',
    # Telegram Link Preview
    '91.108.4.0/22',       '91.108.8.0/22',       '91.108.56.0/22',      '149.154.160.0/20',
);

# Core public DNS resolvers + official Search Engine & AI Bot ranges (40 major companies)
my @SEARCH_CRAWLER_AND_DNS_CIDRS = (
    @GOOGLEBOT_CIDRS,
    @GOOGLE_GEMINI_CIDRS,
    @BINGBOT_CIDRS,
    @YANDEXBOT_CIDRS,
    @OPENAI_CIDRS,
    @CLAUDE_CIDRS,
    @PERPLEXITY_CIDRS,
    @MISTRAL_CIDRS,
    @ADDITIONAL_SEARCH_AI_CIDRS,
    '17.0.0.0/8',           # Official Applebot / Apple Intelligence & Search
    '1.1.1.1/32',           # Cloudflare DNS
    '1.0.0.1/32',
    '8.8.8.8/32',           # Google Public DNS
    '8.8.4.4/32',
    '9.9.9.9/32',           # Quad9 DNS
    '149.112.112.112/32',
    '208.67.222.222/32',    # OpenDNS
    '208.67.220.220/32',
    '2606:4700:4700::1111/128', '2606:4700:4700::1001/128',
    '2001:4860:4860::8888/128', '2001:4860:4860::8844/128',
);

sub builtin_googlebot_cidrs  { return [@GOOGLEBOT_CIDRS]; }
sub builtin_gemini_cidrs     { return [@GOOGLE_GEMINI_CIDRS]; }
sub builtin_bingbot_cidrs    { return [@BINGBOT_CIDRS]; }
sub builtin_yandexbot_cidrs  { return [@YANDEXBOT_CIDRS]; }
sub builtin_openai_cidrs     { return [@OPENAI_CIDRS]; }
sub builtin_claude_cidrs     { return [@CLAUDE_CIDRS]; }
sub builtin_perplexity_cidrs { return [@PERPLEXITY_CIDRS]; }
sub builtin_mistral_cidrs    { return [@MISTRAL_CIDRS]; }
sub builtin_crawler_cidrs    { return [@GOOGLEBOT_CIDRS, @GOOGLE_GEMINI_CIDRS, @BINGBOT_CIDRS, @YANDEXBOT_CIDRS, @OPENAI_CIDRS, @CLAUDE_CIDRS, @PERPLEXITY_CIDRS, @MISTRAL_CIDRS, @ADDITIONAL_SEARCH_AI_CIDRS, '17.0.0.0/8']; }

my @_COMPILED_BUILTIN_CRAWLERS;

sub is_search_crawler_ip {
    my ($ip, $cache_file) = @_;
    my ($family, $packed) = pack_ip($ip);
    return 0 unless defined $family;

    if (!@_COMPILED_BUILTIN_CRAWLERS) {
        @_COMPILED_BUILTIN_CRAWLERS = grep { defined } map { parse_cidr($_) } (
            @GOOGLEBOT_CIDRS, @GOOGLE_GEMINI_CIDRS, @BINGBOT_CIDRS, @YANDEXBOT_CIDRS,
            @OPENAI_CIDRS, @CLAUDE_CIDRS, @PERPLEXITY_CIDRS, @MISTRAL_CIDRS,
            @ADDITIONAL_SEARCH_AI_CIDRS, '17.0.0.0/8',
        );
    }
    for my $cidr (@_COMPILED_BUILTIN_CRAWLERS) {
        next if $cidr->{family} != $family;
        return 1 if ($packed & $cidr->{mask}) eq $cidr->{network};
    }
    if (defined $cache_file && $cache_file ne '' && -f $cache_file) {
        for my $cidr (_parse_list_file($cache_file, 0, {})) {
            next if $cidr->{family} != $family;
            return 1 if ($packed & $cidr->{mask}) eq $cidr->{network};
        }
    }
    return 0;
}

# Cloudflare official published IP ranges (https://www.cloudflare.com/ips/)
# Verified against https://www.cloudflare.com/ips-v4 and /ips-v6.
# Built-in baseline is ALWAYS active when protect_cloudflare_ips is enabled,
# and merges cleanly with /var/lib/trapguard/cloudflare_ips.conf if synced.
my @CLOUDFLARE_CIDRS = (
    # IPv4 (15 official ranges)
    '173.245.48.0/20',
    '103.21.244.0/22',
    '103.22.200.0/22',
    '103.31.4.0/22',
    '141.101.64.0/18',
    '108.162.192.0/18',
    '190.93.240.0/20',
    '188.114.96.0/20',
    '197.234.240.0/22',
    '198.41.128.0/17',
    '162.158.0.0/15',
    '104.16.0.0/13',
    '104.24.0.0/14',
    '172.64.0.0/13',
    '131.0.72.0/22',
    # IPv6 (7 official ranges)
    '2400:cb00::/32',
    '2606:4700::/32',
    '2803:f800::/32',
    '2405:b500::/32',
    '2405:8100::/32',
    '2a06:98c0::/29',
    '2c0f:f248::/32',
);

my @_COMPILED_BUILTIN_CF;

sub builtin_cloudflare_cidrs {
    return [@CLOUDFLARE_CIDRS];
}

# Outbound webhook SSRF protection: reject loopback, RFC1918, cloud metadata & non-HTTP schemes (#864)
sub validate_webhook_url_ssrf {
    my ($url) = @_;
    return (0, 'Empty webhook URL') unless defined $url && $url ne '';
    return (0, 'Webhook URL must use http:// or https://') unless $url =~ m{\Ahttps?://([^/:?#\s]+)}i;
    my $host = lc($1);
    $host =~ s/\A\[|\]\z//g;
    return (0, 'Blocked localhost webhook target') if $host eq 'localhost' || $host =~ /\.local\z/ || $host =~ /\.internal\z/;
    if (my $norm = normalize_ip($host)) {
        return (0, "Blocked private/link-local/metadata IP $norm (SSRF guard)") if is_bogon_ip($norm);
    }
    return (1, 'ok');
}

# HAProxy PROXY protocol v2 binary header parser (#869)
sub parse_proxy_protocol_v2 {
    my ($raw) = @_;
    return undef unless defined $raw && length($raw) >= 16;
    my $sig = "\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A";
    return undef unless substr($raw, 0, 12) eq $sig;
    my ($ver_cmd, $fam_proto, $addr_len) = unpack('CCn', substr($raw, 12, 4));
    return undef unless (($ver_cmd >> 4) == 2);
    return undef if length($raw) < 16 + $addr_len;
    my $fam = ($fam_proto >> 4) & 0x0F;
    if ($fam == 1 && $addr_len >= 12) {
        my ($s4, $d4, $sp, $dp) = unpack('a4a4nn', substr($raw, 16, 12));
        return { proto => 'TCP4', src_ip => join('.', unpack('C4', $s4)), dst_ip => join('.', unpack('C4', $d4)), src_port => $sp, dst_port => $dp };
    }
    if ($fam == 2 && $addr_len >= 36) {
        my ($s16, $d16, $sp, $dp) = unpack('a16a16nn', substr($raw, 16, 36));
        my $sip = normalize_ip(join(':', map { sprintf('%x', $_) } unpack('n8', $s16)));
        my $dip = normalize_ip(join(':', map { sprintf('%x', $_) } unpack('n8', $d16)));
        return { proto => 'TCP6', src_ip => $sip, dst_ip => $dip, src_port => $sp, dst_port => $dp };
    }
    return undef;
}

# Binary-packed IPv4 CIDR cache file for instant daemon cold boot (#1027)
sub save_cidr_cache {
    my ($file, $cidrs) = @_;
    return 0 unless defined $file && ref($cidrs) eq 'ARRAY';
    my $buf = "TGC1";
    my @entries;
    for my $c (@{$cidrs}) {
        my $p = parse_cidr($c);
        next unless $p && $p->{family} == 4;
        my $u32 = unpack('N', $p->{network});
        push @entries, pack('NC', $u32, int($p->{prefix}));
    }
    $buf .= pack('N', scalar(@entries)) . join('', @entries);
    TrapGuard::Config::write_file_atomic($file, $buf, 0640);
    return scalar(@entries);
}

sub load_cidr_cache {
    my ($file) = @_;
    return undef unless defined $file && -f $file;
    open my $fh, '<:raw', $file or return undef;
    local $/; my $buf = <$fh>; close $fh;
    return undef unless defined $buf && length($buf) >= 8 && substr($buf, 0, 4) eq 'TGC1';
    my $cnt = unpack('N', substr($buf, 4, 4));
    return undef unless length($buf) == 8 + ($cnt * 5);
    my @out;
    for my $i (0 .. $cnt - 1) {
        my ($u32, $pref) = unpack('NC', substr($buf, 8 + $i * 5, 5));
        push @out, join('.', unpack('C4', pack('N', $u32))) . "/$pref";
    }
    return \@out;
}

# Verify Let's Encrypt multi-perspective ACME HTTP-01 validation probe (#1245)
sub verify_acme_validation_ip {
    my ($ip, $ua, $path) = @_;
    return 0 unless defined $path && $path =~ m{\A/\.well-known/acme-challenge/[A-Za-z0-9_\-]{16,128}\z};
    return 1 if defined $ua && $ua =~ /Let's Encrypt validation server|ZeroSSL|Sectigo|cPanel.*AutoSSL/i;
    return 0;
}

sub cloudflare_cidrs {
    my ($cache_file) = @_;
    my @raw = @CLOUDFLARE_CIDRS;
    my %seen = map { lc($_) => 1 } @raw;

    if (defined $cache_file && $cache_file ne '' && -f $cache_file) {
        if (open my $fh, '<', $cache_file) {
            while (my $line = <$fh>) {
                $line =~ s/#.*\z//;
                $line =~ s/\A\s+|\s+\z//g;
                next if $line eq '';
                next unless parse_cidr($line);
                next if $seen{lc($line)}++;
                push @raw, $line;
            }
            close $fh;
        }
    }
    return \@raw;
}

sub is_cloudflare_ip {
    my ($ip, $cache_file) = @_;
    my ($family, $packed) = pack_ip($ip);
    return 0 unless defined $family;

    if (!@_COMPILED_BUILTIN_CF) {
        @_COMPILED_BUILTIN_CF = grep { defined } map { parse_cidr($_) } @CLOUDFLARE_CIDRS;
    }

    for my $cidr (@_COMPILED_BUILTIN_CF) {
        next if $cidr->{family} != $family;
        return 1 if ($packed & $cidr->{mask}) eq $cidr->{network};
    }

    if (defined $cache_file && $cache_file ne '' && -f $cache_file) {
        for my $cidr (_parse_list_file($cache_file, 0, {})) {
            next if $cidr->{family} != $family;
            return 1 if ($packed & $cidr->{mask}) eq $cidr->{network};
        }
    }

    return 0;
}

sub sync_cloudflare_ips {
    my (%opts) = @_;
    require TrapGuard::Config;
    my $cache_file = $opts{cache_file} || TrapGuard::Config::default_paths()->{cloudflare_file};
    my $fetcher    = $opts{fetcher};

    if (!defined $fetcher) {
        require HTTP::Tiny;
        my $http = HTTP::Tiny->new(timeout => 15, verify_SSL => 1);
        $fetcher = sub {
            my ($url) = @_;
            my $res = $http->get($url);
            return ($res->{success} ? 1 : 0, $res->{content} // '', $res->{reason} // 'HTTP error');
        };
    }

    my ($ok4, $body4, $err4) = $fetcher->('https://www.cloudflare.com/ips-v4');
    return (0, "Failed fetching Cloudflare IPv4 ranges: $err4", 0) unless $ok4;

    my ($ok6, $body6, $err6) = $fetcher->('https://www.cloudflare.com/ips-v6');
    return (0, "Failed fetching Cloudflare IPv6 ranges: $err6", 0) unless $ok6;

    my (@v4, @v6, %seen);
    for my $line (split /\r?\n/, $body4) {
        $line =~ s/\A\s+|\s+\z//g;
        next if $line eq '' || substr($line, 0, 1) eq '#';
        my $c = parse_cidr($line);
        next unless $c && $c->{family} == 4;
        push @v4, $line unless $seen{lc($line)}++;
    }
    for my $line (split /\r?\n/, $body6) {
        $line =~ s/\A\s+|\s+\z//g;
        next if $line eq '' || substr($line, 0, 1) eq '#';
        my $c = parse_cidr($line);
        next unless $c && $c->{family} == 6;
        push @v6, $line unless $seen{lc($line)}++;
    }

    # Sanity floor so an HTML error page or captive portal can never corrupt the cache
    if (@v4 < 10 || @v6 < 5) {
        return (0, sprintf('Unexpected Cloudflare IP list size (got %d IPv4, %d IPv6); kept existing cache', scalar(@v4), scalar(@v6)), 0);
    }

    require POSIX;
    my $ts = POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime());
    my $content = join("\n",
        "# Cloudflare official IP ranges synced by TrapGuard on $ts",
        "# Source: https://www.cloudflare.com/ips-v4 and /ips-v6",
        "# IPv4 (" . scalar(@v4) . " ranges)",
        @v4,
        "# IPv6 (" . scalar(@v6) . " ranges)",
        @v6,
    ) . "\n";

    TrapGuard::Config::write_file_atomic($cache_file, $content, 0644);
    my $total = scalar(@v4) + scalar(@v6);
    return (1, "Synced $total Cloudflare CIDR ranges (" . scalar(@v4) . " IPv4, " . scalar(@v6) . " IPv6) to $cache_file", $total);
}

# Live sync of official Googlebot + Bingbot IPv4/IPv6 JSON feeds
sub sync_crawler_ips {
    my (%opts) = @_;
    require TrapGuard::Config;
    require JSON::PP;
    my $cache_file = $opts{cache_file}
        || File::Spec->catfile(TrapGuard::Config::default_paths()->{data_dir}, 'crawler_ips.conf');
    my $fetcher = $opts{fetcher};

    if (!defined $fetcher) {
        require HTTP::Tiny;
        my $http = HTTP::Tiny->new(timeout => 15, verify_SSL => 1);
        $fetcher = sub {
            my ($url) = @_;
            my $res = $http->get($url, { headers => { 'User-Agent' => 'TrapGuard/2.0' } });
            return ($res->{success} ? 1 : 0, $res->{content} // '', $res->{reason} // 'HTTP error');
        };
    }

    my (@cidrs, %seen);
    for my $src (
        ['Googlebot', 'https://developers.google.com/static/crawling/ipranges/common-crawlers.json'],
        ['Bingbot',   'https://www.bing.com/toolbox/bingbot.json'],
    ) {
        my ($ok, $body, $err) = $fetcher->($src->[1]);
        return (0, "Failed fetching $src->[0] ranges: $err", 0) unless $ok;
        my $j = eval { JSON::PP->new->utf8->decode($body) };
        return (0, "Invalid JSON from $src->[0] feed", 0) unless ref($j) eq 'HASH' && ref($j->{prefixes}) eq 'ARRAY';
        for my $p (@{$j->{prefixes}}) {
            next unless ref($p) eq 'HASH';
            for my $k (qw(ipv4Prefix ipv6Prefix)) {
                my $c = $p->{$k};
                next unless defined $c && parse_cidr($c);
                push @cidrs, $c unless $seen{lc($c)}++;
            }
        }
    }

    # Optional official live JSON feeds (all 5 Google crawling feeds, Apple, DuckDuckGo + DuckAssist,
    # Mojeek, OpenAI Search/GPT/ChatGPT/Ads, Anthropic Claude, Perplexity, Mistral, Common Crawl, Ahrefs)
    # Best-effort: never fails sync if any optional vendor feed is temporarily unreachable
    for my $opt_url (
        'https://developers.google.com/static/crawling/ipranges/special-crawlers.json',
        'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json',
        'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers.json',
        'https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json',
        'https://search.developer.apple.com/applebot.json',
        'https://duckduckgo.com/duckduckbot.json',
        'https://duckduckgo.com/duckassistbot.json',
        'https://www.mojeek.com/mojeekbot.json',
        'https://openai.com/searchbot.json',
        'https://openai.com/gptbot.json',
        'https://openai.com/chatgpt-user.json',
        'https://openai.com/adsbot.json',
        'https://claude.com/crawling/bots.json',
        'https://www.perplexity.ai/perplexitybot.json',
        'https://www.perplexity.ai/perplexity-user.json',
        'https://mistral.ai/mistralai-user-ips.json',
        'https://mistral.ai/mistralai-index-ips.json',
        'https://index.commoncrawl.org/ccbot.json',
        'https://api.ahrefs.com/v3/public/crawler-ip-ranges',
    ) {
        eval {
            my ($dok, $dbody) = $fetcher->($opt_url);
            if ($dok && defined $dbody && $dbody ne '') {
                my $dj = eval { JSON::PP->new->utf8->decode($dbody) };
                if (ref($dj) eq 'HASH' && ref($dj->{prefixes}) eq 'ARRAY') {
                    for my $p (@{$dj->{prefixes}}) {
                        next unless ref($p) eq 'HASH';
                        for my $k (qw(ipv4Prefix ipv6Prefix)) {
                            my $c = $p->{$k};
                            next unless defined $c && parse_cidr($c);
                            push @cidrs, $c unless $seen{lc($c)}++;
                        }
                    }
                }
            }
        };
    }

    # Dynamic Google-owned non-cloud ranges (gstatic goog.json minus cloud.json — zero overlap with GCP customer VMs)
    eval {
        my ($gok, $gbody) = $fetcher->('https://www.gstatic.com/ipranges/goog.json');
        my ($cok, $cbody) = $fetcher->('https://www.gstatic.com/ipranges/cloud.json');
        if ($gok && $cok && defined $gbody && defined $cbody) {
            my $gj = eval { JSON::PP->new->utf8->decode($gbody) };
            my $cj = eval { JSON::PP->new->utf8->decode($cbody) };
            if (ref($gj) eq 'HASH' && ref($gj->{prefixes}) eq 'ARRAY'
                && ref($cj) eq 'HASH' && ref($cj->{prefixes}) eq 'ARRAY')
            {
                my @cloud_parsed;
                for my $p (@{$cj->{prefixes}}) {
                    next unless ref($p) eq 'HASH';
                    for my $k (qw(ipv4Prefix ipv6Prefix)) {
                        my $pc = defined $p->{$k} ? parse_cidr($p->{$k}) : undef;
                        push @cloud_parsed, $pc if defined $pc;
                    }
                }
                for my $p (@{$gj->{prefixes}}) {
                    next unless ref($p) eq 'HASH';
                    for my $k (qw(ipv4Prefix ipv6Prefix)) {
                        my $c = $p->{$k};
                        next unless defined $c;
                        my $pg = parse_cidr($c) or next;
                        my $overlaps_cloud = 0;
                        for my $pc (@cloud_parsed) {
                            next if $pc->{family} != $pg->{family};
                            my $narrow_mask = $pc->{prefix} <= $pg->{prefix} ? $pc->{mask} : $pg->{mask};
                            if (($pg->{network} & $narrow_mask) eq ($pc->{network} & $narrow_mask)) {
                                $overlaps_cloud = 1;
                                last;
                            }
                        }
                        push @cidrs, $c if !$overlaps_cloud && !$seen{lc($c)}++;
                    }
                }
            }
        }
    };

    # Always include built-in Search & AI Bot baselines in synced cache
    for my $c (@YANDEXBOT_CIDRS, @OPENAI_CIDRS, @CLAUDE_CIDRS, @GOOGLE_GEMINI_CIDRS, @PERPLEXITY_CIDRS, @MISTRAL_CIDRS, @ADDITIONAL_SEARCH_AI_CIDRS, '17.0.0.0/8') {
        push @cidrs, $c unless $seen{lc($c)}++;
    }

    if (@cidrs < 40) {
        return (0, 'Unexpected crawler IP list size (' . scalar(@cidrs) . '); kept existing cache', 0);
    }
    require POSIX;
    my $ts = POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime());
    my $content = "# Official Search & AI Bot IP ranges (Googlebot, Gemini, Bingbot, YandexBot, DuckDuckBot, Applebot, ChatGPT, Claude, Perplexity) synced on $ts\n"
                . join("\n", @cidrs) . "\n";
    TrapGuard::Config::write_file_atomic($cache_file, $content, 0644);
    return (1, 'Synced ' . scalar(@cidrs) . " official search & AI bot CIDR ranges (Google, Gemini, Bing, Yandex, DuckDuckGo, Apple, ChatGPT, Claude, Perplexity) to $cache_file", scalar(@cidrs));
}

# Verified CDN edge, payment webhook, VCS webhook & cloud health-checker CIDRs
my @CDN_WEBHOOK_CIDRS = (
    # Google Cloud Load Balancer / Health Checker
    '35.191.0.0/16',       '130.211.0.0/22',
    # Fastly CDN official IPv4/IPv6 ranges
    '23.235.32.0/20',      '43.249.72.0/22',      '103.244.50.0/24',     '103.245.222.0/23',
    '103.245.224.0/24',    '104.156.80.0/20',     '140.248.64.0/18',     '140.248.128.0/17',
    '146.75.0.0/17',       '151.101.0.0/16',      '157.52.64.0/18',      '167.82.0.0/17',
    '167.82.128.0/20',     '167.82.160.0/20',     '167.82.224.0/20',     '172.111.64.0/18',
    '185.31.16.0/22',      '199.27.72.0/21',      '199.232.0.0/16',
    '2a04:4e40::/32',      '2a04:4e42::/32',
    # Stripe official webhook egress IPs
    '3.18.12.63/32',       '3.130.192.231/32',    '13.235.14.237/32',    '13.235.122.149/32',
    '18.211.135.69/32',    '35.154.171.200/32',   '52.15.183.38/32',     '54.88.130.119/32',
    '54.88.130.237/32',    '54.187.174.169/32',   '54.187.205.235/32',   '54.187.216.72/32',
    # GitHub official webhook CIDRs (https://api.github.com/meta)
    '192.30.252.0/22',     '185.199.108.0/22',    '140.82.112.0/20',     '143.55.64.0/20',
    '2a0a:a440::/29',      '2606:50c0::/32',
    # AWS Route53 Health Checkers & Azure Load Balancer / Front Door probes
    '15.177.0.0/18',       '168.63.129.16/32',
    # Synthetic Uptime Monitors (UptimeRobot, BetterStack, Pingdom core probes)
    '69.162.124.224/28',   '63.143.42.240/28',    '216.144.248.16/28',   '216.245.221.80/28',
    '167.235.143.113/32',  '178.128.149.101/32',
    # Shopify, WooCommerce/Automattic & Mailchimp official webhook CIDRs (#519)
    '23.227.38.0/24',      '192.0.64.0/18',       '198.2.128.0/18',      '205.201.128.0/20',
);

# RFC 5737 / RFC 3849 Documentation ranges (used by tests & examples)
my @DOCUMENTATION_CIDRS = (
    '192.0.2.0/24',
    '198.51.100.0/24',
    '203.0.113.0/24',
    '2001:db8::/32',
);

my %_FCRDNS_CACHE;

# Forward-Confirmed Reverse DNS (FCrDNS) verification for verified search crawlers
# (e.g. verify_crawler_fcrdns('66.249.66.1', ['googlebot.com', 'google.com']))
sub verify_crawler_fcrdns {
    my ($ip, $allowed_suffixes, %opts) = @_;
    my $norm = normalize_ip($ip);
    return 0 unless defined $norm && ref($allowed_suffixes) eq 'ARRAY' && @{$allowed_suffixes};
    my $now = CORE::time();
    my $ckey = "$norm:" . join(',', sort map { lc($_) } @{$allowed_suffixes});
    if (exists $_FCRDNS_CACHE{$ckey} && ($now - $_FCRDNS_CACHE{$ckey}{ts}) < 3600) {
        return $_FCRDNS_CACHE{$ckey}{ok};
    }
    %_FCRDNS_CACHE = () if scalar(keys %_FCRDNS_CACHE) > 2048;

    my $ok = 0;
    my $ptr_fn = $opts{ptr_lookup} || sub {
        my ($addr) = @_;
        my ($fam, $packed) = pack_ip($addr);
        return undef unless defined $fam;
        my $host = gethostbyaddr($packed, $fam == 6 ? AF_INET6 : AF_INET);
        return $host;
    };
    my $fwd_fn = $opts{fwd_lookup} || sub {
        my ($host) = @_;
        require Socket;
        my ($err, @res) = eval { Socket::getaddrinfo($host, '', { socktype => Socket::SOCK_STREAM() }) };
        return () if $@ || $err;
        my @ips;
        for my $ai (@res) {
            my ($ge, $nip) = Socket::getnameinfo($ai->{addr}, Socket::NI_NUMERICHOST());
            push @ips, normalize_ip($nip) if !$ge && defined $nip && defined normalize_ip($nip);
        }
        return @ips;
    };

    my $host = lc($ptr_fn->($norm) // '');
    $host =~ s/\.\z//;
    if ($host ne '') {
        my $matched_sfx = 0;
        for my $sfx (@{$allowed_suffixes}) {
            my $s = lc($sfx); $s =~ s/\A\.//;
            if ($host eq $s || substr($host, -length(".$s")) eq ".$s") {
                $matched_sfx = 1; last;
            }
        }
        if ($matched_sfx) {
            for my $fip ($fwd_fn->($host)) {
                if (defined $fip && $fip eq $norm) { $ok = 1; last; }
            }
        }
    }
    $_FCRDNS_CACHE{$ckey} = { ok => $ok, ts => $now };
    return $ok;
}

sub _load_admin_session_ips {
    my (%opts) = @_;
    my (%seen, @ips);
    my $add = sub {
        my $n = normalize_ip($_[0]);
        push @ips, $n if defined $n && !$seen{$n}++;
    };
    # 1. Recent successful cPanel/WHM root/reseller logins
    my $cp_log = defined $opts{cpanel_login_log}
        ? $opts{cpanel_login_log}
        : (defined $ENV{TRAPGUARD_CPANEL_LOGIN_LOG} ? $ENV{TRAPGUARD_CPANEL_LOGIN_LOG} : '/usr/local/cpanel/logs/login_log');
    if (defined $cp_log && $cp_log ne '' && -f $cp_log && open(my $cfh, '<', $cp_log)) {
        my @lines = <$cfh>;
        close $cfh;
        my $start = @lines > 200 ? (@lines - 200) : 0;
        for my $ln (@lines[$start .. $#lines]) {
            next if $ln =~ /FAILED|DENIED/i;
            next unless $ln =~ /\b(?:root|whostmgrd)\b/i;
            while ($ln =~ /\b((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}:[0-9a-fA-F:]+:[0-9a-fA-F]{0,4})\b/g) {
                my $cand = $1;
                next if $cand =~ /\A\d{2}:\d{2}:\d{2}\z/;    # skip HH:MM:SS timestamps
                $add->($cand);
            }
        }
    }
    # 2. Recent successful DirectAdmin admin logins
    my $da_log = defined $opts{da_login_log}
        ? $opts{da_login_log}
        : (defined $ENV{TRAPGUARD_DA_LOGIN_LOG} ? $ENV{TRAPGUARD_DA_LOGIN_LOG} : '/var/log/directadmin/login.log');
    if (defined $da_log && $da_log ne '' && -f $da_log && open(my $dfh, '<', $da_log)) {
        my @lines = <$dfh>;
        close $dfh;
        my $start = @lines > 100 ? (@lines - 100) : 0;
        for my $ln (@lines[$start .. $#lines]) {
            next if $ln =~ /failed/i;
            if ($ln =~ /'admin'\s+logged in from\s+((?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f:]+)/i
                || $ln =~ /\b((?:\d{1,3}\.){3}\d{1,3})\b.*\badmin\b.*verified/i)
            {
                $add->($1);
            }
        }
    }
    return @ips;
}

sub sync_cdn_ips {
    my (%opts) = @_;
    require TrapGuard::Config;
    require JSON::PP;
    my $cache_file = $opts{cache_file}
        || File::Spec->catfile(TrapGuard::Config::default_paths()->{data_dir}, 'cdn_ips.conf');
    my $fetcher = $opts{fetcher};
    if (!defined $fetcher) {
        require HTTP::Tiny;
        my $http = HTTP::Tiny->new(timeout => 15, verify_SSL => 1);
        $fetcher = sub {
            my $res = $http->get($_[0]);
            return ($res->{success} ? 1 : 0, $res->{content} // '', $res->{reason} // 'HTTP error');
        };
    }
    my (@cidrs, %seen);
    # Fastly public IP list JSON
    my ($fok, $fbody) = $fetcher->('https://api.fastly.com/public-ip-list');
    if ($fok && $fbody) {
        my $j = eval { JSON::PP->new->utf8->decode($fbody) };
        if (ref($j) eq 'HASH') {
            for my $c (@{$j->{addresses} || []}, @{$j->{ipv6_addresses} || []}) {
                push @cidrs, $c if parse_cidr($c) && !$seen{lc($c)}++;
            }
        }
    }
    # AWS CloudFront public IP ranges JSON
    my ($cok, $cbody) = $fetcher->('https://d7uri8nf7uskq.cloudfront.net/tools/list-cloudfront-ips');
    if ($cok && $cbody) {
        my $j = eval { JSON::PP->new->utf8->decode($cbody) };
        if (ref($j) eq 'HASH') {
            for my $c (@{$j->{CLOUDFRONT_GLOBAL_IP_LIST} || []}, @{$j->{CLOUDFRONT_REGIONAL_EDGE_IP_LIST} || []}) {
                push @cidrs, $c if parse_cidr($c) && !$seen{lc($c)}++;
            }
        }
    }
    for my $c (@CDN_WEBHOOK_CIDRS) {
        push @cidrs, $c unless $seen{lc($c)}++;
    }
    return (0, 'No CDN CIDRs fetched', 0) unless @cidrs;
    TrapGuard::Config::write_file_atomic($cache_file, "# Synced CDN CIDRs (Fastly, CloudFront, baseline)\n" . join("\n", @cidrs) . "\n", 0644);
    return (1, 'Synced ' . scalar(@cidrs) . " CDN CIDR ranges to $cache_file", scalar(@cidrs));
}

sub sync_webhook_ips {
    my (%opts) = @_;
    require TrapGuard::Config;
    require JSON::PP;
    my $cache_file = $opts{cache_file}
        || File::Spec->catfile(TrapGuard::Config::default_paths()->{data_dir}, 'webhook_ips.conf');
    my $fetcher = $opts{fetcher};
    if (!defined $fetcher) {
        require HTTP::Tiny;
        my $http = HTTP::Tiny->new(timeout => 15, verify_SSL => 1);
        $fetcher = sub {
            my $res = $http->get($_[0], { headers => { 'User-Agent' => 'TrapGuard/6.3' } });
            return ($res->{success} ? 1 : 0, $res->{content} // '', $res->{reason} // 'HTTP error');
        };
    }
    my (@cidrs, %seen);
    my ($gok, $gbody) = $fetcher->('https://api.github.com/meta');
    if ($gok && $gbody) {
        my $j = eval { JSON::PP->new->utf8->decode($gbody) };
        if (ref($j) eq 'HASH' && ref($j->{hooks}) eq 'ARRAY') {
            for my $c (@{$j->{hooks}}) {
                push @cidrs, $c if parse_cidr($c) && !$seen{lc($c)}++;
            }
        }
    }
    my ($sok, $sbody) = $fetcher->('https://stripe.com/files/ips/ips_webhooks.json');
    if ($sok && $sbody) {
        my $j = eval { JSON::PP->new->utf8->decode($sbody) };
        if (ref($j) eq 'HASH' && ref($j->{WEBHOOKS}) eq 'ARRAY') {
            for my $ip (@{$j->{WEBHOOKS}}) {
                my $c = index($ip, '/') >= 0 ? $ip : "$ip/32";
                push @cidrs, $c if parse_cidr($c) && !$seen{lc($c)}++;
            }
        }
    }
    return (0, 'No webhook CIDRs fetched', 0) unless @cidrs;
    TrapGuard::Config::write_file_atomic($cache_file, "# Synced Official Webhook CIDRs (GitHub, Stripe)\n" . join("\n", @cidrs) . "\n", 0644);
    return (1, 'Synced ' . scalar(@cidrs) . " official webhook CIDR ranges to $cache_file", scalar(@cidrs));
}

sub _load_resolv_and_cluster_ips {
    my @ips;
    my $resolv = defined $ENV{TRAPGUARD_RESOLV_CONF} ? $ENV{TRAPGUARD_RESOLV_CONF} : '/etc/resolv.conf';
    if ($resolv ne '' && -f $resolv && open(my $rfh, '<', $resolv)) {
        while (my $ln = <$rfh>) {
            if ($ln =~ /\A\s*nameserver\s+([0-9A-Fa-f:.]+)/) {
                my $n = normalize_ip($1);
                push @ips, $n if defined $n;
            }
        }
        close $rfh;
    }
    # cPanel DNS Cluster peer IPs (/var/cpanel/cluster/root/config/*)
    my $cdir = defined $ENV{TRAPGUARD_CPANEL_CLUSTER_DIR} ? $ENV{TRAPGUARD_CPANEL_CLUSTER_DIR} : '/var/cpanel/cluster/root/config';
    if ($cdir ne '' && -d $cdir && opendir(my $cdh, $cdir)) {
        for my $ent (readdir($cdh)) {
            next if $ent =~ /\A\./;
            my $base = $ent;
            $base =~ s/-dnsrole\z//;
            my $n = normalize_ip($base);
            push @ips, $n if defined $n;
        }
        closedir $cdh;
    }
    return @ips;
}

my @_LOCAL_SERVER_CACHE;
my $_LOCAL_SERVER_TS = 0;

sub local_server_ips {
    my (%opts) = @_;
    my $now = CORE::time();
    if (!$opts{refresh} && !$opts{server_ip_files} && @_LOCAL_SERVER_CACHE && ($now - $_LOCAL_SERVER_TS) < 300) {
        return [@_LOCAL_SERVER_CACHE];
    }
    my @files = ref($opts{server_ip_files}) eq 'ARRAY'
        ? @{$opts{server_ip_files}}
        : (defined $ENV{TRAPGUARD_SERVER_IP_FILES}
            ? grep { length } split(/:/, $ENV{TRAPGUARD_SERVER_IP_FILES})
            : ('/var/cpanel/mainip', '/etc/ips'));
    my (%seen, @ips);
    for my $f (@files) {
        next unless defined $f && $f ne '' && -f $f && open(my $fh, '<', $f);
        while (my $line = <$fh>) {
            $line =~ s/#.*\z//;
            $line =~ s/\A\s+|\s+\z//g;
            next if $line eq '';
            my $cand = $line;
            $cand = $1 if $line =~ /\A(\d{1,3}(?:\.\d{1,3}){3}):/;
            my $n = normalize_ip($cand);
            push @ips, $n if defined $n && !$seen{$n}++;
        }
        close $fh;
    }
    if (!exists $opts{server_ip_files} && !defined $ENV{TRAPGUARD_SERVER_IP_FILES}) {
        for my $ip (_discover_interface_ips()) {
            my $n = normalize_ip($ip);
            push @ips, $n if defined $n && !$seen{$n}++;
        }
    }
    if (!$opts{server_ip_files}) {
        @_LOCAL_SERVER_CACHE = @ips;
        $_LOCAL_SERVER_TS    = $now;
    }
    return \@ips;
}

sub is_local_server_ip {
    my ($ip, %opts) = @_;
    my $norm = normalize_ip($ip);
    return 0 unless defined $norm;
    for my $sip (@{ local_server_ips(%opts) }) {
        return 1 if $sip eq $norm;
    }
    return 0;
}

sub builtin_cdn_webhook_cidrs { return [@CDN_WEBHOOK_CIDRS]; }

# Built-in Bogon/Martian IP filter preventing polluted X-Forwarded-For headers from poisoning logs (#1240)
sub is_bogon_ip {
    my ($ip) = @_;
    my $n = normalize_ip($ip);
    return 1 unless defined $n;
    for my $c (@ALWAYS_PROTECTED_CIDRS, @PRIVATE_CIDRS, '192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '198.18.0.0/15', '2001:db8::/32') {
        return 1 if ip_in_cidr($n, $c);
    }
    return 0;
}

sub is_documentation_ip {
    my ($ip) = @_;
    for my $c (@DOCUMENTATION_CIDRS) {
        return 1 if ip_in_cidr($ip, $c);
    }
    return 0;
}

sub ipv6_prefix64 {
    my ($ip) = @_;
    my ($fam, $packed) = pack_ip($ip);
    return undef unless defined $fam && $fam == 6;
    my $prefix_bytes = substr($packed, 0, 8) . ("\x00" x 8);
    my $net = inet_ntop(AF_INET6, $prefix_bytes);
    return defined $net ? lc($net) . '/64' : undef;
}

sub parse_ttl_spec {
    my ($spec) = @_;
    return undef unless defined $spec && $spec ne '';
    my $s = lc($spec);
    $s =~ s/\A\s+|\s+\z//g;
    return int($1)         if $s =~ /\A(\d+)s?\z/;
    return int($1) * 60    if $s =~ /\A(\d+)m\z/;
    return int($1) * 3600  if $s =~ /\A(\d+)h\z/;
    return int($1) * 86400 if $s =~ /\A(\d+)d\z/;
    return int($1) * 604800 if $s =~ /\A(\d+)w\z/;
    return undef;
}

sub new {
    my ($class, %opts) = @_;
    my $self = bless {
        ignore_private_ips      => defined $opts{ignore_private_ips}      ? $opts{ignore_private_ips}      : 1,
        respect_csf_lists       => defined $opts{respect_csf_lists}       ? $opts{respect_csf_lists}       : 1,
        protect_cloudflare_ips  => defined $opts{protect_cloudflare_ips}  ? $opts{protect_cloudflare_ips}  : 1,
        protect_search_crawlers => defined $opts{protect_search_crawlers} ? $opts{protect_search_crawlers} : 1,
        protect_cdn_webhooks    => defined $opts{protect_cdn_webhooks}    ? $opts{protect_cdn_webhooks}    : 1,
        protect_admin_sessions  => defined $opts{protect_admin_sessions}  ? $opts{protect_admin_sessions}  : 1,
        cloudflare_file        => $opts{cloudflare_file},
        crawler_file           => $opts{crawler_file},
        cdn_file               => $opts{cdn_file},
        webhook_file           => $opts{webhook_file},
        imunify_whitelist_dir  => defined $opts{imunify_whitelist_dir}
            ? $opts{imunify_whitelist_dir}
            : ($ENV{TRAPGUARD_IMUNIFY_WHITELIST_DIR} || '/etc/imunify360/whitelist'),
        csf_list_files         => $opts{csf_list_files} || [],
        allowlist_file         => $opts{allowlist_file},
        allowlist_dir          => $opts{allowlist_dir},
        server_ip_files        => $opts{server_ip_files} || ['/var/cpanel/mainip', '/etc/ips'],
        detect_local_ifaces    => defined $opts{detect_local_ifaces}
            ? $opts{detect_local_ifaces}
            : (exists $opts{server_ip_files} ? 0 : 1),
        extra_allowlist        => $opts{extra_allowlist} || [],
        _groups                => [],
        _domain_allowlist      => {},
        _counts                => {},
    }, $class;

    $self->reload();
    return $self;
}

sub normalize_ip {
    my ($raw) = @_;
    return undef unless defined $raw;

    my $ip = $raw;
    $ip =~ s/\A\s+//;
    $ip =~ s/\s+\z//;
    $ip =~ s/\A\[([^\]]+)\]\z/$1/;    # Strip [::1] brackets if present
    $ip =~ s/%\S+\z//;                # Strip IPv6 zone index if present

    return undef if $ip eq '' || length($ip) > 64;
    # Reject anything with whitespace or non-IP characters early
    return undef if $ip !~ /\A[0-9A-Fa-f:.]+\z/;

    # Try IPv4 first (strict dotted quad to reject shorthand like "127.1")
    if ($ip =~ /\A(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\z/) {
        return undef if $1 > 255 || $2 > 255 || $3 > 255 || $4 > 255;
        my $packed = inet_pton(AF_INET, $ip);
        return undef unless defined $packed;
        return inet_ntop(AF_INET, $packed);
    }

    # Try IPv6
    if (index($ip, ':') >= 0) {
        my $packed = inet_pton(AF_INET6, $ip);
        return undef unless defined $packed;

        # Unwrap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d -> a.b.c.d)
        if (substr($packed, 0, 12) eq ("\x00" x 10 . "\xff\xff")) {
            return inet_ntop(AF_INET, substr($packed, 12, 4));
        }

        return lc(inet_ntop(AF_INET6, $packed));
    }

    return undef;
}

sub pack_ip {
    my ($ip) = @_;
    my $norm = normalize_ip($ip);
    return (undef, undef) unless defined $norm;

    if (index($norm, ':') >= 0) {
        return (6, inet_pton(AF_INET6, $norm));
    }
    return (4, inet_pton(AF_INET, $norm));
}

sub parse_cidr {
    my ($spec) = @_;
    return undef unless defined $spec;

    my $s = $spec;
    $s =~ s/\A\s+//;
    $s =~ s/\s+\z//;
    return undef if $s eq '';

    my ($addr, $prefix);
    if ($s =~ m{\A([^/]+)/(\d+)\z}) {
        ($addr, $prefix) = ($1, int($2));
    }
    else {
        $addr = $s;
    }

    my ($family, $packed) = pack_ip($addr);
    return undef unless defined $family && defined $packed;

    my $max_bits = ($family == 4) ? 32 : 128;
    $prefix = $max_bits unless defined $prefix;
    return undef if $prefix < 0 || $prefix > $max_bits;

    my $mask = _build_mask($max_bits, $prefix);
    my $network = $packed & $mask;

    return {
        raw     => $s,
        family  => $family,
        network => $network,
        mask    => $mask,
        prefix  => $prefix,
    };
}

sub _build_mask {
    my ($total_bits, $prefix) = @_;
    my $full_bytes = int($prefix / 8);
    my $rem_bits   = $prefix % 8;
    my $total_bytes = int($total_bits / 8);

    my $mask = ("\xff" x $full_bytes);
    if ($rem_bits > 0) {
        my $partial = (0xff << (8 - $rem_bits)) & 0xff;
        $mask .= chr($partial);
    }
    my $pad = $total_bytes - length($mask);
    $mask .= ("\x00" x $pad) if $pad > 0;
    return $mask;
}

# Zero-regex fast IPv4 dotted-quad validator & u32 encoder (#1050)
sub ipv4_to_u32 {
    my ($ip) = @_;
    return undef unless defined $ip && length($ip) >= 7 && length($ip) <= 15;
    my @p = split /\./, $ip, -1;
    return undef unless @p == 4;
    my $acc = 0;
    for my $oct (@p) {
        return undef if $oct eq '' || $oct =~ /\D/ || (length($oct) > 1 && substr($oct, 0, 1) eq '0') || $oct > 255;
        $acc = ($acc << 8) | $oct;
    }
    return $acc;
}

# Compile sorted, merged IPv4 [start_u32, end_u32] interval table for O(log N) binary-search lookup (#1015)
sub compile_ipv4_table {
    my ($cidrs) = @_;
    my @iv;
    for my $c (@{$cidrs || []}) {
        my $p = ref($c) eq 'HASH' ? $c : parse_cidr($c);
        next unless defined $p && $p->{family} == 4;
        my $net  = unpack('N', $p->{network});
        my $mask = unpack('N', $p->{mask});
        my $end  = $net | (~$mask & 0xFFFFFFFF);
        push @iv, [$net, $end];
    }
    return [] unless @iv;
    @iv = sort { $a->[0] <=> $b->[0] || $a->[1] <=> $b->[1] } @iv;
    my @merged = ($iv[0]);
    for my $i (1 .. $#iv) {
        if ($iv[$i][0] <= $merged[-1][1] + 1) {
            $merged[-1][1] = $iv[$i][1] if $iv[$i][1] > $merged[-1][1];
        }
        else {
            push @merged, $iv[$i];
        }
    }
    return \@merged;
}

sub lookup_ipv4_table {
    my ($table, $ip) = @_;
    return 0 unless ref($table) eq 'ARRAY' && @{$table};
    my $val = ipv4_to_u32($ip);
    return 0 unless defined $val;
    my ($lo, $hi) = (0, $#{$table});
    while ($lo <= $hi) {
        my $mid = ($lo + $hi) >> 1;
        my $row = $table->[$mid];
        if ($val < $row->[0])    { $hi = $mid - 1; }
        elsif ($val > $row->[1]) { $lo = $mid + 1; }
        else                     { return 1; }
    }
    return 0;
}

# 128-bit prefix trie for fast IPv6 CIDR matching across 10,000+ ranges (#1016)
sub compile_ipv6_trie {
    my ($cidrs) = @_;
    my $root = {};
    for my $c (@{$cidrs || []}) {
        my $p = ref($c) eq 'HASH' ? $c : parse_cidr($c);
        next unless defined $p && $p->{family} == 6;
        my $bits = substr(unpack('B128', $p->{network}), 0, $p->{prefix});
        my $node = $root;
        for (my $i = 0; $i < length($bits); $i++) {
            last if $node->{match};
            my $b = substr($bits, $i, 1);
            $node = ($node->{$b} ||= {});
        }
        $node->{match} = 1;
    }
    return $root;
}

sub lookup_ipv6_trie {
    my ($root, $ip) = @_;
    return 0 unless ref($root) eq 'HASH';
    my ($fam, $packed) = pack_ip($ip);
    return 0 unless defined $fam && $fam == 6;
    my $bits = unpack('B128', $packed);
    my $node = $root;
    return 1 if $node->{match};
    for (my $i = 0; $i < 128; $i++) {
        my $b = substr($bits, $i, 1);
        $node = $node->{$b} or return 0;
        return 1 if $node->{match};
    }
    return 0;
}

# Automatically prune expired temporary allowlist entries (# expires:YYYY-MM-DD) from allowlist.conf (#548)
sub prune_expired_allowlist {
    my ($file, $now) = @_;
    return 0 unless defined $file && $file ne '' && -f $file;
    $now ||= CORE::time();
    require TrapGuard::Config;
    my $txt = TrapGuard::Config::read_text_file($file);
    my (@kept, $pruned);
    $pruned = 0;
    for my $ln (split /\r?\n/, $txt) {
        if ($ln =~ /(#.*)\z/) {
            my $exp = _parse_expiry_comment($1);
            if (defined $exp && $exp <= $now) {
                $pruned++;
                next;
            }
        }
        push @kept, $ln;
    }
    if ($pruned > 0) {
        TrapGuard::Config::write_file_atomic($file, join("\n", @kept) . "\n", 0640);
    }
    return $pruned;
}

sub dedupe_cidrs {
    my ($list) = @_;
    return [] unless ref($list) eq 'ARRAY';
    my @parsed = grep { defined } map { ref($_) eq 'HASH' ? $_ : parse_cidr($_) } @{$list};
    # Sort broadest prefix first so narrower sub-CIDRs covered by a wider range are coalesced away
    @parsed = sort { $a->{family} <=> $b->{family} || $a->{prefix} <=> $b->{prefix} } @parsed;
    my @kept;
    for my $c (@parsed) {
        my $covered = 0;
        for my $k (@kept) {
            next if $k->{family} != $c->{family};
            if (($c->{network} & $k->{mask}) eq $k->{network}) {
                $covered = 1;
                last;
            }
        }
        push @kept, $c unless $covered;
    }
    return \@kept;
}

sub ip_in_cidr {
    my ($ip, $cidr) = @_;
    my ($family, $packed) = pack_ip($ip);
    return 0 unless defined $family;

    my $parsed = ref($cidr) eq 'HASH' ? $cidr : parse_cidr($cidr);
    return 0 unless defined $parsed;
    return 0 if $family != $parsed->{family};

    return (($packed & $parsed->{mask}) eq $parsed->{network}) ? 1 : 0;
}

sub reload {
    my ($self) = @_;
    my @groups;
    my %counts;

    # 1. Always-protected ranges (loopback, link-local, multicast, unspecified)
    my @always = grep { defined } map { parse_cidr($_) } @ALWAYS_PROTECTED_CIDRS;
    push @groups, { name => 'reserved/loopback', cidrs => \@always };
    $counts{reserved} = scalar(@always);

    # 2. Private networks (optional, default on)
    if ($self->{ignore_private_ips}) {
        my @priv = grep { defined } map { parse_cidr($_) } @PRIVATE_CIDRS;
        push @groups, { name => 'private_network', cidrs => \@priv };
        $counts{private} = scalar(@priv);
    }

    # 2b. Verified Search Engine Crawlers (Googlebot + Bingbot) & Core Public DNS
    if ($self->{protect_search_crawlers}) {
        my @crawlers = grep { defined } map { parse_cidr($_) } @SEARCH_CRAWLER_AND_DNS_CIDRS;
        my $cf = $self->{crawler_file};
        if (defined $cf && $cf ne '' && -f $cf) {
            push @crawlers, _parse_list_file($cf, 0, {});
        }
        push @groups, { name => 'search_crawler_dns', cidrs => \@crawlers };
        $counts{crawlers} = scalar(@crawlers);
    }

    # 3. Server's own IP addresses (/var/cpanel/mainip, /etc/ips)
    my @server = $self->_load_server_ips();
    if (@server) {
        push @groups, { name => 'server_ip', cidrs => \@server };
    }
    $counts{server_ips} = scalar(@server);

    # 4. TrapGuard custom allowlist (+ allowlist.d/*.conf drop-ins + per-domain allowlists + expiry)
    my @allow;
    my %dom_allow;
    if (defined $self->{allowlist_file} && -f $self->{allowlist_file}) {
        push @allow, _parse_list_file($self->{allowlist_file}, 0, {}, \%dom_allow);
    }
    if (defined $self->{allowlist_dir} && $self->{allowlist_dir} ne '' && -d $self->{allowlist_dir}) {
        if (opendir my $adh, $self->{allowlist_dir}) {
            my %seen_ad;
            for my $f (sort grep { /\.conf\z/i } readdir($adh)) {
                my $full = File::Spec->catfile($self->{allowlist_dir}, $f);
                next unless -f $full;
                push @allow, _parse_list_file($full, 0, \%seen_ad, \%dom_allow);
            }
            closedir $adh;
        }
    }
    for my $item (@{$self->{extra_allowlist}}) {
        my $c = parse_cidr($item);
        push @allow, $c if $c;
    }
    if (@allow) {
        push @groups, { name => 'allowlist', cidrs => \@allow };
    }
    $self->{_domain_allowlist} = \%dom_allow;
    $counts{allowlist} = scalar(@allow);
    $counts{domain_allowlist} = scalar(keys %dom_allow);

    # 5. CSF allow/ignore files
    my @csf;
    if ($self->{respect_csf_lists}) {
        my %seen;
        for my $file (@{$self->{csf_list_files}}) {
            next unless defined $file && -f $file;
            push @csf, _parse_list_file($file, 0, \%seen);
        }
    }
    if (@csf) {
        push @groups, { name => 'csf_allow_ignore', cidrs => \@csf };
    }
    $counts{csf_lists} = scalar(@csf);

    # 5b. Imunify360 external whitelist files (/etc/imunify360/whitelist/*.txt)
    my @imunify;
    my $im_dir = $self->{imunify_whitelist_dir};
    if (defined $im_dir && $im_dir ne '' && -d $im_dir) {
        if (opendir my $dh, $im_dir) {
            my %seen_im;
            for my $f (sort grep { /\.txt\z/i } readdir($dh)) {
                my $full = File::Spec->catfile($im_dir, $f);
                next unless -f $full;
                push @imunify, _parse_list_file($full, 0, \%seen_im);
            }
            closedir $dh;
        }
    }
    if (@imunify) {
        push @groups, { name => 'imunify_whitelist', cidrs => \@imunify };
    }
    $counts{imunify_whitelist} = scalar(@imunify);

    # 6. Cloudflare edge IP protection (optional, default on — built-in + synced cache union)
    if ($self->{protect_cloudflare_ips}) {
        my $cf_list = cloudflare_cidrs($self->{cloudflare_file});
        my @cf = grep { defined } map { parse_cidr($_) } @{$cf_list};
        push @groups, { name => 'cloudflare', cidrs => \@cf };
        $counts{cloudflare} = scalar(@cf);
    }

    # 7. Verified CDN, Webhook, Uptime Monitor & Cloud Health-Check ranges (built-in + synced caches)
    if ($self->{protect_cdn_webhooks}) {
        my %seen_cdn;
        my @cdn;
        for my $c (@CDN_WEBHOOK_CIDRS) {
            next if $seen_cdn{lc($c)}++;
            my $p = parse_cidr($c);
            push @cdn, $p if defined $p;
        }
        my $data_dir = $ENV{TRAPGUARD_DATA_DIR} || '/var/lib/trapguard';
        for my $f (
            $self->{cdn_file}     || File::Spec->catfile($data_dir, 'cdn_ips.conf'),
            $self->{webhook_file} || File::Spec->catfile($data_dir, 'webhook_ips.conf'),
        ) {
            if (defined $f && $f ne '' && -f $f) {
                push @cdn, _parse_list_file($f, 0, \%seen_cdn);
            }
        }
        push @groups, { name => 'cdn_webhook', cidrs => \@cdn };
        $counts{cdn_webhook} = scalar(@cdn);
    }

    # 8. Ephemeral active cPanel/WHM & DirectAdmin admin session IPs
    if ($self->{protect_admin_sessions}) {
        my @adm = grep { defined } map { parse_cidr($_) } _load_admin_session_ips();
        if (@adm) {
            push @groups, { name => 'admin_session', cidrs => \@adm };
        }
        $counts{admin_sessions} = scalar(@adm);
    }

    $self->{_groups} = \@groups;
    $self->{_counts} = \%counts;
    return 1;
}

sub summary {
    my ($self) = @_;
    return { %{$self->{_counts}} };
}

sub is_protected {
    my ($self, $ip, $domain) = @_;
    my ($family, $packed) = pack_ip($ip);
    return (1, 'invalid_ip') unless defined $family;

    for my $group (@{$self->{_groups}}) {
        for my $cidr (@{$group->{cidrs}}) {
            next if $cidr->{family} != $family;
            if (($packed & $cidr->{mask}) eq $cidr->{network}) {
                return (1, $group->{name});
            }
        }
    }

    # Per-domain allowlist check (domain:shop.example.com:203.0.113.0/24)
    if (defined $domain && $domain ne '' && ref($self->{_domain_allowlist}) eq 'HASH') {
        my $dom_list = $self->{_domain_allowlist}{lc($domain)};
        if (ref($dom_list) eq 'ARRAY') {
            for my $cidr (@{$dom_list}) {
                next if $cidr->{family} != $family;
                if (($packed & $cidr->{mask}) eq $cidr->{network}) {
                    return (1, 'domain_allowlist:' . lc($domain));
                }
            }
        }
    }

    return (0, undef);
}

sub _load_server_ips {
    my ($self) = @_;
    my @cidrs;
    my %seen;

    for my $file (@{$self->{server_ip_files}}) {
        next unless defined $file && -f $file;
        open my $fh, '<', $file or next;
        while (my $line = <$fh>) {
            $line =~ s/#.*\z//;
            $line =~ s/\A\s+//;
            $line =~ s/\s+\z//;
            next if $line eq '';

            # /etc/ips format: IP:NETMASK:BROADCAST (for IPv4) or single IP
            my $candidate = $line;
            if ($line =~ /\A(\d{1,3}(?:\.\d{1,3}){3}):/) {
                $candidate = $1;
            }

            my $norm = normalize_ip($candidate);
            next unless defined $norm && !$seen{$norm}++;
            my $c = parse_cidr($norm);
            push @cidrs, $c if $c;
        }
        close $fh;
    }

    # Also auto-discover local interface IPs, /etc/resolv.conf upstream DNS & cPanel DNS cluster peers
    if ($self->{detect_local_ifaces}) {
        for my $ip (_discover_interface_ips(), _load_resolv_and_cluster_ips()) {
            my $norm = normalize_ip($ip);
            next unless defined $norm && !$seen{$norm}++;
            my $c = parse_cidr($norm);
            push @cidrs, $c if $c;
            # Auto-protect multi-homed server's own public IPv6 /64 allocation (#542, #1227)
            if (index($norm, ':') >= 0 && $norm !~ /\A(?:::1\z|fe80:|fc|fd)/i) {
                my $p64 = ipv6_prefix64($norm);
                if (defined $p64 && !$seen{$p64}++) {
                    my $c64 = parse_cidr($p64);
                    push @cidrs, $c64 if $c64;
                }
            }
        }
    }

    return @cidrs;
}

sub _discover_interface_ips {
    my @ips;
    my @cmds = (
        ['/sbin/ip',     '-o', 'addr', 'show'],
        ['/usr/sbin/ip', '-o', 'addr', 'show'],
        ['/bin/ip',      '-o', 'addr', 'show'],
        ['/usr/bin/ip',  '-o', 'addr', 'show'],
    );
    for my $cmd (@cmds) {
        next unless -x $cmd->[0];
        if (open my $fh, '-|', @{$cmd}) {
            while (my $line = <$fh>) {
                if ($line =~ /\binet6?\s+([0-9A-Fa-f:.]+)(?:\/\d+)?\b/) {
                    push @ips, $1;
                }
            }
            close $fh;
            return @ips if @ips;
        }
    }
    return @ips;
}

sub _parse_expiry_comment {
    my ($comment) = @_;
    return undef unless defined $comment && $comment ne '';
    if ($comment =~ /\bexpires:(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2}):(\d{2})Z?)?\b/i) {
        require Time::Local;
        my ($y, $m, $d, $H, $M, $S) = ($1, $2, $3, ($4 // 23), ($5 // 59), ($6 // 59));
        my $ep = eval { Time::Local::timegm($S, $M, $H, $d, $m - 1, $y) };
        return defined $ep ? $ep : undef;
    }
    if ($comment =~ /\bexpires:(\d{9,12})\b/i) {
        return int($1);
    }
    return undef;
}

sub _parse_list_file {
    my ($file, $depth, $seen_files, $dom_allow_out) = @_;
    return () if $depth > 5;
    return () if $seen_files->{$file}++;

    my $now = CORE::time();
    my @cidrs;
    open my $fh, '<', $file or return ();
    while (my $line = <$fh>) {
        $line =~ s/\r?\n\z//;
        my $comment = '';
        if ($line =~ s/(#.*)\z//) {
            $comment = $1;
        }
        $line =~ s/\A\s+//;
        $line =~ s/\s+\z//;
        next if $line eq '';

        # Skip expired temporary allowlist entries (# expires:YYYY-MM-DD or # expires:<epoch>)
        my $exp = _parse_expiry_comment($comment);
        next if defined $exp && $exp <= $now;

        # Support CSF Include directive: Include /etc/csf/custom.allow
        if ($line =~ /\AInclude\s+(\S+)\z/i) {
            my $inc = $1;
            if (-f $inc) {
                push @cidrs, _parse_list_file($inc, $depth + 1, $seen_files, $dom_allow_out);
            }
            next;
        }

        # Support per-domain allowlist: domain:shop.example.com:203.0.113.0/24
        if ($line =~ /\Adomain:([^:\s]+):(\S+)\z/i) {
            my ($dom, $spec) = (lc($1), $2);
            my $c = parse_cidr($spec);
            if ($c && ref($dom_allow_out) eq 'HASH') {
                push @{$dom_allow_out->{$dom}}, $c;
            }
            next;
        }

        # Support CSF advanced filter lines: tcp|in|d=80|s=203.0.113.10
        if (index($line, '|') >= 0) {
            for my $part (split /\|/, $line) {
                if ($part =~ /\A[sd]=(\S+)\z/i) {
                    my $c = parse_cidr($1);
                    push @cidrs, $c if $c;
                }
            }
            next;
        }

        # Standard single IP or CIDR (first whitespace token)
        my ($token) = split /\s+/, $line;
        next unless defined $token;
        my $c = parse_cidr($token);
        push @cidrs, $c if $c;
    }
    close $fh;

    return @cidrs;
}

sub validate_allowlist_text {
    my ($text) = @_;
    my @errors;
    my $valid_count = 0;
    my $line_num = 0;

    for my $raw (split /\r?\n/, (defined $text ? $text : '')) {
        $line_num++;
        my $line = $raw;
        $line =~ s/#.*\z//;
        $line =~ s/\A\s+//;
        $line =~ s/\s+\z//;
        next if $line eq '';

        my $spec = $line;
        if ($spec =~ /\Adomain:([^:\s]+):(\S+)\z/i) {
            $spec = $2;
        }
        my ($token) = split /\s+/, $spec;
        if (!parse_cidr($token)) {
            push @errors, "Line $line_num: invalid IP or CIDR '$token'";
        }
        else {
            $valid_count++;
        }
    }

    return (@errors == 0 ? 1 : 0, \@errors, $valid_count);
}

# Tor exit-node enrichment tag helper (informational tag only; never auto-blocks Tor users, #530)
sub is_tor_exit_ip {
    my ($ip, $exit_file) = @_;
    my $norm = normalize_ip($ip);
    return 0 unless defined $norm;
    return 0 unless defined $exit_file && $exit_file ne '' && -f $exit_file;
    if (open my $fh, '<', $exit_file) {
        while (my $ln = <$fh>) {
            $ln =~ s/#.*\z//;
            $ln =~ s/\A\s+|\s+\z//g;
            next if $ln eq '';
            my $n = normalize_ip($ln);
            if (defined $n && $n eq $norm) { close $fh; return 1; }
        }
        close $fh;
    }
    return 0;
}

# Per-country / home-office ASN allowlist safeguard (#536)
sub is_protected_asn {
    my ($asn, $protected_list) = @_;
    return 0 unless defined $asn && ref($protected_list) eq 'ARRAY' && @{$protected_list};
    my $norm = uc($asn);
    $norm =~ s/\A(?:AS)?(\d+)\z/AS$1/;
    for my $p (@{$protected_list}) {
        next unless defined $p && $p ne '';
        my $pn = uc($p);
        $pn =~ s/\A(?:AS)?(\d+)\z/AS$1/;
        return 1 if $pn eq $norm;
    }
    return 0;
}

# Built-in RFC 5737 / RFC 3849 documentation IP guard preventing test-suite IPs from polluting live feeds (#1244)
my @_RFC5737_CIDRS;
sub is_rfc5737_ip {
    my ($ip) = @_;
    my ($family, $packed) = pack_ip($ip);
    return 0 unless defined $family;
    if (!@_RFC5737_CIDRS) {
        @_RFC5737_CIDRS = grep { defined } map { parse_cidr($_) } (
            '192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32',
        );
    }
    for my $c (@_RFC5737_CIDRS) {
        next if $c->{family} != $family;
        return 1 if ($packed & $c->{mask}) eq $c->{network};
    }
    return 0;
}

# Dual-stack DNS hostname resolver returning synchronized IPv4 + IPv6 allowlist entries (#1243)
sub resolve_dual_stack_ips {
    my ($hostname, %opts) = @_;
    return [] unless defined $hostname && $hostname =~ /\A[A-Za-z0-9.\-]{1,253}\z/;
    if (ref($opts{resolver}) eq 'CODE') {
        my $raw = $opts{resolver}->($hostname);
        return [ grep { defined } map { normalize_ip($_) } @{$raw || []} ];
    }
    require Socket;
    my @out;
    my %seen;
    eval {
        my ($err, @res) = Socket::getaddrinfo($hostname, '', { socktype => Socket::SOCK_STREAM() });
        if (!$err) {
            for my $ai (@res) {
                my ($nerr, $addr) = Socket::getnameinfo($ai->{addr}, Socket::NI_NUMERICHOST());
                next if $nerr || !defined $addr;
                my $norm = normalize_ip($addr);
                push @out, $norm if defined $norm && !$seen{$norm}++;
            }
        }
    };
    return \@out;
}

# Built-in cloud internal load-balancer & health-probe protection (#1216)
my @CLOUD_LB_PROBE_CIDRS = (
    '169.254.169.254/32',   # AWS/GCP/DO/Azure instance metadata
    '130.211.0.0/22',       # Google Cloud LB health checkers
    '35.191.0.0/16',        # Google Cloud LB health checkers
    '168.63.129.16/32',     # Azure Wireserver / LB health probe
    '100.64.0.0/10',        # RFC 6598 CGNAT / DigitalOcean, Linode, Hetzner, Vultr internal LB fabric
);
my @_COMPILED_CLOUD_LB;
sub is_cloud_lb_probe_ip {
    my ($ip) = @_;
    my ($family, $packed) = pack_ip($ip);
    return 0 unless defined $family;
    if (!@_COMPILED_CLOUD_LB) {
        @_COMPILED_CLOUD_LB = grep { defined } map { parse_cidr($_) } @CLOUD_LB_PROBE_CIDRS;
    }
    for my $c (@_COMPILED_CLOUD_LB) {
        next if $c->{family} != $family;
        return 1 if ($packed & $c->{mask}) eq $c->{network};
    }
    return 0;
}

# WireGuard peer-endpoint auto-exclusion discovery (#690)
sub discover_wireguard_peers {
    my (%opts) = @_;
    my @conf_files = ref($opts{config_files}) eq 'ARRAY'
        ? @{$opts{config_files}}
        : glob('/etc/wireguard/*.conf');
    my (@ips, %seen);
    for my $f (@conf_files) {
        next unless defined $f && -f $f;
        if (open my $fh, '<', $f) {
            while (my $ln = <$fh>) {
                next unless $ln =~ /\A\s*Endpoint\s*=\s*(?:\[([0-9A-Fa-f:]+)\]|([0-9.]+))(?::\d+)?\s*\z/i;
                my $cand = normalize_ip($1 // $2);
                push @ips, $cand if defined $cand && !$seen{$cand}++;
            }
            close $fh;
        }
    }
    return \@ips;
}

# JetBackup / Acronis / R1Soft / Borg remote backup server IP discovery (#1230)
sub load_backup_allowlist_ips {
    my (%opts) = @_;
    my @files = ref($opts{files}) eq 'ARRAY'
        ? @{$opts{files}}
        : (
            '/usr/local/jetapps/etc/jetbackup5/destinations.conf',
            '/etc/r1soft/server.allow',
            '/etc/trapguard/backup_allowlist.conf',
        );
    my (@ips, %seen);
    for my $f (@files) {
        next unless defined $f && -f $f;
        if (open my $fh, '<', $f) {
            while (my $ln = <$fh>) {
                $ln =~ s/#.*\z//;
                while ($ln =~ /\b((?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?)\b/g) {
                    my $c = $1;
                    next unless parse_cidr($c);
                    push @ips, $c unless $seen{$c}++;
                }
            }
            close $fh;
        }
    }
    return \@ips;
}

# Automatic Imunify360 / BitNinja / CrowdSec whitelist importer (#1223)
sub import_third_party_whitelists {
    my (%opts) = @_;
    my @files = ref($opts{files}) eq 'ARRAY'
        ? @{$opts{files}}
        : (
            '/etc/imunify360/whitelist.txt',
            '/etc/bitninja/allowlist.txt',
            '/etc/crowdsec/parsers/s02-enrich/whitelists.yaml',
        );
    my (@entries, %seen);
    for my $f (@files) {
        next unless defined $f && -f $f;
        if (open my $fh, '<', $f) {
            while (my $ln = <$fh>) {
                $ln =~ s/#.*\z//;
                while ($ln =~ /\b((?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?)\b/g) {
                    my $c = $1;
                    next unless parse_cidr($c);
                    push @entries, $c unless $seen{$c}++;
                }
            }
            close $fh;
        }
    }
    return \@entries;
}

# Automatic ModSecurity whitelist rule awareness preventing double-action friction (#1224)
sub parse_modsec_whitelist_ips {
    my (%opts) = @_;
    my @files = ref($opts{files}) eq 'ARRAY'
        ? @{$opts{files}}
        : (
            '/etc/apache2/conf.d/modsec/modsec2.whitelist.conf',
            '/etc/modsecurity/whitelist.conf',
            '/usr/local/apache/conf/modsec2.whitelist.conf',
        );
    my (@ips, %seen);
    for my $f (@files) {
        next unless defined $f && -f $f;
        if (open my $fh, '<', $f) {
            while (my $ln = <$fh>) {
                next if $ln =~ /\A\s*#/;
                next unless $ln =~ /REMOTE_ADDR|ipMatch/i;
                while ($ln =~ /\b((?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?)\b/g) {
                    my $c = $1;
                    next unless parse_cidr($c);
                    push @ips, $c unless $seen{$c}++;
                }
            }
            close $fh;
        }
    }
    return \@ips;
}

# Automatic protection of Plesk & WHMCS billing/API integration IPs (#1231)
sub discover_billing_panel_ips {
    my (%opts) = @_;
    my @files = ref($opts{files}) eq 'ARRAY'
        ? @{$opts{files}}
        : (
            '/etc/psa/admin/conf/panel.ini',
            '/etc/trapguard/billing_ips.conf',
        );
    my (@ips, %seen);
    for my $f (@files) {
        next unless defined $f && -f $f;
        if (open my $fh, '<', $f) {
            while (my $ln = <$fh>) {
                $ln =~ s/#.*\z//;
                while ($ln =~ /\b((?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?)\b/g) {
                    my $c = $1;
                    next unless parse_cidr($c);
                    push @ips, $c unless $seen{$c}++;
                }
            }
            close $fh;
        }
    }
    return \@ips;
}

# Hostile bulletproof-hoster ASN flagging helper (#144)
my %BULLETPROOF_ASNS = map { $_ => 1 } qw(
    AS44477 AS202425 AS49505 AS213035 AS197695 AS209588 AS210558 AS208091 AS57523 AS200019
);

sub is_bulletproof_asn {
    my ($asn) = @_;
    return 0 unless defined $asn && $asn ne '';
    my $n = uc($asn);
    $n =~ s/\A\s+|\s+\z//g;
    $n = "AS$n" if $n =~ /\A\d+\z/;
    return $BULLETPROOF_ASNS{$n} ? 1 : 0;
}

# Offline GeoIP country lookup from optional local CIDR->CC map or cache (#143)
sub lookup_country_from_map {
    my ($ip, $cidr_cc_map) = @_;
    my $norm = normalize_ip($ip);
    return '' unless defined $norm && ref($cidr_cc_map) eq 'HASH';
    for my $cidr (keys %{$cidr_cc_map}) {
        my $p = parse_cidr($cidr) or next;
        return uc($cidr_cc_map->{$cidr}) if ip_in_cidr($norm, $p);
    }
    return '';
}

1;
