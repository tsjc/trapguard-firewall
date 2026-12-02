# Changelog

## v4.0.0 — 2026-12-02 ("Stealth, Speed & Modularity")

### Added & Optimized
- **~3x Faster Compiled Rule Engine (`33,000+ lines/sec`):** Unwrapped chunked prefilter regexes activating Perl 5's native C-level TRIE optimizer, O(1) first-segment prefix hash map (`_prefix_map`), zero-allocation fast-path URL normalizer, single-pass `match_fast()`, and IP-first fast-path `LogParser` with cached path-to-domain inference.
- **Non-Invasive Resource Optimization:** Adaptive idle-aware polling (`adaptive_polling` up to `idle_poll_max_ms: 1000` with instant snap-back on first byte), Hot/Cold log-file activity tiering in `LogWatcher.pm` (75–80% fewer idle `stat()` syscalls on 500-domain servers), and gentle `daemon_nice: +5` CPU courtesy.
- **Modular Rule Categories & Custom Sections:** Declarative `# @section <slug> | <Title> | <on|off> | <Desc>` syntax dividing all 662 Master rules into 12 toggleable categories PLUS an opt-in **AI Dataset Scrapers** pack (`ai_scrapers`, 18 rules, OFF by default) and custom user sections — controllable via WHM/DirectAdmin/Standalone UI, CLI (`trapguard-ctl categories`, `trapguard-ctl rules add/remove`), and `GET /api/rules/categories`.
- **High-Precision Behavioral Detectors (Zero-FP):**
  - Stateful `/wp-login.php` / `/login` POST credential-stuffing detector (`login-brute:<N>-posts/<W>s`)
  - WordPress XML-RPC POST multicall brute-force detector (`xmlrpc-brute:<N>-posts/<W>s`)
  - HTTP 401 Basic/Bearer auth-spray detector (`auth-spray:<N>-401s/<W>s`)
  - Shared-hosting cross-domain 404/403 mass-scanner correlation (`cross-domain-scan:<N>-domains/<W>s`)
  - Fake Googlebot / Fake Bingbot User-Agent spoofing blocker (`fake-crawler-spoof:*`)
  - Distributed `/24` subnet burst & HTTP `TRACE`/`TRACK`/`CONNECT` method-anomaly detectors
  - Full Master anti-fraud LogWatcher verification & threat categorization for every new detector (Perl + PHP).
- **Zero-Risk Operations & Diagnostics:** Read-only `trapguard-ctl replay <access.log>` simulator, live `trapguard-ctl top` telemetry, `trapguard-ctl sync-blocklist`, `why-allowed`, `history`, `metrics` (Prometheus), `bundle`, 54-case benign canary corpus in `audit-rules`, GitHub Actions CI, and **1,500-Point Master Engineering Roadmap** (`ROADMAP_1500_IMPROVEMENTS.md`).
- **27 Automated Test Suites (1,072/1,072 assertions passing).**

## v2.0.0 — 2026-12-01

### Added
- **Universal One-Line Remote Installer** (`curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash`) with SHA-256 archive verification, pipe-safe stdin execution, and automatic `perl-core` installation on minimal AlmaLinux/Rocky/RHEL 8 & 9.
- **662 Curated High-Precision "Bot/AI/Attacker-Only" Rules** with daily automatic midnight UTC sync + `/etc/cron.d/trapguard-rules-sync` fallback and static false-positive auditor (`trapguard-ctl audit-rules`).
- **Full Official Search-Engine Crawler Whitelisting:** All 59 collapsed official Googlebot IPv4/IPv6 CIDRs (covering all 317 Googlebot prefixes) and all 29 official Microsoft Bingbot CIDRs built-in, plus live `trapguard-ctl sync-crawlers`.
- **Native Firewall Backends:** Auto-detection across `CSF -> Imunify360 -> fail2ban -> nftables (self-healing O(1) kernel hash sets) -> iptables`.
- **Native Control Panel Plugins:** cPanel/WHM AppConfig plugin (with `chkservd` monitoring), native DirectAdmin Admin plugin (`visudo`-validated sudoers), and standalone token-gated dashboard.
- **Single-File `/login.php` Decoy Honeypot:** Symlink-safe (`O_NOFOLLOW`), skips WordPress and any real login/admin surfaces, redacts secret markers publicly.
- **Live Country/Region Flag Tags & Filter + Refresh Blocks / 15s Auto-Refresh** across WHM, DirectAdmin, Standalone, and Master Admin panels.
- **Central Master Threat-Intel Website (`trapguardfirewall.com`):** Unique per-install HMAC-signed server tokens, LogWatcher proof verification, multi-window per-server throttling, anti-Sybil multi-subnet quorum, automatic fake-IP flooder blocking, Bulk IP Checker, False-Positive Delist Appeals, OG/Twitter social cards, JSON-LD SEO, and 12 machine-readable feeds (CSF, NGINX, Apache, nftables, ipset, Cloudflare WAF, hostile `/24` CIDRs, CSV, JSON, RSS).
- **25 Automated Test Suites (974+ assertions)** covering IP/CIDR safety, rule normalization, log parsing (Apache/NGINX/OLS/Caddy/Traefik JSON), coexistence, Cloudflare Real-IP rollback, watchdog stability, Master anti-fraud, and installer integrity.
