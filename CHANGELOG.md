# Changelog

## v5.1.0 — 2026-12-04 ("Privacy-by-Design, Performance & Enterprise Threat Intel")

### Privacy & Security Hardening
- **Client-Side Identity Omission (`lib/TrapGuard/Privacy.pm`, `Daemon.pm`, `MasterClient.pm`):** Customer domain names are omitted completely from outbound Master events, and detected site names, FQDNs, non-TLD archive/DB dump names, cPanel/Linux usernames (including extracted `domlogs/<user>/` and `/home/<user>/` accounts), emails, API keys/JWTs, cPanel session tokens (`cpsess*`), percent-encoded `%7e`/`%40` identities, and private internal hostnames are redacted locally before leaving the server.
- **Access-Log Excerpt & Firewall Comment Sanitization:** Strips leading vhost/domain prefixes, `remote_user`, `Referer` URLs, cookies/auth headers, and `on <domain>` clauses from outbound `log_excerpt` and `message` fields while preserving LogWatcher anti-fraud proof (`IP`, `method`, sanitized `path`, `status`).
- **Public Search Side-Channel Fix:** Public homepage (`/?search=`) and daily log (`/daily/<date>?search=`) searches now index only sanitized public paths and exclude raw `domain`, `last_domain`, `node`, and `servers` (while authenticated admin search retains full raw forensics).
- **HTTP & Admin Hardening:** Added `Cross-Origin-Opener-Policy: same-origin`, `X-Permitted-Cross-Domain-Policies: none`, `Cache-Control: no-store` + `X-Robots-Tag: noindex, nofollow` on `/admin`, Host-header validation for canonical URLs, CORS `OPTIONS` preflight handling, `.htaccess` blocking for backup/log/env/sql/conf files, persistent admin login brute-force rate limiting with audit logging, and systemd sandboxing (`ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `ProtectSystem=strict` on master/portal).

### Reliability, Performance & Detection
- **Fixed `/ip/<ip>` & `/api/lookup` Null-Summary Crash:** Synthesizes a safe archived summary when an IP has historical events without an active blacklist record (e.g., after whitelist purge) and surfaces `protected` / `protected_reason` badges cleanly across both PHP and Perl portals.
- **Per-Request mtime/size-Validated JSON Cache (`Store::readJsonHash`):** Eliminates redundant disk reads and `json_decode()` passes of `master_blacklist.json`, `ip_intel.json`, and `geo_cache.json` within a single request, with automatic lock-boundary and write invalidation.
- **Full `ETag` / `304 Not Modified` / `HEAD` / `Content-Length` Caching** across all plaintext, JSON, CSV, RSS, STIX 2.1, SVG badge, and Prometheus `/metrics` feeds.
- **711 Curated Zero-FP Master Rules (0 audit errors, 0 warnings):** Added 2026 AI/MCP secret rules (`.claude/credentials.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `bedrock/credentials.json`, `litellm_config.yaml`), cloud/DevOps secrets (`kubeconfig`, `rclone.conf`, `.vault-token`, `doppler.yaml`), VPN/enterprise RCE probes (`fgt_lang`, `hipreport.esp`, `dana-na`, `geoserver/wfs`, `actuator/jolokia`), SSTI/CMDi/XXE/OGNL/SpEL query signatures, and 2026 offensive scanner UAs (`strix`, `cai-agent`, `xray`, `afrog`, `fscan`, `goby`, `ghauri`, `h2csmuggler`).
- **Open-Proxy Risk Weighting, Spool & History Rotation, Traefik/Envoy JSON Log Support:** Added +10 proxy risk score boost, 8 MiB offline spool cap in `MasterClient`, 25 MiB `blocks.jsonl` auto-rotation in `Firewall`, and `ClientAddr` / `downstream_remote_address` parsing in `LogParser`.

### New Feeds, APIs, Portal UX & CLI
- **New Public Feeds & APIs:** `/feeds/ipv4.txt`, `/feeds/ipv6.txt`, `/feeds/haproxy.lst`, `/feeds/caddy.txt`, `/feeds/fail2ban.txt`, `/feeds/asn-top.json`, `/feeds/daily/<YYYY-MM-DD>.json`, `/feeds/summary.json`, `/api/check/<ip>`, and `/openapi.json` (OpenAPI 3.1 spec), plus expanded `/api/stats` and `/metrics`.
- **Portal UX:** Added Top Attacking ASNs table and IPv4/IPv6 split on `/stats`, 1-click OSINT pivots (AbuseIPDB, Shodan, Censys, BGPView) & Protected IP badges on `/ip/<ip>`, and Daily JSON export links on `/daily/<date>`.
- **New CLI Commands:** `trapguard-ctl privacy-test <path|log-line> [--domain d] [--user u] [--line] [--json]` and `trapguard-ctl check-ip <ip>`.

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
