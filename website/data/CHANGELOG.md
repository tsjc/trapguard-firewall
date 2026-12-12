# Changelog

## v6.7.0 — 2026-12-12 ("1,000+ Roadmap Milestone: Behavioral Suite, OTLP, Safety Shield & Panel Pack")

### Core Engine, Behavioral AI & Security
- **6 New Behavioral & Protocol Detectors (`Daemon.pm`, `LogParser.pm`):** Added HAProxy PROXY protocol v1 parser, HTTP/2 Rapid Reset (CVE-2023-44487) error-log parser, Range-header DoS (`is_range_dos_header`), fixed-cadence scanner periodicity (`is_fixed_cadence`), session-fixation query anomaly, Swagger/OpenAPI schema-harvesting burst, `*.js.map` sourcemap mass-harvesting, path-confusion evasion counter, multi-turn HTTP verb fuzzer, and empty-referer POST form-spammer detection.
- **Hardening & Observability (`Config.pm`, `IP.pm`, `RuleEngine.pm`, `Firewall.pm`, `Daemon.pm`, `UI.pm`, `bin/trapguard-ctl`):** Added symlink refusal (`O_NOFOLLOW`) on locked appends, non-root `drop_privileges`, `IP::is_bogon_ip`, ACME/ZeroSSL/Sectigo validation UA immunity, dynamic prefilter chunk sizing, container netfilter EPERM dry-run auto-fallback, OpenTelemetry `format_otlp`, `X-TrapGuard-Reason` structured skip audits, `UI::safety_shield_score`, `validate --strict --json`, `allowlist_audit.jsonl`, `panic-token`, WHOIS/RDAP + X-ARF + Markdown links on `/ip/<IP>` dossiers, plus Graylog, Fastly VCL, Caddy, Traefik, cPanel `chkservd`, DirectAdmin CustomBuild, and CyberPanel/HestiaCP/aaPanel/CloudPanel integration scripts.
- **43 Automated TAP Test Suites (1,700+ assertions passing); 980+ / 1,500 roadmap items completed.**

## v6.6.0 — 2026-12-12 ("Syslog/Journald Adapter, Decoy Rotation & AI Canary, Zero-Day Spikes & UDM/HEC")

### Ingestion, Honeypot & Engine Hardening
- **Syslog UDP & `journald` Stdin Pipe Adapter (`bin/trapguard-syslog`):** Pure-Perl UDP syslog receiver and `journalctl -f | trapguard-syslog --stdin` adapter feeding directly into `TrapGuard::Daemon`.
- **Honeypot Rotation, Integrity Watchdog & AI Canary (`Honeypot.pm`, `Daemon.pm`):** Added `rotate_marker` with configurable grace window (`honeypot_prev_marker`/`honeypot_prev_until`), `verify_integrity` watchdog, invisible CSS honeypot field, and invisible LLM prompt-injection canary comment.
- **Safety & SIEM (`Config.pm`, `Daemon.pm`, `Firewall.pm`, `RuleEngine.pm`):** Added strict `decode_json_safe` (size/depth/NUL guard), `format_udm` (Google Chronicle UDM), `push_splunk_hec`, ban-rate anomaly auto-brake (`anomaly_autobrake_enabled`), open-proxy absolute-URI relay & direct-to-IP raw-scanner detectors, `Firewall::health_probe`, `push_opnsense_alias`, `export_litespeed_deny`, and `RuleEngine::suggest_rule_from_url`.
- **Master Intelligence (`MasterStore.pm`):** Added fleet-wide zero-day URI spike detector & candidate-rule generator (`detect_zeroday_uri_spikes`), tiered read-only API keys (`mint_api_key`/`verify_api_key`), time-weighted reputation quota bonuses (`effective_node_quotas`), and **42 automated TAP test suites (1,670+ assertions, including a 500-URL benign crawl zero-FP gate)**.

## v6.5.0 — 2026-12-12 ("UDP DNSBL Responder, IPv6 Prefix Trie, TAXII 2.1, Master Hygiene & Zero-FP Safety")

### DNSBL, IPv6 Trie & Query De-Obfuscation
- **Lightweight UDP DNSBL / RBL Responder (`bin/trapguard-dnsbl`):** Zero-dependency RFC 1035 UDP responder answering `<d.c.b.a>.bl.trapguardfirewall.com` A (`127.0.0.2`) and TXT queries directly from `master_blacklist.json`.
- **IPv6 & Allowlist Hardening (`IP.pm`):** Added 128-bit binary prefix trie (`compile_ipv6_trie`/`lookup_ipv6_trie`), automatic server IPv6 `/64` self-protection, and `prune_expired_allowlist` (`trapguard-ctl prune-allowlist`).
- **Rule & Parser Speedups (`RuleEngine.pm`, `LogParser.pm`, `Firewall.pm`):** Added `\u00XX` + Base64 query payload de-obfuscation, category slug migration (`migrate_category_slug`), loopback `/healthz` parser short-circuit, and firewall cooldown persistence (`save_cooldowns`/`load_cooldowns`) across restarts.

### Behavioral Safety, Master Hygiene, TAXII 2.1 & CLI
- **Daemon Safety (`Daemon.pm`):** Added WebSocket handshake flood (`ws-flood`), headless pagination velocity scraper (`pagination-scrape`), >5% traffic rule auto-quarantine (`auto_quarantine_rules`), and per-domain hourly visitor ban-rate guard (`max_domain_ban_pct`).
- **Master & CLI (`MasterStore.pm`, `website/index.php`, `bin/trapguard-ctl`):** Added TAXII 2.1 discovery & collections (`/taxii2/`, `/taxii2/api/collections/`), trust auto-promotion (`auto_promote_eligible_tokens`), GDPR daily log retention purge (`purge_old_daily_logs`), weekly nonce/rate-limit hygiene (`run_data_hygiene`), fleet version/rules compliance audit (`fleet_compliance_audit`), token >180d rotation reminder in `doctor`, `trapguard-ctl learn`, `trapguard-ctl scan-uploads`, and **41 automated TAP test suites (1,640+ assertions passing)**.

## v6.4.0 — 2026-12-11 ("eBPF/XDP, BGP/ExaBGP, TOTP 2FA & RBAC, Aho-Corasick/Bloom, Fleet & Packaging")

### Zero-Dependency Cryptography, Performance & Kernel Defense
- **Pure-Perl & PHP RFC 6238 TOTP 2FA (`lib/TrapGuard/TOTP.pm`, `Store::verifyTotp`) & Multi-Admin RBAC (`check_rbac_permission`):** 6-digit 30s TOTP with constant-time compare + `super_admin`, `rules_maintainer`, `appeals_reviewer`, `soc_analyst`, and `read_only_auditor` roles.
- **High-Speed Core Structures (`AhoCorasick.pm`, `BloomFilter.pm`, `IP.pm`, `Daemon.pm`):** Added zero-dependency pure-Perl O(n) Aho-Corasick matcher, Kirsch-Mitzenmacher Bloom filter pre-screen, zero-regex `ipv4_to_u32` + O(log N) merged-interval binary-search IPv4 CIDR table (`compile_ipv4_table`/`lookup_ipv4_table`), and `/proc/net/tcp` SYN-flood telemetry (`syn_flood_stats`).
- **eBPF/XDP, BGP/ExaBGP & Cloud/Edge Firewall Drivers (`integrations/ebpf/`, `integrations/bgp/`, `Firewall.pm`):** Shipped clang-compilable C XDP wire-speed dropper (`trapguard_xdp.c`) + `bpftool` sync script, ExaBGP RTBH announcer, optional `nftables` interval sets (`nft_interval_sets`), and push drivers for HAProxy admin socket, Caddy Admin API, Hetzner Cloud Firewall, and DigitalOcean Cloud Firewall.

### Fleet Orchestration, Portal, Packaging & Panel Modules
- **Fleet & Portal (`MasterStore.pm`, `website/`, `bin/trapguard-ctl`):** Added central fleet policy groups, remote broadcast command queue (`sync_rules`, `emergency_ban`, `emergency_unban`), offline node SLA monitor, fleet rule-hit attribution & dead-rule detection, MISP feed manifest (`/feeds/misp-manifest.json`), SSE live attack stream (`/api/stream`), static feed pre-renderer (`cron_prerender_feeds.php` + `.gz`), `/sitemap-index.xml`, `/sitemap-ips.xml`, `/asn/AS<num>`, `/og/ip/<IP>.svg`, `/ip/<IP>.md`, `/vs-fail2ban`, `/vs-crowdsec`, `/vs-modsecurity`, and `trapguard-ctl fleet status|sync|upgrade|doctor`.
- **Packaging, Panels & SDKs (`integrations/`, `scripts/sign-release.sh`):** Shipped Debian `.deb` builder, RHEL/AlmaLinux `.rpm` spec, OpenSSL Ed25519 signing helper, Plesk extension manifest, Webmin/Virtualmin module, WHMCS addon, cPanel Jupiter end-user tenant-isolated widget, cPanel Transfer Tool hook, Puppet manifest, Datadog OpenMetrics, New Relic Flex, CrowdSec bridge, Go client library, PHP middleware, and **40 automated TAP test suites (1,600+ assertions passing)**.

## v6.3.0 — 2026-12-11 ("Advanced Behavioral Correlation, SIEM Formats, Admin Auto-Protection & Packaging")

### Behavioral Correlation & Zero-FP Signatures
- **7 New Advanced Detectors (`Daemon.pm`):** Per-domain rolling traffic volume baseline anomaly tracking (EMA >5x surge), TLS JA3-vs-modern-browser UA mismatch (`ja3-ua-mismatch`), 30-min low-and-slow credential stuffing (`slow-login-brute`), distributed `/24` & `/64` coordinated login-brute (`subnet-login-brute`), PHP file-upload-to-webshell correlation (`upload-webshell-probe`), REST API 429 repeat-offender auto-escalation (`api-429-abuse`), WebDAV verb abuse (`webdav-verb-abuse`), and repeated 500/502/503 crash-inducing fuzzing (`crash-fuzz-burst`).
- **2024–2026 Enterprise CVE Signatures (`config/rules.conf`):** Added PHP-FPM/CGI CVE-2024-4577, Ivanti `/dana-ws/`, Confluence setup, SharePoint ToolPane, PAN-OS GlobalProtect, Docker Registry `/v2/_catalog`, and Web3 JSON-RPC wallet-drainer signatures (**722 active rules, 0 audit errors, 0 warnings**).

### Admin Safety, Firewall Exporters, SIEM & CLI
- **Admin & Ecosystem Auto-Protection (`IP.pm`, `Firewall.pm`, `bin/trapguard-ctl`):** Auto-protects active cPanel/WHM root and DirectAdmin admin login IPs, UptimeRobot/BetterStack/Pingdom monitors, and server own IPs (`install.sh` + hard veto in `Firewall::ban_ip` + `doctor` zero-lockout self-test + CSF `DENY_IP_LIMIT` & cluster checks); read-only `/etc` container fallback.
- **SIEM & Alerting:** Added IBM QRadar **LEEF 2.0** (`format_leef` / `log_format: leef`), **AWS Security Hub ASFF** (`format_asff`), **PagerDuty Events v2**, and **ntfy.sh / Gotify** webhook auto-formatting; `nftables_drop_counters`, `export_nginx_deny_file`, `export_traefik_deny_file`, `push_mikrotik_api`.
- **New CLI Tools & I18n (`bin/trapguard-ctl`, `I18n.pm`):** Added `sync-cdn`, `sync-webhooks`, `config-drift`, `ab-test`, `gen-ai-policy`, `export-tester` (air-gapped HTML rule tester), and 7-locale `I18n.pm` (`en`, `es`, `de`, `fr`, `pt`, `ar` RTL, `ja`).
- **Master, Portal & Packaging:** Residential-ISP 7-day faster decay TTL vs datacenter 90-day, cross-fleet campaign clustering (`/feeds/campaigns.json`), `/api/xarf/<IP>`, `/api/cf-check`, `/api/transparency`, `/cve/<CVE-ID>`, plus Terraform module, reusable GitHub Action, Homebrew formula, Arch `PKGBUILD`, Vagrant QA lab, nightly CI workflow, and **39 automated TAP test suites (1,570+ assertions passing)**.

## v6.2.0 — 2026-12-08 ("Multi-Protocol Parsers, AI Countermeasures, Master Hardening & Cloud Ecosystem")

### Log Ingestion, Ecosystem Protection & Behavioral/AI Countermeasures
- **Cloud & Multi-Protocol Log Parsers (`LogParser.pm`):** Added native Cloudflare Logpush NDJSON, Docker stdout JSON-file wrapper unwrapping, AWS ALB access log, ModSecurity audit correlation, and optional companion SSH/Exim/Dovecot/Pure-FTPd/ProFTPD auth-log brute-force detection (`auth_log_enabled`).
- **7 New Behavioral & AI Detectors (`Daemon.pm`):** Added HTTP/1.0 modern-browser UA mismatch (`http10-bot-mismatch`), HTTP 400 malformed-framing bursts (`http-400-burst`), WooCommerce/Magento checkout card-testing velocity (`checkout-abuse`), registration/signup POST floods (`signup-flood`), cache-busting query DoS (`cache-bust-dos`), behavioral AI-agent recon sequence fingerprinting (`ai-agent-recon` with `[AI-AGENT]` webhook tagging), and fake Applebot/GPTBot/ClaudeBot spoofing detection.
- **Zero-FP Ecosystem Protections (`IP.pm`):** Added cached Forward-Confirmed Reverse DNS (`verify_crawler_fcrdns`), automatic `/etc/resolv.conf` upstream DNS resolver protection, cPanel DNS Cluster peer protection (`/var/cpanel/cluster/root/config/`), and AWS Route53 / Azure probe ranges.

### Master Hardening, Public Portal, Ops & Integrations
- **Master Security (Perl + PHP parity):** Added Hashcash Proof-of-Work challenge helpers (`pow_difficulty`), per-token strict IP pinning (`pinned_ip`), read-only emergency lockdown mode (`lockdown_mode`), time-decayed reputation scoring (`compute_decayed_risk_score`), and CIDR subnet lookup (`query_cidr`).
- **Portal Pages & Ops:** Added `/changelog`, `/security`, `/directadmin`, `/linux`, `/cidr/<net>/<prefix>`, custom 404 page with IP lookup bar, `trapguard-ctl digest [--to email]`, zero-listening-port attack-surface check in `doctor`, `max_active_firewall_rules` ceiling, stale PID lock recovery, and systemd `Nice=5` / `IOSchedulingClass=idle` / `SyslogIdentifier=trapguard`.
- **Ecosystem Integrations Pack (`integrations/`):** Shipped Kubernetes Helm chart (`DaemonSet`), OpenResty Lua shared-dict blocker, Elastic Filebeat ECS ingest pipeline, Splunk CIM `props.conf`, Netdata collector plugin, Home Assistant sensor, Python & Node.js client SDKs, and WordPress zero-root companion plugin (`trapguard-edge-shield.php`).
- **37 Automated TAP Test Suites (1,530+ assertions passing).**

## v6.1.0 — 2026-12-07 ("Domain 1 Complete, Per-Domain/User/Reseller Opt-Out, Performance & Security Testing")

### Per-Domain, Per-cPanel/DirectAdmin-User & WHM Reseller Opt-Out
- **Complete Multi-Layer Opt-Out (`disabled_domains`, `disabled_users`, `disabled_resellers`, `allow_user_optout_file`):** Bypasses all detection layers (static rules, honeypot, method anomaly, fake-crawler, and all behavioral detectors) and cleans up decoy `login.php` files for exact/`www.`/wildcard domains, cPanel/DirectAdmin users (`/etc/userdomains`, `userdata`, `domains.list`), WHM resellers (`/etc/trueuserowners`), or optional user `.trapguard-disable` marker files via CLI (`disable-domain`, `disable-user`, `disable-reseller`, `disabled`) and WHM/DirectAdmin/Standalone UI.

### Detection Engine, Performance & Governance
- **Domain 1 100% Complete (50/50):** Added native **JA3 & JA4 TLS fingerprint** ingestion (`LogParser.pm`) and O(1) rule matching (`ja3:<32hex>`, `ja4:<fp>`), plus automatic **shadow-mode testing of newly downloaded Master rules** (`master_rules_shadow_sec` -> `master_shadow_rules.json`).
- **Rule Governance & Safety:** Added per-category hit thresholds (`category_threshold`), Master rules version pinning (`master_rules_pin_sha256`), inline `!exclude:<pattern>` negation directives, built-in zero-touch ACME/AutoSSL challenge-path immunity, exclusion-conflict linting (`audit_exclusions_conflicts`), and fuzzy typo suggestions in `Config::config_warnings()`.
- **Engine Performance & Reliability:** Added `Config::json_codec()` (auto-accelerates via `Cpanel::JSON::XS` when present, reuses `JSON::PP` singleton otherwise), fast static-extension short-circuit (`fast_static_skip`), `status.json` dirty-flag writer, cold 0-byte log eviction above 85% `max_open_files`, symlink-escape log guard, CIDR prefix coalescing (`IP::dedupe_cidrs`), 7-day stale Master queue pruning, 2s `SIGHUP` signal coalescing, cPanel backup-window rescan awareness, and webhook quiet hours (`webhook_quiet_hours`).

### Firewall, Honeypot, UI, Portal & Security Testing
- **Firewall & Honeypot:** Added graceful backend hot-fallback (e.g., fail2ban down -> nftables/iptables), automatic CIDR `/24` auto-promotion (`subnet_autopromote_enabled`), optional Cloudflare WAF API direct-push (`push_cloudflare_waf`), `honeypot_exclude_domains`, custom `/etc/trapguard/decoy.tmpl` templates, read-only docroot skip, and `trapguard-honeypot audit|repair`.
- **CLI, UI & Portal:** Added `trapguard-ctl init`, `verify-integrity`, `benchmark --percentiles`, enhanced `doctor` checks (stale logs, `nf_conntrack` saturation, `RLIMIT_NOFILE`), `uninstall.sh --keep-data`, Dark Mode toggle & 1-click Suppress Rule & Test Webhook in Admin UI, `/feeds/top-rules.json`, `/feeds/honeypot.xml`, `/feeds/sqli.xml` (Perl + PHP parity), and print/a11y CSS in `PortalViews.php`.
- **36 Automated TAP Test Suites (1,490+ assertions):** Added mutation fuzzing (`LogParser` + `normalize_url_path`), property-based CIDR/IPv6 tests, CVE-to-rule PoC regression suite, constant-time equality tests, and Master backup round-trip verification.

## v6.0.0 — 2026-12-06 ("Engine v6, Behavioral Suite, Kernel Drivers & Enterprise DevOps")

### Detection Engine & Rule Lifecycle (`RuleEngine.pm`, `config/rules.conf`, `IP.pm`)
- **Rule Modifiers & Metadata:** Added per-rule TTL override syntax (`ttl=3600:ua:nikto`), HTTP method scoping (`method:POST:/api/legacy-upload`), HTTP status scoping (`status:404:*.php`), inline CVE/severity/MITRE ATT&CK metadata (`# cve=... severity=... mitre=...`), rule expiration directives (`# @expires YYYY-MM-DD`), and inline rule verification tests (`# @test-match` / `# @test-safe` checked automatically by `audit-rules`).
- **8 New Opt-In Curated Rule Categories (21 total categories):** Added `wordpress_strict`, `devops_exposures`, `crypto_miners`, `iot_router_exploits`, `api_abuse`, `ai_infra_exposures` (Ollama/vLLM/Qdrant/ChromaDB/Jupyter/MLflow/Gradio/MCP), `research_scanners`, and `seo_crawlers_commercial`, plus OAST/SSRF callback & PHP deserialization query rules (715 active default rules, 0 audit errors, 0 warnings).
- **Drop-In Directories & Shadow Mode:** Added automatic loading of `/etc/trapguard/rules.d/*.conf`, `/etc/trapguard/exclusions.d/*.conf`, `/etc/trapguard/allowlist.d/*.conf`, per-category `shadow_categories`, `category_ttl`, per-domain `domain_categories`, `ignore_paths`, `ignore_user_agents`, Unicode fullwidth/homoglyph path normalization, and an expanded 66-case benign canary corpus.
- **Allowlist & Ecosystem Safety:** Added expiring temporary allowlists (`# expires:YYYY-MM-DD` / `--ttl 4h`), per-domain allowlists (`domain:host:CIDR`), and built-in Fastly CDN, Stripe webhook, GitHub webhook, and Google Cloud Health Checker protection ranges.

### Log Parsing, Behavioral Threat Detection & Non-Invasive Operations (`LogParser.pm`, `LogWatcher.pm`, `Daemon.pm`, `Honeypot.pm`)
- **New Log Parsers & Multi-Panel Discovery:** Added native HAProxy HTTP, IIS W3C Extended, Kong/OpenResty JSON, and `custom_log_regex` named-capture parsers with 64 KiB line truncation & control-byte sanitization; added Varnish/HAProxy log discovery and Plesk, Virtualmin, aaPanel, and CloudPanel docroot auto-discovery.
- **Zero-Gap Restarts & Self-Protection:** Added persistent byte-offset checkpointing (`offsets.json`) across clean restarts, self-watch recursion guard (never tails `/var/log/trapguard/`), 1-hour unreadable-file warning backoff, and per-log-source telemetry in `status.json`.
- **9 New Zero-FP Behavioral Detectors:** Added 4xx-to-2xx error ratio anomaly (`error-ratio`), URL path Shannon entropy fuzzing (`entropy-fuzz`), GraphQL introspection abuse (`graphql-abuse`), Slowloris HTTP 408 (`slowloris-408`), NGINX HTTP 499 burst (`nginx-499-burst`), WP comment-spam & admin-ajax floods (`wp-comment-flood`/`wp-ajax-flood`), WP plugin-slug enumeration (`wp-plugin-enum`), sequential numeric IDOR scraping (`idor-enum`), and IPv6 `/64` prefix coordinated burst detection.
- **Deterministic Threat Scoring, SIEM Logs, Hooks & Guards:** Added `score_event()`, `mitre_for_rule()`, structured `log_format: json|cef` (`format_cef`), executable `/etc/trapguard/hooks.d/` (`on-ban`, `on-reload`), disk-space watermark guard, and soft RSS memory watchdog.

### Kernel Firewall Drivers, CLI, Master Feeds & DevOps Ecosystem
- **New Firewall Drivers & Operations (`Firewall.pm`):** Added native `ipset` + `iptables -m set` O(1) driver, native FreeBSD/OpenBSD `pf` (`pfctl`) driver, configurable `ban_action: drop|reject`, ban TTL jitter, atomic `nft -f` batch loader (`ban_ips_batch`), `save_nftables_rules`, `unban_cidr`, `dump_state`/`restore_state`, and `reconcile_audit`.
- **16 New CLI Commands (`bin/trapguard-ctl`):** Added `profile-rules`, `inspect-log`, `explain-config`, `diff-config`, `investigate`, `unban-cidr`, `ban-stdin`, `backup`, `restore`, `fw-dump`, `fw-restore`, `fw-reconcile`, `import-allow`, `health --quiet`, `exclude-domain`, `rotate-token`, `sync-rules --dry-run`, `rules stats|export-pack|import-pack`, `allow --ttl --domain`, and expanded `--json` output.
- **Master Security & New Feeds (Perl + PHP parity):** Added `POST /api/v1/token/rotate` zero-downtime server token rotation, SHA-256 hash-chained `admin_audit.jsonl` (`verify_audit_chain`), `/feeds/delta.json`, `/feeds/cloudflare-list.csv`, `/feeds/suricata.list`, `/feeds/siem-sentinel.csv`, `/feeds/subnets.txt`, `/feeds/honeypot-only.txt`, `/feeds/cve-rce-only.txt`, `/feeds/login-brute.txt`, `/feeds/ai-agents.json`, `/feeds/rules.txt?categories=...`, and `/schemas/event.v1.json`.
- **Per-Domain & Per-cPanel/DirectAdmin-User Opt-Out (`disabled_domains`, `disabled_users`, `allow_user_optout_file`):** Completely bypasses TrapGuard across all layers (static rules, behavioral detectors, method anomaly, fake-crawler checks, and decoy honeypots — automatically removing any previously planted decoy `login.php`) for opted-out domains (exact, `www.`-insensitive, or `*.wildcard`), cPanel/DirectAdmin users (resolving all owned primary/addon/subdomains via `/etc/userdomains`, `/var/cpanel/userdata`, and `domains.list`), or optional user self-service `.trapguard-disable` marker files, manageable via WHM/DirectAdmin/Standalone UI and CLI (`disable-domain`, `enable-domain`, `disable-user`, `enable-user`, `disabled`).
- **Integrations, Packaging, Docs & CI:** Shipped `Makefile` (with CycloneDX SBOM & reproducible `SOURCE_DATE_EPOCH` tarballs), Bash/Zsh/Fish completions, Unix `man` pages, Grafana/Prometheus/Wazuh/Zabbix/Nagios/Docker/Ansible/Cloud-Init/Cloudflare-Worker/OpenRC/NixOS/SELinux/AppArmor/cPanel-DA-hooks integrations, `docs/THREAT_MODEL.md`, `docs/TROUBLESHOOTING.md`, `docs/COMPLIANCE_MAPPING.md`, `docs/MIGRATION_GUIDES.md`, `docs/adr/`, `CODE_OF_CONDUCT.md`, `.github/workflows/release.yml`, and **34 automated TAP test suites (1,428 assertions passing)**.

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
