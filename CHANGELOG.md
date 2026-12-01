# Changelog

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
