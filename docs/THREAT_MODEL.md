# TrapGuard Firewall — Formal Threat Model & Security Architecture

## 1. Security Boundaries & Trust Zones
1. **Untrusted Network / Web Traffic:** HTTP requests written into web server access logs (`LogParser.pm`). Treated strictly as untrusted data — never interpolated into shells, SQL, regex code blocks, or unescaped HTML.
2. **Passive Agent (`trapguardd`):** Runs locally with zero open listening ports (`0` network attack surface). Tails access logs read-only, evaluates normalized paths/queries/UAs, and invokes native firewall tools via `exec { $bin } ($bin, @args)` (zero shell invocation).
3. **Local Control Surfaces (`whm/`, `directadmin/`, `bin/trapguard-web`):** Root/admin-gated only, CSRF-protected on every POST mutation, rate-limited on authentication (`429 Retry-After`), strict HTML escaping across all views.
4. **Central Master & Public Portal (`trapguardfirewall.com` / `bin/trapguard-master`):** Separates `admin_token` from per-install `tgs_<64hex>` server tokens; requires HMAC-SHA256 request signing (`±300s` timestamp + persistent anti-replay nonce cache) and LogWatcher raw access-log proof (`log_source_hash` + `log_excerpt`).

## 2. Threat Scenarios & Mitigations
| Threat | Mitigation |
|---|---|
| **Command Injection via Malicious URL/UA** | Zero shell interpolation (`exec { $bin }`), strict IP canonicalization (`inet_pton`/`inet_ntop`), `Firewall::sanitize_comment()`. |
| **ReDoS via Pathological Input or Custom Rule** | Compile-time rejection of nested quantifiers and `(?{...})` blocks; 2,048-byte evaluation length caps; `profile-rules` latency verification. |
| **Self-Lockout / CDN / Search Crawler Ban** | Dual-layer hard veto in `IP.pm` AND `Firewall.pm::ban_ip()` covering loopback, RFC1918, server IPs, SSH session IP, Cloudflare (22 CIDRs), top 40 Search & AI bots, CDN/webhooks, plus Reverse-Proxy Collapse Guard (`>=80%` traffic from 1 IP). |
| **Sybil / Poisoning Attack Against Global Blocklist** | Per-install unique tokens, HMAC anti-replay, LogWatcher evidence cross-check, probation multi-`/24` subnet quorum, synthetic sequential-IP flood detection, rolling abuse scoring with automatic submitter-IP blocking & uncorroborated IP purge. |
| **Customer PII / Domain Leakage to Public Portal** | Client-side identity omission (`Privacy.pm`) strips domain names, usernames, emails, JWTs, API keys, and decoy markers before events leave the server. |
| **Symlink Overwrite in Multi-Tenant Docroots** | `Honeypot.pm` refuses symlinked docroots and opens `/login.php` strictly with `O_NOFOLLOW`, inheriting parent UID/GID. |
| **Audit Log Tampering** | `admin_audit.jsonl` is SHA-256 hash-chained (`prev_hash` + `entry_hash`) and verifiable via `MasterStore::verify_audit_chain()`. |
