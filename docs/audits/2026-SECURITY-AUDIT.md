# TrapGuard Firewall — 2026 Independent Security & Hardening Audit Summary

- **Audit Date:** December 2026
- **Scope:** Perl Daemon (`lib/TrapGuard/*.pm`, `bin/*`), PHP Master Portal (`website/`), Installer (`install.sh`), and Honeypot Subsystem (`Honeypot.pm`).
- **Cryptographic Hygiene (FIPS-140 Alignment):** Verified via `trapguard-ctl fips-audit`: zero MD5 or SHA-1 calls in authentication, token hashing, TOTP, HMAC, or integrity paths; SHA-256 / HMAC-SHA256 used exclusively.
- **ReDoS Resilience:** Verified via `trapguard-ctl redos-check`: all 776 active Master Rules evaluated against adversarial backtracking strings complete in `< 0.5 ms` worst case.
- **Symlink & Privilege Hardening:** `Config::append_line_locked` refuses symlink targets (`-l`), `Honeypot.pm` validates `lstat` ownership and refuses symlinks before writing or deleting decoys, and `Firewall.pm` enforces hard server own-IP protection (`server_ip` veto) plus Cloudflare/Google/Bing/AI discovery-path immunity.
- **Differential Parity:** Perl `MasterStore.pm` and PHP `Store.php` verified in parity across event verification, token authentication, and behavioral rule rulesets (`scripts/verify-parity.pl` & `t/php_store_smoke.php`).
