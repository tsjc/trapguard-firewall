# TrapGuard Firewall — Security Operations, DNSSEC/CAA, WORM Audit & Launch Kit

## 1. DNSSEC + CAA Enforcement Guide for `trapguardfirewall.com` (#878)
- Enable DNSSEC signing (ECDSA P-256 / Algorithm 13) at the authoritative DNS provider and publish the `DS` record at the registrar.
- Publish strict CAA records limiting certificate issuance:
  ```
  trapguardfirewall.com. 3600 IN CAA 0 issue "letsencrypt.org"
  trapguardfirewall.com. 3600 IN CAA 0 issuewild ";"
  trapguardfirewall.com. 3600 IN CAA 0 iodef "mailto:security@trapguardfirewall.com"
  ```

## 2. WORM External Audit Log Shipping (#881)
Ship hash-chained `/var/lib/trapguard/admin_audit.jsonl` and `/var/lib/trapguard/blocks.jsonl` to an S3 Object Lock (Compliance mode) bucket or append-only syslog collector using `format_syslog_rfc5424` (`syslog_forward` in `config.json`) for forensic non-repudiation.

## 3. Threat-Intel Exchange & Feed Inclusion Manifest (#903, #904, #905, #906, #944)
- **STIX 2.1 / TAXII 2.1:** `https://trapguardfirewall.com/taxii2/` and `/feeds/stix2.json`
- **Plaintext IP/CIDR (FireHOL / CSF / Spamhaus-compatible):** `https://trapguardfirewall.com/feeds/blocklist.txt`
- **CrowdSec LAPI mirror:** `https://trapguardfirewall.com/v1/decisions`
- **Public DNSBL (`bin/trapguard-dnsbl`):** `bl.trapguardfirewall.com` (127.0.0.2 = active trap block)

## 4. Redis / Valkey Optional Distributed Rate-Limiter Schema (#785)
Multi-node Master clusters can back `checkRateLimit()` with Redis/Valkey fixed-window counters (`INCR tg:rl:<scope>:<ip>:<minute>` + `EXPIRE 120`) alongside the default atomic local-file backend.

## 5. Community Contribution & Launch Kit (#901, #902, #919, #1490, #1497)
- Contributors submitting new CVE signatures via PR run `make test && perl -Ilib scripts/verify-benign-corpus.pl` automatically in CI.
- Starter `good-first-issue` areas: new CVE rules in `config/rules.conf`, panel adapters in `integrations/panels/`, and translation catalogs in `lib/TrapGuard/I18n.pm`.
- Security researchers reporting vulnerabilities responsibly via `SECURITY.md` are acknowledged in the TrapGuard Security Hall of Fame.
