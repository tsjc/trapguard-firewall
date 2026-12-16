# TrapGuard Firewall — Enterprise SLA, Partner Program & Bug Bounty

## 1. Managed Hosting Provider Partner Program (#928)
Hosting providers managing 10+ cPanel, DirectAdmin, Plesk, or Linux nodes receive:
- Bulk pre-trusted server enrollment keys (skipping probationary tiering).
- Dedicated Master allowlist inheritance for corporate NOC/monitoring CIDRs.
- Priority rule triage for zero-day hosting stack CVEs.

## 2. Responsible Disclosure & Bug Bounty Scope (#929)
- **In scope:** False-positive bypasses that ban legitimate search crawlers/RFC1918/server IPs, RCE/command injection in Perl/PHP/shell installers, Master anti-poisoning bypasses, and authentication bypasses in WHM/DirectAdmin/Standalone UIs.
- **Contact:** Report privately via GitHub Security Advisories on `tsjc/trapguard-firewall` (see `SECURITY.md`).

## 3. Enterprise SLA & API Tiers (#948)
- **Community / Open Source (Free forever):** Unlimited agents, daily Master rules sync, public threat feeds, and community blacklist access.
- **Enterprise / High-Volume Feeds:** Dedicated multi-region read-replica mirrors (`eu.` / `us.`), 99.95% feed uptime target, mTLS fleet authentication, and 15-minute emergency CISA KEV rule pushes.

## 4. Annual Security & Reliability Transparency (#950)
TrapGuard publishes live public transparency counters at `https://trapguardfirewall.com/api/transparency` and redacted appeal decisions at `https://trapguardfirewall.com/api/appeals-log`.
