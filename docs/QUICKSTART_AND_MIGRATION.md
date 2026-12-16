# TrapGuard Quickstart, Zero-Downtime Upgrades & Enterprise Architecture Guide

## 1. Zero-Downtime Upgrades & Canary Verification (#1499)
- Run `trapguard-ctl upgrade` (or re-run `curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash`).
- `/etc/trapguard/` configuration, Master enrollment token, local `rules.conf`, `allowlist.conf`, `exclusions.conf`, and `offsets.json` are preserved verbatim across upgrades.
- Validate before restarting with `trapguard-ctl validate --strict --json`.

## 2. LiteSpeed Enterprise + CSF Synergy (#1380)
- Enable `useIpInProxyHeader` in LiteSpeed WebAdmin when behind Cloudflare or a CDN.
- Run `trapguard-ctl doctor` to confirm `cpanel-nginx`, `mod_remoteip`, and LiteSpeed real-IP alignment.
- TrapGuard drops confirmed scanners directly in CSF/kernel netfilter so LiteSpeed workers never waste PHP LSAPI slots on repeat probes.

## 3. Multi-Region Anycast / Read-Replica Master Architecture (#1416, #1448)
- Primary Master writes append-only JSONL daily logs and `master_blacklist.json`.
- Regional read-replicas (`eu.trapguardfirewall.com`, `us.trapguardfirewall.com`) sync via `scripts/ha-wal-replicate.sh` every 60 seconds behind GeoDNS/Anycast.
- Private enterprise Masters can opt into federated threat-intel peering by exporting signed STIX 2.1 / TAXII 2.1 collections to the public Master.

## 4. Bug Bounty, Community Support & Annual Transparency (#926, #929, #950, #1489)
- Report security issues or false-positive bypasses via GitHub Security Advisories (`SECURITY.md`).
- Community Q&A and monthly signature triage run on GitHub Discussions (`https://github.com/tsjc/trapguard-firewall/discussions`).
- Live transparency metrics are published at `https://trapguardfirewall.com/api/transparency` and `/api/appeals-log`.
