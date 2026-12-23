# TrapGuard v8.1.0 Production Incident Runbook

## 1. DDoS / L4 SYN Flood / L7 Bot Storm
1. Activate emergency SOS mode:
   ```bash
   trapguardd --sos --check
   trapguard-ctl nft-sos --apply-plan
   ```
2. Verify CSF `DENY_IP_LIMIT` overflow spill-over into `nftables`:
   ```bash
   trapguard-ctl csf-compact --dry-run
   trapguard-ctl csf-migrate-nft --dry-run
   ```
3. Check top live attacker signals & trigger domain/path-scoped UAM if needed:
   ```bash
   trapguard-ctl uam-check --domain example.com --path /wp-login.php
   ```

## 2. Suspected Webshell Drop or CMS Compromise
1. Run streaming malware & hygiene scan + Blamer forensic correlation:
   ```bash
   trapguard-ctl webroot-audit /home/USER/public_html
   trapguard-ctl blame /home/USER/public_html/suspicious.php --logs /var/log/apache2/domlogs/example.com
   ```
2. Quarantine the dropped file (immutable `chmod 0000` + metadata vault):
   ```bash
   trapguard-ctl quarantine /home/USER/public_html/suspicious.php
   ```
3. Check outbound spam & persistence (cron + SSH `authorized_keys`):
   ```bash
   trapguard-ctl osm-check /var/log/exim_mainlog
   trapguard-ctl persistence-audit /home/USER
   ```

## 3. Emergency Break-Glass Bypass (Zero-Downtime Maintenance)
- Create `/etc/trapguard/EMERGENCY_BYPASS` to pause all new bans without stopping telemetry; remove it to resume immediately.
- TrapGuard automatically blocks any ban targeting the active operator SSH client IP (`SSH_CONNECTION` / `SSH_CLIENT`) and server own IPs.

## 4. Compliance & Posture Verification
```bash
trapguard-ctl apex-score
trapguard-ctl compliance --framework pci
trapguard-ctl verify-audit /var/log/trapguard/audit-chain.jsonl
trapguard-ctl bench --iterations 2000
```
