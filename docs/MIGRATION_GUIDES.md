# TrapGuard Firewall — Migration & Pairing Guides

## 1. Migrating from Fail2ban to TrapGuard in 60 Seconds
1. Install TrapGuard: `curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash`
2. Import your existing Fail2ban `ignoreip` allowlists automatically:
   ```bash
   sudo trapguard-ctl import-allow fail2ban
   ```
3. Run a 100% read-only simulation against your current access logs:
   ```bash
   sudo trapguard-ctl replay /var/log/nginx/access.log
   ```
4. TrapGuard can either coexist with Fail2ban (via its isolated `trapguard` jail) or drive `nftables`/`ipset`/`ufw` directly.

## 2. Pairing TrapGuard with CSF & Imunify360 on cPanel/WHM
- TrapGuard auto-detects **CSF** first (`csf -d`/`-td`) and registers `trapguardd` in `/etc/csf/csf.pignore` automatically.
- If **Imunify360** is installed, TrapGuard auto-registers `/usr/local/trapguard`, `/etc/trapguard`, and deployed decoy files in Imunify's malware ignore list and automatically respects `/etc/imunify360/whitelist/*.txt`.
- Import existing CSF allowlists with `trapguard-ctl import-allow csf`.

## 3. Protecting OpenLiteSpeed & CyberPanel with TrapGuard
- TrapGuard automatically discovers `/var/log/openlitespeed`, `/usr/local/lsws/logs`, `/usr/local/lsws/*/logs`, and `/home/*/logs` (`trapguard-ctl discover-logs --apply`).
- Zero OpenLiteSpeed restarts required: TrapGuard tails logs passively and enforces drops at the kernel firewall layer (`nftables`/`csf`/`firewalld`/`ufw`).
