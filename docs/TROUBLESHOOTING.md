# TrapGuard Firewall — Administrator Troubleshooting Runbook

## 1. Cloudflare Real-IP (`CF-Connecting-IP`)
If your sites sit behind Cloudflare and Apache/NGINX logs show Cloudflare edge IPs (`104.16.x.x`, `172.64.x.x`) instead of real visitor IPs:
- TrapGuard will **never** ban Cloudflare edge IPs (built-in dual veto).
- Run `trapguard-ctl cloudflare-realip status` and `trapguard-ctl cloudflare-realip install` (validates with `httpd -t`/`nginx -t` and automatically rolls back on error).
- If you see `PROXY COLLAPSE GUARD` warnings in `/var/log/trapguard/trapguard.log`, verify your reverse proxy forwards `X-Real-IP` or `CF-Connecting-IP`.

## 2. CSF / LFD Coexistence & `DENY_IP_LIMIT`
- TrapGuard automatically registers `trapguardd` in `/etc/csf/csf.pignore` so LFD never emails false process alerts. Run `trapguard-ctl doctor --fix` to repair if overwritten.
- If CSF holds `/var/run/csf.lock`, TrapGuard automatically retries cleanly.
- If `/etc/csf/csf.deny` is full (`DENY_IP_LIMIT`), switch to `ban_mode: "temporary"` (`trapguard-ctl preset standard`) or raise `DENY_IP_LIMIT` in `/etc/csf/csf.conf`.

## 3. Investigating a Suspected False Positive
```bash
trapguard-ctl investigate <IP>
trapguard-ctl why-allowed <IP>
trapguard-ctl test-url "/path/that/triggered" --domain example.com
trapguard-ctl unban <IP> && trapguard-ctl allow <IP> --ttl 24h "Temporary verification"
```

## 4. SELinux / AppArmor Enforcing Hosts
- On RHEL 9 / AlmaLinux 9 / Rocky 9 with SELinux enforcing, install `integrations/selinux/trapguard.te`.
- On Ubuntu / Debian with AppArmor enforcing, install `integrations/apparmor/usr.local.trapguard.bin.trapguardd`.

## 5. Emergency Recovery
- Temporarily pause blocking without stopping log monitoring: `trapguard-ctl pause 30m`
- Undo the last config edit: `trapguard-ctl undo`
- Unban every TrapGuard-blocked IP immediately: `trapguard-ctl panic-unban --yes`
- Generate a redacted support bundle: `trapguard-ctl bundle`
