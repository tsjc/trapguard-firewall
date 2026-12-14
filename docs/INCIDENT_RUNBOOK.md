# TrapGuard Firewall Incident Response & False-Positive Rollback Runbook

## 1. Emergency Unban & Allowlist
If a legitimate client, CDN, or monitoring IP was blocked:
```bash
trapguard-ctl why-blocked <IP>
trapguard-ctl unban <IP>
trapguard-ctl allow <IP> "Verified legitimate traffic"
```
To allowlist an entire corporate or hosting CIDR:
```bash
trapguard-ctl allow 198.51.100.0/24 "Corporate NAT / Monitoring"
```

## 2. Immediate Safe-Mode (Dry-Run) Maintenance Window
Pause active firewall enforcement without stopping telemetry or log parsing:
```bash
trapguard-ctl maintenance 30      # 30 minutes dry-run
trapguard-ctl maintenance off     # resume active blocking
```

## 3. Single-Use Emergency Panic Unban Token
Generate a 1-hour SHA-256-backed emergency unban token for on-call responders:
```bash
trapguard-ctl panic-token
```

## 4. Reseller / Domain / cPanel Account Opt-Out
Disable TrapGuard cleanly for a specific customer without affecting other tenants:
```bash
trapguard-ctl disable-domain example.com
trapguard-ctl disable-user cpaneluser
trapguard-ctl disable-reseller resellername
```

## 5. Config Audit & Health Diagnostics
```bash
trapguard-ctl validate --strict --json
trapguard-ctl doctor
trapguard-ctl commit-config "Post-incident adjustment"
```
