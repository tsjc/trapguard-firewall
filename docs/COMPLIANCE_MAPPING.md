# TrapGuard Firewall — Compliance Mapping (SOC 2, ISO 27001, PCI-DSS 4.0)

| Control Framework | Requirement | TrapGuard Capability & Evidence Artifact |
|---|---|---|
| **PCI-DSS 4.0 Req 1.2 / 1.3** | Restrict inbound traffic from known hostile sources | Native kernel blocking (`nftables`/`ipset`/`csf`/`iptables`) + live threat feeds + `trapguard-ctl fw-reconcile` audit |
| **PCI-DSS 4.0 Req 10.2 / 10.3** | Tamper-evident audit trails & centralized logging | Structured JSON/CEF logs (`log_format: json|cef`), `blocks.jsonl`, hash-chained `admin_audit.jsonl` (`verify_audit_chain`) |
| **PCI-DSS 4.0 Req 11.4** | Intrusion detection & automated prevention on web traffic | 715+ zero-FP exploit signatures + behavioral detectors (login brute-force, auth spray, cross-domain scans, SQLi/RCE/SSRF) |
| **SOC 2 CC6.1 / CC6.6** | Logical access & boundary protection against external threats | Zero open agent ports, `chmod 0600` credential protection, per-install HMAC tokens with `rotate-token` |
| **SOC 2 CC7.2** | Continuous monitoring & anomaly detection | Prometheus `/metrics`, Grafana dashboard, Nagios/Zabbix `trapguard-ctl health`, Slack/Discord/Teams/Telegram alerts |
| **ISO 27001 A.8.15 / A.8.16** | Logging & monitoring activities | Passive zero-latency access-log monitoring, `trapguard-ctl report --html`, `trapguard-ctl replay` forensic simulation |
| **ISO 27001 A.8.20 / A.8.22** | Network security & filtering | Pluggable firewall enforcement, CDN/crawler protection vetoes, `docs/THREAT_MODEL.md` |
