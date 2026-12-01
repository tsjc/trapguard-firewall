# TrapGuard — 1,000 Concrete Engineering & Security Improvements Master Blueprint

A comprehensive 1,000-point engineering & security blueprint across 20 core domains (50 concrete items per domain).
- `[x]` = **Implemented, tested, and shipped** (verified across 23 test suites / 869 assertions and live on `trapguardfirewall.com`).
- `[ ]` = **Planned future roadmap** (cloud integrations, kernel eBPF/XDP, distributed consensus, mobile/enterprise ecosystem).

---

## Domain 1 — Detection Engine, Normalization & Exploit Signatures (1–50)

1. [x] O(1) hash lookup for basename rules at any path depth (`RuleEngine.pm`)
2. [x] O(1) hash lookup for exact path rules (`exact:/...`)
3. [x] Directory prefix matching (`/.git/`, `/.aws/`)
4. [x] Glob matching (`*`, `?`) on basenames and full normalized paths
5. [x] Safe Perl regex rules (`regex:...`) with compile-time ReDoS nested-quantifier rejection
6. [x] Forbidden embedded Perl code-block (`(?{...})`) guard in regex rules
7. [x] Catch-all rule refusal (`*`, `/*`, `/`, `regex:.*`) preventing accidental self-DoS
8. [x] Decoded query-string regex rules (`query:regex:...`)
9. [x] Case-insensitive scanner & AI agent User-Agent rules (`ua:` and `ua:regex:`)
10. [x] Multi-pass URL percent-decoding catching double and triple encoding (`%25252e%252565nv`)
11. [x] NUL-byte (`%00` / `\x00`) truncation evasion stripping in URL normalization
12. [x] Backslash-to-forward-slash normalization (`\..\.env` → `/.env`)
13. [x] Tomcat/Spring semicolon path-parameter bypass stripping (`/.env;jsessionid=1` → `/.env`)
14. [x] Dot-segment canonicalization (`/.//a/../.env` → `/.env`)
15. [x] Absolute-URI proxy request stripping (`http://host/.env` → `/.env`)
16. [x] Behavioral 404/403/400/405 burst-scan directory fuzzer detection (`burst-scan`)
17. [x] Bounded burst-tracker memory GC (10,000-IP hard ceiling under distributed floods)
18. [x] Per-domain & global exclusions (`exclusions.conf`) with AutoSSL/ACME protection
19. [x] Rule `explain()` diagnostic API tracing exact normalization, exclusions, and matched rule
20. [x] Static rule auditor (`audit_rules()`) catching duplicate rules, long regexes, and false-positive canaries
21. [x] Expanded 260+ curated high-precision ruleset (`config/rules.conf` & `website/data/rules.conf`)
22. [x] Microsoft-documented ARTEX & `norma/` AI offensive agent signatures
23. [x] Expanded AI agent UAs (`hexstrike`, `pentestgpt`, `strix`, `shannon-agent`, `projectdiscovery`, `interactsh`)
24. [x] Expanded offensive scanner UAs (55+ scanners: `nuclei`, `ffuf`, `gobuster`, `feroxbuster`, `dalfox`, `jaeles`, `kiterunner`, `commix`, `zgrab`, `masscan`, `l9explore`, `leakix`, etc.)
25. [x] Laravel Ignition RCE (`*/_ignition/execute-solution`) signature
26. [x] Vite dev-server CVE-2025-30208 LFI (`*/@fs/etc/passwd`, `*/@fs/proc/*`) signatures
27. [x] Spring Boot Actuator / Jolokia (`*/actuator/heapdump`, `*/actuator/env`, `*/actuator/gateway/routes`, `*/jolokia/list`)
28. [x] PHPUnit RCE (`eval-stdin.php`) multi-vendor path variants
29. [x] Common PHP webshell probe signatures (`c99.php`, `r57.php`, `wso.php`, `b374k.php`, `alfa-rex.php`, `xleet.php`, `indoxploit.php`, etc.)
30. [x] Cloud / IaC / K8s secret signatures (`.terraform.tfstate`, `terraform.tfvars`, `kubeconfig`, `serviceAccountKey.json`, `gcp-key.json`, `.docker/config.json`, `.s3cfg`)
31. [x] Private key & keystore probe signatures (`id_rsa`, `id_ed25519`, `*.ppk`, `*.p12`, `*.pfx`, `*.jks`, `*.kdbx`)
32. [x] Log4Shell / JNDI query-string injection signature (`${jndi:...}`)
33. [x] PHP filter-chain & stream wrapper query-string signature (`php://filter`, `php://input`, `expect://`, `phar://`)
34. [x] Cloud metadata SSRF query-string signature (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`)
35. [x] XXE (`<!ENTITY`) and SSTI (`{{7*7}}`) query-string signatures
36. [x] Merged synced Master Rules (`/var/lib/trapguard/master_rules.conf`) + local custom `/etc/trapguard/rules.conf`
37. [x] Zero-downtime SIGHUP hot-reload of rules, exclusions, and allowlists
38. [x] Automatic daemon reload when daily Master rules file mtime updates
39. [x] Configurable hit-threshold & rolling window (`hit_threshold`, `hit_window_sec`)
40. [x] Configurable status-code ignore list (`ignore_status_codes`)
41. [x] Distributed `/24` subnet-level coordinated low-and-slow burst detection
42. [ ] `wp-login.php` & `xmlrpc.php` stateful credential-stuffing velocity detector
43. [x] HTTP method anomaly detector (unsolicited `PROPFIND`/`TRACE`/`TRACK` storms)
44. [ ] GraphQL introspection & batching abuse detector
45. [ ] JA3 / JA4 TLS fingerprint ingestion via NGINX/HAProxy custom log fields
46. [ ] Weighted multi-signal scoring engine (combining UA + 404 ratio + path entropy)
47. [ ] Per-rule custom TTL override syntax (e.g., `ttl=3600:ua:nikto`)
48. [ ] Per-rule severity tag & MITRE ATT&CK technique ID mapping in `rules.conf`
49. [ ] Unicode NFC/NFKC homoglyph normalization before path matching
50. [ ] Automatic shadow-mode testing of newly downloaded Master rules before enforcement

---

## Domain 2 — Log Parsing, Discovery & Ingestion (51–100)

51. [x] Apache EA4 Common & Combined access log parser (`LogParser.pm`)
52. [x] Vhost-prefixed `vhost_combined` and `ea-nginx` access log parser
53. [x] Bare and bracketed IPv6 client address extraction
54. [x] Lazy request-line parsing capturing literal unencoded spaces in SQLi payloads
55. [x] Native NGINX JSON access log parser (`_parse_json_line`)
56. [x] Native Caddy JSON access log parser (`request.remote_ip`, `request.uri`, `User-Agent` array)
57. [x] Native Traefik JSON access log parser (`ClientHost`, `RequestPath`, `DownstreamStatus`)
58. [x] Malformed binary/TLS-on-port-80 garbage line filtering
59. [x] Domain inference from log filenames (stripping `-ssl_log` and `.log`)
60. [x] Exhaustive platform & panel auto-discovery (`LogDiscovery.pm`): cPanel/WHM, DirectAdmin, Plesk, CyberPanel, Virtualmin, aaPanel, standalone
61. [x] Exhaustive web server log discovery: Apache EA4, `ea-nginx`, LiteSpeed, OpenLiteSpeed, NGINX, Apache deb/rpm
62. [x] Glob-pattern directory expansion in `LogWatcher.pm` (e.g., Plesk `/var/www/vhosts/system/*/logs`)
63. [x] Inode-based deduplication preventing double-tailing symlinked logs
64. [x] Copytruncate / size-truncation detection & automatic re-seek to byte 0
65. [x] Rename-based logrotate detection draining the old inode before switching to new inode
66. [x] Non-HTTP/error log filename filter (`.error.log`, `stderr.log`, `lsrestart.log`, `.bytes`, `php-fpm.log`)
67. [x] 2 MiB per-file per-tick read cap preventing daemon starvation during massive log spikes
68. [x] Dynamic discovery of newly created domain/vhost logs without restarting daemon
69. [x] Automatic pruning of closed/removed log directories on SIGHUP reload
70. [x] Configurable `max_open_files` file-descriptor safety ceiling
71. [x] Partial-line buffering across non-blocking reads (never splits an incomplete line)
72. [x] `trapguard-ctl discover-logs --apply` one-command log auto-configuration
73. [x] `trapguard-ctl test-line '<raw line>'` instant log-line parser + matcher debugger
74. [x] `trapguard-ctl test-url <url>` instant rule explain debugger
75. [x] `trapguard-ctl benchmark` local LogParser + RuleEngine throughput profiler (22,000+ lines/sec)
76. [ ] `inotify` / `kqueue` event-driven file wakeups to drop idle CPU to ~0%
77. [ ] Persistent byte-offset checkpointing across daemon restarts (`offsets.json`)
78. [ ] HAProxy HTTP log format native parser
79. [ ] Envoy / Istio proxy access log parser
80. [ ] AWS ALB / CloudFront S3 log ingestion adapter
81. [ ] Cloudflare Logpush NDJSON stream consumer
82. [ ] Systemd `journald` pipe / syslog UDP/TCP listener mode
83. [ ] ModSecurity audit log (`modsec_audit.log`) correlation parser
84. [ ] SSH (`auth.log`/`secure`) & Mail (`exim_mainlog`/`maillog`) optional log adapters
85. [ ] Docker container stdout JSON-file log driver auto-discovery
86. [ ] Kubernetes ingress-nginx Pod log tailing sidecar mode
87. [ ] Automatic encoding sanitization for invalid UTF-8 log bytes
88. [ ] Per-log-source line-rate telemetry exposed in `status.json`
89. [ ] Stale-log detector warning in `doctor` when watched logs have 0 bytes written in 24h
90. [ ] Dynamic log-format auto-probing & sample-line diagnostics in UI
91. [ ] Compressed archive (`.gz`) offline forensic log replay mode (`trapguard-ctl replay`)
92. [ ] Multi-worker sharded log tailing for 10,000+ vhost shared-hosting nodes
93. [ ] Configurable max line length truncation guard (64 KiB)
94. [ ] Symlink-escape verification on dynamically discovered watch directories
95. [ ] Custom regex log-format override option in `config.json`
96. [ ] IIS W3C Extended log format parser for reverse-proxied Windows stacks
97. [ ] Varnish NCSA access log auto-discovery
98. [ ] OpenResty / Kong gateway JSON log field mapping
99. [ ] Per-domain traffic volume anomaly baseline tracking
100. [ ] Log-watcher health heartbeat timestamp in daemon telemetry

---

## Domain 3 — Firewall Backends, Coexistence & Safety Vetoes (101–150)

101. [x] Pluggable firewall architecture (`Firewall.pm`): `csf`, `imunify360`, `fail2ban`, `nftables`, `iptables`, `noop`
102. [x] Priority auto-detection (`csf` → `imunify360` → `fail2ban` → `nftables` → `iptables`)
103. [x] Official CSF CLI integration (`csf -d`, `-td`, `-dr`, `-tr`) respecting CSF locking & cluster sync
104. [x] Automatic CSF lock-contention retry when LFD holds `csf.lock`
105. [x] Idempotent marker-wrapped `/etc/csf/csf.pignore` entries + LFD restart (zero false LFD alerts)
106. [x] Native Imunify360 Firewall CLI integration (`imunify360-agent ip-list local add --purpose drop`)
107. [x] Imunify360/ImunifyAV malware scanner ignore registration (`/usr/local/trapguard`, `/etc/trapguard`, decoys)
108. [x] Imunify360 whitelist directory (`/etc/imunify360/whitelist`) auto-loading into IP guard
109. [x] Isolated programmatic `fail2ban` jail (`/etc/fail2ban/jail.d/trapguard.conf`) preserving all existing jails
110. [x] Native Linux **`nftables`** O(1) kernel hash-set driver (`inet trapguard`, `blocked_v4`/`blocked_v6`, native `timeout`!)
111. [x] `iptables`/`ip6tables` fallback with `-w 5` xtables lock, `-C` duplicate check, and exact comment-matched `-D`
112. [x] Persistent in-daemon temporary-ban expiry reaper (`iptables_state.json`)
113. [x] Strict comment sanitization preventing shell/CLI metacharacter injection (zero shell interpolation via `exec { $bin }`)
114. [x] Per-driver command execution timeout with SIGTERM → SIGKILL zombie cleanup
115. [x] Always-protected loopback, unspecified, link-local, multicast, and reserved IPv4/IPv6 ranges (`IP.pm`)
116. [x] RFC 1918 private & CGNAT (`100.64.0.0/10`) & IPv6 ULA (`fc00::/7`) protection
117. [x] Automatic local network interface IP discovery + `/var/cpanel/mainip` + `/etc/ips` protection
118. [x] All 22 official Cloudflare IPv4 & IPv6 CIDR ranges built-in (dual-enforced in `IP.pm` AND `Firewall.pm`)
119. [x] IPv4-mapped IPv6 (`::ffff:104.16.x.x`) unwrapping before every protection check
120. [x] Live Cloudflare IP range sync (`trapguard-ctl sync-cloudflare`) with sanity floor against HTML error corruption
121. [x] Automatic Cloudflare Real-IP (`CF-Connecting-IP`) detection & safe drop-in installer with `httpd -t`/`nginx -t` rollback (`CloudflareRealIP.pm`)
122. [x] Local verified Search-Engine Crawler & Public DNS protection (`protect_search_crawlers`: Googlebot, Bingbot, `1.1.1.1`, `8.8.8.8`, `9.9.9.9`)
123. [x] Automatic live reload of CSF `csf.allow`/`csf.ignore`, `allowlist.conf`, and `cloudflare_ips.conf` on file change
124. [x] Per-IP cooldown deduplication with bounded 20,000-entry memory cap
125. [x] Ban-rate circuit breaker (`max_bans_per_minute`) preventing runaway firewall lock storms
126. [x] Progressive ban escalation (`progressive_escalation`: upgrades repeat temporary offenders to permanent bans!)
127. [x] Dry-run / log-only evaluation mode toggleable via UI & `trapguard-ctl mode`
128. [x] Non-blocking webhook alerting (Slack/Discord/JSON) on critical blocks & circuit-breaker trips
129. [x] Master fleet blocklist sync client (`MasterClient::sync_blocklist`) with IP validation
130. [x] `trapguard-ctl unban <ip>` driver-aware removal + cooldown clearing
131. [ ] Direct `ipset` + `iptables -m set` O(1) driver for legacy CentOS 7 / RHEL 7 kernels
132. [x] Native `firewalld` rich-rule / ipset backend driver
133. [x] Native `ufw` backend driver for Ubuntu servers
134. [ ] Cloudflare WAF API direct-push driver (blocks proxied attackers right at Cloudflare edge!)
135. [ ] AWS WAF / Security Group / Network ACL sync driver
136. [ ] eBPF / XDP ultra-high-speed packet drop driver (millions of PPS with <1% CPU)
137. [ ] BGP Flowspec / ExaBGP blackhole export connector for ISP/datacenter operators
138. [ ] Automated reverse-DNS + forward-confirmed Googlebot/Bingbot/Applebot live verification (async cached)
139. [ ] Fastly, Akamai, Sucuri, BunnyCDN, and CloudFront official edge-IP sync plugins
140. [ ] Payment gateway webhook IP protection (Stripe, PayPal, Square, Adyen)
141. [ ] Automatic firewall rule reconciliation audit comparing `blocks.jsonl` vs live kernel sets
142. [ ] CIDR `/24` auto-promotion when ≥ 5 IPs in the same `/24` attack one server within 1 hour
143. [ ] GeoIP country-based alert enrichment & optional country policy rules (MaxMind MMDB)
144. [ ] Autonomous System (ASN) lookup & hostile bulletproof-hoster alerting
145. [ ] Graceful firewall backend hot-fallback (e.g., fail2ban down → temporary nftables fallback)
146. [ ] Automatic `nftables` rule persistence save hook (`/etc/nftables.d/trapguard.nft`)
147. [ ] Bulk unban / CIDR unban CLI (`trapguard-ctl unban-cidr`)
148. [ ] Temporary allowlist entries with automatic expiration (`trapguard-ctl allow <ip> --ttl 4h`)
149. [ ] CSF cluster propagation verification check in `trapguard-ctl doctor`
150. [ ] Tarpit / rate-limit action tier before hard firewall drop for borderline probes

---

## Domain 4 — Decoy Login Honeypots (151–200)

151. [x] Domain-neutral fictional `/admin/` decoy login page (`Honeypot.pm`, zero domain names shown)
152. [x] Dual `/wp-admin/` decoy login page automatically deployed alongside `/admin/` on non-WordPress sites
153. [x] Real WordPress detector (`wp-config.php`, `wp-login.php`, `wp-includes/`, `wp-content/`) refusing `/wp-admin/` decoy
154. [x] Real admin-app directory detector (`/admin`, `/wp-admin`, `/administrator`, `/cpanel`, `/webadmin`, `/panel`, `/manager`, `/dashboard`, `/phpmyadmin`)
155. [x] Strict symlink refusal across all target paths in a docroot (prevents symlink overwrite attacks)
156. [x] `noindex, nofollow` meta tags keeping search engines away from decoy pages
157. [x] Per-server cryptographically random secret form marker (`tgdecoy...`) proving interaction
158. [x] Instant firewall ban on decoy submission bypassing hit-threshold & burst-scan windows
159. [x] Public redaction of live decoy markers (`tgdecoy...` → `[decoy-login-trap]`) on all public pages & log excerpts
160. [x] Multi-panel vhost docroot discovery: cPanel userdata, DirectAdmin `domains.list`, NGINX, Apache, custom `web_roots`
161. [x] Clean manifest tracking (`honeypot_manifest.json`) & safe removal leaving real files untouched
162. [x] Automatic Imunify360/AV malware scanner exclusion for deployed decoy directories
163. [x] Safe file ownership matching parent docroot UID/GID (`chown` on cPanel/DirectAdmin accounts)
164. [x] `trapguard-honeypot status|install|remove|test` dedicated CLI
165. [x] Interactive Decoy tab in WHM / DirectAdmin / Standalone Admin Panel with dry-run preview & live HTML preview
166. [ ] Optional `/phpmyadmin/` & `/pma/` decoy login pages (only when no phpMyAdmin installed)
167. [ ] Optional `/administrator/` (Joomla) & `/user/login` (Drupal) decoys on static HTML sites
168. [ ] Automatic per-week/per-month decoy marker rotation with grace window
169. [ ] Decoy integrity watchdog verifying deployed `index.html` files haven't been altered or deleted
170. [ ] Automatic decoy deployment hook when new cPanel/DirectAdmin accounts or addon domains are created
171. [ ] Multiple realistic decoy themes (generic portal, corporate SSO, router login) randomly assigned per domain
172. [ ] Invisible CSS honeypot form fields catching headless browser credential stuffers
173. [ ] Realistic randomized fake server latency on decoy endpoint (via optional PHP/CGI responder)
174. [ ] Optional `robots.txt` disallowed decoy path trap (strictly opt-in — never default to avoid compliant-bot FPs)
175. [ ] Decoy credential capture analytics (hashed/redacted top attempted usernames/passwords for threat intel)
176. [ ] SSH / FTP / Telnet low-interaction tarpit companion daemon
177. [ ] Decoy REST API JSON endpoint (`/api/v1/internal/debug`) catching API fuzzers
178. [ ] Decoy GraphQL endpoint (`/graphql-debug`) catching automated schema dumpers
179. [ ] Per-domain opt-out list (`honeypot_exclude_domains`) in `config.json`
180. [ ] Custom decoy HTML template override (`/etc/trapguard/decoy.tmpl`)
181. [ ] Plesk vhost docroot auto-discovery (`/var/www/vhosts/*/httpdocs`)
182. [ ] CyberPanel / OpenLiteSpeed vhost docroot auto-discovery (`/home/*/public_html`)
183. [ ] Virtualmin docroot auto-discovery (`/etc/webmin/virtual-server/domains/*`)
184. [ ] aaPanel / CloudPanel vhost docroot auto-discovery
185. [ ] Dry-run diff viewer showing exact directories to be created/skipped before applying
186. [ ] Decoy hit-rate & top-trapped-domain telemetry widget in Admin Panel
187. [ ] Fake `.well-known` canary protection ensuring ACME challenges are never touched
188. [ ] Automated verification that decoy pages return HTTP 200 after deployment
189. [ ] Subdomain wildcard docroot deduplication preventing redundant manifest entries
190. [ ] Disk-quota pre-check before writing decoy files on quota-constrained shared accounts
191. [ ] Zero-JS pure HTML decoy forms working against basic `curl`/Python bots
192. [ ] Optional lightweight JS fingerprint collector on decoy submit (captures headless automation flags)
193. [ ] Decoy submission rate spike alert via webhook
194. [ ] Decoy manifest schema migration & repair command (`trapguard-honeypot repair`)
195. [ ] Atomic write-and-rename for decoy HTML generation
196. [ ] Strict `0644`/`0755` permission enforcement avoiding `suPHP` 500 errors
197. [ ] Read-only mount detection skipping immutable container docroots cleanly
198. [ ] Per-server decoy hit correlation badge on `trapguardfirewall.com` dossiers
199. [ ] Multi-language decoy form labels matching site locale
200. [ ] Automated cleanup of orphaned decoy directories during `uninstall.sh`

---

## Domain 5 — Master Server Anti-Fraud, Throttling & Token Security (201–250)

201. [x] Unique per-install server token (`tgs_<64hex>`) minted on `./install.sh` / `trapguard-ctl register`
202. [x] Unique 64-hex per-server HMAC signing secret issued alongside every server token
203. [x] SHA-256 hashed token storage on Master (`tokens.json`, `0600`) — raw tokens never stored on disk
204. [x] Strict privilege separation: `admin_token` (Admin UI only) vs `tgs_...` / `agent_key` (Agent API only)
205. [x] Node identity binding: per-install `tgs_...` tokens cannot impersonate another server's node name
206. [x] HMAC-SHA256 request signing (`X-TrapGuard-Timestamp`, `X-TrapGuard-Nonce`, `X-TrapGuard-Signature`)
207. [x] ±300-second timestamp window preventing stale request replay
208. [x] Persistent anti-replay nonce cache (`nonce_cache.json`) rejecting duplicate signed requests
209. [x] Genuine LogWatcher proof verification: requires `source=logwatcher`, 64-hex `log_source_hash`, and raw `log_excerpt`
210. [x] Server-side Apache/NGINX/LiteSpeed raw access-log parser validating `log_excerpt` IP, HTTP method, and path match
211. [x] Server-side attack-evidence rule cross-check rejecting benign paths (`/index.html`, `/`) and rule/path lies
212. [x] Remote agent forbidden-action guard blocking unauthorized global `unban` or `manual` submissions
213. [x] Hard server-side Protected-IP Veto (RFC1918, loopback, CGNAT, link-local, multicast, all 22 Cloudflare CIDRs)
214. [x] Hard server-side protection for Google/Cloudflare/Quad9/OpenDNS public DNS resolvers & Googlebot/Bingbot
215. [x] Hard server-side protection preventing a server from blacklisting itself, Master's IP, or any active fleet server
216. [x] Admin-editable Master Protected Allowlist (`master_allowlist.conf`) with CIDR validation
217. [x] Multi-window per-server IP submission throttling (per-minute, per-hour, per-day, per-batch)
218. [x] HTTP `429 Too Many Requests` with `Retry-After` and `X-RateLimit-Limit-*` / `X-RateLimit-Remaining-*` headers
219. [x] Per-server per-IP 10-minute duplicate cooldown preventing artificial `hit_count` inflation
220. [x] Agent-side `429`/`403` backoff persistence in `MasterClient.pm` without dropping queued events
221. [x] Two-tier trust system (`probation` vs `trusted`) with separate quotas and publication rules
222. [x] Anti-Sybil multi-subnet quorum gate: probation IPs stay `pending` until ≥ 2 distinct `/24` (or `/48`) subnets corroborate
223. [x] Anti-Sybil self-registration rate limiting (`reg_ratelimit.json`: max 3/24h per IP, 5/24h per subnet)
224. [x] Optional Invite-Only registration toggle (`open_registration`) in `/admin?tab=security`
225. [x] Token theft/sharing detector: auto-suspends tokens used from > 4 distinct egress IPs in 24h
226. [x] Synthetic sequential IP flood detector rejecting batches with ≥ 5 consecutive IPv4s in the same `/24`
227. [x] Rolling 1-hour submitter-IP abuse scoring engine (`submitter_abuse.json`)
228. [x] Automatic Submitter-IP Blocking (`submitter_blocks.json`, escalating 24h → 7d → permanent) returning HTTP `403`
229. [x] Automatic suspension of all server tokens linked to an auto-blocked submitter IP
230. [x] Automatic rollback/purge of uncorroborated IPs submitted by an abusive or revoked server token
231. [x] Automatic Master Blacklist listing of public submitter IPs caught flooding fake IPs (`master-api-fake-ip-flood`)
232. [x] Safe real-client IP resolution: only trusts `CF-Connecting-IP` when TCP `REMOTE_ADDR` is a verified Cloudflare edge IP
233. [x] Token Reputation Score (0–100) + `READY TO PROMOTE` indicator for clean probation servers
234. [x] One-click **Promote Trusted**, **Probation**, **Reactivate**, **Revoke & Purge**, and **Mint Unique Token** controls
235. [x] Admin login brute-force rate limiter (`429 Retry-After: 60`)
236. [x] Public lookup & bulk-lookup API rate limiter (`public_api_per_min`, HTTP `429`)
237. [x] Constant-time token/HMAC/CSRF comparison (`hash_equals` / `_const_eq`) everywhere
238. [x] Immutable Admin Audit Log (`admin_audit.jsonl`) recording every admin action with timestamp & actor IP
239. [x] Automatic stale-IP decay (`ip_decay_days`, default 90d) + one-click prune button
240. [x] `HttpOnly; SameSite=Strict; Secure` session cookies + strict CSRF tokens on every POST action
241. [ ] Automatic server token rotation (`POST /api/v1/rotate-token`) every 90 days
242. [ ] Proof-of-Work challenge (Hashcash) on open `/api/v1/register` to make mass botnet enrollment costly
243. [ ] ASN-diversity quorum requirement (requiring ≥ 2 distinct ASNs, not just `/24` subnets)
244. [ ] mTLS client-certificate authentication option for enterprise fleet nodes
245. [ ] Time-weighted reputation decay rewarding long-lived accurate nodes with higher quotas
246. [ ] Automated canary false-positive trap testing whether a server blindly submits random IPs
247. [ ] Multi-admin RBAC roles (Super Admin, Rules Maintainer, Appeals Reviewer, Read-Only Auditor)
248. [ ] TOTP / WebAuthn 2FA for `/admin` login
249. [ ] Per-token IP allowlist pinning option (strict single-IP lock)
250. [ ] Automated cross-check against AbuseIPDB / Spamhaus DROP for instant confidence boost

---

## Domain 6 — Public Threat-Intelligence Website & Feeds (`trapguardfirewall.com`) (251–300)

251. [x] Zero-dependency PHP 8.x cPanel drop-in portal (`website/`) + Perl standalone parity (`bin/trapguard-portal`)
252. [x] Persistent storage stored securely **outside** `public_html` (`/home/trapguard/trapguard_data/`)
253. [x] Strict `.htaccess` access denial (`403`) on `/lib`, `/data`, `/storage`
254. [x] Hardened HTTP security headers (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options`, `Permissions-Policy`, `Referrer-Policy`)
255. [x] OpenGraph & SEO metadata + `/robots.txt` + `/sitemap.xml`
256. [x] Hero search bar + recent attacker quick-chips + 4 live KPI stat cards
257. [x] 14-day interactive inline-SVG global attack activity trend chart (zero external JS libraries)
258. [x] Live Attack Category breakdown bars with one-click filter links
259. [x] Top Targeted Exploit Paths & Top Attacking `/24` Subnets cards
260. [x] Paginated Live Blocklist table (50/page) with search, category, and platform filters
261. [x] Cross-platform IP Dossier page (`/ip/<IP>`) with narrative summary, confidence score, and attack timeline
262. [x] Same-Subnet Threat Cluster correlation widget on `/ip/<IP>` showing sibling blocked IPs in same `/24` or `/48`
263. [x] One-click **Copy IP** button & `/` keyboard quick-search shortcut
264. [x] Bulk IP Threat Checker page (`/bulk`) + `POST /api/bulk-lookup` (up to 50 IPs per query)
265. [x] Public False-Positive Delist Appeal Portal (`/appeal`) with 3/24h per-IP rate limiting
266. [x] Admin Appeals Queue (`/admin?tab=appeals`) with **Unban**, **Unban + Allowlist**, and **Reject** actions
267. [x] Daily UTC Log Archives (`/daily` & `/daily/YYYY-MM-DD`) with day sidebar & live search
268. [x] Published Master Rules viewer (`/rules`) showing active count, SHA-256, and last updated timestamp
269. [x] Public System Health & Telemetry page (`/status`)
270. [x] Dynamic embeddable SVG Live Protection Badge (`/badge.svg`)
271. [x] Public JSON Stats API (`/api/stats`) & JSON IP Lookup API (`/api/lookup?ip=...`)
272. [x] Machine-readable Master Rules feeds (`/feeds/rules.txt` & `/feeds/rules.json`, ETag cached)
273. [x] Plaintext CSF/ipset feed (`/feeds/blocklist.txt`), JSON feed (`/feeds/blocklist.json`), & SIEM CSV feed (`/feeds/blocklist.csv`)
274. [x] NGINX (`/feeds/nginx-deny.txt`) & Apache 2.4 (`/feeds/apache-deny.txt`) ready-to-include feeds
275. [x] Native Linux **`nftables`** (`/feeds/nftables.txt`) & **`ipset`** (`/feeds/ipset.txt`) bulk O(1) feeds
276. [x] Ready-to-paste **Cloudflare WAF Expression** feed (`/feeds/cloudflare-waf.txt`)
277. [x] Aggregated **Hostile `/24` Subnets** feed (`/feeds/cidr24.txt`, ≥ 3 blocked IPs)
278. [x] Live **RSS 2.0 Threat Feed** (`/feeds/recent.xml`) with `<link rel="alternate">` discovery
279. [x] One-click redacted JSON disaster-recovery backup download (`/admin?action=export_backup`)
280. [x] Privacy-by-default redaction hiding customer domain names and live decoy secrets on all public pages
281. [x] Dark/Light theme switcher persisted in `localStorage`
282. [ ] Interactive world attack-origin choropleth map (offline GeoIP MMDB + inline SVG)
283. [ ] ASN & ISP organization lookup enrichment on `/ip/<IP>` pages
284. [ ] WHOIS / RDAP Abuse Contact link on every `/ip/<IP>` dossier
285. [ ] Automated AbuseIPDB / X-ARF abuse report generator button on dossiers
286. [x] STIX 2.1 / TAXII 2.1 threat-intelligence feed endpoint (`/feeds/stix2.json`)
287. [x] MikroTik RouterOS `/ip firewall address-list` export feed (`/feeds/mikrotik.rsc`)
288. [x] BSD `pf` / OPNsense / pfSense alias feed (`/feeds/pf.txt`)
289. [ ] DNSBL / RBL (`rbl.trapguardfirewall.com`) lightweight responder daemon
290. [ ] Public API key tiering for high-volume commercial threat-intel consumers
291. [ ] Server-Sent Events (`/api/stream`) live attack ticker on homepage
292. [ ] Cached static-file feed pre-rendering (zero PHP overhead under 10k req/s feed fetches)
293. [x] ETag / `If-None-Match` 304 Not Modified support on all feeds (saves 95% bandwidth)
294. [x] Gzip/Brotli pre-compressed feed responses
295. [ ] Historical 30-day / 90-day / 1-year trend toggle on charts
296. [ ] Public "Top 20 Rules Triggered Globally Today" leaderboard
297. [ ] Per-category RSS feeds (`/feeds/honeypot.xml`, `/feeds/sqli.xml`)
298. [ ] Searchable CVE tag pages (`/cve/CVE-2025-30208`)
299. [ ] Automated appeal confirmation email notifications (SPF/DKIM-signed)
300. [ ] SQLite WAL optional backend toggle for PHP/Perl sites exceeding 250,000 unique IPs

---

## Domain 7 — Always-On Reliability, Performance & System Hardening (301–350)

301. [x] Zero-dependency core Perl 5 runtime (runs identically on AlmaLinux, Rocky, CloudLinux, Ubuntu, Debian, CentOS)
302. [x] Systemd `Type=notify` + `WatchdogSec=60` native `sd_notify` Unix-socket watchdog petting
303. [x] `StartLimitIntervalSec=0` + `Restart=always` ensuring permanent auto-recovery
304. [x] `OOMScoreAdjust=-500` shielding `trapguardd` from Linux OOM killer under traffic floods
305. [x] cPanel `chkservd` (TailWatch) integration for second-layer WHM Service Manager monitoring
306. [x] Boot fallback to `/etc/trapguard/config.json.bak` (and built-in safe defaults) if config has a syntax typo
307. [x] Atomic write-temp-rename (`write_file_atomic`) preventing half-written JSON/rule files on crash
308. [x] `flock` exclusive locking on daemon PID, history, Master store, and offline queue
309. [x] Offline Master queue spool (`master_queue.jsonl`, capped at 5,000 events) surviving Master outages cleanly
310. [x] Non-blocking forked async Master flushes (at most 1 background child; zero log-tailing latency)
311. [x] Midnight UTC fleet check-in with deterministic per-node 0–15 min SHA-256 jitter (zero thundering herd)
312. [x] Automatic `/etc/logrotate.d/trapguard` log rotation (14 days compressed, `copytruncate`)
313. [x] SELinux `restorecon` / `chcon` labeling on systemd units during install
314. [x] Sanitized `PATH` and `umask 022` (CSF-style) inside `install.sh`
315. [x] Container-safe live systemd PID-1 check (`/run/systemd/system`)
316. [x] `trapguard-web` & `trapguard-master` worker cap (16/24 max forked workers, HTTP 503 backpressure)
317. [x] 15-second Slowloris read timeout alarm per HTTP worker
318. [x] Automatic port-collision detection & free-port hopping for `trapguard-web`
319. [x] Root-only `chmod 0600` protection on `/etc/trapguard/config.json` (protecting unique server tokens & HMAC secrets)
320. [x] History file auto-trimming (`max_history_entries`) preventing unbounded disk growth
321. [x] `trapguard-ctl doctor` 9-point health diagnostic (config, rules, daemon, logs, firewall, CSF pignore, Imunify, Cloudflare, log size)
322. [x] `trapguard-ctl validate` strict pre-flight lint for config, rules, exclusions, and allowlist
323. [x] Signal-safe `SIGINT`/`SIGTERM` graceful shutdown + `SIGHUP` zero-downtime reload
324. [x] `SIGPIPE => 'IGNORE'` preventing daemon crash on dropped client sockets
325. [x] Validated atomic `visudo -cf` check before installing DirectAdmin sudoers rule
326. [ ] Systemd sandboxing directives (`ProtectSystem=strict`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=CAP_NET_ADMIN`)
327. [ ] Watchdog self-test verifying firewall subprocess responsiveness every 15 minutes
328. [ ] Automatic disk-space low-watermark guard pausing non-critical logs when `/var` > 95% full
329. [x] Prometheus `/metrics` exporter for `trapguardd` (lines/sec, bans/sec, queue depth, RSS memory)
330. [ ] OpenRC & SysVinit init scripts for Alpine / Devuan / legacy Linux distributions
331. [x] Automatic daemon self-update command (`trapguard-ctl upgrade`) with SHA-256 signature verification
332. [ ] Signed GPG release tarballs & checksum manifest verification in installer
333. [ ] Graceful zero-packet-drop upgrade preserving in-memory burst & cooldown state across restart
334. [ ] High-availability active-active Master replication (async JSONL WAL sync between 2 Master servers)
335. [ ] Automated nightly off-server backup push (S3 / Backblaze B2 / rsync) for Master data
336. [ ] Memory-usage watchdog logging warning if daemon RSS exceeds 150 MiB
337. [ ] Configurable CPU `Nice` & `IOSchedulingClass=idle` in systemd unit
338. [ ] Automatic stale lockfile recovery after hard power loss
339. [ ] Dual-stack IPv4 + IPv6 listener option (`IO::Socket::IP`) for `trapguard-web` and `trapguard-master`
340. [ ] Native TLS listener mode (`IO::Socket::SSL` optional) when no reverse proxy is present
341. [ ] Structured JSON daemon logging option (`log_format: "json"`) for Loki/ELK/Datadog
342. [ ] Automatic journald log tagging (`SyslogIdentifier=trapguard`)
343. [ ] Unit-level crash rate telemetry & automatic post-mortem ring buffer
344. [ ] Read-only config verification dry-run mode for CI/CD Ansible deployments
345. [ ] Automatic `ip_conntrack` / `nf_conntrack` table saturation check in `doctor`
346. [ ] Background Master rules fetch exponential backoff with jitter on upstream 5xx
347. [ ] Periodic integrity checksum check of `/usr/local/trapguard/bin/*` & `lib/*`
348. [ ] Automatic cron fallback health check when systemd is unavailable
349. [ ] Non-root privilege drop for `trapguard-portal` & `trapguard-master` daemons
350. [ ] Stress-test harness simulating 100k lines/sec mixed legitimate + botnet log replay

---

## Domain 8 — Control Panels, UI/UX & CLI Operations (351–400)

351. [x] Native **cPanel/WHM** plugin (`whm/cgi/trapguard/index.cgi`, AppConfig root-only `acls=all`)
352. [x] Native **DirectAdmin** Admin plugin (`directadmin/*`, `bin/trapguard-da-cgi`, scoped `diradmin` sudoers)
353. [x] Standalone token-gated **Web Admin Dashboard** (`bin/trapguard-web`, cookie login + brute-force limiter)
354. [x] Unified 6-tab Admin Panel (`Overview`, `Blocks & Search`, `Rules`, `Allowlist & Cloudflare`, `Decoy Honeypots`, `Settings`)
355. [x] Live interactive Rule Tester inside Admin Panel (test any URL/domain/UA immediately)
356. [x] One-click **Cloudflare Real-IP** detection, install, and removal inside UI & CLI
357. [x] One-click **Generate Unique Server Token**, **Test Connection**, **Check In Now**, & **Sync Master Rules** in Settings UI
358. [x] Displays active `Token ID` & `Trust Tier` badge right in Settings UI
359. [x] Universal single installer (`install.sh`) auto-adapting to cPanel, DirectAdmin, Plesk, CyberPanel, and standalone
360. [x] Clean uninstaller (`uninstall.sh` + `--purge`) removing only TrapGuard-managed artifacts
361. [x] `trapguard-ctl status` & `trapguard-ctl detect` full environment diagnostic
362. [x] `trapguard-ctl report` executive terminal security summary (top rules, attackers, domains, token health)
363. [x] `trapguard-ctl lookup <IP>` live global threat lookup directly from SSH
364. [x] `trapguard-ctl export-blocks --format txt|csv|json|nginx|apache|nftables`
365. [x] `trapguard-ctl audit-rules` static ruleset linter & false-positive verifier
366. [x] `trapguard-ctl register [--master-url] [--enrollment-key] [--force]` unique token provisioning
367. [x] `trapguard-ctl sync-rules` & `trapguard-ctl checkin` manual triggers
368. [x] `trapguard-ctl blocks --limit N --search STR` filtered local block history viewer
369. [x] `trapguard-ctl allow <ip|cidr> [comment]` & `trapguard-ctl unban <ip>` instant management
370. [x] Strict HTML escaping across every WHM, DirectAdmin, Standalone, Master, and Public view (zero Stored XSS)
371. [ ] Native **Plesk** Extension package (`.zip`) for Plesk Obsidian UI
372. [ ] Native **CyberPanel** & **aaPanel** plugin UI wrappers
373. [ ] Native **Webmin / Virtualmin** module (`trapguard.wbm.gz`)
374. [ ] Native **CloudPanel** & **HestiaCP** integration scripts
375. [ ] Interactive live-tailing log viewer inside Admin Panel (auto-refreshing / SSE)
376. [ ] Visual rule builder wizard (no regex knowledge needed)
377. [ ] Diff preview before applying updated Master Rules or local rule edits
378. [ ] One-click "Undo Last Ban" & "Ban + Report" quick actions in UI
379. [ ] Weekly HTML executive email digest sent to server administrator
380. [ ] Multi-server fleet overview tab allowing central remote status checks across all servers
381. [ ] Interactive Bash/Zsh tab-completion script for `trapguard-ctl`
382. [ ] `--json` output flag across every `trapguard-ctl` subcommand for automation scripts
383. [ ] Interactive ncurses/TUI live dashboard (`trapguard-ctl top`)
384. [ ] Built-in setup wizard (`trapguard-ctl init`) for first-time configuration
385. [x] Per-domain protection dashboard showing which hosted sites receive the most attacks
386. [ ] Dark mode support inside WHM / DirectAdmin / Standalone UI
387. [ ] Exportable PDF/HTML compliance report for hosting clients
388. [ ] Keyboard accessibility & ARIA live regions across all UI forms and alerts
389. [ ] Localized UI strings (English, Spanish, German, French, Arabic RTL)
390. [ ] Multi-node push configuration templates from Master Admin Panel
391. [ ] Visual firewall backend comparison & migration wizard in UI
392. [ ] Real-time bandwidth & CPU savings estimator ("estimated malicious requests dropped")
393. [ ] Custom branding / white-label logo & title option for hosting providers
394. [ ] cPanel end-user (non-root) read-only "Security Shield" widget showing attacks blocked on their domain
395. [ ] DirectAdmin reseller read-only summary widget
396. [ ] Webhook test button inside Settings UI (Slack/Discord/Teams/PagerDuty)
397. [ ] Alerting rules UI (trigger alert when bans > X/hour or specific rule fires)
398. [x] One-click diagnostic support bundle generator (`trapguard-ctl bundle`, auto-redacting secrets)
399. [ ] Scheduled maintenance window mode (temporarily switches to dry-run during migrations)
400. [x] Mobile-first PWA manifest for `trapguardfirewall.com` and `trapguard-web`

---

## Domain 9 — Integrations, Ecosystem & Packaging (401–450)

401. [x] CSF `/etc/csf/csf.blocklists` native one-line feed integration
402. [x] NGINX `deny` include cron integration
403. [x] Apache 2.4 `<RequireAll> Require not ip` integration
404. [x] Native `nftables` O(1) feed integration (`curl ... | nft -f -`)
405. [x] Native `ipset restore` feed integration
406. [x] Cloudflare WAF Custom Rule expression generator (`/feeds/cloudflare-waf.txt`)
407. [x] SIEM CSV & JSON feeds (`/feeds/blocklist.csv`, `/feeds/blocklist.json`)
408. [x] RSS 2.0 threat-feed integration (`/feeds/recent.xml`)
409. [x] Slack / Discord / generic JSON webhook alerting in `Daemon.pm`
410. [x] cPanel shared-hosting one-folder PHP deployment (`website/`)
411. [ ] Official Debian/Ubuntu `.deb` APT repository package
412. [ ] Official RHEL/AlmaLinux/Rocky `.rpm` DNF/YUM repository package
413. [ ] Official Docker / OCI image (`ghcr.io/trapguard/trapguard-agent` & `trapguard-master`)
414. [ ] Official Helm chart for Kubernetes DaemonSet / Ingress protection
415. [ ] Ansible Galaxy role (`trapguard.firewall`) for fleet-wide provisioning
416. [ ] Terraform provider / module for cloud WAF + Master fleet sync
417. [ ] Puppet & Chef cookbooks
418. [ ] CrowdSec bouncer / collection compatibility bridge
419. [ ] Splunk Technical Add-on (TA-TrapGuard) with CIM field extractions
420. [ ] Wazuh / OSSEC custom decoder & rule pack
421. [ ] Elastic Agent / Filebeat ingest pipeline template
422. [ ] Graylog content pack & Grafana Loki dashboard JSON
423. [ ] Datadog & New Relic custom metrics integration
424. [ ] PagerDuty / Opsgenie / VictorOps critical incident routing
425. [ ] Telegram Bot interactive alerts (`/status`, `/lookup <ip>`, `/unban <ip>`)
426. [ ] Microsoft Teams Adaptive Card webhook formatter
427. [ ] WordPress companion plugin (reads live `/feeds/blocklist.txt` at PHP edge if no root firewall)
428. [ ] Cloudflare Worker template consuming `/feeds/blocklist.json` in KV for edge blocking
429. [ ] Fastly VCL / Edge Dictionary sync script
430. [ ] OpenResty / NGINX Lua shared-dict real-time blocker
431. [ ] Caddy HTTP handler plugin (`caddy-trapguard`)
432. [ ] Traefik middleware plugin (`traefik-trapguard`)
433. [ ] WHMCS module displaying server protection stats to hosting customers
434. [ ] Blesta & HostBill server monitoring integration
435. [ ] MISP threat-intelligence sharing connector
436. [ ] OpenCTI external import connector
437. [ ] AbuseIPDB bidirectional enrichment & report uploader
438. [ ] VirusTotal & GreyNoise API optional enrichment links on dossiers
439. [ ] GitHub Action validating custom `rules.conf` PRs using `trapguard-ctl audit-rules`
440. [ ] Official Python, Go, Node.js, and PHP client SDKs for `trapguardfirewall.com` Lookup API
441. [ ] cPanel Marketplace official partner listing bundle
442. [ ] DirectAdmin Plugin Manager one-click install URL package (`.tar.gz`)
443. [ ] FreeBSD / OpenBSD port with native `pfctl` table backend
444. [ ] AWS Marketplace pre-hardened AMI
445. [ ] DigitalOcean 1-Click Marketplace App
446. [ ] Hetzner Cloud-Init snippet for instant VPS hardening
447. [ ] Netdata chart plugin for real-time TrapGuard graphs
448. [ ] Zabbix & Nagios/Icinga check plugins (`check_trapguard`)
449. [ ] Home Assistant / Uptime Kuma `/api/stats` sensor template
450. [x] CLI curl one-liner installer (`curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash`)

---

## Domain 10 — Automated Testing, Security Assurance & Documentation (451–500)

451. [x] 23 automated Perl TAP test suites (`t/01_ip.t` – `t/23_v2_enterprise_upgrades.t`, 869 assertions)
452. [x] IPv4/IPv6 CIDR, normalization, and IPv4-mapped IPv6 unit tests (`t/01_ip.t`)
453. [x] Rule engine normalization, ReDoS, catch-all refusal, and query/UA tests (`t/02_rule_engine.t`)
454. [x] Apache, NGINX, OLS, SQLi literal-space, and JSON access-log parser tests (`t/03_log_parser.t`, `t/23`)
455. [x] CSF CLI, timeout, cooldown, and history tests (`t/04_csf.t`)
456. [x] LogWatcher discovery, glob expansion, truncation, and rotation tests (`t/05_log_watcher.t`, `t/20`)
457. [x] Full end-to-end daemon log-to-ban integration tests (`t/06_daemon_e2e.t`, `t/09_detection_e2e.t`)
458. [x] WHM CGI, DirectAdmin CGI, and CLI tests (`t/07_whm_ui_and_cli.t`, `t/21`)
459. [x] Dual `/admin/` + `/wp-admin/` honeypot, real-WP skip, and symlink safety tests (`t/08_honeypot.t`, `t/16`, `t/21`)
460. [x] Pluggable firewall driver tests including CSF, Imunify360, fail2ban, nftables, iptables (`t/10_firewall.t`, `t/18`, `t/23`)
461. [x] Standalone `trapguard-web` token auth, CSRF, cookie, and brute-force tests (`t/11_trapguard_web.t`)
462. [x] Coexistence tests proving zero disruption to LFD, fail2ban, iptables chains, and Imunify360 (`t/13_compat.t`, `t/18`)
463. [x] Cloudflare 22-CIDR protection, live sync, and Apache/NGINX Real-IP rollback tests (`t/14_cloudflare.t`, `t/15`)
464. [x] Stability, watchdog, boot fallback, circuit breaker, and memory-cap tests (`t/16`, `t/17`, `t/18`)
465. [x] Master Server sync, offline queue, daily logs, O(1) IP history, and XSS escaping tests (`t/19`, `t/20`)
466. [x] Master Rules daily sync, midnight UTC jitter, and DirectAdmin tests (`t/21`)
467. [x] Anti-fraud, unique per-install token, HMAC replay, LogWatcher proof, throttling, quorum, and submitter IP auto-block tests (`t/22`)
468. [x] v2.0 URL bypass, 260-rule audit, JSON logs, nftables, progressive escalation, and CLI report/export tests (`t/23`)
469. [x] Automated shell syntax checks (`bash -n`) and Perl syntax checks (`perl -c`) across every script and module
470. [x] Zero-credential leak hygiene verification across the entire repository
471. [x] Live end-to-end verification against deployed production PHP Master & Portal (`trapguardfirewall.com`)
472. [x] Comprehensive `README.md`, `HOW_IT_WORKS.md`, and `ROADMAP_500_IMPROVEMENTS.md` documentation
473. [ ] Automated PHPUnit test suite for `website/lib/Store.php` and HTTP endpoints
474. [ ] GitHub Actions CI matrix testing Perl 5.26–5.40 + PHP 8.1–8.5 on Ubuntu, Debian, AlmaLinux, Rocky
475. [ ] Automated Docker integration tests exercising real kernel `nftables`, `iptables`, and `fail2ban`
476. [ ] Fuzz testing (`AFL` / custom Perl fuzzer) against `LogParser.pm` and `RuleEngine::normalize_url_path`
477. [ ] Property-based CIDR & IPv6 canonicalization testing
478. [ ] Automated OWASP ZAP / Nuclei security scan against live `trapguardfirewall.com` staging environment
479. [ ] Performance regression benchmarks tracked per commit (lines/sec & memory RSS)
480. [ ] Chaos testing (SIGKILL mid-write, full disk, corrupt JSON, slow Master server)
481. [ ] Penetration-test playbook verifying zero auth bypass, zero SSRF, zero path traversal, zero Stored XSS
482. [ ] Static analysis via `Perl::Critic`, `ShellCheck`, and `PHPStan` level 8
483. [ ] Automated accessibility audit (WCAG 2.1 AA) across public portal & Admin UI
484. [ ] Cross-browser visual regression suite (Chrome, Firefox, Safari, mobile viewports)
485. [ ] Live multi-node Sybil & flood simulation test harness
486. [ ] OpenAPI 3.1 (`openapi.yaml`) specification for all public & agent Master APIs
487. [x] Threat model & security architecture whitepaper (`SECURITY.md` + responsible disclosure policy)
488. [ ] Architecture decision records (`docs/adr/`) documenting core safety trade-offs
489. [ ] Administrator troubleshooting runbook (CSF conflicts, Cloudflare Real-IP, ModSecurity `.conf` blocks)
490. [ ] Zero-false-positive corpus of 100,000 real benign web URLs verified in CI on every rules update
491. [ ] Automated CVE-to-rule regression suite confirming newly added signatures fire on real PoC payloads
492. [ ] Automated cPanel & DirectAdmin VM nightly install/uninstall idempotency tests
493. [ ] Cryptographic verification tests for HMAC timing-attack resistance
494. [ ] Load-test suite verifying 500 concurrent remote servers checking in at 00:00 UTC
495. [ ] Backup-and-restore disaster recovery verification test
496. [x] Changelog automation (`CHANGELOG.md`) following Semantic Versioning
497. [x] Interactive API playground docs page (`/docs/api`) on `trapguardfirewall.com`
498. [ ] Video/GIF quickstart demos for WHM, DirectAdmin, and Standalone installation
499. [ ] Community rule-submission PR template with mandatory false-positive test cases
500. [ ] Bug bounty & security hall-of-fame page (`/security`) on `trapguardfirewall.com`

---

---

## Domain 11 — Search Engine, CDN & Legitimate Ecosystem Protection (501–550)

501. [x] Exact built-in whitelist of all 317 official Googlebot IPv4/IPv6 prefixes (59 collapsed CIDRs)
502. [x] Exact built-in whitelist of all 29 official Microsoft Bingbot IPv4 CIDRs
503. [x] Official Applebot (`17.0.0.0/8`) built-in protection for Siri, Spotlight & iMessage link previews
504. [x] Defense-in-depth crawler veto inside `Firewall.pm::ban_ip` (impossible to ban Google/Bing/Apple)
505. [x] Live official Googlebot + Bingbot JSON sync command (`trapguard-ctl sync-crawlers`)
506. [x] Master-server protected-IP veto mirroring all 59 Googlebot + 29 Bingbot + 22 Cloudflare CIDRs
507. [x] Built-in protection for Cloudflare/Google/Quad9/OpenDNS public DNS resolvers (IPv4 + IPv6)
508. [x] cPanel AutoSSL & Let's Encrypt ACME HTTP-01 challenge path exclusions
509. [x] Built-in audit canary testing Smart TV Cobalt browser, `python-httpx`, Stripe, Slackbot & WhatsApp
510. [x] Automatic AlmaLinux/Rocky/RHEL `perl-core` installer inside `install.sh` for minimal images
511. [ ] Official DuckDuckBot verified IP range sync
512. [ ] Official YandexBot reverse-DNS + IP range verification
513. [ ] Official Baiduspider optional allowlist toggle
514. [ ] Official LinkedInBot / Twitterbot / FacebookExternalHit link-preview protection
515. [ ] Official Stripe, PayPal, Adyen, Square, and Braintree webhook IP live sync
516. [ ] Official GitHub Actions, GitLab Runners, and Bitbucket Pipelines webhook IP protection
517. [ ] Official UptimeRobot, Pingdom, StatusCake, BetterStack, and Datadog synthetic monitor sync
518. [ ] Official Fastly, Akamai, CloudFront, BunnyCDN, and Sucuri reverse-proxy Real-IP auto-installer
519. [ ] Official Shopify, WooCommerce Payments, and Mailchimp webhook CIDR protection
520. [ ] Official Google Cloud Health Checker (`35.191.0.0/16`, `130.211.0.0/22`) protection
521. [ ] Official AWS Route53 Health Checker CIDR sync from `ip-ranges.json`
522. [ ] Official Azure Front Door & Load Balancer probe IP protection
523. [ ] Automatic reverse-DNS + forward-DNS (FCrDNS) verification cache for search bots
524. [ ] Fake-Googlebot spoofing detector (blocks IPs claiming `Googlebot` UA outside official Google CIDRs!)
525. [ ] Fake-Bingbot spoofing detector (blocks IPs claiming `bingbot` UA outside official Bing CIDRs!)
526. [ ] Fake-Cloudflare origin-bypass detector (warns when traffic arrives directly bypassing Cloudflare)
527. [ ] Automatic detection of local cPanel/DirectAdmin reseller & admin SSH login IPs to prevent self-lockout
528. [ ] Dynamic DNS (DDNS) hostname allowlist support (re-resolves office DDNS hostnames every 10 minutes)
529. [ ] VPN provider exit-node awareness flag on IP dossiers (distinguishing shared VPN vs dedicated bot)
530. [ ] Tor exit-node directory tag enrichment (informational badge without auto-blocking Tor users)
531. [ ] Residential proxy / CGNAT confidence damping reducing false-positive blast radius
532. [ ] Enterprise corporate NAT allowlist sharing across fleet servers from Master
533. [ ] Automatic detection of WordPress Jetpack / ManageWP / MainWP management traffic
534. [ ] Automatic detection of Cloudflare Tunnel (`cloudflared`) local loopback proxy
535. [ ] HAProxy PROXY protocol v1/v2 Real-IP parser & validator
536. [ ] Per-country allowlist safeguard preventing accidental blocking of operator's home office ASN
537. [ ] Automated Let's Encrypt / ZeroSSL / Sectigo validation user-agent allowlist
538. [ ] Pre-ban dry-run shadow verification for newly added Master allowlist removals
539. [ ] Whitelist conflict explainer (`trapguard-ctl why-allowed <IP>`)
540. [ ] Interactive Whitelist Import from CSF, Imunify360, NGINX, and Cloudflare
541. [ ] Automatic protection of server's outbound NAT gateway IP (via STUN/Master echo)
542. [ ] Multi-homed IPv6 interface prefix (`/64`) self-protection
543. [ ] Docker bridge (`172.17.0.0/16`) & Kubernetes Pod/Service CIDR auto-protection
544. [ ] Tailscale (`100.64.0.0/10`) & WireGuard tunnel interface auto-detection
545. [ ] Local caching resolver & mail relay IP auto-discovery from `/etc/resolv.conf`
546. [ ] Expiring temporary allowlist rules (`--ttl 2h`) for contractor/agency access
547. [ ] Allowlist audit trail tracking who added each CIDR and why
548. [ ] Automatic pruning of expired temporary allowlist entries
549. [ ] Emergency panic-unban-my-IP token URL for locked-out administrators
550. [ ] Signed fleet-wide global emergency allowlist broadcast from Master

---

## Domain 12 — cPanel App Catalog, WHM & Hosting Panel Excellence (551–600)

551. [x] Official cPanel App Catalog submission package (`CPANEL_APP_CATALOG.md`)
552. [x] MIT Open-Source `LICENSE`, `SECURITY.md`, and `CHANGELOG.md` compliance files
553. [x] Crisp `48x48` WHM plugin icon, `256x256` App Catalog icon, and `1200x630` feature banner
554. [x] Live cPanel App Catalog review pages: `/cpanel`, `/privacy`, `/support`, `/install`
555. [x] WHM CGI security headers (`X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin`)
556. [x] Installed `/usr/local/trapguard/uninstall.sh` for clean one-command cPanel unregistration
557. [x] Refresh Blocks + 15-second Auto-Refresh toggle in WHM, DirectAdmin, Standalone & Master panels
558. [x] Country/Region flag badges + Region filter across WHM, DirectAdmin, Standalone & Master panels
559. [x] OpenLiteSpeed log discovery (`/var/log/openlitespeed`, `/usr/local/lsws/*/logs`) & `vhconf.conf` docroots
560. [x] Native `ufw` (Ubuntu) and `firewalld` (RHEL/Alma/Rocky) firewall drivers in UI & CLI
561. [ ] cPanel Jupiter end-user read-only 'Blocked Threats' card inside customer cPanel
562. [ ] cPanel Transfer Tool hook preserving `/etc/trapguard/` on server migrations
563. [ ] cPanel Account Creation/Termination hook deploying/removing `/login.php` decoy automatically
564. [ ] WHM Reseller scoped read-only view showing only domains owned by that reseller
565. [ ] WHM Service Manager custom health check script for `chkservd`
566. [ ] cPanel EasyApache 4 hook re-verifying Cloudflare `mod_remoteip` after EA4 rebuilds
567. [ ] DirectAdmin Evolution skin native dark-mode CSS variable inheritance
568. [ ] DirectAdmin Plugin Manager signed `.tar.gz` one-click install bundle
569. [ ] DirectAdmin CustomBuild hook re-verifying Real-IP after NGINX/Apache rebuilds
570. [ ] Plesk Obsidian official Extension Catalog `.zip` package
571. [ ] CyberPanel native Django admin sidebar integration
572. [ ] HestiaCP & VestaCP native web panel integration tab
573. [ ] CloudPanel native vhost log & NGINX real-ip integration
574. [ ] Virtualmin / Webmin native `.wbm.gz` module package
575. [ ] ISPConfig 3 native plugin integration
576. [ ] Enhance Control Panel container-aware log watcher adapter
577. [ ] RunCloud / ServerPilot / Laravel Forge one-click recipe
578. [ ] InterWorx & Webuzo panel auto-detection and log discovery
579. [ ] WHMCS admin & client area live threat widget
580. [ ] Blesta server security stats module
581. [ ] cPanel Multi-Server Cluster ban synchronization helper
582. [ ] DirectAdmin Multi-Server Setup (MSS) blocklist sync
583. [ ] Imunify360 Graylist escalation bridge (soft challenge before hard drop)
584. [ ] LiteSpeed WebADC / LSCache real-client-IP header verification
585. [ ] CloudLinux CageFS compatibility check in `trapguard-ctl doctor`
586. [ ] CloudLinux LVE resource-isolation awareness
587. [ ] WHM Backup Transport integration including `/etc/trapguard/` in nightly cPanel backups
588. [ ] One-click WHM 'Test Detection Safely' simulator (dry-run synthetic log replay)
589. [ ] WHM interactive per-domain attack breakdown chart
590. [ ] DirectAdmin interactive per-user attack breakdown table
591. [ ] WHM notification integration with WHM Contact Manager (iContact)
592. [ ] cPanel API2 / UAPI domain inventory fallback when userdata files are customized
593. [ ] Automatic detection of cPanel `mod_lsapi` and `ea-php` handlers for decoy compatibility
594. [ ] Automatic detection of `cpanel-nginx` reverse proxy `X-Real-IP` headers
595. [ ] Zero-downtime WHM plugin self-updater button inside WHM Settings
596. [ ] WHM Dark Theme auto-detection matching Jupiter color scheme
597. [ ] Export WHM compliance PDF/CSV report per hosted customer account
598. [ ] cPanel `cpsrvd` brute-force log correlation option
599. [ ] WHM Plugin translation catalog (i18n JSON bundles)
600. [ ] Automated cPanel & DirectAdmin QA container test matrix in CI

---

## Domain 13 — SEO, Brand, UX & Public Portal Excellence (601–650)

601. [x] 2x-supersampled `1200x630` Open Graph (`og-image.png`) & Twitter (`twitter-card.png`) social cards
602. [x] Complete Open Graph & Twitter `summary_large_image` metadata on every public page
603. [x] Vector `logo.svg`, `favicon.svg`, `favicon-32x32.png`, `192x192`, `apple-touch-icon.png`, `favicon.ico`
604. [x] PWA `site.webmanifest` with theme color & maskable app icons
605. [x] Rich JSON-LD `@graph` (`Organization`, `WebSite` + `SearchAction`, `SoftwareApplication`, `Dataset`, `BreadcrumbList`)
606. [x] Enhanced `/sitemap.xml` with `<lastmod>`, `<changefreq>`, `<priority>`, daily logs & active IP dossiers
607. [x] Apache `mod_deflate` Gzip + 1-year immutable asset caching + `Vary: Accept-Encoding` in `.htaccess`
608. [x] Inline SVG Ecosystem Brand Logos Strip (cPanel, DirectAdmin, Plesk, NGINX, Apache, LiteSpeed, Cloudflare, CSF, Imunify, f2b, nftables)
609. [x] 3-Step Visual Architecture Strip & Interactive Auto-Detect Installer Modal with live CLI flag builder
610. [x] Dark / Light theme switcher persisted in `localStorage` across all public pages
611. [x] Interactive REST API & Feed Reference page (`/docs/api`)
612. [x] Live Prometheus `/metrics` endpoint & Top Attacking Countries telemetry in `/api/stats`
613. [x] MikroTik RouterOS (`/feeds/mikrotik.rsc`), BSD `pf` (`/feeds/pf.txt`), & STIX 2.1 (`/feeds/stix2.json`) feeds
614. [ ] Dynamic per-IP Open Graph social card image (`/og/ip/<IP>.png`) showing live risk score when shared on X/Slack
615. [ ] Dynamic per-country threat leaderboard page (`/countries` and `/country/DE`)
616. [ ] Interactive ASN / ISP network dossier pages (`/asn/AS24940`)
617. [ ] Live Server-Sent Events (SSE) real-time attack stream ticker on homepage
618. [ ] Keyboard shortcut cheatsheet overlay (`?` key)
619. [ ] Instant client-side fuzzy search across the 662 rules on `/rules`
620. [ ] Category-grouped collapsible accordion viewer on `/rules`
621. [ ] Interactive Rule Playground on `/rules` (test any URL safely in browser against live 662 rules)
622. [ ] Copyable integration snippets with tabs for CSF, NGINX, Apache, nftables, ipset, MikroTik, pfSense, Cloudflare
623. [ ] Public live Changelog page (`/changelog`) auto-rendered from `CHANGELOG.md`
624. [ ] Public Security Policy & Hall-of-Fame page (`/security`)
625. [ ] Dynamic `sitemap-ips.xml` & `sitemap-index.xml` scaling to 50,000+ IP dossiers
626. [ ] Automatic `IndexNow` ping to Bing/Yandex when major documentation pages update
627. [ ] HTTP/3 QUIC + Brotli pre-compressed static asset variants
628. [ ] Core Web Vitals RUM telemetry verification (LCP < 0.8s, CLS = 0.00, INP < 50ms)
629. [ ] Print-friendly CSS stylesheet (`@media print`) for IP threat dossier PDFs
630. [ ] Export single IP dossier as signed PDF / Markdown incident report
631. [ ] One-click 'Share Threat Report' button with pre-formatted Slack/Teams/Markdown summary
632. [ ] Comparison landing pages (`/vs-fail2ban`, `/vs-crowdsec`, `/vs-modsecurity`) for organic SEO
633. [ ] Interactive 'Check My Own IP' one-click button on `/lookup`
634. [ ] Public 'Am I Protected Behind Cloudflare?' diagnostic header tester
635. [ ] Embeddable live threat counter iframe widget for partner hosting websites
636. [ ] Public JSON Schema endpoint (`/schemas/event.v1.json`) for third-party integrators
637. [ ] Multi-language landing pages (`/es`, `/de`, `/fr`, `/ar` with RTL support)
638. [ ] Subtle skeleton loading states on slow mobile connections
639. [ ] Accessible skip-to-content link & full keyboard focus-ring styling
640. [ ] Automated Lighthouse 100/100/100/100 CI gate
641. [ ] Custom 404 page with instant IP lookup search bar
642. [ ] Weekly automated threat-landscape blog/digest generator from daily UTC archives
643. [ ] Top 10 Most Probed CVEs This Week widget with NVD links
644. [ ] Interactive 24-hour UTC attack heatmap (hour-of-day vs day-of-week)
645. [ ] Feed bandwidth savings dashboard showing 304 Not Modified cache hit ratio
646. [ ] Custom favicon badge dot when new critical incidents occur in Admin tab
647. [ ] DirectAdmin dedicated landing page (`/directadmin`) alongside `/cpanel`
648. [ ] Standalone NGINX/Ubuntu dedicated landing page (`/linux`)
649. [ ] Public transparency report showing rejected/blocked fake submissions count
650. [ ] Verified Partner Hosting Provider directory showcase

---

## Domain 14 — High-Speed Kernel, eBPF & Network-Layer Defense (651–700)

651. [x] O(1) Already-In-Cooldown fast-path in `Daemon.pm` (<1us skip during floods, tracks `cooldown_skips`)
652. [x] Self-healing `nftables` O(1) kernel hash-set driver (`inet trapguard`, IPv4 + IPv6 + kernel timeouts)
653. [x] Distributed `/24` subnet-level coordinated burst detector (`subnet_burst_enabled`)
654. [x] HTTP method anomaly detector (`TRACE`, `TRACK`, `CONNECT` proxy/abuse probes)
655. [x] Per-domain live attack counters (`top_domains`) & Linux `/proc/self/statm` RSS telemetry
656. [ ] eBPF / XDP native packet-drop program attached at NIC driver hook (10M+ PPS drop)
657. [ ] XDP BPF map synchronization daemon pushing Master blocklist directly into kernel RAM
658. [ ] IPv6 `/64` prefix-level burst & ban aggregation (stops IPv6 rotation floods)
659. [ ] Automatic `ipset` `hash:net` + `hash:ip` dual-set driver for legacy CentOS/RHEL 7
660. [ ] Kernel `nftables` `concat` set supporting per-port + per-IP blocking
661. [ ] SYN-flood & half-open socket rate telemetry correlation from `/proc/net/tcp`
662. [ ] BGP RTBH (Remotely Triggered Black Hole) ExaBGP feed exporter
663. [ ] BGP Flowspec rate-limit rule generator for datacenter edge routers
664. [ ] DPDK / AF_XDP bypass adapter for bare-metal hosting gateways
665. [ ] Automatic `conntrack -D -s <IP>` active TCP state teardown on ban (kills existing keep-alive sockets!)
666. [ ] NGINX `ngx_http_geo_module` / `map` shared-memory reload-free dynamic blocklist
667. [ ] OpenLiteSpeed / LiteSpeed `iptables`/shared-memory edge drop connector
668. [ ] HAProxy stick-table live runtime API push (`echo 'add map ...' | socat`)
669. [ ] Envoy External Authorization (`ext_authz`) gRPC micro-service mode
670. [ ] Caddy native dynamic IP matcher module
671. [ ] Traefik dynamic file-provider IP blocklist sync
672. [ ] Cloudflare Magic Transit / Spectrum IP list sync
673. [ ] Zero-copy `splice()` / `io_uring` log reader backend (optional XS/C accelerator)
674. [ ] Multi-threaded / pre-forked log-parsing worker pool for 100k+ req/s edge nodes
675. [ ] Bloom filter pre-check in front of `LogWatcher` for instant known-banned IP skip
676. [ ] Kernel `nf_conntrack_count` saturation early-warning alert
677. [ ] Automatic MTU/ICMPv6 safety rule verification ensuring IPv6 Neighbor Discovery never drops
678. [ ] Per-interface binding filter (protect public WAN NIC while ignoring private management NIC)
679. [ ] Hardware offload (`tc flower` / SmartNIC) rule export for high-density racks
680. [ ] Netfilter `NFLOG` packet-metadata correlation for port-scan detection
681. [ ] TCP RST vs silent DROP configurable ban policy (silent DROP wastes scanner timeouts)
682. [ ] Kernel `nftables` counter telemetry showing exact packets & bytes dropped per TrapGuard rule
683. [ ] Automatic firewall table checksum verification detecting external tampering
684. [ ] IPv4-to-IPv6 dual-stack attacker correlation via shared ASN/JA4 fingerprint
685. [ ] Rate-limited tarpit responder option for confirmed aggressive fuzzers
686. [ ] Graceful ban-set snapshotting to `/etc/nftables.d/trapguard.nft` on `SIGTERM`
687. [ ] Boot-time `systemd` pre-network restore of persistent ban sets before web server starts
688. [ ] Automatic cleanup of stale `iptables` chains left by previous firewall tools
689. [ ] Per-VLAN / multi-tenant virtual router firewall namespace support
690. [ ] WireGuard peer-endpoint auto-exclusion on VPN-connected nodes
691. [ ] Automatic `sysctl` network hardening advisor inside `trapguard-ctl doctor`
692. [ ] Kernel ring-buffer (`dmesg`) OOM & conntrack drop monitor
693. [ ] Packet-drop ROI metric ('GB of malicious bandwidth saved this month')
694. [ ] Shared-memory IPC ring buffer between `trapguardd` and `trapguard-web`
695. [ ] Zero-allocation hot-loop log parser optimization reducing GC churn by 60%
696. [ ] Adaptive poll interval (drops to 25ms under active attack, relaxes to 500ms when idle)
697. [ ] NUMA-aware CPU pinning option for multi-socket dedicated servers
698. [ ] Automatic file-descriptor `RLIMIT_NOFILE` scaling for 10,000+ vhost cPanel servers
699. [ ] Kernel `fanotify` / `inotify` zero-poll log event engine
700. [ ] BPF LSM file-integrity protection preventing tampering with `/etc/trapguard/`

---

## Domain 15 — Behavioral AI, Botnet & Anomaly Intelligence (701–750)

701. [ ] Shannon entropy scoring on URL paths to catch randomized fuzzing wordlists
702. [ ] Per-IP 4xx-to-2xx error ratio anomaly detector (e.g. >95% 404 over 20 requests)
703. [ ] Sequential numeric ID scraping / IDOR enumeration velocity detector
704. [ ] WordPress `wp-login.php` & `xmlrpc.php` credential-stuffing sliding-window detector
705. [ ] Headless browser / automation header-order inconsistency detector
706. [ ] TLS JA3 / JA4 fingerprint mismatch detector (e.g. Go/Python TLS claiming Chrome UA)
707. [ ] HTTP/1.0-only legacy botnet storm detector
708. [ ] Missing `Accept-Language` + `Accept-Encoding` + rapid-crawl composite bot score
709. [ ] Cross-domain horizontal scanning detector (1 IP hitting `/.env` across 5 hosted domains in 10s)
710. [ ] Low-and-slow distributed botnet campaign clustering across Master fleet
711. [ ] Automated zero-day URI spike detector (alerts admin when an unknown path suddenly 404s on 10+ servers!)
712. [ ] Automatic candidate-rule generator proposing new Master Rules from fleet-wide 404 spikes
713. [ ] Canary shadow-testing of proposed Master Rules on opt-in nodes before fleet rollout
714. [ ] AI offensive agent behavioral fingerprinting (detecting LLM tool-use cadence & retry loops)
715. [ ] Session-cookie replay & credential-stuffing spray detector
716. [ ] GraphQL depth/alias/introspection DoS probe detector
717. [ ] REST API swagger/OpenAPI schema-harvesting burst detector
718. [ ] Cloud-bucket & S3-misconfiguration scanner behavioral signature
719. [ ] WordPress plugin-slug enumeration burst detector (`/wp-content/plugins/<random>/readme.txt`)
720. [ ] PHP deserialization gadget-chain query/header pattern detector
721. [ ] WebSocket upgrade flood & malformed-handshake detector
722. [ ] HTTP Request Smuggling (`Transfer-Encoding` + `Content-Length` desync) log detector
723. [ ] Host-header poisoning & cache-poisoning header anomaly detector
724. [ ] Range-header DoS (`Range: bytes=0-,5-0,5-1,...`) detector
725. [ ] Slowloris / HTTP 408 Request Timeout flood detector
726. [ ] HTTP 499 client-closed-early scanner probe burst detector (NGINX)
727. [ ] Outbound webshell C2 beacon correlation via netstat/ss audit
728. [ ] Post-compromise webshell creation watcher (alerts if new `.php` appears in `/uploads/`)
729. [ ] Automated attack-campaign tagging (linking rotating botnet IPs with identical payload hashes)
730. [ ] Attacker dwell-time & persistence scoring across 30/90-day windows
731. [ ] Predictive risk scoring using Markov transition models of scanner kill-chains
732. [ ] Automated false-positive self-correction (downgrades rule weight if appeals spike)
733. [ ] Benign traffic baseline learning window (`trapguard-ctl learn 24h`)
734. [ ] Per-site automatic exclusion suggestions from 24h traffic learning
735. [ ] Time-of-day attack anomaly alerting (flags unusual midnight spikes)
736. [ ] Botnet C2 infrastructure ASN clustering analytics
737. [ ] Automated CVE-to-exploitation-wave trend tracker on `trapguardfirewall.com`
738. [ ] Similarity clustering of obfuscated SQLi & XSS payloads
739. [ ] Base64 / Hex / Unicode-escape recursive payload de-obfuscation in query analyzer
740. [ ] Double-slash & path-confusion bypass attempt counter per IP
741. [ ] HTTP/2 Rapid Reset (CVE-2023-44487) NGINX/Apache error-log burst correlation
742. [ ] Multi-protocol correlation (correlating SSH brute force + web exploit probes from same IP)
743. [ ] SMTP / IMAP auth-failure correlation for cPanel Exim/Dovecot servers
744. [ ] FTP brute-force correlation for Pure-FTPd / ProFTPD logs
745. [ ] DNS amplification / recursion abuse correlation for BIND/PowerDNS logs
746. [ ] Automated attacker TTP tagging mapped to MITRE ATT&CK v15 matrix
747. [ ] Confidence decay curve distinguishing one-time compromised residential IPs from persistent scanners
748. [ ] Cross-fleet honeypot-hit instant-trust escalation (decoy hits on 2 servers = immediate global critical)
749. [ ] Automated weekly 'New Emerging Threats' summary generated from fleet telemetry
750. [ ] Explainable AI-free deterministic rule-trace log for every single automated ban

---

## Domain 16 — Enterprise Fleet Orchestration & Multi-Tenancy (751–800)

751. [ ] Central Fleet Policy Groups (e.g. 'WordPress Shared Hosts', 'E-Commerce', 'API Nodes')
752. [ ] Push per-group custom rules & thresholds from Master Admin Panel
753. [ ] Real-time fleet version inventory & outdated-agent warning badges
754. [ ] One-click remote 'Sync Rules Now' trigger on next check-in heartbeat
755. [ ] One-click remote 'Emergency Unban IP Across All Servers' broadcast
756. [ ] One-click remote 'Emergency Ban IP Across All Servers' broadcast
757. [ ] Multi-tenant agency workspaces (MSP manages 50 client fleets from one Master)
758. [ ] White-label MSP branding (custom domain, logo, colors, email sender)
759. [ ] Role-Based Access Control (Super Admin, SOC Analyst, Auditor, Read-Only)
760. [ ] SSO / OIDC / SAML 2.0 login for Master Admin Panel (Okta, Google Workspace, Entra ID)
761. [ ] Hardware WebAuthn / Passkey & TOTP 2FA enforcement for Master Admin
762. [ ] Short-lived scoped API tokens for CI/CD & monitoring integrations
763. [ ] Automated 90-day zero-downtime server token rotation protocol (`/api/v1/rotate-token`)
764. [ ] Fleet heartbeat SLA monitor alerting if any production server stops checking in > 26h
765. [ ] Geographic fleet map showing live health & block rates per datacenter
766. [ ] Per-server bandwidth, CPU, and watched-log-count trend graphs in Master Admin
767. [ ] Bulk server CSV import & batch token minting tool
768. [ ] Server tagging (`env:prod`, `region:eu-west`, `panel:cpanel`) with tag-based filtering
769. [ ] Fleet-wide configuration drift detector comparing server configs against policy baseline
770. [ ] Staging-to-Production Master Rules promotion pipeline with canary ring rollout
771. [ ] Automated rollback of Master Rules if fleet-wide ban rate spikes >500% within 5 minutes
772. [ ] Hierarchical Master-Relay architecture for air-gapped or private VPC server clusters
773. [ ] Master-to-Master active-active replication for global multi-region HA
774. [ ] Scheduled maintenance mute windows per server group
775. [ ] Per-tenant custom Master Allowlist inheritance
776. [ ] Automated fleet compliance export (SOC 2 / ISO 27001 / PCI-DSS firewall control evidence)
777. [ ] Webhook routing rules per severity, category, or server tag
778. [ ] Dedicated PagerDuty / Opsgenie / VictorOps escalation channel
779. [ ] Slack & Discord interactive slash commands (`/tg lookup`, `/tg ban`, `/tg unban`, `/tg status`)
780. [ ] Microsoft Teams Adaptive Card rich alert templates
781. [ ] Email digest scheduler (daily/weekly HTML executive reports per server group)
782. [ ] Encrypted S3 / Backblaze B2 / R2 automated daily Master data backups
783. [ ] One-click point-in-time Master restore from encrypted backup snapshot
784. [ ] PostgreSQL / MariaDB / SQLite WAL pluggable storage driver for 1M+ IP scale
785. [ ] Redis / Valkey optional distributed rate-limiter backend for multi-node Master clusters
786. [ ] Dedicated read-replica CDN edge caching for `/feeds/*` via Cloudflare Workers
787. [ ] Fleet-wide rule-hit attribution analytics (which of the 662 rules catch the most attacks)
788. [ ] Dead-rule pruner identifying rules with 0 hits across the fleet over 180 days
789. [ ] Automatic server decommission archival after 90 days offline
790. [ ] Per-server quota override (custom minute/hour/day limits for high-volume edge nodes)
791. [ ] Encrypted fleet-to-Master mTLS client certificate provisioning
792. [ ] Signed Ed25519 rule-bundle distribution (offline cryptographic signature verification on agents!)
793. [ ] Fleet-wide honeypot marker audit ensuring zero marker reuse across servers
794. [ ] Server OS & kernel EOL advisory warnings in Registered Servers view
795. [ ] Automated Cloudflare Real-IP fleet compliance audit
796. [ ] Cross-fleet search across all raw daily logs with Lucene-style filter syntax
797. [ ] Saved forensic search queries & custom alert triggers in Master Panel
798. [ ] CSV/Parquet export of historical daily logs for BigQuery/Snowflake/DuckDB analysis
799. [ ] API usage analytics & top-consumer rate-limit dashboard
800. [ ] Master self-diagnostics page (`/admin?tab=health`) showing disk, lock latency & queue lag

---

## Domain 17 — Enterprise Observability, SIEM & DevOps Automation (801–850)

801. [x] Local Prometheus metrics CLI exporter (`trapguard-ctl metrics`)
802. [x] Master public Prometheus metrics endpoint (`GET /metrics`)
803. [x] One-click redacted diagnostic support bundle (`trapguard-ctl bundle`)
804. [x] One-command safe self-upgrade (`trapguard-ctl upgrade`) preserving configs & tokens
805. [x] STIX 2.1 threat-intelligence bundle export (`/feeds/stix2.json`)
806. [ ] Official Grafana dashboard JSON pack (Server Agent + Master Fleet views)
807. [ ] OpenTelemetry (OTLP) structured log & metrics exporter
808. [ ] CEF (Common Event Format) syslog output for ArcSight, QRadar & Sentinel
809. [ ] LEEF (Log Event Extended Format) output for IBM QRadar
810. [ ] ECS (Elastic Common Schema) JSON log output for Elasticsearch / Kibana
811. [ ] Splunk HEC (HTTP Event Collector) native direct push adapter
812. [ ] Microsoft Sentinel / Azure Log Analytics custom connector
813. [ ] AWS Security Hub ASFF (AWS Security Finding Format) exporter
814. [ ] Google Chronicle / SecOps UDM parser template
815. [ ] Wazuh custom ruleset & active-response integration
816. [ ] Graylog pipeline rules & dashboard content pack
817. [ ] Datadog official integration check & dashboard
818. [ ] New Relic Flex / Infrastructure integration config
819. [ ] Netdata Python/Go collector chart plugin
820. [ ] Zabbix agent template & auto-discovery items
821. [ ] Nagios / Icinga / Sensu `check_trapguard` monitoring plugin
822. [ ] Uptime Kuma ready-made `/api/stats` & `/healthz` monitor templates
823. [ ] Ansible Galaxy certified collection (`trapguard.firewall`)
824. [ ] Terraform provider for managing Master allowlists, tokens, and rules as code
825. [ ] Kubernetes Helm chart + DaemonSet watching host/ingress logs
826. [ ] Docker Compose production stack (Master + Portal + Caddy Auto-HTTPS)
827. [ ] Official signed `.deb` APT repository (Ubuntu 20/22/24, Debian 11/12)
828. [ ] Official signed `.rpm` DNF repository (AlmaLinux 8/9, Rocky 8/9, RHEL 8/9)
829. [ ] Homebrew formula for `trapguard-ctl` remote CLI management from macOS
830. [ ] GitOps rules workflow (edit `rules.conf` in GitHub PR -> CI audits -> webhook publishes to Master)
831. [ ] Automated `systemd-analyze security` score hardening (< 2.0 exposure rating)
832. [ ] Structured JSONL local daemon audit log option (`log_format: json`)
833. [ ] Syslog / `rsyslog` / `journald` native forwarding toggle
834. [ ] Local SQLite optional history store for instant sub-millisecond CLI queries on 1M+ blocks
835. [ ] CLI `--json` flag across every `trapguard-ctl` subcommand
836. [ ] Bash, Zsh, and Fish shell auto-completion scripts for `trapguard-ctl`
837. [ ] Interactive terminal TUI (`trapguard-ctl top`) with live scrolling blocks & sparklines
838. [ ] CLI offline forensic log replay (`trapguard-ctl replay /var/log/nginx/access.log.1.gz`)
839. [ ] CLI rule hit-rate profiler (`trapguard-ctl profile-rules`) finding slowest regexes
840. [ ] Automated config schema migration tool (`trapguard-ctl migrate-config`)
841. [ ] Dry-run diff preview (`trapguard-ctl sync-rules --dry-run`) showing added/removed rules
842. [ ] Local IP-to-block forensic lookup (`trapguard-ctl history <IP>`)
843. [ ] Batch IP ban/unban CLI from stdin (`cat ips.txt | trapguard-ctl ban-stdin`)
844. [ ] Automated backup & restore CLI (`trapguard-ctl backup` / `trapguard-ctl restore`)
845. [ ] Pre-flight install simulator (`install.sh --dry-run-install`) showing exact planned changes
846. [ ] Cloud-init user-data templates for AWS EC2, DigitalOcean, Vultr, Linode, and Hetzner
847. [ ] Packer hardened server image builder template
848. [ ] Vagrant local multi-panel QA lab (`Vagrantfile` for cPanel/DA/NGINX/OLS)
849. [ ] NixOS declarative module (`services.trapguard.enable = true`)
850. [ ] FreeBSD port + native `pf` backend driver

---

## Domain 18 — Cryptography, Supply-Chain & Zero-Trust Security (851–900)

851. [x] SHA-256 release tarball verification automatically enforced inside `install.sh`
852. [x] SHA-256 hashed storage of all unique per-install server tokens (`tokens.json`, `0600`)
853. [x] HMAC-SHA256 per-request signing with ±300s timestamp & persistent anti-replay nonce cache
854. [x] Constant-time cryptographic comparisons across all tokens, HMACs, and CSRF checks
855. [x] Strict `chmod 0600` on `/etc/trapguard/config.json` & verified in `trapguard-ctl doctor`
856. [ ] Ed25519 detached cryptographic signature (`trapguard-latest.tar.gz.sig`) verified by `install.sh`
857. [ ] Ed25519 signed Master Rules manifest (`rules.txt.sig`) preventing MITM rule tampering
858. [ ] Sigstore / Cosign keyless provenance attestation for every GitHub release
859. [ ] SLSA Level 3 reproducible release build pipeline
860. [ ] CycloneDX / SPDX SBOM (Software Bill of Materials) published with every release
861. [ ] Strict TLS 1.3 + `verify_SSL => 1` CA verification by default on all Master HTTPS calls
862. [ ] Certificate pinning option (`master_tls_pin_sha256`) for high-security government/finance fleets
863. [ ] Mutual TLS (mTLS) client certificate authentication for `/api/v1/*`
864. [ ] Hardware Security Module (HSM) / KMS signing support for Master rule releases
865. [ ] Encrypted-at-rest option for sensitive Master data files
866. [ ] OS keyring / systemd `LoadCredential=` secret injection (zero plaintext secrets in config.json)
867. [ ] Automated secret-rotation reminder in `doctor` for tokens older than 180 days
868. [ ] File-integrity monitoring (FIM) verifying `/usr/local/trapguard/bin/*` & `lib/*` SHA-256 hashes
869. [ ] Systemd `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateDevices=yes`, `NoNewPrivileges=yes`
870. [ ] Linux `seccomp-bpf` syscall filter profile for `trapguardd` and `trapguard-web`
871. [ ] Dedicated unprivileged `trapguard` service user with minimal `CAP_NET_ADMIN` / `CAP_DAC_READ_SEARCH`
872. [ ] AppArmor & SELinux custom confined policy modules (`trapguard.te`)
873. [ ] Strict JSON schema depth & payload size validation preventing parser exhaustion
874. [ ] Subresource Integrity (SRI) hashes if any external web asset is ever introduced
875. [ ] Strict `Content-Security-Policy` nonce-based script execution (removing `unsafe-inline`)
876. [ ] HTTP `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, and `Cross-Origin-Embedder-Policy` headers
877. [ ] HSTS Preload list eligibility (`includeSubDomains; preload`) on `trapguardfirewall.com`
878. [ ] DNSSEC + CAA DNS record enforcement guide for `trapguardfirewall.com`
879. [ ] Automated `/.well-known/security.txt` (RFC 9116) signed with PGP key
880. [ ] Tamper-evident hash-chained `admin_audit.jsonl` (each line hashes the previous line!)
881. [ ] WORM (Write-Once-Read-Many) external audit log shipping for forensic non-repudiation
882. [ ] Per-IP cryptographic proof-of-work challenge on `/api/v1/register` during registration spikes
883. [ ] Automated canary-trap testing that flags compromised servers blindly replaying fake logs
884. [ ] Zero-trust IP-bound admin sessions (invalidates session cookie if admin IP changes mid-session)
885. [ ] Automatic admin session idle timeout (30 min) with rolling renewal
886. [ ] Admin login alert webhook/email whenever a new IP signs into `/admin`
887. [ ] Read-only emergency lockdown mode on Master (freezes all mutations during an incident)
888. [ ] Strict input encoding validation rejecting invalid UTF-8 / control characters on all API inputs
889. [ ] Automated fuzz-testing gate against `LogParser`, `RuleEngine`, and `Store.php` on every commit
890. [ ] Third-party independent penetration test & published audit summary
891. [ ] Automated dependency-free guarantee CI check (fails build if any non-core CPAN/Composer dep slips in)
892. [ ] Memory-safe bounded structures verified under valgrind/Devel::Size leak tests
893. [ ] Timing-attack resistance statistical test suite for auth endpoints
894. [ ] Safe symlink-jail helper (`openat2` / `RESOLVE_BENEATH`) for multi-tenant docroot operations
895. [ ] Strict `O_NOFOLLOW` enforcement across every state/config/log file write
896. [ ] Automated secret-scanning GitHub Action (Gitleaks + TruffleHog) on every push
897. [ ] Branch protection + required signed commits on `main`
898. [ ] Zero-knowledge privacy mode (hashes source node names before storing on Master)
899. [ ] GDPR / CCPA data-retention auto-purge policy engine for daily raw log archives
900. [ ] Formal threat model diagram (`docs/THREAT_MODEL.md`) reviewed on every major release

---

## Domain 19 — Community, Threat-Sharing & Ecosystem Growth (901–950)

901. [ ] Community Rule Contribution workflow with automated benign-corpus FP verification
902. [ ] Verified Contributor reputation badges for rule & CVE PR authors
903. [ ] Official Threat-Intel Exchange peering with AbuseIPDB, GreyNoise, and CrowdSec
904. [ ] MISP official warninglist & default feed catalog inclusion
905. [ ] OpenCTI official built-in connector listing
906. [ ] FireHOL IP Lists (`iplists.firehol.org`) official community feed inclusion
907. [ ] Public DNSBL (`bl.trapguardfirewall.com`) for mail & edge servers
908. [ ] Official WordPress.org Companion Plugin (for shared-hosting users without root SSH)
909. [ ] Official Cloudflare Worker one-click 'Deploy to Cloudflare' edge blocker button
910. [ ] Official Fastly Compute@Edge & Vercel Edge Middleware templates
911. [ ] Official Python SDK (`pip install trapguard`) for SOC & FastAPI/Django middleware
912. [ ] Official Node.js / TypeScript SDK (`npm i trapguard-sdk`) for Express/Next.js
913. [ ] Official Go client library (`github.com/tsjc/trapguard-go`)
914. [ ] Official PHP Composer middleware (`trapguard/middleware`) for Laravel/Symfony
915. [ ] Official Ruby Rack & Rust Tower middleware adapters
916. [ ] Browser extension (Chrome/Firefox) showing instant TrapGuard threat score for any IP on screen
917. [ ] Public monthly 'State of Web Exploit Scanning' data report (drives organic backlinks & PR)
918. [ ] Interactive live attack ticker video/GIF showcase for README & social launches
919. [ ] Launch kit for Hacker News, Reddit r/sysadmin, r/selfhosted, r/webhosting & WebHostingTalk
920. [ ] cPanel App Catalog verified partner badge displayed on `trapguardfirewall.com`
921. [ ] DirectAdmin Forum official verified plugin announcement & support thread
922. [ ] Plesk Extension Catalog verified security partner listing
923. [ ] YouTube 3-minute installation walkthroughs (cPanel, DirectAdmin, Ubuntu NGINX, AlmaLinux OLS)
924. [ ] Interactive sandbox demo (`demo.trapguardfirewall.com`) letting admins test the panel risk-free
925. [ ] Public status page & uptime badge (`status.trapguardfirewall.com`)
926. [ ] Discord / GitHub Discussions community support hub
927. [ ] Weekly automated CVE watch-list newsletter for hosting administrators
928. [ ] Managed Hosting Provider Partner Program (bulk trusted enrollment keys + priority SLA)
929. [ ] Bug bounty program for false-positive bypasses and security vulnerabilities
930. [ ] Academic security dataset export (anonymized yearly probe corpus for university researchers)
931. [ ] Real-time Mastodon / Bluesky / X bot posting newly emerging zero-day scan waves
932. [ ] Public benchmark leaderboard comparing TrapGuard CPU/RAM vs fail2ban, CrowdSec & ModSecurity
933. [ ] Migration guides: 'Migrating from fail2ban to TrapGuard in 60 seconds'
934. [ ] Migration guides: 'Pairing TrapGuard with CSF & Imunify360 on cPanel'
935. [ ] Migration guides: 'Protecting OpenLiteSpeed & CyberPanel with TrapGuard'
936. [ ] Interactive 'Calculate Your Blocked Bot Savings' ROI calculator on homepage
937. [ ] One-click 'Add to CSF Blocklists' copy widget with verification script
938. [ ] Public API playground allowing 5 free test lookups/min directly in browser docs
939. [ ] Webhook integration directory (Slack, Discord, Teams, Telegram, Pushover, Gotify, ntfy)
940. [ ] ntfy.sh & Gotify self-hosted push notification templates
941. [ ] Home Assistant official integration card showing live home-lab/VPS blocks
942. [ ] Raspberry Pi / ARM64 / Apple Silicon verified installation badge
943. [ ] ISP Abuse Desk automated X-ARF reporting opt-in for repeat critical offenders
944. [ ] Spamhaus / Shadowserver telemetry sharing alignment
945. [ ] Certified 'Zero-False-Positive Tested' badge on every Master Rules release
946. [ ] Public rule-change RSS feed (`/feeds/rules-changelog.xml`) notifying admins of every new rule
947. [ ] Opt-in anonymous global telemetry map ('10,000+ servers protected worldwide')
948. [ ] Enterprise SLA & commercial high-volume API tier documentation
949. [ ] Open-source governance guide (`CONTRIBUTING.md` & `CODE_OF_CONDUCT.md`)
950. [ ] Annual TrapGuard Security & Reliability Transparency Report

---

## Domain 20 — Testing, Chaos Engineering & Long-Term Quality (951–1000)

951. [x] 26 automated Perl TAP test suites (`t/01` – `t/26`) covering 1,000+ assertions
952. [x] End-to-end verification of official Googlebot (59 CIDRs), Bingbot (29 CIDRs) & Applebot protection
953. [x] End-to-end verification of `ufw`, `firewalld`, `nftables`, `iptables`, `fail2ban`, `imunify360`, and `csf`
954. [x] End-to-end verification of O(1) cooldown fast-path, `/24` subnet burst, and `TRACE`/`TRACK`/`CONNECT` anomalies
955. [x] End-to-end verification of redacted `trapguard-ctl bundle` and Prometheus `trapguard-ctl metrics`
956. [x] Automated benign canary corpus (38 signals) gating every rules update
957. [x] Automated live tarball download, SHA-256 verification, extraction, and daemon pre-flight test
958. [ ] GitHub Actions CI matrix running `prove -l t/` across Perl 5.26, 5.32, 5.36, 5.38, 5.40
959. [ ] GitHub Actions PHPUnit + PHPStan Level 8 matrix across PHP 8.1, 8.2, 8.3, 8.4, 8.5
960. [ ] GitHub Actions ShellCheck strict linting across all `.sh` installers & scripts
961. [ ] GitHub Actions `Perl::Critic` strict static analysis gate
962. [ ] Automated Docker real-kernel test runner exercising live `nftables`, `ufw`, `firewalld`, `fail2ban`
963. [ ] Automated AlmaLinux 8/9 minimal container CI test proving `curl | bash` auto-installs `perl-core` cleanly
964. [ ] Automated Ubuntu 22.04/24.04 & Debian 12 minimal container CI install/uninstall idempotency tests
965. [ ] Automated Rocky Linux 9 + OpenLiteSpeed container end-to-end log-to-ban test
966. [ ] 100,000-URL real-world Alexa/Tranco/WordPress benign URL corpus zero-FP regression test in CI
967. [ ] 10,000-payload real-world CVE/Exploit/ARTEX corpus detection recall test in CI
968. [ ] Automated differential testing ensuring Perl `MasterStore.pm` and PHP `Store.php` return identical results
969. [ ] Chaos test: `SIGKILL` daemon mid-write verifying zero corrupt JSON or lost history
970. [ ] Chaos test: 100% full `/var` disk partition verifying daemon degrades gracefully without crashing
971. [ ] Chaos test: 500 concurrent logrotate rename + copytruncate events verifying zero missed attack lines
972. [ ] Chaos test: Master server returning HTTP 500/502/504/429/slow-drip verifying zero daemon slowdown
973. [ ] Chaos test: 10,000 concurrent fake-IP Sybil flood test against Master anti-fraud engine
974. [ ] Fuzz test: 1,000,000 mutated HTTP access log lines against `LogParser.pm` (zero crashes, <1ms/line)
975. [ ] Fuzz test: 1,000,000 pathological regex/encoding inputs against `RuleEngine::normalize_url_path`
976. [ ] Property-based IPv4/IPv6 CIDR & IPv4-mapped IPv6 canonicalization tests
977. [ ] Memory-leak soak test: 72-hour continuous 5,000 req/s replay verifying flat RSS memory
978. [ ] Benchmark regression tracker failing PRs if throughput drops >10% below 20,000 lines/sec
979. [ ] Automated OWASP ZAP / Nuclei DAST security scan against live staging `trapguardfirewall.com`
980. [ ] Automated Lighthouse SEO, Accessibility, Best Practices, and Performance audit in CI
981. [ ] Cross-browser Playwright E2E visual test (Desktop + Mobile, Light + Dark mode, Install Modal)
982. [ ] Automated OpenGraph & Twitter Card metadata validator in CI
983. [ ] Automated JSON-LD Schema.org validator in CI
984. [ ] Automated broken-link checker crawling every internal route & feed
985. [ ] Automated `install.sh` + `uninstall.sh --purge` zero-leftover filesystem diff test
986. [ ] Automated upgrade-in-place test (v1.0 -> v2.0 -> v3.0 preserving config, token, rules & allowlist)
987. [ ] Automated symlink-attack & TOCTOU race condition test suite for `Honeypot.pm`
988. [ ] Automated ReDoS worst-case latency benchmark verifying every rule finishes in <0.5ms
989. [ ] Automated Cloudflare Real-IP config rollback test on intentionally broken Apache/NGINX configs
990. [ ] Automated `csf.pignore` & Imunify ignore preservation test across repeated upgrades
991. [ ] Automated Master backup-and-restore integrity round-trip test
992. [ ] Automated ETag/304 conditional-GET determinism test under concurrent ingest writes
993. [ ] Automated IPv6-only server environment test (zero IPv4 interfaces)
994. [ ] Automated air-gapped offline server test (verifying 0s stalls when internet is unreachable)
995. [ ] Automated multi-timezone (UTC, EST, JST, DST-transition) daily rollover & midnight check-in test
996. [ ] Automated locale/UTF-8 environment test (`LC_ALL=C`, `en_US.UTF-8`, non-ASCII log paths)
997. [ ] Automated release artifact verification (no `._*`, no `.DS_Store`, no secrets, valid permissions)
998. [ ] Automated semantic-version consistency check across `Config.pm`, `CHANGELOG.md`, and tarball
999. [ ] Automated cPanel AppConfig validator check (`whm/trapguard.conf` syntax & icon dimensions)
1000. [ ] Quarterly disaster-recovery game-day drill verifying full Master rebuild from backup in <5 minutes
