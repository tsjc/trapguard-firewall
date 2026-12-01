# TrapGuard — 500 Concrete Engineering & Security Improvements Catalog

A structured 500-point engineering catalog across 10 core domains (50 items per domain).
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
41. [ ] Distributed `/24` subnet-level coordinated low-and-slow burst detection
42. [ ] `wp-login.php` & `xmlrpc.php` stateful credential-stuffing velocity detector
43. [ ] HTTP method anomaly detector (unsolicited `PROPFIND`/`TRACE`/`TRACK` storms)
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
132. [ ] Native `firewalld` rich-rule / ipset backend driver
133. [ ] Native `ufw` backend driver for Ubuntu servers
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
281. [ ] Dark/Light theme switcher persisted in `localStorage`
282. [ ] Interactive world attack-origin choropleth map (offline GeoIP MMDB + inline SVG)
283. [ ] ASN & ISP organization lookup enrichment on `/ip/<IP>` pages
284. [ ] WHOIS / RDAP Abuse Contact link on every `/ip/<IP>` dossier
285. [ ] Automated AbuseIPDB / X-ARF abuse report generator button on dossiers
286. [ ] STIX 2.1 / TAXII 2.1 threat-intelligence feed endpoint (`/feeds/stix2.json`)
287. [ ] MikroTik RouterOS `/ip firewall address-list` export feed (`/feeds/mikrotik.rsc`)
288. [ ] BSD `pf` / OPNsense / pfSense alias feed (`/feeds/pf.txt`)
289. [ ] DNSBL / RBL (`rbl.trapguardfirewall.com`) lightweight responder daemon
290. [ ] Public API key tiering for high-volume commercial threat-intel consumers
291. [ ] Server-Sent Events (`/api/stream`) live attack ticker on homepage
292. [ ] Cached static-file feed pre-rendering (zero PHP overhead under 10k req/s feed fetches)
293. [ ] ETag / `If-None-Match` 304 Not Modified support on all feeds (saves 95% bandwidth)
294. [ ] Gzip/Brotli pre-compressed feed responses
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
329. [ ] Prometheus `/metrics` exporter for `trapguardd` (lines/sec, bans/sec, queue depth, RSS memory)
330. [ ] OpenRC & SysVinit init scripts for Alpine / Devuan / legacy Linux distributions
331. [ ] Automatic daemon self-update command (`trapguard-ctl upgrade`) with SHA-256 signature verification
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
385. [ ] Per-domain protection dashboard showing which hosted sites receive the most attacks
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
398. [ ] One-click diagnostic support bundle generator (`trapguard-ctl bundle`, auto-redacting secrets)
399. [ ] Scheduled maintenance window mode (temporarily switches to dry-run during migrations)
400. [ ] Mobile-first PWA manifest for `trapguardfirewall.com` and `trapguard-web`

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
450. [ ] CLI curl one-liner installer (`curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash`)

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
487. [ ] Threat model & security architecture whitepaper (`SECURITY.md` + responsible disclosure policy)
488. [ ] Architecture decision records (`docs/adr/`) documenting core safety trade-offs
489. [ ] Administrator troubleshooting runbook (CSF conflicts, Cloudflare Real-IP, ModSecurity `.conf` blocks)
490. [ ] Zero-false-positive corpus of 100,000 real benign web URLs verified in CI on every rules update
491. [ ] Automated CVE-to-rule regression suite confirming newly added signatures fire on real PoC payloads
492. [ ] Automated cPanel & DirectAdmin VM nightly install/uninstall idempotency tests
493. [ ] Cryptographic verification tests for HMAC timing-attack resistance
494. [ ] Load-test suite verifying 500 concurrent remote servers checking in at 00:00 UTC
495. [ ] Backup-and-restore disaster recovery verification test
496. [ ] Changelog automation (`CHANGELOG.md`) following Semantic Versioning
497. [ ] Interactive API playground docs page (`/docs/api`) on `trapguardfirewall.com`
498. [ ] Video/GIF quickstart demos for WHM, DirectAdmin, and Standalone installation
499. [ ] Community rule-submission PR template with mandatory false-positive test cases
500. [ ] Bug bounty & security hall-of-fame page (`/security`) on `trapguardfirewall.com`

---

## Post-Audit Addendum — "Ten Senior Engineers" War Room Rounds

Real defects found by adversarial multi-engineer review and **fixed** (each proven by a regression test):

| # | Severity | Defect | Fix |
|---|---|---|---|
| W1 | **Critical (silent)** | Any rule containing `/` but no leading `/` or wildcard (e.g. `cgi-bin/test-cgi`, `uploads/up.php`) compiled as a *basename* type that can never contain a slash → **permanently dead rules** | `RuleEngine` now emits root-or-nested anchored regexes; auditor warns on future dead forms |
| W2 | **Critical** | Master rejected **all query-string attacks** (`UNION SELECT`, `${jndi:`, SSRF) because `log_path_mismatch` compared a query-stripped path to a path that still carried the query | Daemon preserves query on query-rule hits; both Perl+PHP compare through the *same* normalizer |
| W3 | **Critical** | Decoy form `action="tgdecoy…"` 404'd on `https://site/login.php` (relative resolution) | Emitted as root-relative `action="/tgdecoy…"` |
| W4 | High | `ua:cobalt` matched the **Cobalt browser on every Smart TV** → mass false positives | `ua:regex:\bcobalt\b` + audit warning for all `ua:` substrings < 5 chars |
| W5 | High | `ua:httpx` flagged legitimate `python-httpx` API clients | anchored `ua:regex:\bhttpx\s+-\s+open-source` |
| W6 | High | `*//public/index.php/options/general.php` and `*/status?json=` / `*/setup/index.php?step=2` were **dead** (normalization strips `//` and `?`) | Repaired; auditor now detects both dead forms |
| W7 | High | Short UAs (`msf`, `gau`, `xray`, `pupy`, `wig`, `cewl`, `w3af`, `ffuf`, `zmeu`, `l9di`) risked substring collisions | Anchored with `\b…\b` |
| W8 | High | `*.pem` / `*.gpg` banned normal certificate & signature downloads; `files.zip` / `data.zip` banned ordinary asset archives; `._*` banned AppleDouble sidecar requests | Narrowed to `*.crt.bak` etc.; removed ambiguous names |
| W9 | Medium | SQLi query regexes (`sleep(`, `and 1=1`, `cat /etc/`) matched *human* searches like `q=sleep()+function` | Require numeric args (`sleep(5)`, `benchmark(…)`), word boundaries, `waitfor delay` |
| W10 | Medium | `res``olve_appeal('reject')` still unbanned the IP (Perl) while PHP returned early | Reject path returns before `set_ip_status` |
| W11 | Medium | Empty legacy `/admin` + `/wp-admin` dirs orphaned on upgrade | `remove()` prunes a decoy dir only when empty |
| W12 | Medium | `list_days()` re-parsed every daily log on every homepage/admin view (O(all events)) | mtime+size-keyed `daily_summary.json` cache (Perl + PHP) |
| W13 | Medium | Feeds churned because equal `last_ts` sorted non-deterministically → broken `ETag`/`304`, needless client rewrites | Deterministic `last_ts DESC, ip ASC` ordering |
| W14 | Medium | nftables driver stayed "ready" after an external `nft flush` → bans silently failed | Self-heals table/sets and retries once |
| W15 | Medium | Webhook child processes were never reaped (zombie accumulation) | PID registry, `waitpid WNOHANG` each tick, max 4 concurrent |
| W16 | Medium | JSON access logs were skipped entirely (`json` in the ignore list) | `access*.json`/`caddy*`/`traefik*` now watched; config JSON still skipped |
| W17 | Low | `trapguard-honeypot test` probed the obsolete `/admin/<marker>` path and lacked `RuleEngine` import | Probes `/<marker>`; help text updated |
| W18 | Low | Auto-registration was install-only, so an offline install never registered | Daemon retries hourly when `master_auto_register` is on and no token exists |
| W19 | Low | New settings were unreachable from the UI; `webhook_url`/escalation unvalidated | Added toggles/fields (incl. `nftables`) + config validation |
| W20 | Low | Surprise auto-expiry: 90-day decay silently dropped older-but-active IPs | Decay default off (`ip_decay_days = 0`); manual Prune keeps 90-day semantics |
| W21 | Low | Portal lacked the v2 feed/API parity and caching | CSV/nftables/ipset/cidr24/RSS/badge/stats/bulk routes + `ETag`/`304` |
| W22 | Low | `doctor` never checked token hygiene, config mode, or queue backlog | Added permission/token/queue checks |
