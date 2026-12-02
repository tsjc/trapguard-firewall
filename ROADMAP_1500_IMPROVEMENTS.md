# TrapGuard — 1,500 Concrete Engineering & Security Improvements Master Blueprint

A comprehensive 1,500-point engineering & security blueprint across 30 core domains (50 concrete items per domain).
- `[x]` = **Implemented, tested, and shipped** (**388 / 1,500 completed** — verified across 27 test suites and live on `trapguardfirewall.com`).
- `[ ]` = **Planned future roadmap** (**1112 planned** — kernel eBPF/XDP, multi-panel adapters, cloud WAF sync, AI countermeasures & open-source ecosystem).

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
42. [x] `wp-login.php` & `xmlrpc.php` stateful credential-stuffing velocity detector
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
91. [x] Compressed archive (`.gz`) offline forensic log replay mode (`trapguard-ctl replay`)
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
350. [x] Stress-test harness simulating 100k lines/sec mixed legitimate + botnet log replay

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
474. [x] GitHub Actions CI matrix testing Perl 5.26–5.40 + PHP 8.1–8.5 on Ubuntu, Debian, AlmaLinux, Rocky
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
539. [x] Whitelist conflict explainer (`trapguard-ctl why-allowed <IP>`)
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
588. [x] One-click WHM 'Test Detection Safely' simulator (dry-run synthetic log replay)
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
621. [x] Interactive Rule Playground on `/rules` (test any URL safely in browser against live 662 rules)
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
715. [x] Session-cookie replay & credential-stuffing spray detector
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
838. [x] CLI offline forensic log replay (`trapguard-ctl replay /var/log/nginx/access.log.1.gz`)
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
879. [x] Automated `/.well-known/security.txt` (RFC 9116) signed with PGP key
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
958. [x] GitHub Actions CI matrix running `prove -l t/` across Perl 5.26, 5.32, 5.36, 5.38, 5.40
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

---

## Domain 21 — Zero-Latency Engine Optimization, Prefilters, Tries & CPU/RAM Efficiency (1001–1050)

1001. [x] Single-pass chunked combined prefilter regexes skipping 99.9% of benign requests in one scan (`RuleEngine.pm`)
1002. [x] Unwrapped Perl regex alternation compiling literal rule sets into Perl 5's native C-level TRIE optimizer
1003. [x] O(1) first-segment prefix hash map (`_prefix_map`) for leading-slash directory trap rules (`/.git/`, `/vendor/`)
1004. [x] Zero-allocation ultra-fast URL path pass-through for clean normalized relative URLs (`normalize_url_path`)
1005. [x] Single-pass URL normalization shared between Daemon behavioral checks and `RuleEngine::match_fast()`
1006. [x] Eliminated per-request closure allocation inside `RuleEngine::explain()` hot loop
1007. [x] IP-first fast-path regex ordering in `LogParser.pm` avoiding vhost backtracking on 95%+ of Combined logs
1008. [x] Pre-compiled `qr//` regex constants across `LogParser.pm` eliminating runtime regex recompilation
1009. [x] Bounded LRU path-to-domain inference cache (`%DOMAIN_PATH_CACHE`) skipping repeated `basename()` work
1010. [x] Hot/Cold file activity tiering in `LogWatcher.pm` cutting idle `stat()` syscalls by 75–80% on 500-site servers
1011. [x] Skip query-string extraction entirely when `index($raw_target, '?') < 0`
1012. [x] Skip percent-decoding completely when neither `%` nor `\x` appears in the raw URL
1013. [ ] Optional pure-Perl Aho-Corasick state machine for 1,000+ literal User-Agent signatures in O(n) time
1014. [ ] Bloom filter pre-screen in front of `allowlist.conf` for deployments with >50,000 whitelisted CIDRs
1015. [ ] Integer-packed 32-bit binary search tree for IPv4 CIDR lookups (sub-microsecond `is_protected`)
1016. [ ] 128-bit prefix trie (`pack('B128')`) for IPv6 CIDR matching across 10,000+ ranges
1017. [ ] Linux `inotify` optional fast-path (`Sys::Syscall` / `inotify_init1`) for zero-poll instant log wake-up
1018. [ ] BSD/macOS `kqueue` optional backend for zero-poll local testing and FreeBSD servers
1019. [ ] Zero-copy `sysread` ring buffer per active log file eliminating intermediate line copies
1020. [ ] Batch firewall insertion coalescing burst bans into single atomic `nft -f -` or `ipset restore` transactions
1021. [ ] Compiled bytecode cache of `rules.conf` + `master_rules.conf` skipping parse time on rapid restarts
1022. [ ] String interning for repeated domain names and rule strings across behavioral hash maps
1023. [ ] Fixed-size circular buffer for `_ban_times` circuit breaker avoiding `grep` array reallocation
1024. [ ] Per-file adaptive `READ_CHUNK_SIZE` scaling from 4 KiB (quiet logs) to 256 KiB (DDoS floods)
1025. [ ] Lazy `JSON::PP` encoder singleton reuse instead of instantiating `JSON::PP->new` per event
1026. [ ] Fast static-extension short-circuit for 200/304 `.webp/.woff2/.png/.mp4` with clean browser UAs & no query
1027. [ ] Binary-packed CIDR cache file (`/var/lib/trapguard/ip_guard.cache`) for instant daemon cold boot
1028. [ ] Sub-millisecond `status.json` dirty-flag writer skipping atomic disk writes when zero counters changed
1029. [ ] Zero-fork Unix-socket webhook dispatcher worker eliminating `fork()` copy-on-write spikes under alerts
1030. [ ] Lock-free single-writer append buffer for `blocks.jsonl` flushing every 250ms or 10 events
1031. [ ] Compact integer epoch storage in behavioral sliding windows reducing Perl SV memory overhead by 60%
1032. [ ] Periodic `malloc_trim` / hash-bucket shrink check after massive DDoS floods subside
1033. [ ] Per-rule match timing profiler (`trapguard-ctl profile-rules`) spotting any rule exceeding 50us
1034. [ ] Auto-reorder individual rules inside prefilter chunks by empirical hit frequency (hot rules checked first)
1035. [ ] Deduplicate overlapping CIDR ranges automatically on `IP.pm` load using prefix coalescing
1036. [ ] Short-circuit `LogParser` on healthcheck/internal loopback lines before allocating entry hashrefs
1037. [ ] Streaming gzip/zstd log reader in `trapguard-ctl replay` for analyzing rotated `.gz`/`.zst` archives directly
1038. [ ] Multi-worker `replay --jobs N` parallel log simulator saturating multi-core CPUs on 50 GB logs
1039. [ ] Incremental `blocks.jsonl` summary index file avoiding full JSONL scans in WHM/DirectAdmin UI
1040. [ ] Zero-copy memory-mapped `mmap` option for reading high-volume NVMe access logs (>100k req/s)
1041. [ ] Compact binary telemetry ring buffer for 1-second resolution CPU/RAM/EPS sparklines
1042. [ ] Dynamic regex chunk auto-tuning based on compiled rule count and Perl version
1043. [ ] Pre-screen `HTTP/0.9` / malformed request lines with cheap `index()` before regex extraction
1044. [ ] Reusable pre-allocated scratch buffers in `MasterClient` queue compaction
1045. [ ] Fast `stat` batching grouping rotation checks by parent directory mtime before per-file inode checks
1046. [ ] Avoid calling `gmtime`/`strftime` on debug logs when `log_level` is `info` or `warn`
1047. [ ] Automatic pruning of cold zero-byte domlogs above `max_open_files * 0.85` keeping active sites prioritized
1048. [ ] Built-in micro-benchmark suite comparing `LogParser`, `RuleEngine`, and `IP.pm` latency percentiles (p50/p95/p99)
1049. [ ] Optional `XS` acceleration auto-detection (use `Cpanel::JSON::XS` when already installed by cPanel, fall back to `JSON::PP`)
1050. [ ] Zero-allocation IPv4 dotted-quad validator using bitwise integer arithmetic instead of regex

---

## Domain 22 — Non-Invasive Operations, Adaptive Polling, Zero-Touch Safety & Graceful Degradation (1051–1100)

1051. [x] Adaptive idle-aware polling (`adaptive_polling: true`) smoothly relaxing sleep up to `idle_poll_max_ms` during quiet hours
1052. [x] Instant snap-back from idle sleep to full-speed `poll_interval_ms` on the very first incoming log line
1053. [x] Non-invasive CPU courtesy via configurable `daemon_nice` (+5 default) so TrapGuard never competes with Apache/MySQL/PHP
1054. [x] Strict bounded GC across all v4 behavioral maps (`_login_brute`, `_auth_spray`, `_cross_domain`, `_subnet_burst`)
1055. [x] 100% read-only `trapguard-ctl replay <access.log>` simulator letting admins audit rules before enabling bans
1056. [x] Live efficiency & resource dashboard via `trapguard-ctl top` (RSS MiB, adaptive poll ms, fast-path savings, top rules)
1057. [x] Zero web-server restart architecture: pure passive access-log tailing with zero inline HTTP proxy latency
1058. [x] Zero-footprint `/login.php` decoy auto-skipping WordPress and any existing login/admin surface
1059. [ ] Automatic Linux `ionice -c 3` (idle I/O class) support inside systemd unit so log reads never delay database I/O
1060. [ ] Dynamic load-average governor pausing non-critical background syncs when 1-min load exceeds `nproc * 2`
1061. [ ] Soft memory ceiling watchdog (`max_rss_mib`) flushing non-essential caches before systemd `MemoryMax` ever triggers
1062. [ ] Graceful auto-shadow mode for 24h after fresh install with one-click promote to Active after zero-FP summary
1063. [ ] Self-healing firewall dry-run fallback if kernel netfilter modules are temporarily unavailable inside containers
1064. [ ] Automatic SSH/WHM admin-session IP auto-pinning (reads active `who` / `SSH_CLIENT` IPs into ephemeral allowlist)
1065. [ ] One-command `trapguard-ctl pause 15m` temporary maintenance pause with automatic self-resume timer
1066. [ ] Read-only config drift detector alerting if an external tool modified `/etc/trapguard/config.json`
1067. [ ] Atomic config snapshot & one-command `trapguard-ctl rollback` restoring last known-good config + rules
1068. [ ] Disk-space guard halting `blocks.jsonl` and `trapguard.log` writes if `/var` drops below 2% free space
1069. [ ] Non-invasive `systemd` `CPUQuota=15%` and `MemoryHigh=64M` resource envelopes in shipped unit files
1070. [ ] Zero-downtime blue/green daemon handoff preserving open log byte-offsets across binary upgrades
1071. [ ] Persisted log-offset checkpoint file on clean `SIGTERM` preventing re-scan gaps during quick restarts
1072. [ ] Automatic exclusion of `/var/log/trapguard/` and panel CGI logs from accidental watch-dir recursion
1073. [ ] Silent backoff on unreadable/permission-denied log files (log once per hour instead of flooding `trapguard.log`)
1074. [ ] Automatic detection of `systemd-journald` rate-limiting to avoid noisy journal output
1075. [ ] Built-in firewall-rule ceiling (`max_active_firewall_rules`) automatically evicting oldest temporary bans when full
1076. [ ] Non-destructive CSF integration verifying `csf.deny` line count against `DENY_IP_LIMIT` before appending
1077. [ ] Safe Imunify360 coexistence mode deferring duplicate IP inserts when Imunify already holds a matching drop
1078. [ ] Automatic detection of cloud NAT gateways / reverse proxies warning if >60% of traffic arrives from one IP
1079. [ ] Zero-touch AutoSSL / Let's Encrypt / Sectigo / ZeroSSL challenge-path immunity baked into engine
1080. [ ] Safe `uninstall.sh --keep-data` mode preserving allowlists and custom rules during OS migrations
1081. [ ] Zero-dependency health probe script (`/usr/local/trapguard/bin/trapguard-ctl health --quiet`) for Nagios/Zabbix/Monit
1082. [ ] Automatic ban-rate anomaly auto-brake: if bans jump 10x above 7-day baseline, switch to dry-run & alert admin
1083. [ ] Per-domain opt-out toggle (`domain:example.com:*`) via single CLI command `trapguard-ctl exclude-domain`
1084. [ ] Non-invasive read-only honeypot audit mode reporting eligible docroots without planting any files
1085. [ ] Automatic file-descriptor `RLIMIT_NOFILE` check warning before `max_open_files` approaches kernel soft limit
1086. [ ] Zero-lockout self-test verifying server's own public egress IPv4/IPv6 is present in `IP.pm` protections
1087. [ ] Graceful handling of NFS/FUSE/autofs mounts via `statfs` filesystem-type filtering during log discovery
1088. [ ] Zero-write live-CD / immutable-root compatibility putting all mutable state strictly under `/var/lib/trapguard`
1089. [ ] Automatic cPanel/DirectAdmin backup window awareness reducing rescan frequency during nightly `pkgacct` runs
1090. [ ] Configurable quiet hours for non-critical webhook notifications while keeping firewall blocking 24/7
1091. [ ] Per-driver command timeout jitter & zombie cleanup preventing hung `iptables`/`csf` subprocesses
1092. [ ] Automatic detection of read-only `/etc` containers with clean fallback to `/var/lib/trapguard/config.json`
1093. [ ] Built-in `trapguard-ctl diff-config` showing only settings changed from safe built-in defaults
1094. [ ] Zero-impact dry-run A/B comparison logging what newly proposed rules would catch alongside live rules
1095. [ ] Automatic pruning of stale `/var/lib/trapguard/master_queue.jsonl` entries older than 7 days during extended outages
1096. [ ] Safe signal coalescing preventing rapid double-`SIGHUP` storms from overlapping reloads
1097. [ ] Automatic verification that `trapguardd` never binds any public network port (zero attack surface)
1098. [ ] Optional `seccomp-bpf` / `PrivateDevices=yes` / `ProtectSystem=strict` systemd sandboxing profile
1099. [ ] Built-in `trapguard-ctl self-check` verifying file permissions, symlinks, firewall availability, and zero false positives
1100. [ ] One-click `Emergency Unban All TrapGuard Bans` safety valve in WHM/DirectAdmin/Standalone UI & CLI

---

## Domain 23 — Modular Rule Categories, Custom Sections, Opt-In Packs & Rule Lifecycle Governance (1101–1150)

1101. [x] Declarative `# @section <slug> | <Title> | <on|off> | <Description>` syntax in `rules.conf` (100% backwards-compatible)
1102. [x] 12 built-in toggleable Master rule categories (`env_secrets`, `ssh_keys`, `wordlists`, `cms_backups`, `db_dumps`, `site_archives`, `vcs_dev`, `java_containers`, `cve_webshells`, `editor_swap`, `query_exploits`, `offensive_scanners`)
1103. [x] Opt-in `ai_scrapers` category (`# @rule ...`, default OFF) letting admins 1-click block GPTBot, ClaudeBot, PerplexityBot, Bytespider & CCBot
1104. [x] Persistent `disabled_categories` and `enabled_categories` in `config.json` surviving daily Master rule syncs
1105. [x] Custom user-defined sections (`# @section my_app | ...`) in local `rules.conf` toggleable ON/OFF alongside Master categories
1106. [x] WHM / DirectAdmin / Standalone UI interactive Category Toggle Grid with live rule counts, badges, and instant SIGHUP hot-reload
1107. [x] WHM / DirectAdmin / Standalone UI 'Create Custom Rule Section' + section-aware 'Quick Add Custom Rule' forms
1108. [x] CLI `trapguard-ctl categories [list|enable <slug>|disable <slug>]` for scriptable category management
1109. [x] CLI `trapguard-ctl rules <add|remove> <pattern> [--section <slug>]` for clean local rule authoring
1110. [x] Per-rule category attribution returned by `RuleEngine::explain()`, `match()`, and `replay` category breakdowns
1111. [x] Public Master API `GET /api/rules/categories` exposing structured category metadata and rule counts
1112. [ ] Opt-in `wordpress_strict` category blocking `xmlrpc.php`, `readme.html`, `/wp-json/wp/v2/users` for hardened WP hosts
1113. [ ] Opt-in `devops_exposures` category blocking `/.github/workflows/*`, `composer.lock`, `docker-compose.yml`, `swagger.json`
1114. [ ] Opt-in `crypto_miners` category catching Stratum/XMRig/Coinhive proxy probes and webminer loader paths
1115. [ ] Opt-in `iot_router_exploits` category catching Mirai/Gafgyt/HNAP1/GPON/Boa router botnet sweeps
1116. [ ] Opt-in `api_abuse` category catching unauthenticated GraphQL introspection, Swagger fuzzing & SOAP/WSDL probes
1117. [ ] Per-category custom action override (e.g., `ai_scrapers` -> temporary 24h ban; `cve_webshells` -> permanent ban)
1118. [ ] Per-category hit threshold override (e.g., `editor_swap` requires 2 hits; `env_secrets` bans on 1 hit)
1119. [ ] Per-domain category overrides (`domain_categories` map allowing agency staging domains to relax `vcs_dev`)
1120. [ ] Rule expiration dates (`# @expires 2027-06-01`) automatically retiring temporary hotfix rules
1121. [ ] Inline rule comments & CVE metadata tags (`# cve=CVE-2025-30208 severity=critical`) displayed in UI & alerts
1122. [ ] Custom rule-pack import/export (`trapguard-ctl rules export-pack mypack.conf` / `import-pack`)
1123. [ ] Signed community rule-pack subscription URLs (`extra_rule_feeds`) verified by SHA-256 or Ed25519
1124. [ ] Rule hit-count leaderboard (`trapguard-ctl rules stats`) showing which rules catch real attacks vs 0-hit rules
1125. [ ] Dead-rule detector identifying custom rules shadowed by broader Master rules or exclusions
1126. [ ] Interactive category-level diff preview before applying a newly synced Master rule update
1127. [ ] Pinning a Master rules version (`master_rules_pin_sha256`) for change-controlled enterprise environments
1128. [ ] Per-category dry-run shadow mode (`shadow_categories: ['ai_scrapers']`) logging matches without banning
1129. [ ] One-click 'Suppress This Rule' button directly inside the Activity / Blocks table row
1130. [ ] One-click 'Exclude This Path on This Domain' button directly from any block event row
1131. [ ] Automated rule conflict linter checking if an exclusion completely neutralizes an active custom rule
1132. [ ] Rule authoring wizard in UI translating sample attacker URLs into minimal safe rules automatically
1133. [ ] Multi-file drop-in directory `/etc/trapguard/rules.d/*.conf` for Ansible/Puppet/Chef config management
1134. [ ] Multi-file drop-in directory `/etc/trapguard/allowlist.d/*.conf` for per-team IP whitelists
1135. [ ] Multi-file drop-in directory `/etc/trapguard/exclusions.d/*.conf` for per-vhost exclusions
1136. [ ] Rule pack presets ('Hosting Safe Default', 'WordPress Fortress', 'API Strict', 'Anti-AI-Harvest', 'Paranoid')
1137. [ ] Automated CVE-to-rule release notes linking each new Master rule commit to NVD/CISA KEV advisories
1138. [ ] Rule-category filter pills and search box on the public `https://trapguardfirewall.com/rules` page
1139. [ ] Per-category downloadable feed URLs (`/feeds/rules.txt?categories=env_secrets,cve_webshells`)
1140. [ ] Rule test-case annotations (`# @test-match /.env`, `# @test-safe /about`) verified automatically by `audit-rules`
1141. [ ] JSON Schema validation for `config.json` with human-readable fix suggestions on typo'd keys
1142. [ ] Built-in rule-category migration helper mapping renamed slugs seamlessly across major releases
1143. [ ] Git-backed local `/etc/trapguard` audit trail recording every UI/CLI rule edit with timestamp and operator
1144. [ ] Per-rule rate-limit tagging distinguishing single-hit critical exploits from noisy scanner sweeps
1145. [ ] Rule effectiveness score computed across fleet telemetry (unique attacker IPs caught / false-appeal rate)
1146. [ ] Auto-quarantine any newly synced Master rule that triggers >5% of total traffic on a server within 5 minutes
1147. [ ] Support for negative lookahead exclusions inside custom sections (`!exclude:/my-safe-path`)
1148. [ ] Support for HTTP-method-scoped custom rules (`method:POST:/api/legacy-upload`)
1149. [ ] Support for status-code-scoped custom rules (`status:404:*.php` catching PHP probes only when file doesn't exist)
1150. [ ] Visual Rule Coverage Matrix in UI showing active protection across OWASP Top 10 & MITRE ATT&CK Initial Access

---

## Domain 24 — High-Precision Behavioral Threat Detection (1151–1200)

1151. [x] Stateful Login POST Credential-Stuffing Detector (`login-brute:<N>-posts/<W>s`) protecting `/wp-login.php`, `/administrator/index.php`, `/user/login`, `/login`
1152. [x] Stateful WordPress XML-RPC POST Multicall Brute-Force Detector (`xmlrpc-brute:<N>-posts/<W>s`)
1153. [x] HTTP 401 Basic/Bearer Auth-Spray Detector (`auth-spray:<N>-401s/<W>s`) catching automated token guessing
1154. [x] Shared-Hosting Cross-Domain Mass-Scanner Correlation (`cross-domain-scan:<N>-domains/<W>s`) catching IPs throwing 404/403 across >=4 customer domains in 60s
1155. [x] Fake Googlebot / Fake Bingbot User-Agent Spoofing Detector verified against official 59 Googlebot & 29 Bingbot CIDRs
1156. [x] Full Master anti-fraud LogWatcher proof verification & threat categorization for all v3/v4 behavioral rules (Perl + PHP)
1157. [x] Per-rule top-hit session telemetry (`top_rules` in `status.json`) and behavioral counters (`login_brutes`, `auth_sprays`, `cross_domain_scans`)
1158. [ ] Adaptive 404-to-200 ratio anomaly detector flagging IPs with >90% error rate across >=25 unique paths
1159. [ ] Low-and-slow credential-stuffing tracker correlating slow 1-req/min `/wp-login.php` POST floods over 30-minute windows
1160. [ ] Distributed `/24` & IPv6 `/48` coordinated login-brute correlation across rotating residential proxies
1161. [ ] HTTP/1.0-only modern-browser UA mismatch detector (automated bots claiming Chrome 130 over HTTP/1.0)
1162. [ ] Empty-Referer + zero-asset-fetch POST form-spammer behavioral fingerprint
1163. [ ] Headless-scraper pagination velocity detector (crawling >60 sequential `?page=N` URLs/min without CSS/JS fetches)
1164. [ ] WP-Cron & `/wp-admin/admin-ajax.php` denial-of-service flood detector
1165. [ ] Magento/WooCommerce card-testing checkout velocity detector (rapid POSTs to `/wc-ajax=checkout`)
1166. [ ] Open-proxy / CONNECT / absolute-URI relay abuse detector across non-standard ports
1167. [ ] Slowloris / HTTP 408 Request Timeout flood detector catching connection-exhaustion attacks
1168. [ ] HTTP 400 Bad Request malformed-framing / HTTP request-smuggling (`CL.TE` / `TE.CL`) burst detector
1169. [ ] Fake Applebot / Fake DuckDuckBot / Fake YandexBot / Fake LinkedInBot spoofing verification
1170. [ ] SSH/FTP/Exim/Dovecot optional companion auth-log correlation for multi-protocol attacker scoring
1171. [ ] WordPress comment-spam POST burst detector (`/wp-comments-post.php` >10 POSTs/60s)
1172. [ ] Contact-form / registration endpoint abuse velocity detector (`/register`, `/signup`, `/wp-signup.php`)
1173. [ ] URL path-entropy detector flagging randomized fuzzing strings (`/a9f3k2m8p1q7.php`) returning 404 storms
1174. [ ] Sequential numeric ID enumeration / IDOR scraper detector (`/api/users/1001..1050` in <10s)
1175. [ ] PHP file-upload probe correlation (POST to upload endpoints immediately followed by GET to `/uploads/*.php`)
1176. [ ] SQLi timing-probe detector spotting repeated 5s+ response durations on identical query endpoints
1177. [ ] GraphQL depth/alias batching & `__schema` introspection flood detector
1178. [ ] REST API 429 rate-limit repeat-offender auto-escalation into kernel firewall drop
1179. [ ] TLS/SNI hostname mismatch & direct-to-IP raw-scanner detection (hitting server IP without valid `Host` header)
1180. [ ] WebDAV / `PROPFIND` / `MKCOL` / `MOVE` / `SEARCH` verb abuse detector
1181. [ ] Suspicious `X-Forwarded-For` header spoofing / injection payload detector (when logged)
1182. [ ] Repeated 500/502/503 crash-inducing fuzzing payload correlation (protecting fragile PHP apps from DoS)
1183. [ ] Session-fixation & cookie-stuffing query parameter anomaly detector
1184. [ ] Automated vulnerability-scanner cadence detector (fixed inter-arrival periodicity <5ms jitter)
1185. [ ] DNS-rebind & SSRF callback-domain detector (`*.oastify.com`, `*.interact.sh`, `*.burpcollaborator.net`, `*.canarytokens.com`)
1186. [ ] Container-escape & Kubernetes API probe detector (`/api/v1/namespaces/default/secrets`, `/var/run/secrets/kubernetes.io`)
1187. [ ] Cloud-function & serverless SSRF probe detector (`/2018-06-01/runtime/invocation/next`)
1188. [ ] Laravel/Symfony/Rails debug-bar & profiler exposure probes (`/_profiler/`, `/__clockwork/`, `/telescope/requests`)
1189. [ ] Next.js / Nuxt / SvelteKit SSR payload smuggling & middleware-bypass header probes
1190. [ ] Multi-stage attack chain correlation (recon probe + CVE attempt from same `/24` -> instant `/24` temp block)
1191. [ ] Honeypot `robots.txt` invisible trap-link correlation (only scanners ignoring `Disallow:` hit it)
1192. [ ] Honeypot dynamic per-vhost decoy endpoint rotation preventing attacker wordlist blocklisting
1193. [ ] Adaptive per-server threshold auto-calibration based on 7-day rolling normal traffic profile
1194. [ ] Zero-byte / huge-POST body flood detector from access log byte-length column
1195. [ ] WebSocket handshake flood detector (`101`/`400` storms on `/ws` or `/socket.io`)
1196. [ ] gRPC reflection & unauthenticated service-enumeration probe detector
1197. [ ] Cache-busting query-string DoS detector (same path hit 50x/10s with randomized `?cb=...` params)
1198. [ ] Multi-signal composite threat score (0–100) combining static match, burst rate, UA rarity, and Master reputation
1199. [ ] Automatic repeat-offender escalation from IPv4 `/32` to temporary `/24` when >=8 distinct IPs in same `/24` are banned
1200. [ ] Explainable behavioral verdict logs recording the exact window, count, and sample paths that triggered every ban

---

## Domain 25 — Zero-False-Positive Crawler, Webhook, CDN & Enterprise Integration Safety (1201–1250)

1201. [x] Expanded 54-case benign canary corpus in `RuleEngine::audit_rules()` covering DuckDuckBot, PayPal IPN, GitHub-Hookshot, Next.js, WooCommerce, GraphQL, Prometheus & Let's Encrypt
1202. [ ] Built-in verified official IP ranges for DuckDuckBot, Applebot, Stripe Webhooks, PayPal IPN, and GitHub Webhooks
1203. [ ] Built-in Fastly, Akamai, CloudFront, BunnyCDN, Sucuri, and Imperva CDN edge IP protection lists
1204. [ ] Automated reverse-DNS + forward-DNS (FCrDNS) verification cache for search crawlers (`.googlebot.com`, `.search.msn.com`, `.applebot.apple.com`)
1205. [ ] Automatic `trapguard-ctl sync-cdn` refreshing Cloudflare + Fastly + CloudFront + BunnyCDN IP lists in one command
1206. [ ] Automatic `trapguard-ctl sync-webhooks` refreshing official Stripe, GitHub, Shopify, Twilio & Slack webhook CIDR ranges
1207. [ ] UptimeRobot, Pingdom, BetterStack, HetrixTools, and StatusCake monitoring IP auto-protection pack
1208. [ ] Automatic cPanel/WHM Reseller & Root login IP auto-allowlisting from `/usr/local/cpanel/logs/login_log`
1209. [ ] Automatic DirectAdmin admin login IP auto-allowlisting from `/var/log/directadmin/login.log`
1210. [ ] Automatic Office/VPN dynamic DNS hostname allowlist (`allow_hostnames: ['office.example.com']`) refreshed every 10m
1211. [ ] ASN-level allowlisting (`allow_asns`) for enterprise corporate networks and upstream hosting providers
1212. [ ] Interactive false-positive triage helper (`trapguard-ctl investigate <ip>`) showing logs, rule, category, and one-click fix
1213. [ ] Automatic detection of `X-Real-IP` / `CF-Connecting-IP` misconfiguration alerting before real visitors could share a proxy IP
1214. [ ] Built-in protection for Kubernetes ingress controllers, Docker bridge networks, and Tailscale/WireGuard (`100.64.0.0/10`) CGNAT ranges
1215. [ ] Built-in protection for AWS EC2/VPC internal metadata & healthcheck ranges (`169.254.0.0/16`)
1216. [ ] Built-in protection for DigitalOcean, Linode, Hetzner, and Vultr internal load-balancer probes
1217. [ ] Verified OAuth/OIDC callback path protection (`/oauth/callback`, `/auth/callback`, `/saml/acs`) in canary corpus
1218. [ ] Verified payment & e-commerce webhook path protection (`/wc-api/`, `/stripe/webhook`, `/ipn`, `/webhooks/`)
1219. [ ] Automatic WordPress Multisite & WooCommerce REST route awareness in `audit_rules()`
1220. [ ] Automatic Magento 2, Shopify Headless, Drupal, Joomla, Laravel, and Next.js benign route canary suite
1221. [ ] Zero-FP regression gate in CI blocking any Master rule PR that triggers on a 500-URL real-world benign crawl corpus
1222. [ ] Allowlist expiration dates (`203.0.113.5  # Contractor expires:2026-12-31`) auto-expiring temporary admin exceptions
1223. [ ] Automatic Imunify360, BitNinja, and CrowdSec whitelist import on startup & reload
1224. [ ] Automatic ModSecurity whitelist rule awareness preventing double-action friction
1225. [ ] Soft-ban / CAPTCHA-challenge integration hook for edge proxies (Cloudflare Turnstile / NGINX Lua challenge)
1226. [ ] Per-country safety override preventing accidental blocking of local domestic office/ISP networks
1227. [ ] Automatic detection & protection of server's own IPv6 `/64` allocation from `ip -6 addr`
1228. [ ] Automatic protection of all `/etc/resolv.conf` upstream DNS resolvers and NTP peers
1229. [ ] Automatic protection of cPanel DNS Cluster peer IPs (`/var/cpanel/cluster/root/config/`)
1230. [ ] Automatic protection of JetBackup, Acronis, R1Soft, and Borg remote backup server IPs
1231. [ ] Automatic protection of Plesk & WHMCS billing/API integration IPs
1232. [ ] Safe-mode rule staging: test new custom rules for N hours in log-only mode before auto-activating
1233. [ ] False-positive appeal feedback loop from `trapguardfirewall.com` automatically flagging noisy Master rules
1234. [ ] One-click 'Undo Ban & Whitelist Forever' action in WHM / DirectAdmin / Standalone UI
1235. [ ] Pre-ban sanity check refusing to ban >5% of active unique hourly visitors on any single domain
1236. [ ] Multi-CDN Real-IP auto-configurator extending `CloudflareRealIP.pm` to BunnyCDN, Fastly, and AWS CloudFront
1237. [ ] Automated test verifying zero real Googlebot/Bingbot/Applebot IPs ever exist in published Master feeds
1238. [ ] Automated test verifying zero Cloudflare edge IPs ever exist in published Master feeds
1239. [ ] Automated test verifying zero RFC1918/CGNAT/loopback/bogon IPs ever exist in published Master feeds
1240. [ ] Built-in Bogon/Martian IP filter preventing polluted `X-Forwarded-For` headers from poisoning logs
1241. [ ] Transparent `X-TrapGuard-Reason` structured audit entry for every protected-IP skip
1242. [ ] Per-domain allowlist support (`domain:shop.example.com:203.0.113.0/24`) for B2B partner APIs
1243. [ ] Safe handling of dual-stack clients so IPv4 & IPv6 allowlists stay synchronized when resolved via DNS
1244. [ ] Built-in RFC 5737 documentation IP guard in Master API preventing test-suite IPs from polluting live feeds
1245. [ ] Automated verification of Let's Encrypt multi-perspective validation IPs during ACME renewals
1246. [ ] Safe skip for internal `127.0.0.1` / `::1` PHP-FPM, Varnish, and LiteSpeed cache-warmer requests
1247. [ ] Support for `ignore_user_agents` config list for custom internal synthetic-monitoring probes
1248. [ ] Support for `ignore_paths` quick config array alongside `exclusions.conf`
1249. [ ] Visual Safety Shield score (0–100%) in control panels confirming Cloudflare Real-IP, crawler guards & backups are healthy
1250. [ ] Automated weekly safety digest summarizing protected skips, top blocked categories, and zero-FP health

---

## Domain 26 — Kernel-Level Enforcement, eBPF/XDP, nftables Sets & Sub-Millisecond Dropping (1251–1300)

1251. [ ] Dedicated `ipset` hash:ip + hash:net driver for legacy `iptables` servers (O(1) kernel drop for 100k+ IPs)
1252. [ ] Native `nftables` atomic batch-file loader (`nft -f -`) inserting 500 IPs in <5ms with zero per-IP fork overhead
1253. [ ] Native `nftables` interval sets (`flags interval; auto-merge;`) supporting mixed `/32`, `/24`, and IPv6 `/48` drops
1254. [ ] Native `nftables` per-element kernel counters exporting exact dropped packet & byte counts to Prometheus
1255. [ ] Optional eBPF / XDP drop-map driver (`bpftool map update`) dropping repeat botnet packets at NIC driver wire-speed
1256. [ ] FreeBSD / OpenBSD native `pfctl -t trapguard -T add` firewall driver
1257. [ ] Cloudflare WAF IP Access Rule / Custom List sync driver pushing confirmed server attacks straight to Cloudflare edge
1258. [ ] AWS WAFv2 IP Set & Security Group sync driver for EC2 / ALB deployments
1259. [ ] Hetzner Cloud Firewall API sync driver blocking attackers upstream before traffic reaches the VPS NIC
1260. [ ] DigitalOcean Cloud Firewall API sync driver
1261. [ ] MikroTik RouterOS REST API driver pushing TrapGuard blocks to edge routers in real time
1262. [ ] OPNsense / pfSense alias API sync driver
1263. [ ] NGINX dynamic `geo` / `deny` include file writer with debounced graceful `nginx -s reload`
1264. [ ] HAProxy runtime Admin Socket (`add map /etc/haproxy/trapguard.map <ip> 1`) zero-reload instant blocking
1265. [ ] Caddy Admin API dynamic IP matcher driver
1266. [ ] Traefik dynamic file-provider IP-deny middleware writer
1267. [ ] OpenLiteSpeed / LiteSpeed Enterprise native `.htaccess` / `accessControl` hot-update driver
1268. [ ] Multi-driver fan-out mode (e.g., ban locally in `nftables` AND push to Cloudflare WAF simultaneously)
1269. [ ] Automatic `nftables` table persistence across reboots via `/etc/nftables.d/trapguard.nft`
1270. [ ] Automatic `iptables` / `ipset` state save & systemd `ExecStartPre` restore on server reboot
1271. [ ] Separate IPv4 & IPv6 kernel chains/sets with dual-stack parity verification in `doctor`
1272. [ ] Configurable drop action: `DROP` (stealth blackhole) vs `REJECT --reject-with tcp-reset`
1273. [ ] Optional `nftables` rate-limit / tarpit set (`limit rate 1/minute`) for borderline scraper categories
1274. [ ] Atomic startup firewall reconciliation removing expired temp bans left behind after power loss
1275. [ ] Kernel conntrack flush (`conntrack -D -s <ip>`) immediately severing active keep-alive attacker sockets on ban
1276. [ ] CSF `csf.deny` / `csf.tempban` lock-file contention retry with exponential backoff
1277. [ ] UFW comment-tagged batch cleanup (`trapguard-ctl flush-temp`)
1278. [ ] Firewalld `ipset` backend (faster and cleaner than hundreds of individual rich rules)
1279. [ ] Automatic firewall backend health probe every 5 minutes detecting flushed chains after manual admin reloads
1280. [ ] Self-healing `iptables`/`nftables` chain re-attachment if Docker or UFW reloads and clears custom jumps
1281. [ ] Per-ban port scoping option (block ports 80/443 only vs full-host drop)
1282. [ ] Dry-run firewall transaction log recording exact commands that would have executed
1283. [ ] BGP Flowspec / ExaBGP blackhole announcement exporter for bare-metal hosting providers
1284. [ ] Kubernetes `NetworkPolicy` / Cilium `CiliumClusterwideNetworkPolicy` blocklist exporter
1285. [ ] CrowdSec bouncer-compatible HTTP LAPI mirror endpoint on TrapGuard Master
1286. [ ] Fail2ban native Unix socket client avoiding `fail2ban-client` fork overhead
1287. [ ] Automatic `DENY_IP_LIMIT` tuning suggestion in `trapguard-ctl doctor` for CSF users
1288. [ ] Support for Linux `tc` (traffic control) ingress clsact filter dropping attacker packets pre-netfilter
1289. [ ] Dropped-packet bandwidth savings estimator (`MB/GB saved from attackers`) in UI & Prometheus
1290. [ ] Per-driver integration test harness running inside GitHub Actions Linux containers
1291. [ ] Configurable ban jitter (+/-10% TTL) preventing thundering-herd unbans at exact hourly boundaries
1292. [ ] Firewall state export/import (`trapguard-ctl fw-dump` / `fw-restore`) for seamless server migrations
1293. [ ] Support for Virtuozzo / OpenVZ / LXC unprivileged containers where kernel netfilter is restricted (auto-selects NGINX/Apache deny or Fail2ban)
1294. [ ] Automatic verification that loopback `lo` interface is always `ACCEPT`ed before TrapGuard jump rules
1295. [ ] Automatic verification that established SSH port (`sshd_config Port`) is never blocked for admin IPs
1296. [ ] Kernel drop-counter delta tracking verifying whether banned IPs keep hammering the firewall
1297. [ ] Auto-extend temporary ban TTL if a banned IP keeps sending >100 dropped packets/min while banned
1298. [ ] Clean `uninstall.sh` teardown verifying zero orphaned `nftables` tables, `iptables` chains, or UFW rules
1299. [ ] Zero-privilege dry-run & log-analysis mode running entirely without `root` for CI/security researchers
1300. [ ] Hardware-offloaded NIC XDP driver benchmark report targeting >10M packets/sec drop capacity

---

## Domain 27 — AI Agent, LLM Scraper & Autonomous Scanner Countermeasures (1301–1350)

1301. [x] Dedicated opt-in `ai_scrapers` rule section covering 18 major AI dataset harvesters (`GPTBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `Applebot-Extended`, `Bytespider`, `CCBot`, `Meta-ExternalAgent`, etc.)
1302. [x] Up-to-date offensive AI agent signatures (`ARTEX`, `norma/`, `HexStrike`, `PentestGPT`, `Strix`, `Shannon-Agent`, `ProjectDiscovery`, `Nuclei`)
1303. [ ] Behavioral AI-agent recon fingerprint: sequential probing of `robots.txt` + `sitemap.xml` + `/.env` + `/openapi.json` + `/graphql` within 10 seconds
1304. [ ] Invisible LLM prompt-injection canary trap page inside `/login.php` decoy identifying automated AI browsing agents
1305. [ ] Differentiated policy: allow polite AI search-citation bots while blocking bulk training-dataset harvesters
1306. [ ] ASN-verified AI crawler list separating genuine OpenAI/Anthropic/Perplexity egress IPs from spoofed scrapers
1307. [ ] Fake `GPTBot` / Fake `ClaudeBot` User-Agent spoofing detector
1308. [ ] Headless-browser automation artifact detector (Playwright/Puppeteer/Selenium leak headers when logged)
1309. [ ] LLM RAG-pipeline bulk-markdown/JSON scraper velocity detector (fetching >100 HTML pages/min with zero CSS/img requests)
1310. [ ] Automatic `llms.txt` / `robots.txt` AI-policy generator synced with the admin's `ai_scrapers` category toggle
1311. [ ] Dedicated AI-agent attack analytics widget on `trapguardfirewall.com` tracking offensive AI tool trends
1312. [ ] Real-time signature tracker for emerging open-source autonomous red-team frameworks (CAI, Reaper, AutoGPT-Sec, Villain)
1313. [ ] MCP (Model Context Protocol) accidental public server exposure probe signatures (`/sse`, `/mcp/messages` scanner sweeps)
1314. [ ] Exposed Ollama / vLLM / LiteLLM / OpenWebUI / ComfyUI / Ray dashboard exploit probe signatures (`/api/tags`, `/v1/models`, `/api/jobs`)
1315. [ ] LangChain / Flowise / Dify / n8n / OpenClaw CVE probe signatures
1316. [ ] HuggingFace / Jupyter / MLflow / Gradio / Streamlit exposed-notebook probe signatures
1317. [ ] Vector-DB exposure probe signatures (Qdrant `/collections`, ChromaDB `/api/v1/collections`, Milvus, Weaviate)
1318. [ ] AI-bot residential-proxy swarm detector correlating identical path sequences across >10 unrelated `/24` subnets in 30s
1319. [ ] Zero-asset HTML-only crawl ratio tracker flagging stealth scrapers masquerading as Chrome/Safari
1320. [ ] Adaptive honeypot link injector (optional Apache/NGINX header/footer snippet) invisible to humans, irresistible to scrapers
1321. [ ] Tarpit response profile for aggressive dataset scrapers wasting bot budget instead of immediate 403 retry storms
1322. [ ] Monthly TrapGuard AI Threat Intelligence Report published automatically from anonymized fleet stats
1323. [ ] Per-domain toggle for `ai_scrapers` so blogs can block scraping while public docs stay open
1324. [ ] Automatic tracking of newly announced AI crawler User-Agents via Master daily rules sync
1325. [ ] Detection of automated credential-stuffing bots solving basic JS checks via headless Chrome farms
1326. [ ] Detection of automated WordPress plugin-CVE chaining bots (probing `readme.txt` versions -> immediate exploit POST)
1327. [ ] Detection of cloud-bucket & S3/R2/GCS key harvesting probes (`/.aws/credentials`, `/s3.json`, `/r2-config.json`)
1328. [ ] Detection of `.git/HEAD` -> `.git/index` -> `.git/objects/` multi-request repository dumpers
1329. [ ] Detection of JS sourcemap (`*.js.map`) mass-harvesting bots looking for hardcoded API keys
1330. [ ] Detection of API key / JWT secret brute-forcers hitting `/api/v1/auth` & `/oauth/token`
1331. [ ] Detection of automated subdomain-takeover & dangling-CNAME verification scanners
1332. [ ] Detection of automated Nuclei template-pack bursts (>5 distinct CVE paths from one IP in 15s)
1333. [ ] Detection of Shodan / Censys / BinaryEdge / ZoomEye / Shadowserver research scanners (separate opt-in `research_scanners` category)
1334. [ ] Separate opt-in `seo_crawlers_commercial` category (AhrefsBot, SemrushBot, MJ12bot, DotBot, BLEXBot, DataForSeoBot) for bandwidth-constrained servers
1335. [ ] Bandwidth-saved breakdown by category (Exploit Scanners vs AI Scrapers vs Commercial SEO Bots)
1336. [ ] Interactive 'AI Bot Policy' card in WHM / DirectAdmin / Standalone UI (Allow All / Block Training Only / Block All AI)
1337. [ ] Cloudflare `robots.txt` / Managed AI Labyrinth compatibility check
1338. [ ] Automated verification that `ai_scrapers` NEVER blocks genuine Googlebot, Bingbot, or Applebot search indexing
1339. [ ] JSON feed of active offensive AI-agent IPs (`/feeds/ai-agents.json`) on `trapguardfirewall.com`
1340. [ ] Webhook alert tag `[AI-AGENT]` distinguishing autonomous offensive AI tools from legacy vulnerability scanners
1341. [ ] Fingerprinting of multi-turn fuzzers alternating `GET`/`POST`/`OPTIONS`/`HEAD` on identical probe paths
1342. [ ] Detection of automated GraphQL batch-mutation credential stuffers
1343. [ ] Detection of automated Next.js Server Actions / React RSC payload exploit scanners
1344. [ ] Detection of automated PHP-FPM / FastCGI / CGI-bin argument-injection scanners (CVE-2024-4577)
1345. [ ] Detection of automated GeoServer / Ivanti / PAN-OS / Fortinet / Confluence / SharePoint zero-day sweeps
1346. [ ] Detection of automated Docker Registry / Harbor / GitLab Runner token probe sweeps
1347. [ ] Detection of automated Prometheus / Grafana / Kibana / Redis / Memcached / Elasticsearch HTTP proxy probes
1348. [ ] Detection of automated Web3 / RPC / JSON-RPC (`eth_accounts`, `admin_nodeInfo`) wallet-drainer scanners
1349. [ ] Community-submitted AI-bot signature review queue with automated false-positive canary gating
1350. [ ] Zero-day emergency rule fast-track pushing critical CISA KEV signatures to opting-in fleets within 15 minutes

---

## Domain 28 — Shared Hosting, Multi-Tenant Panel & Cloud-Native Isolation (1351–1400)

1351. [ ] Plesk Obsidian native extension package (`plesk-ext-trapguard.zip`) with native Plesk sidebar UI
1352. [ ] CyberPanel native plugin module with OpenLiteSpeed vhost auto-discovery and OLS restart-free config
1353. [ ] HestiaCP / VestaCP native web-panel integration tab & installer hook
1354. [ ] Virtualmin / Webmin native Perl `.wbm.gz` module reusing `TrapGuard::UI`
1355. [ ] aaPanel / BT Panel native plugin wrapper
1356. [ ] CloudPanel v2 integration auto-discovering `/home/*/logs/nginx` safely
1357. [ ] Enhance Control Panel & RunCloud server integration adapters
1358. [ ] cPanel End-User (non-root) read-only security widget showing attacks blocked for *their* own domain only
1359. [ ] DirectAdmin User-level read-only security widget filtered strictly to that customer's domains
1360. [ ] WHM Reseller-level scoped dashboard showing only accounts owned by that reseller
1361. [ ] WHMCS addon module displaying server TrapGuard health & monthly blocked-attack badges in client area
1362. [ ] Per-cPanel-account attack leaderboard identifying compromised or heavily targeted customer accounts
1363. [ ] Automatic notification when a single hosted domain absorbs >50% of server-wide exploit traffic
1364. [ ] Official minimal Alpine/Distroless Docker image (`ghcr.io/tsjc/trapguard-firewall`) for containerized stacks
1365. [ ] Official Kubernetes DaemonSet Helm chart tailing ingress controller logs (`ingress-nginx`, `traefik`, `caddy`)
1366. [ ] Official Ansible role (`trapguard.firewall`) for fleet-wide idempotent deployment
1367. [ ] Official Terraform / OpenTofu cloud-init module for AWS, Hetzner, DigitalOcean & Vultr
1368. [ ] Official Debian/Ubuntu `.deb` APT repository (`apt.trapguardfirewall.com`)
1369. [ ] Official AlmaLinux/Rocky/RHEL `.rpm` DNF repository (`rpm.trapguardfirewall.com`)
1370. [ ] Official NixOS module (`services.trapguard.enable = true`)
1371. [ ] Official Arch Linux AUR package (`trapguard-firewall`)
1372. [ ] Official Homebrew formula for macOS local rule authoring, `audit-rules`, and `replay` testing
1373. [ ] Multi-server SSH fleet manager (`trapguard-ctl fleet status|upgrade|sync`) for agencies managing 5–50 servers
1374. [ ] Read-only RBAC API token for SOC/NOC dashboards (`GET /api/status`, `/api/blocks` without mutation rights)
1375. [ ] DirectAdmin `csf` + `iptables` + `nftables` auto-priority verification in `install.sh`
1376. [ ] cPanel EasyApache 4 hook auto-reapplying Cloudflare Real-IP config after EA4 rebuilds
1377. [ ] cPanel `/scripts/postwwwacct` hook optionally deploying `/login.php` decoy to newly provisioned accounts
1378. [ ] cPanel `/scripts/prekillacct` hook cleaning up honeypot manifest entries cleanly on account termination
1379. [ ] DirectAdmin `domain_create_post.sh` hook for automatic honeypot manifest sync
1380. [ ] LiteSpeed Enterprise real-time `htaccess` + `CSF` synergy guide & auto-check in `doctor`
1381. [ ] Multi-NIC / dedicated-IP shared hosting awareness protecting every assigned cPanel `/etc/ips` address
1382. [ ] CloudLinux CageFS / ImunifyAV compatibility verification in `trapguard-ctl doctor`
1383. [ ] Auto-detect & safely ignore cPanel `whostmgrd` / `cpsrvd` internal localhost health probes
1384. [ ] Auto-detect WordPress Toolkit / Softaculous / Installatron internal installer traffic
1385. [ ] Per-tenant white-label branding option for managed hosting providers (custom logo & support URL in panel UI)
1386. [ ] Exportable monthly PDF/HTML security report per hosted domain for agency client retainers
1387. [ ] Syslog / RFC 5424 CEF / LEEF forwarder for enterprise Splunk, QRadar, Elastic SIEM & Wazuh ingestion
1388. [ ] Wazuh custom decoder + ruleset XML pack shipped in `integrations/wazuh/`
1389. [ ] Grafana dashboard JSON template shipped in `integrations/grafana/trapguard-dashboard.json`
1390. [ ] Prometheus Alertmanager rule pack shipped in `integrations/prometheus/trapguard-alerts.yml`
1391. [ ] Netdata collector plugin (`trapguard.chart.py`) for real-time server charts
1392. [ ] Zabbix agent template (`integrations/zabbix/trapguard-template.yaml`)
1393. [ ] Datadog OpenMetrics integration snippet
1394. [ ] Uptime Kuma push-heartbeat integration verifying daemon liveness externally
1395. [ ] PagerDuty / Opsgenie / Pushover / Telegram / Matrix / Microsoft Teams native webhook formatters
1396. [ ] Email digest summary (`trapguard-ctl digest --to admin@example.com`) using local `sendmail`
1397. [ ] Support for `HTTP_PROXY` / `HTTPS_PROXY` environment variables in enterprise egress-filtered networks
1398. [ ] Air-gapped offline bundle installer (`trapguard-offline-bundle.tar.gz`) with zero internet calls required
1399. [ ] FIPS-140-compliant crypto audit confirming SHA-256/HMAC-SHA256 everywhere (zero MD5/SHA1 in auth paths)
1400. [ ] SOC 2 / ISO 27001 / PCI-DSS 4.0 Req 11.4 compliance mapping document for hosting audits

---

## Domain 29 — Fleet Intelligence, Privacy-Preserving Telemetry & Threat Feed Economics (1401–1450)

1401. [x] Opt-in `trapguard-ctl sync-blocklist [--dry-run] [--min-risk 85]` pulling high-confidence Master consensus IPs safely through local IP guards
1402. [x] Retroactive publishing of verified pending IPs the moment a clean server is promoted to Trusted tier
1403. [ ] Time-decayed reputation scoring on Master automatically reducing score of inactive IPs after 30/60/90 days
1404. [ ] ASN & Autonomous Organization enrichment on Master IP pages (highlighting bulletproof hosting vs residential ISPs)
1405. [ ] Automatic residential-ISP / CGNAT shorter decay TTL (7 days) vs datacenter/VPS scanner TTL (90 days)
1406. [ ] Cross-fleet campaign clustering detecting botnets sweeping >5 reporting servers within 5 minutes
1407. [ ] Live threat-map visualization on `trapguardfirewall.com/countries` using lightweight inline SVG choropleth (zero external JS)
1408. [ ] Differential incremental feed (`/feeds/delta.json?since=<ts>`) saving 95% bandwidth for fleet blocklist syncs
1409. [ ] Ed25519 detached cryptographic signatures (`/feeds/rules.txt.sig`, `/feeds/blacklist.txt.sig`) for tamper-proof supply-chain trust
1410. [ ] DNSBL / RBL query interface (`<rev-ip>.bl.trapguardfirewall.com`) for mail & web edge lookups
1411. [ ] BGP / RPKI origin validation badge on Master IP detail pages
1412. [ ] AbuseIPDB / GreyNoise / AlienVault OTX optional cross-reference links on Master IP detail pages
1413. [ ] Automated WHOIS abuse-contact resolver generating one-click RFC 5965 ARF abuse reports for repeat botnets
1414. [ ] Zero-PII log-excerpt redactor stripping query passwords, JWTs, API keys, emails & session cookies before Master upload
1415. [ ] Automatic fleet-wide trust-score auto-promotion after 14 days of zero fraud strikes and >=98% corroborated reports
1416. [ ] Multi-region Master read-replica mirrors (`eu.trapguardfirewall.com`, `us.trapguardfirewall.com`) behind Anycast/GeoDNS
1417. [ ] SQLite WAL backend option on PHP/Perl Master replacing flat JSON once active blocklist exceeds 100,000 IPs
1418. [ ] Automatic Master hourly snapshot backup + off-site encrypted R2/S3 sync
1419. [ ] Public transparency log of all unban/appeal decisions (with requester PII redacted)
1420. [ ] Self-service automated unban verification challenge (prove ownership of IP + clean scan check -> instant review)
1421. [ ] Per-category threat feeds (`/feeds/honeypot-only.txt`, `/feeds/cve-rce-only.txt`, `/feeds/login-brute.txt`)
1422. [ ] CIDR-aggregated `/24` & `/48` high-density botnet feed (`/feeds/subnets.txt`) when >=12 IPs in one `/24` are active
1423. [ ] TAXII 2.1 server endpoint complementing the existing STIX 2.1 bundle (`/feeds/stix2.json`)
1424. [ ] MISP feed manifest (`manifest.json` + event files) for enterprise Threat Intelligence Platforms
1425. [ ] OpenCTI connector integration consuming TrapGuard STIX 2.1 feed
1426. [ ] CrowdStrike / Microsoft Sentinel / AWS GuardDuty threat-intel formatted CSV feed
1427. [ ] Cloudflare IP List CSV format feed (`/feeds/cloudflare-list.csv`) ready for 1-click Bulk Upload
1428. [ ] Fail2ban / Suricata / Snort IP-reputation list format (`/feeds/suricata.list`)
1429. [ ] Per-country threat feeds (`/feeds/country/US.txt`, `/feeds/country/CN.txt`)
1430. [ ] Public webhook / RSS / Atom feed of newly detected zero-day CVE exploit campaigns
1431. [ ] Fleet version & OS distribution anonymous stats card on `/admin?tab=fleet`
1432. [ ] Server offline-heartbeat alert emailing/webhooking fleet admins if a connected server misses check-in for >48h
1433. [ ] Fleet-wide rule-sync audit verifying every connected server is running the latest Master Rules SHA-256
1434. [ ] Token rotation API (`POST /api/v1/token/rotate`) allowing automated zero-downtime 90-day server credential rotation
1435. [ ] Scoped API keys for third-party read-only threat-intel consumers with tiered rate limits
1436. [ ] Master Admin bulk-import & bulk-export of protected CIDRs and appeal exemptions
1437. [ ] Master anti-poisoning canary: automatically reject any batch containing >2 IPs from top-1000 Alexa/Tranco/CDN ASNs
1438. [ ] Honeypot-verified gold badge on Master IP records caught by decoy login traps (highest possible confidence)
1439. [ ] Automated weekly Master data-hygiene job pruning expired nonces, stale rate-limit windows & old audit slices
1440. [ ] Live WebSocket / SSE ticker on `trapguardfirewall.com` showing real-time global blocks as they happen
1441. [ ] Interactive IP-range CIDR lookup (`/cidr/185.220.101.0/24`) showing all blocked IPs inside a subnet
1442. [ ] Interactive ASN profile page (`/asn/AS14061`) showing top attacking rules and 30-day trend
1443. [ ] Public SLA & uptime status page (`/status`) with real-time feed freshness and API latency
1444. [ ] Content-Security-Policy (CSP), HSTS, `X-Frame-Options`, and `Referrer-Policy` strict headers on all portal pages
1445. [ ] Subresource Integrity (SRI) verification & zero third-party tracking scripts privacy guarantee
1446. [ ] Automated Master PHP unit-test suite running in GitHub Actions alongside Perl TAP tests
1447. [ ] Master server Docker Compose quick-start for enterprises self-hosting a private internal TrapGuard Master
1448. [ ] Federated private-master -> public-master opt-in threat-intel peering
1449. [ ] Public OpenAPI 3.1 (`openapi.yaml`) + Swagger/Scalar interactive docs on `/docs/api`
1450. [ ] Monthly open threat-intelligence dataset archive (Zenodo/GitHub Releases) for academic security research

---

## Domain 30 — Open-Source Community, Developer DX, Offline Simulation & Self-Healing Ops (1451–1500)

1451. [x] GitHub Actions CI (`.github/workflows/ci.yml`) automating bash lint, Perl syntax, config check, `audit-rules`, 27-suite TAP tests, secret scan & PHP 8.3 lint
1452. [x] Public `CONTRIBUTING.md` establishing zero-FP rule submission standards & zero-dependency discipline
1453. [x] Hermetic OS-independent test isolation in `Honeypot.pm` and `t/12_standalone_discovery.t`
1454. [ ] GitHub Issue & PR templates (Bug Report, False-Positive Report, New Exploit Signature, Panel Adapter)
1455. [ ] Automated GitHub Release workflow publishing versioned `.tar.gz`, `.sha256`, and changelog notes on git tags
1456. [ ] Signed GitHub Release provenance attestations (SLSA Level 2 via `actions/attest-build-provenance`)
1457. [ ] Automated CodeQL / ShellCheck / Perl::Critic static analysis job in GitHub Actions
1458. [ ] Automated Dependabot & nightly regression run verifying live crawler CIDR URLs still parse cleanly
1459. [ ] Interactive CLI setup wizard (`trapguard-ctl init`) guiding first-time users through panel, firewall, dry-run & categories
1460. [ ] Shell tab-completion scripts for `bash`, `zsh`, and `fish` covering all `trapguard-ctl` subcommands & category slugs
1461. [ ] Unix `man` pages (`man trapguardd`, `man trapguard-ctl`, `man trapguard-rules.conf`) installed automatically
1462. [ ] Colorized, screen-reader-friendly CLI output with automatic `NO_COLOR` & `--json` machine-readable flags on every command
1463. [ ] Full `--json` output mode on `status`, `doctor`, `categories`, `blocks`, `top`, `replay`, and `audit-rules`
1464. [ ] Interactive terminal TUI monitor (`trapguard-ctl watch`) streaming live log matches & bans in real time
1465. [ ] Built-in synthetic attack generator (`trapguard-ctl test-suite --dry-run`) verifying full end-to-end detection on a new server
1466. [ ] Log-format auto-diagnoser (`trapguard-ctl inspect-log <file>`) verifying TrapGuard parses 100% of a server's custom log format
1467. [ ] Custom log-format regex adapter (`custom_log_regex` in `config.json`) for exotic bespoke enterprise proxies
1468. [ ] Plugin hook directory (`/etc/trapguard/hooks.d/on-ban`, `on-unban`, `on-reload`) for custom sysadmin scripts
1469. [ ] Zero-dependency `Makefile` with `make test`, `make audit`, `make bench`, `make release`, `make install` targets
1470. [ ] Architecture decision records (`docs/adr/`) documenting zero-dependency Perl, single-file honeypot & anti-fraud quorum
1471. [ ] Illustrated troubleshooting playbook (`docs/TROUBLESHOOTING.md`) covering Cloudflare Real-IP, CSF limits & SELinux
1472. [ ] SELinux policy module (`integrations/selinux/trapguard.te`) for strict enforcing RHEL 9 / AlmaLinux 9 hosts
1473. [ ] AppArmor profile (`integrations/apparmor/usr.local.trapguard.bin.trapguardd`) for Ubuntu/Debian servers
1474. [ ] Automated nightly fuzzing harness mutating real Apache/NGINX/JSON logs against `LogParser.pm`
1475. [ ] Public benchmark comparison page measuring TrapGuard vs Fail2ban vs CrowdSec RAM, CPU, and startup footprint
1476. [ ] Migration importer (`trapguard-ctl import-fail2ban`, `import-csf-allow`) bringing existing allowlists & bans cleanly
1477. [ ] One-line `trapguard-ctl explain-config` printing every active protection & threshold in plain English
1478. [ ] Built-in rule-syntax highlighter & live linter inside the WHM / DirectAdmin / Standalone textarea editor
1479. [ ] Keyboard shortcuts & instant filter search across all control panel tabs
1480. [ ] Full WCAG 2.1 AA accessibility audit across WHM, DirectAdmin, Standalone, and public portal UIs
1481. [ ] Multi-language UI translation pack (English, Spanish, German, French, Portuguese, Arabic RTL, Japanese)
1482. [ ] Automatic upgrade channel selector (`stable` vs `beta`) with cryptographic checksum verification
1483. [ ] Self-healing cron/systemd timer verification inside `trapguard-ctl doctor --fix`
1484. [ ] Built-in `trapguard-ctl doctor --fix` automatically repairing safe permissions, missing dirs, and stale PID files
1485. [ ] Offline rule-tester HTML single-file export for air-gapped security teams
1486. [ ] Interactive Sandbox demo at `https://trapguardfirewall.com/demo` letting prospective admins click through a read-only panel
1487. [ ] Video & animated-GIF quickstart walkthrough embedded in `README.md` and cPanel App Catalog listing
1488. [ ] Verified cPanel App Catalog & DirectAdmin Plugin Directory official listings
1489. [ ] Community Discord / GitHub Discussions Q&A and monthly signature-triage office hours
1490. [ ] Hall of Fame / `SECURITY.md` responsible-disclosure acknowledgements for security researchers
1491. [ ] Automated license & SBOM (`sbom.cdx.json` CycloneDX) generator confirming zero third-party vulnerabilities
1492. [ ] Reproducible release tarball builds (`SOURCE_DATE_EPOCH`, sorted tar entries, deterministic SHA-256)
1493. [ ] Cross-distro CI matrix testing `install.sh` live inside Ubuntu 22/24, Debian 12, AlmaLinux 8/9 & Rocky 9 containers
1494. [ ] Automated performance regression badge in `README.md` tracking lines/sec on every commit
1495. [ ] Long-term support (LTS) branch maintenance policy guaranteeing 24 months of security & rule updates
1496. [ ] Public roadmap voting board synced with `ROADMAP_1500_IMPROVEMENTS.md`
1497. [ ] Starter 'Good First Issue' tag suite inviting open-source contributors to add CVE signatures & panel adapters
1498. [ ] Automated stale-cache & orphan-temp-file sweeper running weekly on both daemon and Master
1499. [ ] End-to-end canary upgrade test verifying zero dropped log lines during live `trapguard-ctl upgrade`
1500. [ ] Annual independent security audit published openly in `docs/audits/`

---
