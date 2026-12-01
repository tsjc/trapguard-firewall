# TrapGuard — How It Works

**Architecture & operations guide for the cPanel/WHM + CSF edition and the Standalone edition (fail2ban / iptables / nginx / OpenLiteSpeed / LiteSpeed / Apache).**

> Companion documents: `README.md` (install & configuration reference).

---

## Table of Contents

1. [The Big Picture](#1-the-big-picture)
2. [Request Lifetime: From Log Line to Firewall Ban](#2-request-lifetime-from-log-line-to-firewall-ban)
3. [Detection Layer 1 — Static Path Rules](#3-detection-layer-1--static-path-rules)
4. [Detection Layer 2 — Query-String Exploit Fingerprints](#4-detection-layer-2--query-string-exploit-fingerprints)
5. [Detection Layer 3 — Scanner & Agent User-Agents](#5-detection-layer-3--scanner--agent-user-agents)
6. [Detection Layer 4 — Behavioral Burst-Scan Detection](#6-detection-layer-4--behavioral-burst-scan-detection)
7. [The Decoy Admin Login Honeypot](#7-the-decoy-admin-login-honeypot)
8. [Safety Systems: Who Can Never Get Banned](#8-safety-systems-who-can-never-get-banned)
9. [Firewall Backends (CSF / fail2ban / iptables / noop)](#9-firewall-backends-csf--fail2ban--iptables--noop)
10. [Log Discovery & Watching](#10-log-discovery--watching)
11. [Management Interfaces](#11-management-interfaces)
12. [Hot Reload](#12-hot-reload)
13. [Performance Profile](#13-performance-profile)
14. [Failure Modes & Recovery](#14-failure-modes--recovery)
15. [Component Map](#15-component-map)

---

## 1. The Big Picture

TrapGuard is a **plug-in blocker** that sits between your web server's access
logs and your firewall. It never touches live traffic — it tails the access
logs your web server already writes, decides *instantly* whether each request
looks like an attacker probing for sensitive files or exposed admin surfaces,
and instructs your firewall to drop the source IP.

```
                        ┌──────────────────────────────────────────────┐
                        │              WEB SERVERS                     │
                        │  nginx / Apache / LiteSpeed / OLS / cPanel   │
                        └───────────────┬──────────────────────────────┘
                                        │ write access lines
                                        ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                         trapguardd  (daemon, Perl)                        │
│                                                                           │
│  LogWatcher ──► LogParser ──► RuleEngine ──► Daemon decision              │
│  (tail/rotate)  (IP, host,  (paths, UAs,     │                            │
│                  method,     queries,        ├─► allow?  ──► (skip, log)  │
│                  status, UA)  bursts,        ├─► ban?    ──► Firewall     │
│                               honeypot)      └─► history ──► blocks.jsonl  │
└───────────────────────────────┬───────────────────────────────────────────┘
                                │ one exec() per new offender
                                ▼
                   ┌─────────────────────────────┐
                   │  Firewall driver (pluggable)│
                   │  csf | fail2ban | iptables  │
                   │  noop (= dry-run)           │
                   └─────────────────────────────┘

      Management: WHM plugin (cPanel) ● or ● trapguard-web dashboard ● or ● trapguard-ctl
```

Key invariants:

- **Fail closed on detection, fail open on errors.** A parsing hiccup skips one
  log line; it never blocks traffic. A detected probe, however, always blocks
  (unless safety systems veto it — §8).
- **Everything is reversible.** Bans are plain firewall entries; the daemon and
  UIs can unban in one call.
- **Zero dependencies.** Core Perl 5 only (≥ 5.14), so it runs on cPanel's
  bundled perl or any distro perl with nothing to install.

---

## 2. Request Lifetime: From Log Line to Firewall Ban

For every appended access-log line, the daemon runs this pipeline
(`lib/TrapGuard/Daemon.pm`, `process_line`):

```
1. PARSE        LogParser extracts: client IP, vhost/domain, method, target
                URI, HTTP status, User-Agent. Accepts Combined/Common log
                formats, "vhost:port"-prefixed lines (ea-nginx, OLS), and
                IPv4/IPv6 (including IPv4-mapped IPv6). Garbage lines
                (TLS handshakes on :80, binary junk) are discarded silently.

2. DECODE       RuleEngine::normalize_url_path():
                • strip scheme://host (proxy-style requests)
                • strip fragment, KEEP query (used by layer 2)
                • double percent-decode  /%2570asswords.txt → /passwords.txt
                • backslash → slash, collapse ////, resolve /./ and /../
                • null-byte & control-char scrub
                → produces (normalized_path, basename, decoded_query)

3. HONEYPOT     If honeypot enabled and the path contains the secret marker
                → immediate ban (§7). Immune to thresholds & burst rules.

4. STATIC RULES O(1) basename lookup → O(1) exact-path lookup →
                linear scan of prefix/glob/regex rules (layer 3) →
                query-string rules (layer 2) → User-Agent rules (layer 3b).

5. BURST CHECK  Nothing matched? Feed (IP, normalized path, status) into the
                sliding-window counter (layer 4). 404/403 storms trip here.

6. SAFETY VETO  is_protected(ip): loopback/link-local/multicast, private
                ranges (RFC1918/CGNAT/ULA — togglable), server's own IPs
                (/var/cpanel/mainip, /etc/ips), allowlist.conf, CSF's
                allow+ignore+cPanel lists, Cloudflare edges (togglable).
                Protected IPs are logged and released. (§8)

7. THRESHOLD    hit_threshold = 1 (default) → ban on first match.
                N > 1 → count matches per IP within hit_window_sec first.
                Honeypot and burst-scan hits bypass this (they're already
                high-confidence).

8. FIREWALL     Firewall->ban_ip(): IP canonicalization → cooldown check →
                driver call. Result + full context written to blocks.jsonl,
                daemon log line emitted, status.json metrics bumped.

9. COOLDOWN     The offending IP enters a cooldown (default 3600s). Further
                matches are acknowledged but produce zero firewall execs —
                one scanner spawning 500 requests causes ONE ban command.
```

Typical latency from log-write to DROP rule: **under 200 ms** with the default
80–200 ms poll cadence.

Every ban lands in `/var/lib/trapguard/blocks.jsonl` as a JSON line:

```json
{"ts":1764648061,"iso_time":"2026-12-01T12:01:01Z","ip":"203.0.113.45",
 "domain":"example.com","path":"/admin/passwords.txt","method":"GET",
 "status":404,"rule":"passwords.txt","action":"permanent","driver":"csf",
 "ban_mode":"permanent","ttl":0,"csf_ok":true,
 "message":"Adding 203.0.113.45 to csf.deny...",
 "user_agent":"Mozilla/5.0 (X11; Linux x86_64) Chrome/131"}
```

Both UIs and `trapguard-ctl blocks` read this file — same schema for every
backend.

---

## 3. Detection Layer 1 — Static Path Rules

`/etc/trapguard/rules.conf` (132 shipped rules in `config/rules.conf`),
organized the way ARTEX-era bots actually hunt:

| Section | Examples | Why it's on by default |
|---|---|---|
| Env/secret files | `.env`, `.env.*`, `secrets.json`, `appsettings.json`, `web.config` | The #1 loot; in Microsoft's ARTEX hunting list |
| SSH keys & cloud creds | `id_rsa`, `id_ed25519`, `*/.aws/*`, `*/.kube/*`, `.pgpass`, `.my.cnf` | Exact set from MSFT's ARTEX query |
| Credential text files | `passwords.txt`, `credentials.txt`, `.htpasswd` | Your original ask |
| CMS config backups | `wp-config.php.bak`, `wp-config.*`, `configuration.php.old`, `database.yml` | Classic WordPress/Joomla/Drupal loot |
| Database dumps | `*.sql`, `*.sql.gz`, `db.sql`, `*.sqlite` | Highest-value file after credentials |
| Site archive backups | `backup.zip`, `*.tar.gz`, `public_html.zip`, `*backup*.tgz` | "backup.zip" from your requirement |
| VCS dirs | `*/.git/*`, `*/.svn/*`, `.DS_Store` | Source/secret leakage |
| Known exploit endpoints | `phpinfo.php`, `*/vendor/phpunit/.../eval-stdin.php` (CVE-2017-9841), `*/wp-includes/wlwmanifest.xml`, file-manager dialogs | Payload endpoints; `wlwmanifest.xml` has zero legitimate readers in 2026 |
| Editor droppings | `*.swp`, `*.swo`, `*~`, `*.orig` | Evidence of recoverable source |
| **OPTIONAL (commented)** | `xmlrpc.php`, `.htaccess`, `info.php`, `ua:python-requests`, ... | Risky for legit users; opt in deliberately |

**Rule grammar** (one per line; `#` comments):

```text
passwords.txt          basename at ANY depth
/secret/admin.php      exact normalized path
/.git/                 directory prefix (/.git, /.git/config, ...)
*.sql.gz               basename glob
*/.git/*               full-path glob
regex:^/\.env(\.|$)    Perl regex on path  — (?{...}) code is rejected
exact:/only/this       explicit exact
ua:artex               User-Agent substring (glob syntax if * present)
ua:regex:^nuclei/      User-Agent regex (always case-insensitive)
query:regex:(?:\.\./){2,}   regex on DECODED query string
```

Matching order is deliberate: the two hash-map lookups settle 95% of traffic
in microseconds; pattern rules only run for survivors. Case-insensitivity is a
global toggle (`case_insensitive`).

---

## 4. Detection Layer 2 — Query-String Exploit Fingerprints

Scanners smuggle exploits in *any* URL, including ones that look harmless.
TrapGuard decodes the query string (twice, plus `+`→space) and evaluates it
against safe regexes **only when a query is present**:

```text
query:regex:(?:\.\./){2,}                                  path traversal
query:regex:/etc/passwd                                    unix looting
query:regex:/proc/self/environ                             LFI classic
query:regex:union(?:\s|%20){1,3}(?:all(?:\s|%20){1,3})?select   SQLi
query:regex:information_schema                             DB enumeration
query:regex:into(?:\s|%20)+(?:dump)?file                   SELECT ... INTO OUTFILE
query:regex:(?:eval|assert|system|passthru|shell_exec|exec)(?:\(|%28)   RCE gadgets
```

So `GET /download.php?file=..%2F..%2F..%2Fetc%2Fpasswd` is banned on the spot
even though the *page name* is unremarkable. Benign queries (`/search?q=union jack poster`)
pass because the SQLi pattern requires `union ... select`.

You can point this machinery at any request context you care about later —
the daemon hands the engine `(path, query, user_agent)` and the engine does
the rest.

---

## 5. Detection Layer 3 — Scanner & Agent User-Agents

The threat-intel anchor here is Microsoft Threat Intelligence's November 2026
ARTEX teardown, which documents two default agent strings for the AI pentest
framework criminals deploy:

| Agent | Behavior |
|---|---|
| `artex-enrich/*` | Short GET to every newly-found asset, no redirects, page-title only |
| `norma/*` | Agent-direct web-fetch tool requests |

Shipped UA rules (substring match, always case-insensitive):

```text
ua:artex        ← catches artex-enrich/*, artex-probe markers
ua:norma/       ← ARTEX's fetch agent
ua:nuclei ua:ffuf ua:gobuster ua:feroxbuster ua:dirsearch ua:wfuzz
ua:whatweb ua:wpscan ua:sqlmap ua:nikto ua:masscan ua:zgrab
ua:arachni ua:acunetix ua:netsparker
```

An `artex-enrich/1.0` request to a perfectly innocent `/` is banned instantly —
that's the point: the *tool* identifies the operator's intent before any
exploit fires.

Deliberately **not** on by default: `python-requests`, `Go-http-client`,
`HeadlessChrome`, `curl`, `Wget` — legitimate monitors, uptime checks and
integrations use these constantly. They sit commented in the rules file with a
note to flip them on per-server if your audience is strictly human browsers.

---

## 6. Detection Layer 4 — Behavioral Burst-Scan Detection

Static lists age; **behavior doesn't**. Every scanner that wordlists your site
(ARTEX "500+ requests to fuzz which endpoints exist", ffuf, gobuster, older
`.env` farm bots) shares one unavoidable signature:

> *One IP → many distinct paths → HTTP error statuses → machine speed.*

Mechanics (`Daemon.pm::_record_burst_error`):

- A sliding window per source IP (default **30 distinct paths / 30 s**) fed
  exclusively by requests whose status appears in `burst_scan_status_codes`
  (default `400, 403, 404, 405`).
- Each entry keys on the **normalized path**, so hammering the same URL 30×
  (a human retrying a broken link, or a rate-limited crawler) does *not* trip
  it — variety of misses is the tell.
- On threshold, the IP is banned with rule `burst-scan:37-errors/30s` and the
  window resets.
- Memory is bounded by periodic GC (60 s) and a 5000-IP ceiling; botnets that
  spread probes over many IPs simply don't accumulate — no ban storm, no RAM
  growth.

Why this can't hurt real users: a genuine visitor typing wrong URLs 30
*different* ways in 30 seconds is not a plausible human. And everything still
passes the safety veto of §8 first.

Default config knobs:

```json
"burst_scan_enabled": true,
"burst_scan_threshold": 30,
"burst_scan_window_sec": 30,
"burst_scan_status_codes": [400, 403, 404, 405]
```

---

## 7. The Decoy Admin Login Honeypot

The cleverest layer exploits a property bots can't fake: **they visit things
nobody legitimate knows exist.**

### The idea

Every domain gets a realistic but fictional **Staff Login** page at
`/login.php`. The form posts to a **random secret marker path**
(e.g. `/login.php/tgdecoyk7qm2vx9`) that *only the decoy links to*. No human
will ever organically arrive there — they don't know the page exists, and
search engines are told to ignore it.

Therefore: **any request carrying the marker is, with certainty, a bot that
found the decoy and tried to use it.** That's a proven-attacker signal —
stronger than any guess about "suspicious" paths.

### What gets planted

Exactly one flat file per docroot — `<docroot>/login.php` (no directories
created, never a directory) — with:

- Dark navy backdrop, centered white card, "Staff Login", generic
  *"Authorized personnel only — sign in to continue"* subtitle (deliberately
  **no domain or server branding** so nothing about your infrastructure leaks
  through the decoy), Username/Password fields, blue **Sign In** button, and
  the psychologically convincing footer *"All activity on this network is
  monitored & recorded"*.
- `<meta name="robots" content="noindex, nofollow, noarchive, nosnippet">` so
  crawlers ignore it.
- `<form method="get" action="<marker>">` — the marker **is** the trap. The
  submission lands in the access log (status irrelevant) and the daemon bans
  the submitter instantly.

### Real login pages are never shadowed

Before planting anything, the deployer scans the docroot for anything that
proves a genuine login surface exists — `wp-login.php`, `login.asp`,
`login.aspx`, `login.jsp`, `signin.php`, `account/login.php`, and directories
such as `admin/`, `wp-admin/`, `administrator/`, `cpanel/`, `webadmin/`,
`panel/`, `manager/`, `dashboard/`, `phpmyadmin/` — plus any WordPress stack
(`wp-config.php`, `wp-includes/`). Any hit ⇒ the whole domain is skipped and
reported (`real login/admin surface detected in docroot` or `WordPress site
detected`), because a site with a real login page doesn't need — and shouldn't
get — a competing fake. An existing `login.php` of the operator's own is
likewise untouched (`login.php already exists in docroot`). Operators can
override with `--force` / the UI checkbox; skips are always listed with
reasons.

### The exact deployed page

*This is the actual output of `TrapGuard::Honeypot::decoy_html()` — the same
file installed on every eligible domain:*

```html
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive, nosnippet">
<title>Staff Login</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;}
.card{background:#fff;border-radius:10px;box-shadow:0 10px 30px rgba(2,6,23,.35);padding:38px 34px;width:320px;text-align:center;}
.logo{font-size:20px;font-weight:700;color:#0f172a;margin-bottom:6px;}
.sub{font-size:12.5px;color:#64748b;margin:0 0 24px;}
input[type=text],input[type=password]{width:100%;box-sizing:border-box;padding:10px 12px;margin:0 0 12px;border:1px solid #cbd5e1;border-radius:6px;font-size:14px;}
button{width:100%;padding:11px;background:#1d4ed8;color:#fff;border:none;border-radius:6px;font-size:14px;font-weight:600;cursor:pointer;}
button:hover{background:#1e40af;}
.help{margin-top:18px;font-size:11.5px;color:#94a3b8;}
</style>
</head>
<body>
<div class="card">
<div class="logo">Staff Login</div>
<p class="sub">Authorized personnel only &mdash; sign in to continue</p>
<form method="get" action="tgdecoyk7qm2vx9">
<input type="text" name="username" placeholder="Username" autocomplete="username" aria-label="Username">
<input type="password" name="password" placeholder="Password" autocomplete="current-password" aria-label="Password">
<button type="submit">Sign In</button>
</form>
<p class="help">All activity on this network is monitored &amp; recorded</p>
</div>
</body>
</html>
```

A rendered preview lives at **`decoy_login_preview.html`** in this repo.

### Deployment mechanics (`lib/TrapGuard/Honeypot.pm`)

- Docroots discovered in order: cPanel `/var/cpanel/userdata` (deduplicating
  server aliases that share a docroot) → nginx `sites-enabled`/`conf.d`
  (`root` + `server_name`) → Apache `DocumentRoot`/`ServerName` → your
  explicit `web_roots` config entries.
- **Domains with a real login/admin surface are skipped** (see above) along
  with any WordPress docroot and any domain that already has its own
  `login.php`; every skip is reported with its reason, and `--force` overrides.
- Deployments are tracked in `/var/lib/trapguard/honeypot_manifest.json`
  (`docroot → {user, domain, file, added}`). Removal deletes only files whose
  content matches the decoy signature — your real app files survive.
- Symlink safety: symlinked docroots are refused outright, and the decoy file
  itself is written with `O_NOFOLLOW` so a hostile symlink can never redirect
  a root-owned write outside the docroot.
- Markers are regenerated per-install (`tgdecoy` + 12 base32-ish chars from
  `/dev/urandom`); rotate anytime with `trapguard-honeypot install --new-marker`.
- Users' submitted (fake!) credentials are just query params in the log — they
  are never validated, so there is no real-account risk, and every hit yields
  the attacker's IP plus a fingerprint (`password=hunter2` tells you a lot
  about their dictionary).

Operate it:

```bash
trapguard-honeypot status            # what's deployed where
trapguard-honeypot install           # deploy/refresh (skips real login pages)
trapguard-honeypot install --force   # overwrite even existing paths
trapguard-honeypot remove            # cleanly remove all decoys
trapguard-honeypot test              # verify daemon marker wiring end-to-end
```

Rule tag in the UI/history: `honeypot-decoy-login`.

---

## 8. Safety Systems: Who Can Never Get Banned

Detection runs *after* (and bans run *through*) a veto layer assembled by
`lib/TrapGuard/IP.pm` at load time:

| Group | Source | Toggle |
|---|---|---|
| Loopback, unspecified, link-local, multicast, reserved | Compiled-in (`127.0.0.0/8`, `::1/128`, `fe80::/10`, `ff00::/8`, ...) | always |
| Private networks | `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7` | `ignore_private_ips` |
| The server itself | `/var/cpanel/mainip`, `/etc/ips` (`IP:MASK:BCAST` aware) | always |
| Your explicit list | `/etc/trapguard/allowlist.conf` (IPs/CIDRs, v4+v6, inline comments) | always |
| CSF trust sets | `csf.allow`, `csf.ignore`, `cpanel.allow/ignore`, `cpanel.comodo.*` (honors `Include:` and advanced `tcp|in|d=...|s=IP` syntax) | `respect_csf_lists` |
| Cloudflare edge ranges | All 23 published v4+v6 prefixes, so you never ban your own CDN when `mod_remoteip` isn't active | `protect_cloudflare_ips` |

Plus structural guarantees:

- **AutoSSL exemption** — `/.well-known/acme-challenge/*` and
  `/.well-known/pki-validation/*` are excluded in the shipped
  `exclusions.conf` so Let's Encrypt / Sectigo renewals never trip rules even
  when a validator stumbles onto a probed path.
- **Strict IP canonicalization** — only resolvable, well-formed addresses
  survive; `-d`, semicolons, `127.1` shorthand etc. are dropped before they
  could reach the firewall.
- **List-form exec** — every firewall call is `exec { $bin } ($bin, @args)`.
  No shell, no interpolation, ever. Commentary strings are whitelisted to a
  safe charset.
- **Per-IP cooldown** — max one firewall action per IP per hour by default;
  even a hostile flood of matching traffic produces a handful of execs.
- **Regex hygiene** — `(?{...})` / `(??{...})` embedded-code constructs are
  rejected at parse time in every rules context.

**Escape hatch for yourself:** before enabling active mode, put your office IP
in the allowlist (UI button or `trapguard-ctl allow 203.0.113.10 "office"`).
Your own browsing can then never be blocked even if you test probes.

---

## 9. Firewall Backends (CSF / fail2ban / iptables / noop)

One interface (`lib/TrapGuard/Firewall.pm`), four implementations. `auto`
(default) probes in a fixed order — **CSF → fail2ban → iptables** — and picks
the first usable candidate; **raw iptables is the deliberate final fallback**
so even a bare VPS gets real blocking, and `noop` is only reached when the box
has literally no firewall frontend. `Firewall::detect()` also verifies
*usability*, not just presence: for fail2ban it probes whether the
`trapguard` jail actually exists (a missing jail is reported, not silently
failed at ban time), and a custom `csf_bin` path is honored for non-standard
CSF installs. Run `trapguard-ctl detect` for the full report — platform, web
servers, each candidate with path/usability/note, and the effective driver.

| Driver | Permanent | Temporary | Unban | Notes |
|---|---|---|---|---|
| `csf` | `csf -d IP "TrapGuard: <path> on <domain> (rule:<rule>)"` | `csf -td IP <ttl> ...` | `csf -dr` + `-tr` | Recognizes already-denied / csf.allowed responses natively |
| `fail2ban` | `fail2ban-client set <jail> banip IP` (duration from jail's `bantime`) | same | `set <jail> unbanip` | Ships `standalone/fail2ban/{filter.d,jail...}`; parses "already banned" and missing-jail errors into actionable messages |
| `iptables` | `iptables/ip6tables -I INPUT 1 -s IP -j DROP -m comment --comment ...` (dup-checked via `-C`) | same + in-daemon expiry reaper (30 s tick, state in `iptables_state.json`, crash-safe) | `-D ...` | v4 and v6 routed to their respective binaries |
| `noop` | — | — | — | Pure detection + history; the honest dry-run |

Shared behaviors for every driver: IP canonicalization, cooldown dedup,
`blocks.jsonl` history (schema identical across backends), sanitised comments,
15 s timeout with TERM→KILL escalation on hung children.

Selection cheatsheet:

- cPanel box → `csf` (what `install.sh` sets up).
- Server already running fail2ban → `fail2ban` (rules join your existing
  unban workflow, `bantime` governs expiry).
- Bare VPS, no framework → `iptables` (self-contained, temporary bans reap
  themselves).
- Evaluating signal quality → `noop` (or `"dry_run": true`) then review
  `blocks.jsonl` before arming.

---

## 10. Log Discovery & Watching

`lib/TrapGuard/LogWatcher.pm` implements a robust tail:

- **Startup** walks `watch_dirs` (2 levels deep, catching cPanel's
  `domlogs/<user>/` subtrees) plus the explicit `watch_files` list; seeds every
  file at EOF so you never ban for history. Top-level domlogs win over per-user
  hardlinks thanks to breadth-first scan ordering; residual dupes are dropped
  by `(device, inode)` dedup.
- **Filename triage**: `-bytes_log`, `-ftp_log`, `ftpxferlog`, `error.log`,
  archives (`.gz|.bz2|.bkup|...`), rotated (`file.1`, `file-YYYYMMDD`) are
  skipped. Watched: `example.com`, `example.com-ssl_log`, `access_log`,
  `access.log`, `other_vhosts_access.log`, `*.log` on nginx/OLS trees.
- **Live tailing**: 64 KiB `sysread` chunks at `poll_interval_ms` (default
  200 ms; 80 ms in tests), partial-line buffering (64 KiB cap), per-handle
  offset tracking.
- **Rotation-proof**: every ~1 s it `stat`s watched handles. Same path + new
  inode = rotation → drain the old fd to EOF, close, reopen the replacement at
  offset 0. Shrinking file = `copytruncate` → rewind. Deleted = drain + close.
- **Self-healing**: a rescan every `rescan_interval_sec` (default 5) picks up
  brand-new domains; bounded by `max_open_files` (ULimit raised to 65536 by
  the unit file).

Supported parsers (`LogParser.pm`): Common/Combined; `vhost:443`-prefixed
(non-piped ea-nginx, OLS per-vhost); absolute-URI proxy requests; IPv6 and
IPv4-mapped IPv6; TLS-garbage rejection.

Both editions share the same watchers — the only difference is which paths the
installers seed.

---

## 11. Management Interfaces

Three front-ends over one engine:

**cPanel/WHM plugin** (`whm/`, `WHM → Plugins → TrapGuard CSF Blocker`)
- Registered through AppConfig (`/var/cpanel/apps/trapguard.conf`), ACL `all`,
  CGI guarded by `Whostmgr::ACLS`, every form POST CSRF-stamped with a HMAC of
  the WHM session, URLs wrapped in the live `cp_security_token`, all output
  HTML-escaped (verified against stored-XSS probes in the test suite).
- Tabs: **Activity & Blocks** (filter + per-row Unban / Allow&Unban),
  **Trap Rules & Tester** (editor + live URL/log-line verdict tool),
  **Allowlist & Exclusions**, **Decoy Login Honeypot** (deploy/rotate/remove),
  **Settings** (modes, thresholds, burst tuning, watch lists — with instant
  SIGHUP).

**Standalone dashboard** (`bin/trapguard-web`, systemd `trapguard-web`)
- Core-Perl HTTP server, `127.0.0.1:8282`, fork-per-connection, constant-time
  token compare, `/healthz` for monitors, reverse-proxy-friendly. Renders the
  same UI module (`TrapGuard::UI`), so both surfaces stay in lockstep.

**CLI** (`trapguard-ctl`, `trapguard-honeypot`)

```bash
trapguard-ctl status        # daemon, resolved backend, counters
trapguard-ctl validate      # lint config + rules + allowlist
trapguard-ctl blocks        # recent events (works for every driver)
trapguard-ctl unban <ip>    # driver-aware
trapguard-ctl allow <cidr>  # trust + reload
trapguard-ctl mode dry-run|active
trapguard-ctl test-line '<paste an access-log line>'   # full pipeline verdict
```

Every mutation path ends in `SIGHUP` so changes land in ≤1 poll cycle.

---

## 12. Hot Reload

`kill -HUP $(cat /run/trapguard.pid)` (or any UI button / `trapguard-ctl
reload`):

1. Re-reads `config.json` (validated; **on error keeps the old config** and
   logs the complaint — a typo can never take the daemon down).
2. Recompiles rules/exclusions; warnings (e.g. one bad regex line) are logged
   and the offending line is skipped, the rest stay live.
3. Rebuilds the IP-protection table (fresh read of allowlist + CSF lists —
   `csf.allow` edits take effect without touching CSF itself).
4. Re-points the watcher at any new `watch_dirs`/`watch_files` **preserving
   offsets**; rescans for new files.
5. Swaps the firewall driver atomically; **cooldown memory persists** across
   reloads so a mid-reload scanner doesn't double-ban.

Uptime implication: upgrades and rule churn require zero downtime.

---

## 13. Performance Profile

Measured with the shipped test harness (bare-metal laptop class):

| Metric | Value |
|---|---|
| Idle CPU | ≈ 0 (eventless poll sleeps in `Time::HiRes`) |
| Cost per benign line | ~40 µs (hash lookups; UA/regex lanes unreachable) |
| Ban latency | < 200 ms typical, worst case = poll interval + `csf` exec |
| Firewall execs / scanner burst | 1 (cooldown) |
| Resident memory | tens of MB incl. perl runtime; burst table GC'd at 60 s / 5000 IPs |
| Handles | 1 fd per watched log; capped by `max_open_files` (4096 default) |
| History growth | JSONL, trimmed to `max_history_entries` ×1.25 watermark |

Tuning levers: `poll_interval_ms` (snappiness vs wake-ups), `max_open_files`
(many domains), `cooldown_sec` (exec pressure), `burst_scan_*` (aggressiveness).

---

## 14. Failure Modes & Recovery

| Scenario | Behavior |
|---|---|
| Config typo on reload | Old config stays active; complaint logged |
| Broken regex line | Line skipped, rest active, warning in log |
| Firewall binary vanished | Startup warning; **implicit dry-run** — detection continues, bans suspend, banner in UI |
| fail2ban jail missing | Clear error naming the jail + doc pointer, logged per-attempt |
| `iptables` rule lost externally | Re-inserted on next distinct offense (`-C` miss) |
| Log rotation / copytruncate | Handled transparently, no line loss |
| Daemon crash | systemd `Restart=always` (3 s); PID file rewritten on boot; stale PID files validated via `kill 0` before use |
| Disk full | History append failures are contained (logged, non-fatal) |
| Attacker floods many IPs | Bounded state, GC ceilings; no amplification of execs |
| You get IP-rostered | `allowlist.conf` / UI one-button restore (constant-time token ops throughout) |

Structural notes: all sensitive files are `0640/0600 root`; state survives
restarts except cooldowns (deliberate — ban freshness beats stale memory).

---

## 15. Component Map

| Path | Role |
|---|---|
| `lib/TrapGuard/Daemon.pm` | Orchestrates the pipeline (§2), burst logic, status/PID management |
| `lib/TrapGuard/LogWatcher.pm` | Tail + rotation + discovery (§10) |
| `lib/TrapGuard/LogParser.pm` | Access-log parsing, all formats (§2.1) |
| `lib/TrapGuard/RuleEngine.pm` | Normalization + 3 rule planes (§3–5) |
| `lib/TrapGuard/IP.pm` | Canonicalization, CIDR math, protection assembly (§8) |
| `lib/TrapGuard/Honeypot.pm` | Decoy generation, deployment, marker matching (§7) |
| `lib/TrapGuard/Firewall.pm` | Driver facade + detection (`Firewall::detect`) + shared history (§9) |
| `lib/TrapGuard/CSF.pm` | CSF specifics + shared history primitives |
| `lib/TrapGuard/CloudflareRealIP.pm` | Detects & safely installs/rolls back `CF-Connecting-IP` restoration (Apache EA4/deb/rpm, NGINX, OLS/LSWS) |
| `lib/TrapGuard/Compat.pm` | Coexistence helpers: LFD pignore block, dashboard-port probing (§9) |
| `lib/TrapGuard/Config.pm` | JSON schema, defaults, atomic writers |
| `lib/TrapGuard/UI.pm` | The one true dashboard (WHM CGI + standalone server render it) |
| `whm/…` | AppConfig glue, CGI entry, TT wrapper, icon |
| `bin/trapguardd` | Daemon entrypoint |
| `bin/trapguard-ctl` | CLI (status / **detect** / validate / blocks / unban / allow / mode / testers) |
| `bin/trapguard-honeypot` | Decoy lifecycle CLI |
| `bin/trapguard-web` | Standalone dashboard server |
| `config/` | Shipping rules / exclusions / allowlist skeleton / config template |
| `systemd/…` | `trapguard.service` (universal) + `trapguard-web.service` |
| `standalone/fail2ban/…` | fail2ban jail + filter for programmatic bans |
| `install.sh` / `install-standalone.sh` / `uninstall.sh` | Universal installer (+standalone shim) / lifecycle |
| `t/` | 18 suites, 633 assertions (unit + live-daemon + web + firewall-driver + Imunify360 + compat + Cloudflare Real-IP + always-on hardening) |
| `decoy_login_preview.html` | Live preview of the honeytrap page (§7) |

---

*Verified by `prove -l t/` → **633/633 assertions passing** across unit,
integration, live-daemon, web-dashboard, per-driver firewall (CSF, Imunify360,
fail2ban, iptables), plugin-coexistence, Cloudflare protection & Real-IP,
systemd watchdog, and always-on hardening tests.*
