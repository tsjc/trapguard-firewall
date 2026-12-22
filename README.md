<div align="center">

<img src="website/assets/og-image.png" alt="TrapGuard Firewall — Simple, effective protection against attackers. Multi-platform support." width="100%" />

# TrapGuard Firewall

### **Simple, effective protection against attackers. Multi-platform support.**

[![TrapGuard CI](https://github.com/tsjc/trapguard-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/tsjc/trapguard-firewall/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Perl%205-Zero%20CPAN%20Dependencies-blue.svg)](#one-installer-for-everything)
[![Rules](https://img.shields.io/badge/Curated%20Rules-817%20Active%20%2B%2056%20Exclusions-rose.svg)](config/rules.conf)
[![Throughput](https://img.shields.io/badge/Throughput-33%2C000%2B%20lines%2Fsec-orange.svg)](#zero-risk-evaluation--cli)
[![Website](https://img.shields.io/badge/Live%20Threat%20Portal-trapguardfirewall.com-0f172a.svg)](https://trapguardfirewall.com/)

[**Live Website & Blocklist**](https://trapguardfirewall.com/) · [**One-Line Install**](https://trapguardfirewall.com/install) · [**Master Rules & Playground**](https://trapguardfirewall.com/rules) · [**API & Feeds**](https://trapguardfirewall.com/feeds) · [**1,500-Item Roadmap**](ROADMAP_1500_IMPROVEMENTS.md) · [**v8.0+ Next-Gen 1,000-Item Blueprint**](ROADMAP_2500_IMPROVEMENTS.md)

</div>

---

**TrapGuard Firewall** is a **non-invasive, zero-dependency Perl 5 security daemon** and control-panel plugin that passively tails web server access logs (zero proxy latency, zero web server restarts) and blocks exploit scanners, offensive AI agents, credential stuffers, fake search bots, and directory fuzzers at the firewall level in milliseconds — using **~18 MiB RAM** and **<1% CPU**.

<p align="center">
  <img src="docs/assets/quickstart-demo.svg" alt="TrapGuard Firewall 30-second quickstart terminal demo" width="100%" /><br/>
  <img src="docs/assets/live-attack-ticker.svg" alt="TrapGuard Live Global Attack Ticker" width="100%" />
</p>

### Multi-Platform Support

| Layer | Auto-Detected & Supported |
|---|---|
| **Control Panels** | **cPanel / WHM** (native AppConfig + `chkservd`), **DirectAdmin** (native plugin), **Plesk**, **CyberPanel**, **Virtualmin**, **HestiaCP**, **aaPanel**, **CloudPanel**, **Standalone Linux** |
| **Web Servers** | **Apache EA4**, **Apache (deb/rpm)**, **cPanel `ea-nginx`**, **NGINX**, **LiteSpeed Enterprise**, **OpenLiteSpeed**, **Caddy** (incl. JSON logs & Traefik JSON) |
| **Firewalls** | **CSF** → **Imunify360** → **fail2ban** → **nftables** (O(1) sets) → **UFW** → **firewalld** → **iptables** |
| **Operating Systems** | **AlmaLinux 8/9**, **Rocky Linux 8/9**, **CloudLinux 8/9**, **Ubuntu 20.04/22.04/24.04**, **Debian 11/12**, **RHEL / CentOS Stream** |
| **Always Protected** | Loopback/RFC1918/Server IPs · CSF & Imunify whitelists · AutoSSL/ACME · **22 Cloudflare CIDRs** · **59 Googlebot CIDRs** (317 prefixes) · **29 Bingbot CIDRs** · **Applebot** (`17.0.0.0/8`) |

### Highlights

- **Blazingly Fast & Non-Invasive:** Compiled C-level TRIE prefilters + O(1) basename/exact/prefix maps (**33,000+ log lines/sec** in pure Perl), O(1) cooldown fast-path, adaptive idle-aware polling (`adaptive_polling`), hot/cold log-file activity tiering (80% fewer idle `stat()` syscalls on 500-site servers), and gentle `nice +5` CPU courtesy.
- **Modular Rule Categories & Custom Sections:** 12 built-in Master categories (**662 zero-FP rules**) + opt-in **AI Dataset Scrapers** pack (`GPTBot`, `ClaudeBot`, `PerplexityBot`, `Bytespider`, `CCBot`, etc.) + unlimited custom user sections & rules — toggle any category ON/OFF in 1 click via WHM, DirectAdmin, Standalone UI, or `trapguard-ctl categories`.
- **Multi-Layer Zero-FP Behavioral Detection:** Stateful `/wp-login.php` & `/xmlrpc.php` POST credential-stuffing detector, HTTP 401 auth-spray detector, shared-hosting cross-domain 404/403 scanner correlation, distributed `/24` subnet burst detector, HTTP `TRACE`/`TRACK`/`CONNECT` anomaly blocker, fake Googlebot/Bingbot spoofing blocker, and a single flat-file `/login.php` decoy honeypot (automatically skips WordPress & real logins).
- **Live Global Threat Intelligence ([`trapguardfirewall.com`](https://trapguardfirewall.com/)):** Anti-fraud Master API with unique per-install HMAC tokens, LogWatcher proof verification, daily rule sync, 15+ machine-readable feeds (CSF, NGINX, Apache, nftables, ipset, MikroTik, pf, Cloudflare, STIX 2.1, Prometheus), and interactive rule playground.
- **Full Documentation & Roadmap:** [`HOW_IT_WORKS.md`](HOW_IT_WORKS.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) · [`ROADMAP_1500_IMPROVEMENTS.md`](ROADMAP_1500_IMPROVEMENTS.md) (1,500 concrete engineering items).

### Modular Rule Categories (Turn Any Section ON or OFF)

| Category Slug | Default | Rules | Protects Against |
|---|:---:|---:|---|
| `env_secrets` | **ON** | 65 | `.env*`, `secrets.yaml`, `credentials.txt` & config secret probes |
| `ssh_keys` | **ON** | 42 | `id_rsa`, private keys, `.ovpn` profiles & TLS keystores |
| `wordlists` | **ON** | 28 | `rockyou.txt`, `htpasswd`, `shadow` & credential dump probes |
| `cms_backups` | **ON** | 65 | `wp-config.php.bak`, `configuration.php~`, Laravel & Django config leaks |
| `db_dumps` | **ON** | 59 | `*.sql`, `*.sql.gz`, `dump.sql`, SQLite & raw database archive probes |
| `site_archives` | **ON** | 51 | `backup.zip`, `public_html.tar.gz`, `www.zip` & cPanel archive probes |
| `vcs_dev` | **ON** | 56 | `/.git/`, `/.svn/`, `/.hg/`, `/.DS_Store` & repo exposure probes |
| `java_containers` | **ON** | 7 | `/WEB-INF/` & `/META-INF/` servlet container exposure probes |
| `cve_webshells` | **ON** | 135 | PHPUnit RCE, Laravel Ignition, Log4j, C2 & PHP webshell droppers |
| `editor_swap` | **ON** | 22 | `.swp`, `.swo`, `.orig`, `.bak` & leftover editor temp files |
| `query_exploits` | **ON** | 29 | SQLi `UNION`/`SLEEP`, JNDI/Log4Shell, LFI traversal & RCE queries |
| `offensive_scanners` | **ON** | 103 | Nuclei, SQLMap, Nikto, ARTEX, HexStrike, Masscan & Hydra User-Agents |
| `ai_scrapers` | *Opt-In (OFF)* | 18 | Optional: `GPTBot`, `ClaudeBot`, `PerplexityBot`, `Bytespider`, `CCBot` & AI dataset harvesters |

> Plus add your own custom sections (`# @section my_app | My App Traps | on | ...`) in `/etc/trapguard/rules.conf` or the WHM/DirectAdmin/Standalone UI — local custom rules and category toggles are never overwritten by daily Master updates.

## Zero-Risk Evaluation & CLI

Test TrapGuard safely against any existing Apache/NGINX/LiteSpeed access log in **100% read-only mode** before touching your firewall:

```bash
trapguard-ctl replay /var/log/nginx/access.log          # 100% read-only simulation
trapguard-ctl categories                                # View all 13 rule categories (ON/OFF)
trapguard-ctl categories enable ai_scrapers             # Opt-in: block AI training scrapers
trapguard-ctl categories disable editor_swap            # Turn any category OFF anytime
trapguard-ctl rules add /my-secret-trap.zip             # Add your own custom rule
trapguard-ctl top                                       # Live efficiency, RAM & top rules
trapguard-ctl why-allowed 66.249.79.150                 # Verify crawler/Cloudflare protection
trapguard-ctl audit-rules                               # Verify 0 errors & 0 false positives
```

## One Installer for Everything

Install **or safely update** TrapGuard on any Linux server (cPanel/WHM, DirectAdmin, Plesk, CyberPanel, or standalone) with a single command — **re-run the exact same command anytime to upgrade in place** while preserving your `config.json`, Master token, allowlist, exclusions, custom rules, and category toggles:

```bash
curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash
```

Or from a local checkout:

```bash
cd /root/ServerProtection
chmod +x install.sh
./install.sh
```

The installer auto-detects your OS, control panel, web server (**Apache EA4**, **ea-nginx**, **NGINX**, **Apache deb/rpm**, **LiteSpeed Enterprise**, **OpenLiteSpeed**, **Caddy**), and firewall backend (**CSF → Imunify360 → fail2ban → nftables → iptables**), deploys the single-file `/login.php` decoy trap, mints a unique per-server HMAC token, syncs all 662 Master Rules immediately, and schedules daily automatic rule updates from `https://trapguardfirewall.com/feeds/rules.txt` (both inside the daemon at midnight UTC and via `/etc/cron.d/trapguard-rules-sync`).

What it detects and does, in order:

| Step | Detection | Action |
|---|---|---|
| System & Panel | OS (`/etc/os-release`), cPanel/WHM, Plesk, DirectAdmin, CyberPanel, or standalone; sanitized `PATH` & `umask 022` (CSF-style); live systemd PID 1 check (`/run/systemd/system`) | Picks edition, preferred Perl binary, and container-safe init path; registers AppConfig from `/usr/local/trapguard/whm/trapguard.conf` |
| Web server | Apache EA4 / LiteSpeed domlogs, ea-nginx, plain nginx, apache2 (deb), httpd (rpm), LiteSpeed/OLS logs, DirectAdmin/CyberPanel vhost dirs | Seeds `watch_dirs`/`watch_files` on fresh install (preserves customized `config.json` on upgrades) |
| Firewall & Imunify | **CSF → Imunify360 → fail2ban → iptables** (first usable wins; Imunify360 chosen ahead of raw iptables so we never conflict with WebShield/Imunify firewall) | Sets `driver`; configures CSF `csf.pignore` + `lfd` restart, Imunify360/AV malware ignore paths, or fail2ban `trapguard` jail automatically |
| Always-On Service | Systemd `Type=notify` + `WatchdogSec=60` + `StartLimitIntervalSec=0` + `OOMScoreAdjust=-500` + SELinux `restorecon`/`chcon` + cPanel `chkservd` + `/etc/logrotate.d/trapguard` | Auto-recovers from crashes, hangs, OOM spikes, and boot config typos; monitored inside WHM Service Manager |
| Extras | UI default **on** for standalone (WHM plugin covers cPanel); honeypot default **on**; Cloudflare Real-IP offer if missing | Installs `trapguard-web`, deploys decoy logins (real-admin domains skipped & Imunify-ignored), runs `trapguard-ctl doctor` verification |

Useful flags:

```bash
./install.sh --dry-run-default            # log-only until you review blocks
./install.sh --driver fail2ban            # force a specific backend
./install.sh --edition standalone         # skip WHM bits even on a cPanel box
./install-standalone.sh                   # legacy shim = ./install.sh --edition standalone
./install.sh --no-ui --no-honeypot        # minimal footprint
```

After install: `trapguard-ctl status` / `trapguard-ctl detect` shows exactly what was found (platform, web servers, each firewall candidate and why it was or wasn't chosen, the effective backend). Flip to active with `trapguard-ctl mode active` if you started in dry-run.

Manage via **WHM → Plugins → TrapGuard CSF Blocker** (cPanel) or the token-authenticated dashboard on `http://127.0.0.1:8282` (standalone; token printed at install / `journalctl -u trapguard-web`).

### Installed Locations

| Component | Path |
|---|---|
| Core Libraries & Binaries | `/usr/local/trapguard/` |
| CLI Symlink | `/usr/local/sbin/trapguard-ctl` |
| Configuration & Rules | `/etc/trapguard/` (`config.json`, `rules.conf`, `allowlist.conf`, `exclusions.conf`) |
| Block History & Telemetry | `/var/lib/trapguard/` (`blocks.jsonl`, `status.json`, `honeypot_manifest.json`) |
| Daemon Log | `/var/log/trapguard/trapguard.log` |
| Systemd Services | `/etc/systemd/system/trapguard.service` (+ `trapguard-web.service` with `--with-ui`) |
| WHM Plugin Files (cPanel only) | `/usr/local/cpanel/whostmgr/docroot/{cgi,templates,addon_plugins}/...` + `/var/cpanel/apps/trapguard.conf` |
| DirectAdmin Plugin (DirectAdmin only) | `/usr/local/directadmin/plugins/trapguard/` + `/etc/sudoers.d/trapguard-directadmin` |
| fail2ban jail (fail2ban driver) | `/etc/fail2ban/{filter.d,jail.d}/trapguard.*` |

### fail2ban backend

When auto-detection picks fail2ban (or you pass `--driver fail2ban`), the installer provisions everything automatically: it writes `/etc/fail2ban/filter.d/trapguard.conf` and `/etc/fail2ban/jail.d/trapguard.conf`, creates the no-op log the jail points at, and reloads fail2ban — respecting any existing `[trapguard]` jail you already made.

Manual equivalent:

```bash
cp standalone/fail2ban/filter.d/trapguard.conf /etc/fail2ban/filter.d/
cat standalone/fail2ban/jail.trapguard.example >> /etc/fail2ban/jail.local
mkdir -p /var/log/trapguard && touch /var/log/trapguard/empty.log
systemctl reload fail2ban
```

Set `"f2b_jail": "yourjail"` in `config.json` to use a different jail name. `bantime` inside the jail governs ban duration.

### iptables backend

The final auto-detection fallback: no CSF and no fail2ban? TrapGuard still blocks for real. `driver: "iptables"` inserts `iptables -I INPUT 1 -s <IP> -j DROP -m comment --comment "TrapGuard: ..."` (and `ip6tables` for IPv6). Duplicate rules are avoided via `-C` pre-checks; temporary bans expire through an in-daemon reaper backed by `iptables_state.json`. For rule persistence across reboots, install `iptables-persistent`/`netfilter-persistent` (printed as an install-time note).

### Standalone web dashboard

Installed by default on standalone servers (`--no-ui` to skip, or `--with-ui` on cPanel if you want both): `trapguard-web` is a dependency-free HTTP server on `127.0.0.1:8282` serving the same dashboard as the WHM plugin, gated by a random 64-hex token auto-generated at `/var/lib/trapguard/ui_token` (printed at first start and in the install summary).

- Open `http://SERVER_IP:8282/?token=TOKEN`, or send `Authorization: Bearer TOKEN`.
- Reverse-proxy safe (nginx/Apache/OLS in front); bind `0.0.0.0` via `ui_host` if you must expose it directly — always behind HTTPS.
- `/healthz` is unauthenticated for monitors.

### Honeypot docroots & real-admin detection

Docroot discovery order: cPanel userdata → DirectAdmin (`/usr/local/directadmin/data/users/*/domains.list`) → nginx (`sites-enabled`/`conf.d` `root` + `server_name`) → Apache (`DocumentRoot`/`ServerName`) → your explicit `web_roots`:

```json
"web_roots": [
  "/var/www/myshop",
  { "docroot": "/srv/site1/htdocs", "domain": "site1.example.com" }
]
```

Entries override auto-detected domains where paths coincide. For OpenLiteSpeed or exotic setups, just list the docroots.

A single flat-file `login.php` decoy is deployed automatically where safe. Domains are **skipped automatically** when a real login surface exists in the docroot (`wp-login.php`, `login.asp`, `login.aspx`, `login.jsp`, `signin.php`, an existing `login.php`, or `admin/`, `wp-admin/`, `/administrator`, `/cpanel`, `/webadmin`, `/panel`, `/manager`, `/dashboard`, `/phpmyadmin` directories) and on any WordPress stack (`wp-config.php`, `wp-includes/`). Symlinked targets are always refused, and the decoy file is written with `O_NOFOLLOW` so a hostile symlink can never redirect a root-owned write outside the docroot.

## Central Master Server, Daily Master Rules & Public Threat-Intel Website

TrapGuard includes a full fleet-wide threat-intelligence hub in two deployment options:

1. **cPanel / Shared Hosting Drop-In (`website/`)** — pure PHP 8.1+ (no Composer/DB required) serving the public live blocklist (`/`), cross-platform IP threat lookup (`/ip/<IP>`, `/lookup`, `/api/lookup`), UTC daily logs (`/daily`), published Master Rules (`/rules`, `/feeds/rules.txt`, `/feeds/rules.json`), CSF/NGINX/Apache feeds (`/feeds/*`), authenticated agent ingest & midnight check-in (`/api/v1/events`, `/api/v1/checkin`), and the token-gated Master Admin Panel (`/admin`). Stores all data and secrets outside `public_html` in `../trapguard_data/`.
2. **Standalone VPS / Dedicated (`install-master.sh`)** — pure Perl daemons (`trapguard-master` on `:8383` + `trapguard-portal` on `:8080`) with the exact same endpoints and systemd units.

Connected agents automatically:
- Mint a **unique per-install server token (`tgs_...`) + HMAC-SHA256 signing secret** during `./install.sh` (or via `trapguard-ctl register` / UI Settings), stored in `/etc/trapguard/config.json` (`0600`).
- Sign every `POST /api/v1/events` & `/api/v1/checkin` batch with `X-TrapGuard-Timestamp`, anti-replay `X-TrapGuard-Nonce`, and `X-TrapGuard-Signature`, and attach **genuine LogWatcher proof** (`source: "logwatcher"`, `log_source_hash`, and a sanitized raw Apache/NGINX/LiteSpeed `log_excerpt`).
- Push every block event in non-blocking batches with an offline retry queue (`master_queue.jsonl`) while honoring HTTP `429 Retry-After` server throttling.
- Register on boot and check in once per night around midnight UTC (`master_checkin_hour_utc: 0` + deterministic per-node 0–15 min jitter).
- Download and validate `/feeds/rules.txt` daily into `/var/lib/trapguard/master_rules.conf`, merging seamlessly with each server's local `/etc/trapguard/rules.conf`.

**Master Server Anti-Fraud & Anti-Flood Defenses:**
- **Protected Infrastructure Veto:** Never allows blacklisting RFC1918/private/loopback IPs, all 22 official Cloudflare CIDRs, major public DNS resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`, OpenDNS), Googlebot/Bingbot ranges, active registered TrapGuard servers, or your custom `master_allowlist.conf`.
- **Log-Watcher & Rule Evidence Verification:** Parses each event's raw access log excerpt server-side, verifies the IP/method/path match the submitted event, and verifies `(path, user_agent)` actually triggers a real attack signature (rejecting forged or benign `/index.html` submissions and blocking remote `unban`/`manual` actions).
- **Per-Server Multi-Window Throttling + Dedup:** Enforces per-minute, per-hour, per-day, and per-batch IP limits (`probation`: 10/min, 50/hr, 200/day; `trusted`: 30/min, 250/hr, 1,500/day) plus a 10-minute duplicate-IP cooldown, returning HTTP `429` + `X-RateLimit-*` headers.
- **Anti-Sybil Quorum Gate:** Self-registered (`probation`) servers place new IPs into `pending` quarantine until corroborated by at least 2 distinct `/24` (or `/48`) reporting server subnets (or approved by Admin). Enrollment-keyed or admin-promoted `trusted` servers publish immediately.
- **Automatic Submitter IP Blocking:** Any submitter IP flooding fake/protected IPs, sending sequential synthetic IP blocks, forging log proofs/HMACs, or flooding registrations is automatically blocked (`403 submitter_ip_blocked` — 24h → 7d → permanent), has all its tokens auto-suspended, its uncorroborated IPs purged, and (for public IPs) is auto-blacklisted itself. Manageable under **Admin Panel → Anti-Abuse & Quotas** and **Registered Servers**.

## Rule Syntax & Tuning

One pattern per line in `/etc/trapguard/rules.conf`; blanks/`#` ignored. All matching happens after URL normalization/decoding.

| Pattern | Meaning | Example Matches |
|---|---|---|
| `passwords.txt` | basename at any depth | `/x/passwords.txt`, `/%70asswords.txt` |
| `/secret/admin.php` | exact path | `/secret/admin.php` |
| `/.git/` | directory prefix | `/.git/config` |
| `*.sql.gz` | basename glob | `/dumps/prod.sql.gz` |
| `*/.git/*` | full-path glob | `/app/.git/HEAD` |
| `regex:^/\.env(\.|$)` | Perl regex on path | — |
| `ua:nuclei` / `ua:regex:^nuclei/` | User-Agent match | scanner agents |
| `query:regex:(?:\.\./){2,}` | decoded query-string regex | `?f=..%2F..%2Fetc/passwd` |

Lower-precision but commonly-suggested rules (`xmlrpc.php`, `python-requests`, ...) ship **commented out** in the default rules file — enable deliberately.

### Config highlights (`/etc/trapguard/config.json`)

```json
{
  "driver": "auto",                 // auto | csf | fail2ban | iptables | noop
  "f2b_jail": "trapguard",
  "ban_mode": "permanent",          // or "temporary"
  "temp_ban_ttl": 86400,
  "burst_scan_enabled": true,
  "burst_scan_threshold": 30,
  "burst_scan_window_sec": 30,
  "burst_scan_status_codes": [400, 403, 404, 405],
  "honeypot_enabled": true,
  "honeypot_marker": "",
  "ui_host": "127.0.0.1",
  "ui_port": 8282,
  "web_roots": []
}
```

## CLI (`trapguard-ctl`)

```bash
trapguard-ctl status            # daemon, resolved backend driver, stats
trapguard-ctl detect            # platform + web servers + firewall candidates report
trapguard-ctl validate          # config + rules + allowlist lint
trapguard-ctl blocks            # recent block events (any backend)
trapguard-ctl unban 203.0.113.5 # driver-aware unban
trapguard-ctl allow 198.51.100.0/24 "office"
trapguard-ctl mode dry-run | active
trapguard-ctl test-url /old/passwords.txt
trapguard-ctl test-line '<raw log line>'
trapguard-ctl sync-cloudflare   # pull latest official Cloudflare IPv4/IPv6 ranges & reload
trapguard-ctl cloudflare-realip status|install|remove  # detect & install CF-Connecting-IP restoration
trapguard-honeypot status|install|remove|test
```

## Compatibility & Coexistence (won't break other plugins)

Explicit design rules — each mechanically enforced, most by `t/13_compat.t`:

**CSF / LFD**
- Bans use only CSF's official CLI (`csf -d/-td/-dr/-tr`) — the supported, cluster- and transaction-safe interface. TrapGuard **never edits** `csf.conf`, `csf.deny`, `csf.allow`, or any CSF file directly; it trusts CSF's own locking.
- The daemon never fights LFD: on CSF installs the installer adds two idempotent, marker-wrapped regex entries to `/etc/csf/csf.pignore` (`pcmd:.*trapguardd.*`, `pcmd:.*trapguard-web.*`) so LFD's process tracker ignores our long-running daemons instead of alerting on them. Your manual pignore lines are untouched; `uninstall.sh` removes only our marked block.
- LFD's own ban logic (SSH/FTP/SMTP brute, LF_CPANEL) keeps working in parallel — two independent detectors, one shared csf.deny.

**Other WHM/cPanel plugins**
- The plugin registers a single namespaced AppConfig entry (`name=trapguard`, root-only `acls=all`) with its own `cgi/trapguard/`, `templates/trapguard/`, and `addon_plugins/trapguard.png` — no shared files, ACLs, features, or menu entries with ConfigServer's `addon_*` family or any other plugin. Registration/unregistration is cPanel's supported `register_appconfig`/`unregister_appconfig` flow; the resulting `cpsrvd` restart is cPanel's own standard behavior.
- TrapGuard ships no cPanel hooks (`/var/cpanel/hooks` untouched) and no event handlers that could interleave with other plugins' hookchains.

**fail2ban**
- A completely isolated jail (`/etc/fail2ban/jail.d/trapguard.conf`) whose "filter" intentionally never matches anything — it exists purely as a programmatic `banip` target. Your existing jails, filters, and `jail.local` are never read or modified; the installer explicitly skips setup when a `[trapguard]` jail already exists.

**iptables coexistence (ufw, firewalld remnants, docker, other INSERT users)**
- We only `iptables -I INPUT 1 -s IP -j DROP -m comment --comment "TrapGuard: ..."` and remove exactly that rule later. We never flush, never touch other chains (f2b-*, ufw-*, DOCKER-*), never reorder, and duplicate-check first. Comment-tagged rules make our footprint greppable (`iptables-save | grep TrapGuard`).

**Web servers & their modules**
- Strictly read-only against logs **and** web-server configs (nginx/Apache/OLS conf files are parsed, never written). The honeypot's only filesystem write is a single `login.php` file inside vhost document roots — no directories, no `.htaccess`, no vhost edits, no reloads of Apache/LiteSpeed — and domains with real login pages (`wp-login.php`, `admin/`, `wp-admin/`, `/panel`…) are skipped entirely.
- EA4 piped logging, cpanellogd rotation, logrotate, LiteSpeed per-vhost logs: handled as plain file-tailing concerns; nothing is renamed or reloaded.

**Dashboard port**
- `trapguard-web` never steals a port: the installer bind-probes `ui_port`, hops to the next free port if another panel/plugin owns it, and persists the choice. Token auth is constant-time; `/healthz` is the only open route.

**Upgrades & uninstall hygiene**
- Every install step is idempotent and additive: existing `/etc/trapguard` configs are preserved, our fail2ban jail is reused if present, pignore block is de-duplicated.
- `uninstall.sh` removes only its own artifacts: marked pignore block, our jail pair, `trapguard` AppConfig + plugin dirs, binaries, and (with `--purge`) data/config. Anything not marked as TrapGuard's stays.

**Panels other than cPanel** (Plesk, Virtualmin, CyberPanel): the standalone edition works — point `watch_dirs` at their log paths and `web_roots` at their docroots; nothing panel-specific is assumed anywhere in the daemon.

---

## Note on Cloudflare / Reverse Proxies

`protect_cloudflare_ips` is **enabled by default** and enforced in two independent places—both the daemon's IP protection engine (`lib/TrapGuard/IP.pm`) and a defense-in-depth guard inside `lib/TrapGuard/Firewall.pm`—covering all **15 official Cloudflare IPv4 ranges and 7 IPv6 ranges** (including IPv4-mapped IPv6 addresses like `::ffff:104.16.x.x`).

You can refresh Cloudflare's ranges anytime via **Admin Panel → Allowlist → Sync Latest Cloudflare Ranges** or by running `trapguard-ctl sync-cloudflare` (synced ranges merge with the built-in baseline at `/var/lib/trapguard/cloudflare_ips.conf`, and malformed/error responses are rejected without touching the existing list).

To let TrapGuard see and block the **real attacker IP** behind Cloudflare, TrapGuard automatically checks whether Apache (`mod_remoteip`), NGINX (`ngx_http_realip_module`), or LiteSpeed/OpenLiteSpeed is restoring `CF-Connecting-IP`—and **offers to install it** during `./install.sh` (or via `--install-cloudflare-realip`), inside **Admin Panel → Allowlist / System & Logs**, or with `trapguard-ctl cloudflare-realip install`. Every install runs `httpd -t` / `apache2ctl -t` / `nginx -t` first and rolls back automatically on error; `trapguard-ctl cloudflare-realip remove` (and `uninstall.sh`) cleans up TrapGuard's drop-in file. Keep in mind that origin-side firewall blocks only stop direct connections; for Cloudflare-proxied domains, pair TrapGuard with Cloudflare WAF rules as well.

## Uninstalling

```bash
./uninstall.sh           # stops daemons, unregisters WHM appconfig, removes binaries
./uninstall.sh --purge   # additionally wipes /etc/trapguard, /var/lib/trapguard, /var/log/trapguard
```

Works for both editions (skips WHM bits when absent).

## Running the Test Suite

Anywhere with Perl 5 (no cPanel/root needed):

```bash
prove -lv t/
```

## Author & Credits

Created and maintained by **Trent Challis** ([@trentchallis](https://github.com/trentchallis) · [trentchallis.com](https://trentchallis.com)).

Licensed under the [MIT License](LICENSE).

