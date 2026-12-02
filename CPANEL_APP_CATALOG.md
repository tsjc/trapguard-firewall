# cPanel App Catalog Submission Package (`applications.cpanel.net`)

Everything required to submit and pass review for **TrapGuard Firewall** as an official cPanel & WHM third-party addon plugin.

---

## 1. App Catalog Listing Fields (Copy & Paste)

- **Application Name:** `TrapGuard Firewall`
- **WHM Display Name:** `TrapGuard CSF Blocker` (registered via `whm/trapguard.conf`)
- **Tagline (Short Summary, < 100 chars):**
  `Real-time exploit scanner, AI bot & decoy login blocker for cPanel/WHM with daily rule updates.`
- **Category:** `Security` (Subcategory: `Firewall / Intrusion Prevention`)
- **Pricing Model:** `Free / Open Source (MIT License)`
- **Homepage URL:** `https://trapguardfirewall.com/`
- **cPanel Addon Landing / Docs URL:** `https://trapguardfirewall.com/cpanel-plugin`
- **Installation Guide URL:** `https://trapguardfirewall.com/install`
- **Support URL:** `https://trapguardfirewall.com/support`
- **Privacy Policy URL:** `https://trapguardfirewall.com/privacy`
- **Download / Installer URL:** `https://trapguardfirewall.com/install.sh`
- **Supported cPanel & WHM Versions:** `v108, v110, v114, v118, v120, v122, v124, v126+ (Jupiter & Bootstrap WHM)`
- **Supported Operating Systems:** `AlmaLinux 8 / 9, Rocky Linux 8 / 9, CloudLinux 8 / 9, Ubuntu 20.04 / 22.04 / 24.04 LTS`
- **Supported Web Servers on cPanel:** `Apache EasyApache 4 (domlogs), LiteSpeed Enterprise, cPanel ea-nginx`
- **Supported Security Integrations:** `CSF / LFD (csf.pignore + csf.allow/ignore), Imunify360 / ImunifyAV (ip-list drop + malware scanner exclusions), fail2ban, nftables, iptables`

### Long Description (App Catalog Body)
> **TrapGuard Firewall** is a lightweight, zero-dependency Perl security plugin and real-time background daemon built natively for cPanel & WHM servers.
>
> Watching Apache EA4 domlogs, LiteSpeed, and `ea-nginx` logs in real time at 22,000+ lines/sec, TrapGuard instantly blocks exploit scanners, `.env`/credential harvesters, database-dump probers, SQLi/JNDI/SSRF attackers, AI offensive frameworks (ARTEX, Nuclei, ffuf, SQLMap), rapid 404/403 directory fuzzers, and bots submitting credentials to an optional single-file `/login.php` decoy trap.
>
> **Designed for Safe cPanel Coexistence:**
> - **Zero CPAN / Core Modifications:** Runs on `/usr/local/cpanel/3rdparty/bin/perl` with zero external packages and leaves `/usr/local/cpanel` untouched.
> - **Native WHM AppConfig & `chkservd`:** Root-only (`acls=all`) WHM plugin wrapped in WHM's native `master.tmpl` chrome, monitored by systemd watchdog and cPanel `chkservd` Service Manager.
> - **Harmonious with CSF & Imunify360:** Uses official `csf` / `imunify360-agent` CLIs, registers `csf.pignore` entries so LFD never sends false process alerts, adds Imunify malware ignore paths, and honours `csf.allow`, `csf.ignore`, `cpanel.allow`, Imunify whitelists, and AutoSSL DCV validation paths.
> - **Zero False Positives on Legitimate Traffic:** Built-in protection for all 22 official Cloudflare IPv4/IPv6 ranges (plus optional one-click Apache/NGINX `CF-Connecting-IP` Real-IP installer with `httpd -t` rollback), all 59 official Googlebot IPv4/IPv6 ranges, all 29 official Microsoft Bingbot ranges, public DNS resolvers, and your server's own IPs.
> - **Daily Curated Rule Sync:** Automatically syncs 660+ audited, bot-only exploit signatures daily from `trapguardfirewall.com` while preserving server-local custom rules.

---

## 2. One-Line Install & Clean Uninstall Commands (for Reviewers)

```bash
# Install (auto-detects cPanel/WHM, Apache EA4 / LiteSpeed / ea-nginx, CSF / Imunify360):
curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash

# Verify post-install health:
trapguard-ctl doctor
trapguard-ctl status

# Clean uninstall (unregisters AppConfig, chkservd, csf.pignore, Imunify ignore, binaries):
/usr/local/trapguard/uninstall.sh --purge
```

---

## 3. Ready-to-Upload Visual Assets (Included in Repo)

| Asset | File | Dimensions | Purpose |
|---|---|---|---|
| WHM Plugin Icon | `whm/assets/trapguard.png` | `48 × 48` PNG (RGBA) | Installed to `/usr/local/cpanel/whostmgr/docroot/addon_plugins/trapguard.png` |
| App Catalog Square Icon | `whm/assets/trapguard-256.png` | `256 × 256` PNG (RGBA) | Upload to `applications.cpanel.net` App Icon field |
| App Catalog Feature Banner | `whm/assets/trapguard-banner-1200x630.png` | `1200 × 630` PNG | Upload to `applications.cpanel.net` Featured Banner / Social Card |

---

## 4. cPanel Technical Review Compliance Checklist

- [x] Uses `/usr/local/cpanel/3rdparty/bin/perl` shebang on WHM CGI (`whm/cgi/trapguard/index.cgi`)
- [x] Registers via `/usr/local/cpanel/bin/register_appconfig` using `whm/trapguard.conf` (`service=whostmgr`, `user=root`, `acls=all`)
- [x] Enforces `Whostmgr::ACLS::init_acls()` + `Whostmgr::ACLS::checkacl('all')` in CGI before any logic
- [x] Renders inside WHM native `master_templates/master.tmpl` (`whm/templates/trapguard/index.tmpl`) with RTL support
- [x] CSRF HMAC token bound to `$ENV{cp_security_token}` verified on every POST action
- [x] Security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Cache-Control: no-store, private`)
- [x] Strict `0600` permissions on `/etc/trapguard/config.json` and zero hardcoded secrets
- [x] Auto-installs `perl-core` on minimal AlmaLinux/Rocky/RHEL when needed
- [x] Protects cPanel AutoSSL (`/.well-known/acme-challenge/`, `/.well-known/pki-validation/`), `csf.allow`/`cpanel.allow`, Imunify whitelists, Cloudflare (22 CIDRs), Googlebot (59 CIDRs), and Bingbot (29 CIDRs)
- [x] Clean, idempotent uninstaller (`uninstall.sh --purge`) calling `/usr/local/cpanel/bin/unregister_appconfig trapguard`
- [x] Verified by 25 automated Perl test suites (`prove -l t/` — 974+ passing assertions)
- [x] Explicit open-source license (`LICENSE` — MIT), `SECURITY.md`, `CHANGELOG.md`, and live `/cpanel-plugin`, `/privacy`, `/support` URLs on `trapguardfirewall.com`
