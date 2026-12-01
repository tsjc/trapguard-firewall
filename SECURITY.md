# Security Policy — TrapGuard Firewall

## Reporting a Vulnerability

If you discover a security vulnerability in TrapGuard Firewall, its cPanel/WHM plugin, DirectAdmin plugin, or the `trapguardfirewall.com` threat-intelligence portal, please report it responsibly via:

- **Web:** `https://trapguardfirewall.com/support`
- **GitHub Security Advisories:** Private vulnerability reporting in this repository

Please allow reasonable time for verification and patch release before public disclosure.

## Security Architecture & cPanel/WHM Compliance

TrapGuard is engineered specifically to pass strict hosting-panel security audits:

1. **Zero System Perl / Core cPanel Modifications:** Uses `/usr/local/cpanel/3rdparty/bin/perl` with core Perl 5 modules only. Never modifies `/usr/local/cpanel` core binaries, templates, or `/var/cpanel/hooks`.
2. **Official WHM AppConfig & ACL Enforcement:** Registered via `/usr/local/cpanel/bin/register_appconfig` with `service=whostmgr`, `user=root`, and `acls=all`. `whm/cgi/trapguard/index.cgi` independently enforces `Whostmgr::ACLS::init_acls()` + `Whostmgr::ACLS::checkacl('all')` on every request and returns HTTP 403 for non-root users.
3. **CSRF & XSS Prevention:** Every state-changing POST action verifies an HMAC-SHA256 CSRF token tied to cPanel's `$ENV{cp_security_token}` using constant-time comparison. All rendered output is strictly HTML-escaped.
4. **Zero Shell Interpolation:** All firewall invocations (`csf`, `imunify360-agent`, `fail2ban-client`, `nft`, `iptables`) use direct list-form `exec { $bin } ($bin, @args)` with sanitized comments and timeouts.
5. **Symlink-Safe Decoy Deployment:** Refuses symlinked document roots and writes the single-file `/login.php` decoy using `O_NOFOLLOW`, inheriting docroot UID/GID (`0644`) and automatically skipping WordPress and real login surfaces.
6. **Hard Infrastructure Protections:** Built-in protection vetoes banning loopback, RFC 1918 private ranges, server IPs, all 22 official Cloudflare IPv4/IPv6 CIDRs, all 59 official Googlebot IPv4/IPv6 CIDRs, all 29 official Microsoft Bingbot CIDRs, public DNS resolvers, CSF `csf.allow`/`csf.ignore`/`cpanel.allow`, Imunify360 whitelists, and AutoSSL/ACME validation paths.
7. **Master API Anti-Fraud & Cryptographic Proof:** Remote event reporting uses unique per-install `tgs_...` tokens (stored SHA-256 hashed), HMAC-SHA256 signed requests with anti-replay nonces, raw log-watcher evidence verification, per-server multi-window throttling, anti-Sybil multi-subnet quorum, and automatic abusive submitter-IP blocking.
