# TrapGuard False-Positive Guarantee & Zero-FP Shield Architecture (v8.3.0)

TrapGuard is engineered so legitimate visitors, paying customers, search crawlers, webhooks, and server administrators are **never** accidentally locked out.

## Target False-Positive SLO

| Metric | Target | Enforcement |
|---|---|---|
| Verified False-Positive Rate | **< 0.01%** (< 1 per 10,000 requests) | Tracked live via `trapguard-ctl fp-slo` |
| Auto-Mute Anomaly Recovery | **Automatic within 5 min window** | Rule hit-rate anomaly guard (`FalsePositiveShield`) |
| Fleet Rule Demotion Quorum | **>= 3 distinct nodes in 24h** | Master `/api/fp-report` & `/api/fp-leaderboard` |
| Critical Exploit Immunity | **Never weakened** | Known-Good & staging guards never bypass critical exploits (`/.env`, SQLi, RCE, canary exfil) |

## Ten Layers of Zero-False-Positive Protection

1. **Hard Infrastructure & Own-IP Immunity:** Server main IP, `/etc/ips`, local NICs, NAT egress IP, RFC 1918/6598/link-local, Cloudflare edges, verified search/AI crawlers, and ACME `/.well-known/acme-challenge/` fail open before any detector fires.
2. **Rule Hit-Rate Anomaly Auto-Mute:** If a non-critical rule suddenly trips across `>= 25` unique IPs and `>= 15%` of a domain's active visitors inside 5 minutes (e.g. after a theme/plugin deploy), TrapGuard automatically mutes the rule to `shadow` mode for 1 hour (`trapguard-ctl fp-muted`).
3. **Anti-Gaming Decaying Known-Good Reputation:** Visitors who fetch legitimate `200`/`304` HTML + static assets (CSS/JS/images/fonts) build an exponentially decaying trust score. Known-Good visitors are shielded from non-critical behavioral bursts and instead raise a **Trusted-Visitor Alert** for review, while zero-asset scrapers and `POST` flooders cannot spoof trust.
4. **Same-Origin Referer Broken-Link 404 Filter:** Broken image/JS/page links clicked from the site's own domain (`Referer: https://same-domain/...`) are subtracted from the `error_ratio` scanner detector (while sensitive probes like `/.env` or `wp-config` are never exempted).
5. **Safe Context Auto-Detection:** Signed SaaS/payment webhooks (Stripe, GitHub, Shopify, Twilio, Slack, Linear, Vercel), webmail/control panels (Roundcube, Horde, cPanel/WHM), WebDAV/CalDAV methods, uptime monitors, and `staging.*`/`dev.*`/`*.local` vhosts are automatically handled safely without banning.
6. **Shared-Office NAT Burst Disambiguation:** Multi-user office/university NAT egress IPs showing `>= 3` distinct browser User-Agents and `>= 40%` successful logins are distinguished from single-UA credential-stuffing bots.
7. **Opaque Token Masking & Scoped Parameter Exclusions:** Valid 3-part JWTs, OAuth state tokens, and CSRF tokens are masked from lexical SQLi/XSS scanning (while JWT `alg:none`/`jku`/`x5u` exploits remain blocked). Rich-text CMS parameters (`post_content`, `elementor_data`, `content_html`, `body_markdown`) are scoped-exempted without weakening sibling query/body parameters.
8. **Per-Rule FP Telemetry & One-Command Recovery:** `trapguard-ctl unban-fp <ip> --rule <rule> [--domain <dom>] [--path <path>]` unbans the IP, logs verified FP telemetry, reports to Master quorum, and prints a **surgical scoped exclusion** (never overly broad `/`).
9. **Time-Bounded Audit-Only Deploy Window:** `trapguard-ctl audit-window start 30 --reason deploy` switches TrapGuard into passive audit mode during migrations/deployments and automatically resumes enforcement when the timer expires.
10. **Differential Upgrade Replay (`waf-diff`):** Before raising Paranoia Level (`PL1 -> PL2`) or deploying new rules, run `trapguard-ctl waf-diff <access.log> --from-pl 1 --to-pl 2` to inspect every single request that would change verdict.
