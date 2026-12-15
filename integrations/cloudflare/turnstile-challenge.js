// Cloudflare Worker + Turnstile soft-ban challenge bridge for TrapGuard Firewall (#1225)
// Deploy as a Worker route in front of origin; confirmed TrapGuard IPs receive an interactive Turnstile challenge
// instead of silent 403 drops when soft-ban mode is enabled.
export default {
  async fetch(request, env) {
    const ip = request.headers.get("CF-Connecting-IP") || "";
    const feedUrl = env.TRAPGUARD_FEED_URL || "https://trapguardfirewall.com/feeds/blocklist.txt";
    const resp = await fetch(feedUrl, { cf: { cacheTtl: 120, cacheEverything: true } });
    if (resp.ok && ip) {
      const text = await resp.text();
      if (text.split("\n").includes(ip)) {
        return new Response(
          `<!doctype html><html><head><title>Security Check</title><script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script></head>` +
          `<body style="font-family:system-ui;max-width:480px;margin:80px auto;text-align:center"><h2>Automated Traffic Verification</h2>` +
          `<p>Your IP (${ip}) is flagged by TrapGuard Firewall. Complete verification to continue.</p>` +
          `<div class="cf-turnstile" data-sitekey="${env.TURNSTILE_SITE_KEY || ''}"></div></body></html>`,
          { status: 403, headers: { "Content-Type": "text/html; charset=utf-8", "X-TrapGuard-Action": "turnstile-challenge" } }
        );
      }
    }
    return fetch(request);
  }
};
