// Cloudflare Worker consuming TrapGuard live blocklist feed in Workers KV
// Bind a KV namespace named TRAPGUARD_KV and schedule a cron trigger (e.g. */15 * * * *).
const FEED_URL = 'https://trapguardfirewall.com/feeds/blocklist.txt';

export default {
  async scheduled(_event, env) {
    const res = await fetch(FEED_URL, { headers: { 'User-Agent': 'TrapGuard-CF-Worker/6.0' } });
    if (!res.ok) return;
    const text = await res.text();
    const ips = text.split(/\r?\n/).map(l => l.trim()).filter(l => l && !l.startsWith('#'));
    await env.TRAPGUARD_KV.put('blocked_set', JSON.stringify(ips), { expirationTtl: 3600 });
  },

  async fetch(request, env) {
    const ip = request.headers.get('CF-Connecting-IP') || '';
    if (ip) {
      const raw = await env.TRAPGUARD_KV.get('blocked_set');
      if (raw) {
        const list = JSON.parse(raw);
        if (list.includes(ip)) {
          return new Response('Access denied by TrapGuard Edge Shield', { status: 403 });
        }
      }
    }
    return fetch(request);
  },
};
