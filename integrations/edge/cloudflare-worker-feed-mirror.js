// TrapGuard Firewall — Cloudflare Worker Edge Feed Mirror & Vercel Edge Middleware (#786, #910)
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/feeds/')) {
      return new Response('TrapGuard Edge Mirror: /feeds/* only', { status: 404 });
    }
    const cache = caches.default;
    const cacheKey = new Request(url.toString(), { method: 'GET' });
    let resp = await cache.match(cacheKey);
    if (resp) {
      const hit = new Response(resp.body, resp);
      hit.headers.set('X-TrapGuard-Edge-Cache', 'HIT');
      return hit;
    }
    const origin = (env && env.TRAPGUARD_ORIGIN) || 'https://trapguardfirewall.com';
    resp = await fetch(origin + url.pathname, {
      headers: { 'Accept-Encoding': 'gzip, br', 'User-Agent': 'TrapGuard-Edge-Mirror/7.5' },
    });
    if (resp.ok) {
      const cloned = new Response(resp.body, resp);
      cloned.headers.set('Cache-Control', 'public, max-age=120, s-maxage=300');
      cloned.headers.set('X-TrapGuard-Edge-Cache', 'MISS');
      ctx.waitUntil(cache.put(cacheKey, cloned.clone()));
      return cloned;
    }
    return resp;
  },
};
