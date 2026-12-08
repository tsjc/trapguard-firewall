// Zero-dependency Node.js / ESM SDK for TrapGuard Firewall Threat-Intel API
export class TrapGuardClient {
  constructor(baseUrl = 'https://trapguardfirewall.com') {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
  }

  async _getJson(path) {
    const res = await fetch(`${this.baseUrl}${path}`, {
      headers: { 'User-Agent': 'TrapGuard-Node-SDK/6.2' },
    });
    if (!res.ok) throw new Error(`TrapGuard API HTTP ${res.status}`);
    return res.json();
  }

  checkIp(ip) { return this._getJson(`/api/check/${encodeURIComponent(ip)}`); }
  lookupIp(ip) { return this._getJson(`/api/lookup?ip=${encodeURIComponent(ip)}`); }
  stats() { return this._getJson('/api/stats'); }
  delta(sinceTs = 0) { return this._getJson(`/feeds/delta.json?since=${Number(sinceTs) || 0}`); }
}
