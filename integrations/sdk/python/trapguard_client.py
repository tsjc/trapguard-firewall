"""Zero-dependency Python 3 client SDK for the TrapGuard Firewall Threat-Intel API."""
import json
import urllib.parse
import urllib.request


class TrapGuardClient:
    def __init__(self, base_url: str = "https://trapguardfirewall.com", timeout: int = 8):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _get_json(self, path: str) -> dict:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            headers={"User-Agent": "TrapGuard-Python-SDK/6.2"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def check_ip(self, ip: str) -> dict:
        return self._get_json(f"/api/check/{urllib.parse.quote(ip, safe='')}")

    def lookup_ip(self, ip: str) -> dict:
        return self._get_json(f"/api/lookup?ip={urllib.parse.quote(ip, safe='')}")

    def stats(self) -> dict:
        return self._get_json("/api/stats")

    def delta(self, since_ts: int = 0) -> dict:
        return self._get_json(f"/feeds/delta.json?since={int(since_ts)}")
