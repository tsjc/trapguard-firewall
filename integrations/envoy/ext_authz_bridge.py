#!/usr/bin/env python3
"""Envoy External Authorization (ext_authz) HTTP bridge backed by TrapGuard feed (#669)."""
import http.server
import os
import time
import urllib.request

FEED_URL = os.environ.get("TRAPGUARD_FEED_URL", "https://trapguardfirewall.com/feeds/blocklist.txt")
REFRESH_SEC = int(os.environ.get("TRAPGUARD_REFRESH_SEC", "300"))
PORT = int(os.environ.get("TRAPGUARD_EXT_AUTHZ_PORT", "9002"))

_cache = {"ips": set(), "ts": 0.0}


def get_blocklist():
    now = time.time()
    if now - _cache["ts"] > REFRESH_SEC:
        try:
            with urllib.request.urlopen(FEED_URL, timeout=10) as r:
                _cache["ips"] = {
                    ln.strip() for ln in r.read().decode("utf-8", "ignore").splitlines()
                    if ln.strip() and not ln.startswith("#")
                }
                _cache["ts"] = now
        except Exception:
            pass
    return _cache["ips"]


class ExtAuthzHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        client_ip = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()
        if client_ip in get_blocklist():
            self.send_response(403)
            self.send_header("X-TrapGuard-Action", "blocked")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("X-TrapGuard-Action", "allow")
        self.end_headers()

    do_POST = do_GET
    do_HEAD = do_GET


if __name__ == "__main__":
    http.server.HTTPServer(("127.0.0.1", PORT), ExtAuthzHandler).serve_forever()
