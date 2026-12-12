#!/usr/bin/env python3
"""OpenCTI External Import Connector for TrapGuard Firewall threat feeds (#436)."""
import json
import os
import urllib.request

FEED_URL = os.environ.get("TRAPGUARD_STIX_URL", "https://trapguardfirewall.com/feeds/stix.json")
OPENCTI_URL = os.environ.get("OPENCTI_URL", "")
OPENCTI_TOKEN = os.environ.get("OPENCTI_TOKEN", "")


def fetch_stix_bundle(url: str = FEED_URL) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "TrapGuard-OpenCTI/6.8"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    bundle = fetch_stix_bundle()
    objs = bundle.get("objects", [])
    print(f"Loaded {len(objs)} STIX 2.1 objects from {FEED_URL}")
    if OPENCTI_URL and OPENCTI_TOKEN:
        endpoint = OPENCTI_URL.rstrip("/") + "/graphql"
        payload = json.dumps({"query": "query { about { version } }"}).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=payload,
            headers={
                "Authorization": f"Bearer {OPENCTI_TOKEN}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            print("OpenCTI handshake:", resp.status)


if __name__ == "__main__":
    main()
