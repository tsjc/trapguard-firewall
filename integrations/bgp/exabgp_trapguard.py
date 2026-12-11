#!/usr/bin/env python3
"""TrapGuard ExaBGP RTBH (Remotely Triggered Black Hole) & Flowspec Announcer."""
import sys
import time
import urllib.request

FEED_URL = "https://trapguardfirewall.com/feeds/ipv4.txt"
COMMUNITY = "65535:666"
POLL_SEC = 300


def fetch_ips():
    req = urllib.request.Request(FEED_URL, headers={"User-Agent": "TrapGuard-ExaBGP/6.4"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return {
            ln.strip()
            for ln in r.read().decode("utf-8", errors="ignore").splitlines()
            if ln.strip() and not ln.startswith("#") and ":" not in ln
        }


def main():
    announced = set()
    while True:
        try:
            current = fetch_ips()
            for ip in sorted(current - announced):
                print(f"announce route {ip}/32 next-hop self community [{COMMUNITY}]", flush=True)
            for ip in sorted(announced - current):
                print(f"withdraw route {ip}/32 next-hop self", flush=True)
            announced = current
        except Exception as exc:
            print(f"# TrapGuard ExaBGP fetch warning: {exc}", file=sys.stderr, flush=True)
        time.sleep(POLL_SEC)


if __name__ == "__main__":
    main()
