#!/usr/bin/env python3
"""Netfilter NFLOG packet-metadata port-scan correlation bridge for TrapGuard (#680).

Consumes ulogd2 JSON lines (from iptables/nftables NFLOG group 42) and invokes
trapguard-ctl when a single source IP probes >= N distinct closed ports in 60s.
"""
import json
import os
import subprocess
import sys
import time
from collections import defaultdict

THRESHOLD = int(os.environ.get("TRAPGUARD_NFLOG_PORTS", "12"))
WINDOW_SEC = int(os.environ.get("TRAPGUARD_NFLOG_WINDOW", "60"))
CTL_BIN = os.environ.get("TRAPGUARD_CTL", "/usr/local/bin/trapguard-ctl")


def process_stream(stream, ban_cb=None):
    hits = defaultdict(dict)
    triggered = []
    for raw in stream:
        raw = raw.strip()
        if not raw:
            continue
        try:
            ev = json.loads(raw)
        except Exception:
            continue
        ip = ev.get("src_ip") or ev.get("ip.saddr.str") or ""
        dport = ev.get("dest_port") or ev.get("tcp.dport") or ev.get("udp.dport")
        ts = float(ev.get("timestamp") or time.time())
        if not ip or dport is None:
            continue
        bucket = hits[ip]
        bucket[int(dport)] = ts
        for p in [k for k, v in bucket.items() if ts - v > WINDOW_SEC]:
            del bucket[p]
        if len(bucket) >= THRESHOLD:
            reason = f"nflog-portscan:{len(bucket)}-ports/{WINDOW_SEC}s"
            triggered.append((ip, reason))
            del hits[ip]
            if ban_cb:
                ban_cb(ip, reason)
            else:
                subprocess.run([CTL_BIN, "ban", ip, reason], check=False)
    return triggered


if __name__ == "__main__":
    process_stream(sys.stdin)
