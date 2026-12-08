# Netdata Python collector plugin for TrapGuard Firewall (/var/lib/trapguard/status.json)
import json
import os
from bases.FrameworkServices.SimpleService import SimpleService

STATUS_FILE = os.environ.get("TRAPGUARD_STATUS_FILE", "/var/lib/trapguard/status.json")

ORDER = ["blocks", "memory"]
CHARTS = {
    "blocks": {
        "options": [None, "TrapGuard Events", "events", "security", "trapguard.blocks", "line"],
        "lines": [
            ["blocked_count", "blocked", "incremental"],
            ["protected_skips", "protected_skips", "incremental"],
            ["cooldown_skips", "cooldown_skips", "incremental"],
        ],
    },
    "memory": {
        "options": [None, "TrapGuard RSS Memory", "MiB", "security", "trapguard.memory", "area"],
        "lines": [["rss_mib", "rss", "absolute", 1, 10]],
    },
}


class Service(SimpleService):
    def __init__(self, configuration=None, name=None):
        super().__init__(configuration=configuration, name=name)
        self.order = ORDER
        self.definitions = CHARTS

    def check(self):
        return os.path.isfile(STATUS_FILE)

    def get_data(self):
        try:
            with open(STATUS_FILE, "r", encoding="utf-8") as fh:
                d = json.load(fh)
            return {
                "blocked_count": int(d.get("blocked_count", 0)),
                "protected_skips": int(d.get("protected_skips", 0)),
                "cooldown_skips": int(d.get("cooldown_skips", 0)),
                "rss_mib": int(float(d.get("rss_mib", 0)) * 10),
            }
        except Exception:
            return None
