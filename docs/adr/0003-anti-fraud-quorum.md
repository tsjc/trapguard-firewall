# ADR 0003: Anti-Fraud Multi-Subnet Quorum & LogWatcher Proof

- **Status:** Accepted
- **Context:** Open crowdsourced threat feeds are vulnerable to Sybil poisoning attacks attempting to blacklist legitimate IPs, competitors, or CDN edges.
- **Decision:** Require unique per-install `tgs_<64hex>` tokens with HMAC-SHA256 request signing and anti-replay nonces, server-side raw access-log proof verification (`LogWatcher` evidence cross-checked against Master rules), probation multi-`/24` subnet quorum before global publication, hard Protected-IP vetoes, and automatic rollback/banning of fake-IP flooders.
- **Consequences:** High-confidence global blocklist with strong resistance to poisoning and zero accidental publication of CDN, search crawler, or private ranges.
