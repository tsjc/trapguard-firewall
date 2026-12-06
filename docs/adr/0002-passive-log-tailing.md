# ADR 0002: Passive Access-Log Tailing vs Inline Reverse Proxy

- **Status:** Accepted
- **Context:** Inline WAFs introduce request latency, TLS termination complexity, and single points of failure during web-server reloads or traffic spikes.
- **Decision:** TrapGuard passively tails Apache, NGINX, LiteSpeed, OpenLiteSpeed, Caddy, Traefik, Envoy, HAProxy, and IIS W3C access logs with hot/cold file tiering, adaptive idle polling, and persistent byte-offset checkpoints (`offsets.json`), then enforces blocks directly in the kernel firewall.
- **Consequences:** 0.0ms added HTTP latency to legitimate visitors, zero web-server restarts required, full coexistence with Cloudflare/LiteSpeed/Apache/NGINX, and graceful degradation if the daemon restarts.
