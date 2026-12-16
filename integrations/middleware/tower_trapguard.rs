// TrapGuard Firewall — Rust Tower / Axum Middleware Template (#915)
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

#[derive(Clone, Default)]
pub struct TrapGuardBlocklist {
    ips: Arc<RwLock<HashSet<IpAddr>>>,
}

impl TrapGuardBlocklist {
    pub fn load_feed(&self, body: &str) -> usize {
        let parsed: HashSet<IpAddr> = body
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter_map(|l| l.parse::<IpAddr>().ok())
            .collect();
        let count = parsed.len();
        if let Ok(mut guard) = self.ips.write() {
            *guard = parsed;
        }
        count
    }

    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        self.ips.read().map(|g| g.contains(&ip)).unwrap_or(false)
    }
}
