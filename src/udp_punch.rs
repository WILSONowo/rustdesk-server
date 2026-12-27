//! The native offer carries only a port. Match it to a recent probe on the
//! control connection's IP, without inferring a route across address families.
use hbb_common::{bytes::Bytes, try_into_v4};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

const LIFETIME: Duration = Duration::from_secs(12);
const MAX_ENDPOINTS: usize = 8192;
const PER_IP_PER_SECOND: usize = 128;
const GLOBAL_PER_SECOND: usize = 4096;

#[derive(Default)]
pub(crate) struct Probes {
    seen: HashMap<SocketAddr, Instant>,
    window: Option<Instant>,
    counts: HashMap<IpAddr, usize>,
    total: usize,
}

impl Probes {
    pub fn observe(&mut self, addr: SocketAddr, now: Instant) -> bool {
        let addr = try_into_v4(addr);
        if addr.port() == 0 || addr.ip().is_multicast() || addr.ip().is_unspecified() {
            return false;
        }
        if self.window.is_none_or(|start| now.duration_since(start).as_secs() >= 1) {
            self.window = Some(now);
            self.total = 0;
            self.counts.clear();
            self.seen.retain(|_, t| now.duration_since(*t) < LIFETIME);
        }
        if self.total >= GLOBAL_PER_SECOND {
            return false;
        }
        let count = self.counts.entry(addr.ip()).or_default();
        if *count >= PER_IP_PER_SECOND {
            return false;
        }
        *count += 1;
        self.total += 1;
        if self.seen.len() >= MAX_ENDPOINTS && !self.seen.contains_key(&addr) {
            return false;
        }
        self.seen.insert(addr, now);
        true
    }

    pub fn observed(&self, control: SocketAddr, port: u16, now: Instant) -> bool {
        let endpoint = SocketAddr::new(try_into_v4(control).ip(), port);
        self.seen.get(&endpoint).is_some_and(|t| now.duration_since(*t) < LIFETIME)
    }
}

pub(crate) struct Offer {
    pub route: Bytes,
    pub peer: IpAddr,
    pub id: String,
    pub relay: String,
    pub created: Instant,
}

impl Offer {
    pub fn matches(&self, route: &[u8], id: &str, from: SocketAddr) -> bool {
        self.route.as_ref() == route && self.id == id && self.peer == try_into_v4(from).ip()
            && from.port() != 0 && self.created.elapsed() < LIFETIME
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_probe_cache_recovers_after_expiration() {
        let mut probes = Probes::default();
        let start = Instant::now();
        let endpoint = |n: usize| SocketAddr::from(([192, 0, (n >> 8) as u8, n as u8], 45000));
        for n in 0..MAX_ENDPOINTS {
            let now = start + Duration::from_secs((n / GLOBAL_PER_SECOND) as u64);
            assert!(probes.observe(endpoint(n), now));
            if n + 1 == GLOBAL_PER_SECOND {
                assert!(!probes.observe(endpoint(n + 1), now));
            }
        }
        let extra = endpoint(MAX_ENDPOINTS);
        assert!(!probes.observe(extra, start + Duration::from_secs(3)));
        assert!(probes.observe(extra, start + LIFETIME));
        assert!(!probes.observed(endpoint(0), 45000, start + LIFETIME));
    }

    #[test]
    fn probes_are_short_lived_and_rate_limited_per_ip() {
        let mut probes = Probes::default();
        let now = Instant::now();
        let a = "127.0.0.1:40000".parse().unwrap();
        let b = "[::1]:40000".parse().unwrap();
        for _ in 0..PER_IP_PER_SECOND {
            assert!(probes.observe(a, now));
        }
        for _ in 0..GLOBAL_PER_SECOND {
            assert!(!probes.observe(a, now));
        }
        assert_eq!(probes.total, PER_IP_PER_SECOND);
        assert!(!probes.observed(b, 40000, now));
        assert!(probes.observe(b, now));
        assert!(probes.observed("[::ffff:127.0.0.1]:1".parse().unwrap(), 40000, now));
        assert!(!probes.observed(a, 40001, now));
        assert!(!probes.observed(a, 40000, now + LIFETIME));
        assert!(probes.observe(a, now + LIFETIME));
    }
}
