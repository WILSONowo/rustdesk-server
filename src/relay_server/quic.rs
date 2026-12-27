//! Optional, opaque, end-to-end QUIC relay. One socket, no task per peer or packet.
//! TCP fallback and UDP share the session budget, total limiter and telemetry.
mod admission;
use super::*;
use admission::{group, Admission, Entry, Step};
use hbb_common::{
    futures_util::FutureExt, quic_relay as wire, tokio::net::UdpSocket, try_into_v4,
    udp::FramedSocket,
};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const WAIT: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(15);
const ACTIVE: usize = 128;
const PENDING: usize = 128;
const PER_NETWORK: usize = 16;
const MAX_SPENT: usize = 4096;
const MAX_PACKET: usize = 1500;

fn enabled(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v.eq_ignore_ascii_case("Y"))
}

pub(super) async fn optional(port: u16, key: &str, total: Limiter) -> ResultType<()> {
    if enabled("MP_QUIC_RELAY") && !enabled("DISABLE_MULTIPATH") && !enabled("ALWAYS_USE_RELAY") {
        if let Err(err) = serve(port, key, total).await {
            log::warn!("QUIC relay unavailable, keeping TCP listener: {err}");
        }
    }
    std::future::pending().await
}

fn listed(set: &HashSet<String>, addr: SocketAddr) -> bool {
    !set.is_empty()
        && (set.contains(&addr.ip().to_string())
            || set.contains(&try_into_v4(addr).ip().to_string()))
}

// A debt is polled on the next datagram. Never make one slow pair block
// another, build a UDP queue or charge the same overload to TCP repeatedly.
struct Budget {
    limiter: Limiter,
    debt: Option<async_speed_limit::limiter::Consume<async_speed_limit::clock::StandardClock, ()>>,
}

impl Budget {
    fn new(limiter: Limiter) -> Self {
        Self {
            limiter,
            debt: None,
        }
    }

    fn admit(&mut self, bits: usize) -> bool {
        if let Some(wait) = &mut self.debt {
            if wait.now_or_never().is_none() {
                return false;
            }
            self.debt = None;
        }
        let mut charge = self.limiter.consume(bits);
        if (&mut charge).now_or_never().is_none() {
            self.debt = Some(charge);
            return false;
        }
        true
    }
}

struct Flow {
    peers: [Entry; 2],
    seen: [Instant; 2],
    initial: bool,
    budget: Budget,
    reduced: bool,
    downgrade: bool,
    name: String,
    usage: Usage,
    bits: usize,
    packets: usize,
    tick: Instant,
    _session: SemaphorePermit<'static>,
    _metrics: crate::relay_metrics::Session,
}

impl Flow {
    fn new(first: Entry, second: Entry, now: Instant, limited: bool) -> Option<Self> {
        let slot = SESSIONS.try_acquire().ok()?;
        Some(Self {
            peers: [first, second],
            seen: [now; 2],
            initial: false,
            budget: Budget::new(Limiter::new(Self::rate(limited))),
            reduced: limited,
            downgrade: false,
            name: format!("udp-{}", uuid::Uuid::new_v4()),
            usage: Default::default(),
            bits: 0,
            packets: 0,
            tick: now,
            _session: slot,
            _metrics: crate::relay_metrics::Session::start(),
        })
    }

    fn rate(limited: bool) -> f64 {
        let rate = SINGLE_BANDWIDTH.load(Ordering::Relaxed);
        let rate = if limited {
            rate.min(LIMIT_SPEED.load(Ordering::Relaxed))
        } else {
            rate
        };
        rate.max(1) as f64
    }

    fn update(&mut self, now: Instant, limited: bool) {
        let ms = now.saturating_duration_since(self.tick).as_millis().max(1) as usize;
        let (elapsed, total, highest, speed) = &mut self.usage;
        *elapsed = elapsed.saturating_add(ms);
        *total = total.saturating_add(self.bits);
        *speed = self.bits / ms;
        *highest = (*highest).max(*speed);
        let threshold = SINGLE_BANDWIDTH
            .load(Ordering::Relaxed)
            .saturating_mul(DOWNGRADE_THRESHOLD_100.load(Ordering::Relaxed))
            / 100_000;
        self.downgrade |= *elapsed >= DOWNGRADE_START_CHECK.load(Ordering::Relaxed)
            && *total > elapsed.saturating_mul(threshold);
        self.reduced = limited || self.downgrade;
        self.budget
            .limiter
            .set_speed_limit(Self::rate(self.reduced));
        self.tick = now;
        self.bits = 0;
        self.packets = 0;
    }
}

#[derive(Default)]
struct Routes {
    waiting: HashMap<wire::Pair, Entry>,
    spent: HashMap<wire::Pair, Instant>,
    sockets: HashMap<SocketAddr, (u64, usize)>,
    pairs: HashMap<u64, Flow>,
    next: u64,
}

fn reverse(mut keys: wire::Pair) -> wire::Pair {
    keys.rotate_left(32);
    keys
}

impl Routes {
    fn join(
        &mut self,
        keys: wire::Pair,
        leg: Entry,
        now: Instant,
        blocked: &HashSet<String>,
        limited: &HashSet<String>,
    ) -> Option<&Flow> {
        let src = leg.address;
        if listed(blocked, src) {
            return None;
        }
        if let Some(&(id, index)) = self.sockets.get(&src) {
            let flow = self.pairs.get(&id)?;
            return (flow.peers[index].digest == leg.digest
                && !listed(blocked, flow.peers[1 - index].address))
            .then_some(flow);
        }
        if self.pairs.len() >= ACTIVE
            || self.spent.len() >= MAX_SPENT
            || self.spent.contains_key(&keys)
            || self.waiting.contains_key(&keys)
            || self.waiting.values().any(|e| e.address == src)
        {
            return None;
        }
        let subnet = group(src);
        if self
            .sockets
            .keys()
            .copied()
            .chain(self.waiting.values().map(|w| w.address))
            .filter(|a| group(*a) == subnet)
            .count()
            >= PER_NETWORK
        {
            return None;
        }
        let other = reverse(keys);
        let Some(first) = self.waiting.remove(&other) else {
            if self.waiting.len() < PENDING && SESSIONS.available_permits() > 0 {
                self.waiting.insert(keys, leg);
            }
            return None;
        };
        if now.saturating_duration_since(first.since) > WAIT || listed(blocked, first.address) {
            return None;
        }
        let reduced = listed(limited, first.address) || listed(limited, src);
        let flow = Flow::new(first, leg, now, reduced)?;
        self.next = self.next.checked_add(1)?;
        for (i, peer) in flow.peers.iter().enumerate() {
            self.sockets.insert(peer.address, (self.next, i));
        }
        self.spent.insert(keys, now);
        self.spent.insert(other, now);
        self.pairs.insert(self.next, flow);
        self.pairs.get(&self.next)
    }

    async fn reap(&mut self, now: Instant) {
        let blocked = BLOCKLIST.read().await;
        let limited = BLACKLIST.read().await;
        let mut usage = USAGE.write().await;
        self.waiting.retain(|_, e| {
            now.saturating_duration_since(e.since) < WAIT && !listed(&blocked, e.address)
        });
        self.spent
            .retain(|_, since| now.saturating_duration_since(*since) < Duration::from_secs(60));
        self.pairs.retain(|_, flow| {
            if flow
                .seen
                .iter()
                .any(|ts| now.saturating_duration_since(*ts) >= IDLE)
                || flow.peers.iter().any(|peer| listed(&blocked, peer.address))
            {
                for peer in &flow.peers {
                    self.sockets.remove(&peer.address);
                }
                usage.remove(&flow.name);
                return false;
            }
            let reduced = flow.peers.iter().any(|p| listed(&limited, p.address));
            flow.update(now, reduced);
            usage.insert(flow.name.clone(), flow.usage);
            true
        });
    }

    fn forward(
        &mut self,
        addr: SocketAddr,
        bytes: &[u8],
        now: Instant,
    ) -> Option<(&mut Flow, SocketAddr)> {
        if !(22..=MAX_PACKET).contains(&bytes.len()) || bytes[0] & 0x40 == 0 {
            return None;
        }
        let &(id, source) = self.sockets.get(&addr)?;
        let flow = self.pairs.get_mut(&id)?;
        if !flow.initial {
            if bytes.len() < 1200 || bytes[0] & 0xf0 != 0xc0 || bytes[1..5] != 1u32.to_be_bytes() {
                return None;
            }
            flow.initial = true;
        }
        if flow.packets >= 24_000
            || flow
                .seen
                .iter()
                .any(|ts| now.saturating_duration_since(*ts) >= IDLE)
        {
            return None;
        }
        flow.packets += 1;
        let dest = flow.peers[1 - source].address;
        flow.seen[source] = now;
        Some((flow, dest))
    }
}

async fn serve(port: u16, key: &str, total: Limiter) -> ResultType<()> {
    let server = sign::PublicKey::from_slice(&base64::decode(key)?)
        .ok_or_else(|| hbb_common::anyhow::anyhow!("missing relay verification key"))?;
    let socket = match FramedSocket::new_reuse(("::", port), false, 2 << 20).await {
        Ok(sock) => sock,
        Err(_) => FramedSocket::new_reuse(("0.0.0.0", port), false, 2 << 20).await?,
    };
    let FramedSocket::Direct(frame) = socket else {
        bail!("direct UDP socket required")
    };
    let socket = frame.into_inner();
    log::info!("Listening on udp :{port} for paired QUIC");
    let mut gate = Admission::new(server);
    let mut routes = Routes::default();
    let mut tick = interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut buf = [0; MAX_PACKET + 1];
    let mut aggregate = Budget::new(total);
    loop {
        tokio::select! {
            _ = tick.tick() => routes.reap(Instant::now()).await,
            result = socket.recv_from(&mut buf) => {
                let (size, source) = match result {
                    Ok(packet) => packet,
                    Err(_) => { tokio::time::sleep(Duration::from_millis(10)).await; continue; }
                };
                let now = Instant::now();
                let bytes = &buf[..size];
                if bytes.starts_with(wire::JOIN) {
                    register(&socket, &mut gate, &mut routes, source, bytes, now).await;
                    continue;
                }
                let Some((flow, target)) = routes.forward(source, bytes, now) else { continue };
                let bits = size * 8;
                if !flow.budget.admit(bits) || !aggregate.admit(bits) { continue; }
                if socket.try_send_to(bytes, target).is_ok() {
                    flow.bits += bits;
                    crate::relay_metrics::forwarded(size);
                }
            },
        }
    }
}

async fn register(
    socket: &UdpSocket,
    gate: &mut Admission,
    routes: &mut Routes,
    src: SocketAddr,
    bytes: &[u8],
    now: Instant,
) {
    let Ok(unix) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return;
    };
    let Some(step) = gate.check(src, bytes, now, unix.as_secs()) else {
        return;
    };
    let blocked = BLOCKLIST.read().await;
    if listed(&blocked, src) {
        return;
    }
    match step {
        Step::Challenge(cookie) => {
            let _ = socket.try_send_to(&cookie, src);
        }
        Step::Granted(keys, leg) => {
            let limited = BLACKLIST.read().await;
            if let Some(flow) = routes.join(keys, leg, now, &blocked, &limited) {
                for peer in &flow.peers {
                    let _ = socket.try_send_to(&peer.ready(), peer.address);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leg(n: u8, since: Instant) -> Entry {
        Entry {
            address: SocketAddr::from(([192, 0, 2, n], 48500)),
            digest: [n; 32],
            since,
        }
    }

    fn pair(n: u8) -> wire::Pair {
        let mut keys = [n; 64];
        keys[32..].fill(n.wrapping_add(1));
        keys
    }

    #[tokio::test]
    async fn only_mutual_live_leases_can_route_and_idle_expires_both_directions() {
        let mut routes = Routes::default();
        let now = Instant::now();
        let (a, b, stranger) = (
            leg(1, now).address,
            leg(2, now).address,
            leg(3, now).address,
        );
        let keys = pair(1);
        let none = HashSet::new();
        let blocked = HashSet::from([a.ip().to_string()]);
        assert!(routes
            .join(keys, leg(1, now), now, &blocked, &none)
            .is_none());
        assert!(routes.waiting.is_empty());
        assert!(routes.join(keys, leg(1, now), now, &none, &none).is_none());
        assert!(routes
            .join(reverse(keys), leg(1, now), now, &none, &none)
            .is_none());
        assert!(routes.join(keys, leg(2, now), now, &none, &none).is_none());
        assert!(routes
            .join(reverse(pair(4)), leg(3, now), now, &none, &none)
            .is_none());
        assert!(routes.sockets.is_empty());
        let active = routes
            .join(reverse(keys), leg(2, now), now, &none, &blocked)
            .unwrap();
        assert!(active.reduced);
        assert!(routes
            .join(reverse(keys), leg(2, now), now, &none, &none)
            .is_some());
        let mut packet = [0; 1200];
        packet[0] = 0xc0;
        assert!(routes.forward(a, &packet, now).is_none());
        packet[4] = 1;
        assert!(routes.forward(stranger, &packet, now).is_none());
        assert!(routes.forward(a, &packet[..1199], now).is_none());
        assert_eq!(routes.forward(a, &packet, now).unwrap().1, b);
        assert!(routes.forward(b, &[0; 98], now).is_none());
        assert!(routes.forward(b, &[0x40; MAX_PACKET + 1], now).is_none());
        assert_eq!(routes.forward(b, &[0x40; 88], now + IDLE / 2).unwrap().1, a);
        assert!(routes.forward(b, &packet, now + IDLE).is_none());
        routes.reap(now + IDLE).await;
        assert!(routes.sockets.is_empty() && routes.pairs.is_empty() && routes.waiting.is_empty());
        assert!(routes
            .join(keys, leg(1, now), now + IDLE, &none, &none)
            .is_none());
        assert!(routes.waiting.is_empty());
        routes.reap(now + Duration::from_secs(61)).await;
        assert!(routes.spent.is_empty());
    }

    #[tokio::test]
    async fn subnet_and_packet_budgets_apply_before_forwarding() {
        let now = Instant::now();
        let none = HashSet::new();
        let mut routes = Routes::default();
        for n in 1..=PER_NETWORK + 1 {
            let mut from = leg(n as u8, now);
            from.address = format!("[2001:db8::{n}]:50000").parse().unwrap();
            assert!(routes
                .join(pair(n as u8), from, now, &none, &none)
                .is_none());
        }
        assert_eq!(routes.waiting.len(), PER_NETWORK);
        let other = leg(54, now).address;
        let client = routes
            .join(reverse(pair(1)), leg(54, now), now, &none, &none)
            .unwrap()
            .peers[0]
            .address;
        let mut hello = [0; 1200];
        hello[0] = 0xc0;
        hello[4] = 1;
        assert_eq!(routes.forward(client, &hello, now).unwrap().1, other);
        let body = [0x40; 100];
        for _ in 1..24_000 {
            assert_eq!(routes.forward(other, &body, now).unwrap().1, client);
        }
        assert!(routes.forward(client, &body, now).is_none());
        assert!(routes.forward(other, &body, now).is_none());
        let later = now + Duration::from_secs(1);
        routes.reap(later).await;
        assert_eq!(routes.forward(client, &body, later).unwrap().1, other);
        routes.reap(later + IDLE).await;
        assert!(routes.sockets.is_empty() && routes.waiting.is_empty());
    }

    #[tokio::test]
    async fn saturating_the_udp_table_never_replaces_live_peers() {
        let now = Instant::now();
        let none = HashSet::new();
        let mut routes = Routes::default();
        for n in 0..ACTIVE {
            let k = pair(n as u8);
            let a = leg((n * 2) as u8, now);
            let b = leg((n * 2 + 1) as u8, now);
            assert!(routes.join(k, a, now, &none, &none).is_none());
            assert!(routes.join(reverse(k), b, now, &none, &none).is_some());
        }
        let mut extra = leg(0, now);
        extra.address.set_port(33333);
        assert!(routes.join(pair(240), extra, now, &none, &none).is_none());
        assert!(routes.waiting.is_empty());
        assert_eq!(routes.sockets.len(), 2 * ACTIVE);
        assert_eq!(routes.pairs.len(), ACTIVE);
        assert!(routes
            .join(pair(0), leg(0, now), now, &none, &none)
            .is_some());
        routes.reap(now + IDLE).await;
        assert!(routes.pairs.is_empty() && routes.sockets.is_empty());
    }

    #[tokio::test]
    async fn pending_capacity_and_no_resurrection_from_late_partner() {
        let now = Instant::now();
        let none = HashSet::new();
        let mut routes = Routes::default();
        for n in 1..=150 {
            assert!(routes
                .join(pair(n), leg(n, now), now, &none, &none)
                .is_none());
        }
        assert_eq!(routes.waiting.len(), PENDING);
        let late = now + WAIT + Duration::from_secs(1);
        assert!(routes
            .join(reverse(pair(2)), leg(202, late), late, &none, &none)
            .is_none());
        assert!(routes.pairs.is_empty());
        routes.reap(late).await;
        assert!(routes.waiting.is_empty());
        let mut budget = Budget::new(Limiter::new(4096.0));
        assert!(!budget.admit(128_000));
        assert!(!budget.admit(1));
    }
}
