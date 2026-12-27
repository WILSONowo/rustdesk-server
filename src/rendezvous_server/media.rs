//! Same-socket UDP observation for an already authenticated desktop session.
//! The leading zero is an invalid protobuf tag, so legacy rendezvous messages are disjoint.
use super::*;
use hbb_common::quic_relay as wire;
use sodiumoxide::crypto::auth;

fn issue_quic(pair: &[u8], now: u64, sk: &sign::SecretKey) -> Option<Bytes> {
    let keys = wire::pair(pair)?;
    let mut ticket = [0; 80];
    ticket[..8].copy_from_slice(wire::TICKET);
    ticket[8..16].copy_from_slice(&now.to_be_bytes());
    ticket[16..].copy_from_slice(&keys);
    Some(sign::sign(&ticket, sk).into())
}

pub(super) const MAGIC: &[u8; 8] = b"\0RDMP01?";
const COOKIE: &[u8; 8] = b"\0RDMP01!";
const PROOF: &[u8; 8] = b"\0RDMP01+";
const REQUEST_LEN: usize = 128;
const SLOT_SECS: u64 = 8;

pub(super) fn enabled(name: &str) -> bool {
    get_arg_or(name, std::env::var(name).unwrap_or_default()).eq_ignore_ascii_case("Y")
}

pub(super) struct Observer {
    secret: auth::Key,
    secondary_secret: auth::Key,
    since: Instant,
    limits: Probes,
    leases: Probes,
}

impl Observer {
    pub(super) fn new() -> Self {
        Self {
            secret: auth::gen_key(),
            secondary_secret: auth::gen_key(),
            since: Instant::now(),
            limits: Default::default(),
            leases: Default::default(),
        }
    }

    fn reply(
        &mut self,
        packet: &[u8],
        addr: SocketAddr,
        now: Instant,
        sk: &sign::SecretKey,
        secondary: bool,
    ) -> Option<Bytes> {
        // A challenge delivered through one port must never authorize the other.
        let secret = if secondary {
            &self.secondary_secret
        } else {
            &self.secret
        };
        let addr = try_into_v4(addr);
        if packet.len() != REQUEST_LEN
            || !packet.starts_with(MAGIC)
            || packet[72..].iter().any(|b| *b != 0)
            || addr.port() < 1024
            || !self.limits.observe(addr, now)
        {
            return None;
        }
        // The fixed layout prevents the server key from signing arbitrary data.
        let mut proof = [0u8; 58];
        proof[..8].copy_from_slice(PROOF);
        proof[8..40].copy_from_slice(&packet[8..40]);
        let ip = match addr.ip() {
            IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            IpAddr::V6(ip) => ip,
        };
        proof[40..56].copy_from_slice(&ip.octets());
        proof[56..].copy_from_slice(&addr.port().to_be_bytes());
        let slot = now.saturating_duration_since(self.since).as_secs() / SLOT_SECS;
        let mut input = [0u8; 66];
        input[..58].copy_from_slice(&proof);
        input[58..].copy_from_slice(&slot.to_be_bytes());
        let tag = auth::Tag::from_slice(&packet[40..72])?;
        if tag.0 == [0; 32] {
            let mut challenge = Vec::with_capacity(72);
            challenge.extend_from_slice(COOKIE);
            challenge.extend_from_slice(&proof[8..40]);
            challenge.extend_from_slice(&auth::authenticate(&input, secret).0);
            return Some(challenge.into());
        }
        if !auth::verify(&tag, &input, secret) {
            input[58..].copy_from_slice(&slot.checked_sub(1)?.to_be_bytes());
            if !auth::verify(&tag, &input, secret) {
                return None;
            }
        }
        Some(sign::sign(&proof, sk).into())
    }
}

impl RendezvousServer {
    /// Optional behavior discovery, independent from login and TCP NAT testing.
    /// Never accept an address from the caller or share the binding with another service.
    pub(super) async fn start_secondary_probe(&mut self, port: i32) {
        use tokio::net::UdpSocket;
        let Some(observer) = self.media.clone() else {
            return;
        };
        if !enabled("MP_SECONDARY_PROBE")
            || ALWAYS_USE_RELAY.load(Ordering::SeqCst)
            || !(1024..=65535).contains(&port)
        {
            return;
        }
        let socket = match UdpSocket::bind((Ipv6Addr::UNSPECIFIED, port as u16)).await {
            Ok(socket) => socket,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                log::warn!("Secondary UDP observation disabled, port in use");
                return;
            }
            Err(_) => match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port as u16)).await {
                Ok(socket) => socket,
                Err(e) => {
                    log::warn!("Secondary UDP observation unavailable: {e}");
                    return;
                }
            },
        };
        let inner = self.inner.clone();
        self.secondary_probe = true;
        log::info!("Secondary mapping observation on udp :{port}");
        tokio::spawn(async move {
            let Some(sk) = &inner.sk else { return };
            // One more byte to distinguish truncated datagrams. No task per request.
            let mut request = [0; REQUEST_LEN + 1];
            loop {
                let Ok((n, addr)) = socket.recv_from(&mut request).await else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                if n != REQUEST_LEN
                    || !request.starts_with(MAGIC)
                    || ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                {
                    continue;
                }
                // Both ports share one signing budget, including the per-IP limit.
                let reply =
                    observer
                        .lock()
                        .await
                        .reply(&request[..n], addr, Instant::now(), sk, true);
                if let Some(reply) = reply {
                    if let Err(e) = socket.send_to(&reply, addr).await {
                        log::trace!("Secondary observation send failed: {e}");
                    }
                }
            }
        });
    }

    // Only the encrypted directory can authorize an ephemeral pair. The relay
    // reads the public key, never the ID server's signing key.
    pub(super) async fn quic_lease(
        &self,
        addr: SocketAddr,
        pair: &[u8],
    ) -> Option<(Vec<String>, Bytes)> {
        if pair.len() != 64 || !enabled("MP_QUIC_RELAY") {
            return None;
        }
        let nodes = self.eligible_nodes();
        if nodes.is_empty() || !self.media.as_ref()?.lock().await.leases.observe(addr, Instant::now()) {
            return None;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        Some((nodes, issue_quic(pair, now, self.inner.sk.as_ref()?)?))
    }

    pub(super) fn media_nodes(&self) -> Vec<String> {
        if !enabled("MP_RELAY_CANDIDATES") {
            return Vec::new();
        }
        self.eligible_nodes()
    }

    fn eligible_nodes(&self) -> Vec<String> {
        if self.media.is_none() || ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
            return Vec::new();
        }
        let candidates = match &self.scheduler {
            Some(scheduler) => scheduler.media_relays(),
            None => self.relay_servers.iter().take(3).cloned().collect(),
        };
        candidates.into_iter().filter(|s| s.len() <= 255).collect()
    }

    pub(super) async fn observe_media(
        &self,
        bytes: &[u8],
        addr: SocketAddr,
        socket: &mut FramedSocket,
    ) -> ResultType<()> {
        // Initial discovery shares the existing challenge and signature format.
        // Keep authenticated upgrades available when initial discovery is off.
        if ALWAYS_USE_RELAY.load(Ordering::SeqCst)
            || (bytes.get(8..16) == Some(&b"RDMP41V6"[..]) && !enabled("MP_INITIAL_PROBE"))
        {
            return Ok(());
        }
        if let (Some(observer), Some(sk), FramedSocket::Direct(framed)) =
            (&self.media, &self.inner.sk, socket)
        {
            let reply = observer
                .lock()
                .await
                .reply(bytes, addr, Instant::now(), sk, false);
            if let Some(reply) = reply {
                framed.send((reply, addr)).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leases_are_domain_bound_and_require_two_different_keys() {
        let (pk, sk) = sign::gen_keypair();
        let mut pair = [1; 64];
        assert!(issue_quic(&pair, 55, &sk).is_none());
        pair[32..].fill(0);
        assert!(issue_quic(&pair, 55, &sk).is_none());
        pair[32..].fill(2);
        let ticket = issue_quic(&pair, 55, &sk).unwrap();
        assert_eq!(wire::open(&ticket, &pk), Some((55, pair)));
        assert!(wire::open(&ticket[..143], &pk).is_none());
        assert!(wire::open(&ticket, &sign::gen_keypair().0).is_none());
        assert!(wire::open(&sign::sign(&[7; 80], &sk), &pk).is_none());
    }

    #[test]
    fn only_the_return_path_can_obtain_a_bound_proof() {
        let (pk, sk) = sign::gen_keypair();
        let mut observer = Observer::new();
        let now = observer.since;
        let addr = "192.0.2.51:32000".parse().unwrap();
        let mut request = [0; REQUEST_LEN];
        request[..8].copy_from_slice(MAGIC);
        request[8..40].fill(77);
        let cookie = observer.reply(&request, addr, now, &sk, false).unwrap();
        assert_eq!(&cookie[..8], COOKIE);
        assert!(cookie.len() < request.len());
        request[40..72].copy_from_slice(&cookie[40..]);
        assert!(observer.reply(&request, addr, now, &sk, true).is_none());
        let wrong = "192.0.2.51:32111".parse().unwrap();
        assert!(observer.reply(&request, wrong, now, &sk, false).is_none());
        let signed = observer
            .reply(&request, addr, now + Duration::from_secs(9), &sk, false)
            .unwrap();
        assert!(signed.len() < request.len());
        let proof = sign::verify(&signed, &pk).unwrap();
        assert_eq!(&proof[..8], PROOF);
        assert_eq!(&proof[8..40], &request[8..40]);
        assert_eq!(&proof[52..56], &[192, 0, 2, 51]);
        assert_eq!(&proof[56..], &32000u16.to_be_bytes());
        assert!(observer
            .reply(&request, addr, now + Duration::from_secs(17), &sk, false)
            .is_none());
    }
}
