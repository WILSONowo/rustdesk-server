//! Stateless, address-bound return challenge. Only hbbs grants admission.
//! A ticket identifies two ephemeral keys, never a forwarding destination.
use super::*;
use hbb_common::{quic_relay as wire, try_into_v4};
use sodiumoxide::crypto::{auth, hash::sha256};
use std::{net::IpAddr, time::Instant};

pub(super) struct Entry {
    pub address: SocketAddr,
    pub digest: [u8; 32],
    pub since: Instant,
}

impl Entry {
    pub fn ready(&self) -> [u8; 40] {
        let mut ack = [0; 40];
        ack[..8].copy_from_slice(wire::READY);
        ack[8..].copy_from_slice(&self.digest);
        ack
    }
}

pub(super) enum Step {
    Challenge([u8; 72]),
    Granted(wire::Pair, Entry),
}

pub(super) fn group(addr: SocketAddr) -> IpAddr {
    match try_into_v4(addr).ip() {
        ip @ IpAddr::V4(_) => ip,
        IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & (u128::MAX << 64)).into()),
    }
}

// Bucket turnover bounds the number of source entries, even for forged packets.
pub(super) struct Admission {
    secret: auth::Key,
    pk: sign::PublicKey,
    start: Instant,
    second: u64,
    counts: HashMap<IpAddr, usize>,
    total: usize,
}

impl Admission {
    pub fn new(pk: sign::PublicKey) -> Self {
        Self {
            secret: auth::gen_key(),
            pk,
            start: Instant::now(),
            second: 0,
            counts: HashMap::new(),
            total: 0,
        }
    }

    pub fn check(
        &mut self,
        address: SocketAddr,
        buf: &[u8],
        now: Instant,
        unix: u64,
    ) -> Option<Step> {
        let addr = try_into_v4(address);
        if buf.len() != wire::JOIN_LEN
            || !buf.starts_with(wire::JOIN)
            || addr.ip().is_unspecified()
            || addr.ip().is_multicast()
            || addr.port() < 1024
        {
            return None;
        }
        let second = now.saturating_duration_since(self.start).as_secs();
        if second != self.second {
            self.second = second;
            self.total = 0;
            self.counts.clear();
        }
        if self.total >= 1024 {
            return None;
        }
        let count = self.counts.entry(group(address)).or_default();
        if *count >= 64 {
            return None;
        }
        *count += 1;
        self.total += 1;
        let ticket = &buf[8..wire::COOKIE_OFFSET];
        let digest = sha256::hash(ticket).0;
        let ip = match addr.ip() {
            IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            IpAddr::V6(ip) => ip,
        };
        let mut data = [0; 58];
        data[..32].copy_from_slice(&digest);
        data[32..48].copy_from_slice(&ip.octets());
        data[48..50].copy_from_slice(&addr.port().to_be_bytes());
        let slot = second / 5;
        data[50..].copy_from_slice(&slot.to_be_bytes());
        if buf[wire::COOKIE_OFFSET..].iter().all(|b| *b == 0) {
            let mut challenge = [0; 72];
            challenge[..8].copy_from_slice(wire::COOKIE);
            challenge[8..40].copy_from_slice(&digest);
            challenge[40..].copy_from_slice(&auth::authenticate(&data, &self.secret).0);
            return Some(Step::Challenge(challenge));
        }
        let cookie = auth::Tag::from_slice(&buf[wire::COOKIE_OFFSET..wire::SIG_OFFSET])?;
        if !auth::verify(&cookie, &data, &self.secret) {
            data[50..].copy_from_slice(&slot.checked_sub(1)?.to_be_bytes());
            if !auth::verify(&cookie, &data, &self.secret) {
                return None;
            }
        }
        let (issued, keys) = wire::open(ticket, &self.pk)?;
        if issued > unix.saturating_add(10) || unix.saturating_sub(issued) > 45 {
            return None;
        }
        let pk = sign::PublicKey::from_slice(&keys[..32])?;
        let proof = sign::Signature::from_bytes(&buf[wire::SIG_OFFSET..]).ok()?;
        if !sign::verify_detached(&proof, &buf[..wire::SIG_OFFSET], &pk) {
            return None;
        }
        Some(Step::Granted(
            keys,
            Entry {
                address,
                digest,
                since: now,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_both_keys_return_address_and_freshness() {
        let (server, authority) = sign::gen_keypair();
        let (local, secret) = sign::gen_keypair();
        let (peer, wrong) = sign::gen_keypair();
        let mut gate = Admission::new(server);
        let src = "192.0.2.5:50104".parse().unwrap();
        let now = gate.start;
        let mut join = [0; wire::JOIN_LEN];
        join[..8].copy_from_slice(wire::JOIN);
        let mut body = Vec::from(wire::TICKET.as_slice());
        body.extend_from_slice(&100u64.to_be_bytes());
        body.extend_from_slice(&local.0);
        body.extend_from_slice(&peer.0);
        join[8..wire::COOKIE_OFFSET].copy_from_slice(&sign::sign(&body, &authority));
        for len in 0..join.len() {
            assert!(gate.check(src, &join[..len], now, 102).is_none());
        }
        let Some(Step::Challenge(cookie)) = gate.check(src, &join, now, 102) else {
            panic!()
        };
        assert!(cookie.len() < join.len());
        join[wire::COOKIE_OFFSET..wire::SIG_OFFSET].copy_from_slice(&cookie[40..]);
        let sign_it = |buf: &mut [u8], key| {
            let proof = sign::sign_detached(&buf[..wire::SIG_OFFSET], key);
            buf[wire::SIG_OFFSET..].copy_from_slice(&proof.to_bytes());
        };
        sign_it(&mut join, &wrong);
        assert!(gate.check(src, &join, now, 102).is_none());
        sign_it(&mut join, &secret);
        let other = "192.0.2.5:50105".parse().unwrap();
        assert!(gate.check(other, &join, now, 102).is_none());
        assert!(gate.check(src, &join, now, 89).is_none());
        assert!(gate.check(src, &join, now, 146).is_none());
        assert!(matches!(
            gate.check(src, &join, now + Duration::from_secs(6), 106),
            Some(Step::Granted(_, _))
        ));
        assert!(gate
            .check(src, &join, now + Duration::from_secs(10), 110)
            .is_none());
        join[9] ^= 1;
        assert!(gate.check(src, &join, now, 102).is_none());
    }

    #[test]
    fn challenge_budget_groups_ipv6_and_bounds_storage() {
        let mut a = Admission::new(sign::gen_keypair().0);
        let now = a.start;
        let mut msg = [0; wire::JOIN_LEN];
        msg[..8].copy_from_slice(wire::JOIN);
        for n in 1..=65 {
            let src = format!("[2001:db8::{n}]:54000").parse().unwrap();
            assert_eq!(a.check(src, &msg, now, 100).is_some(), n <= 64);
        }
        for n in 0..2000u16 {
            let src = SocketAddr::from(([192, 0, (n >> 8) as u8, n as u8], 51000));
            let _ = a.check(src, &msg, now, 100);
        }
        assert_eq!(a.total, 1024);
        assert!(a.counts.len() <= 1024);
        let src = "192.0.2.8:52033".parse().unwrap();
        assert!(a
            .check(src, &msg, now + Duration::from_secs(1), 101)
            .is_some());
    }
}
