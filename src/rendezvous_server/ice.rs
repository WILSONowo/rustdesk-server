//! Short-lived ICE route owned by the existing encrypted punch connection.
use super::*;

const WINDOW: Duration = Duration::from_secs(15);
const LIMIT: u16 = 128;
static WRITERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(512);
const MAX_ENDPOINT: usize = 1100;

pub(super) struct Route {
    peer: SocketAddr,
    id: String,
    key: String,
    address: Bytes,
    started: Instant,
    sent: [u16; 2],
    answered: bool,
}

fn fingerprint(endpoint: &str, kind: &str) -> Option<String> {
    if endpoint.len() > MAX_ENDPOINT {
        return None;
    }
    let bytes = base64::decode(endpoint.strip_prefix("webrtc://")?).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    if value.get("type")?.as_str()? != kind {
        return None;
    }
    let mut fingerprints = value
        .get("sdp")?
        .as_str()?
        .lines()
        .filter_map(|line| line.strip_prefix("a=fingerprint:"));
    let key = fingerprints.next()?;
    let digest = key.strip_prefix("sha-256 ")?;
    if digest.len() != 95
        || fingerprints.next().is_some()
        || !digest
            .split(':')
            .all(|v| v.len() == 2 && v.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(key.into())
}

impl Route {
    pub(super) fn attach(
        sink: &mut Sink,
        offer: &str,
        peer: SocketAddr,
        id: &str,
        address: &Bytes,
    ) -> Option<Self> {
        if offer.is_empty() || !matches!(sink, Sink::TcpStream(_, Some(_))) {
            return None;
        }
        let key = fingerprint(offer, "offer")?;
        let permit = WRITERS.try_acquire().ok()?;
        let (tx, mut rx) = mpsc::channel(32);
        // Only this task advances the outbound cipher. No network I/O under tcp_punch.
        let mut writer = Some(std::mem::replace(sink, Sink::Trickle(tx)));
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(WINDOW, async {
                while let Some(msg) = rx.recv().await {
                    RendezvousServer::send_to_sink(&mut writer, msg).await;
                }
            })
            .await;
        });
        Some(Self {
            key,
            id: id.to_owned(),
            peer,
            address: address.clone(),
            sent: [0, 0],
            started: Instant::now(),
            answered: false,
        })
    }

    fn active(&self) -> bool {
        self.started.elapsed() < WINDOW && !ALWAYS_USE_RELAY.load(Ordering::SeqCst)
    }

    fn matches(&self, source: SocketAddr, id: &str, address: &[u8]) -> bool {
        self.id == id
            && self.address.as_ref() == address
            && try_into_v4(self.peer).ip() == try_into_v4(source).ip()
    }

    fn accept(&mut self, candidate: &IceCandidate, source: SocketAddr, returning: bool) -> bool {
        if !self.active()
            || candidate.session_key != self.key
            || candidate.candidate.is_empty()
            || candidate.candidate.len() > 896
            || candidate
                .special_fields
                .unknown_fields()
                .iter()
                .next()
                .is_some()
        {
            return false;
        }
        if returning {
            if !candidate.id.is_empty() || !self.matches(source, &self.id, &candidate.socket_addr) {
                return false;
            }
        } else if candidate.id != self.id || !candidate.socket_addr.is_empty() {
            return false;
        }
        let count = &mut self.sent[usize::from(returning)];
        if *count >= LIMIT {
            return false;
        }
        *count += 1;
        true
    }
}

impl PunchSink {
    pub(super) fn take(
        pending: &mut HashMap<SocketAddr, Self>,
        control: SocketAddr,
    ) -> Option<Self> {
        let request = pending.get_mut(&control)?;
        if let (Some(route), Sink::Trickle(tx)) = (&mut request.ice, &request.sink) {
            if route.answered {
                return None;
            }
            route.answered = true;
            request.udp = None;
            return Some(Self {
                sink: Sink::Trickle(tx.clone()),
                ipv6_offered: request.ipv6_offered,
                quic_offered: false,
                udp: None,
                ice: None,
            });
        }
        pending.remove(&control)
    }
}

impl RendezvousServer {
    pub(super) async fn check_answer(
        &self,
        source: SocketAddr,
        route: &[u8],
        id: &str,
        encrypted: bool,
        answer: &mut String,
    ) -> bool {
        let Some(control) = AddrMangle::try_decode(route).map(try_into_v4) else {
            return false;
        };
        let pending = self.tcp_punch.lock().await;
        if let Some(ice) = pending.get(&control).and_then(|p| p.ice.as_ref()) {
            if !ice.matches(source, id, route) || ice.answered {
                return false;
            }
            if !ice.active() || !encrypted || fingerprint(answer, "answer").is_none() {
                answer.clear();
            }
        } else {
            answer.clear();
        }
        true
    }

    pub(super) async fn trickle(
        &self,
        source: SocketAddr,
        mut ice: IceCandidate,
        returning: bool,
    ) -> bool {
        let control = if returning {
            let Some(addr) = AddrMangle::try_decode(&ice.socket_addr) else {
                return false;
            };
            try_into_v4(addr)
        } else {
            try_into_v4(source)
        };
        let mut pending = self.tcp_punch.lock().await;
        let Some(PunchSink {
            ice: Some(route),
            sink: Sink::Trickle(tx),
            ..
        }) = pending.get_mut(&control)
        else {
            return false;
        };
        if !route.accept(&ice, source, returning) {
            return false;
        }
        ice.socket_addr = Bytes::new();
        ice.id.clear();
        let mut msg = RendezvousMessage::new();
        msg.set_ice_candidate(ice);
        if returning {
            tx.try_send(msg).is_ok()
        } else {
            self.tx.send(Data::Msg(Box::new(msg), route.peer)).is_ok()
        }
    }
}

pub(super) fn filter_udp(request: &PunchSink, phs: &mut PunchHoleSent) {
    if !request.ice.as_ref().is_some_and(Route::active)
        || fingerprint(&phs.webrtc_sdp_answer, "answer").is_none()
    {
        phs.webrtc_sdp_answer.clear();
    }
}
