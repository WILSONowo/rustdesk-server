mod ice;
mod media;
use crate::common::*;
use crate::peer::*;
use crate::secure_tcp::SecureTcp;
use crate::relay_scheduler::Scheduler;
use crate::udp_punch::{Offer, Probes};
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    config,
    futures::future::join_all,
    futures_util::{
        sink::SinkExt,
        stream::{SplitSink, StreamExt},
    },
    log,
    protobuf::{Message as _, MessageField},
    rendezvous_proto::{
        register_pk_response::Result::{TOO_FREQUENT, UUID_MISMATCH},
        *,
    },
    tcp::{listen_any, Encrypt, FramedStream},
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{mpsc, Mutex},
        time::{interval, Duration},
    },
    tokio_util::codec::Framed,
    try_into_v4,
    udp::FramedSocket,
    AddrMangle, ResultType,
};
use ipnetwork::Ipv4Network;
use sodiumoxide::crypto::sign;
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::Arc,
    time::Instant,
};

#[derive(Clone, Debug)]
enum Data {
    Msg(Box<RendezvousMessage>, SocketAddr),
    RelayServers0(String),
    RelayServers(RelayServers),
}

const REG_TIMEOUT: i64 = 30_000;
type TcpStreamSink = SplitSink<Framed<TcpStream, BytesCodec>, Bytes>;
type WsSink = SplitSink<tokio_tungstenite::WebSocketStream<TcpStream>, tungstenite::Message>;
enum Sink {
    TcpStream(TcpStreamSink, Option<Encrypt>),
    Ws(WsSink),
    Trickle(mpsc::Sender<RendezvousMessage>),
}
struct PunchSink {
    sink: Sink,
    // Only accept return candidates for a request that forwarded a valid offer.
    // Keep this with the existing pending connection, not in an unbounded cache.
    ipv6_offered: bool,
    quic_offered: bool,
    udp: Option<Offer>,
    ice: Option<ice::Route>,
}
type Sender = mpsc::UnboundedSender<Data>;
type Receiver = mpsc::UnboundedReceiver<Data>;
static ROTATION_RELAY_SERVER: AtomicUsize = AtomicUsize::new(0);
type RelayServers = Vec<String>;
const CHECK_RELAY_TIMEOUT: u64 = 3_000;
static ALWAYS_USE_RELAY: AtomicBool = AtomicBool::new(false);
use crate::common::validate_relay_uuid;

// Reserve capacity for the NAT test listener even if signaling is busy.
static SIGNAL_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2048);
static NAT_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(256);

// A peer acknowledging a RequestRelay leaves both fields empty.
fn validate_relay_response(uuid: &str, relay_server: &str) -> Result<(), &'static str> {
    if uuid.is_empty() && relay_server.is_empty() {
        return Ok(());
    }
    validate_relay_uuid(uuid)
}

fn relay_request_for_peer(mut request: RequestRelay, addr: SocketAddr) -> RequestRelay {
    request.socket_addr = AddrMangle::encode(addr).into();
    request.token.clear();
    // Backport #756. The server's older schema preserves newer fields as unknowns.
    request.mut_unknown_fields().remove(9); // control_permissions
    request.mut_unknown_fields().remove(10); // controlled_context
    request
}

// The most an IPv4 datagram carries; the UDP socket serves IPv4 peers too.
const MAX_UDP_PAYLOAD: u64 = 65_507;
// An online query for about 5000 ids is the largest message a client sends here.
const DEFAULT_MAX_MESSAGE_KB: usize = 64;
// A knob that can be turned to unbounded is not a bound.
const MAX_MESSAGE_KB_CAP: usize = 64 << 10;
// tungstenite's default, so raising MAX_MESSAGE_KB does not widen a frame past it.
const WS_DEFAULT_MAX_FRAME_SIZE: usize = 16 << 20;
// Every connection pays its read buffer up front, and tungstenite's default is 128 KiB.
const WS_BUFFER_SIZE: usize = 8 << 10;
static MAX_MESSAGE: Lazy<usize> = Lazy::new(|| {
    let value = std::env::var("MAX_MESSAGE_KB").unwrap_or_else(|_| get_arg("MAX_MESSAGE_KB"));
    max_message_kb(&value) << 10
});

fn max_message_kb(arg: &str) -> usize {
    match arg.parse::<usize>() {
        Ok(kb) if kb > 0 => kb.min(MAX_MESSAGE_KB_CAP),
        _ => DEFAULT_MAX_MESSAGE_KB,
    }
}

// Store punch hole requests
use once_cell::sync::Lazy;
use tokio::sync::Mutex as TokioMutex; // differentiate if needed
#[derive(Clone)]
struct PunchReqEntry { tm: Instant, from_ip: String, to_ip: String, to_id: String }
static PUNCH_REQS: Lazy<TokioMutex<VecDeque<PunchReqEntry>>> = Lazy::new(|| TokioMutex::new(VecDeque::new()));
const PUNCH_REQ_DEDUPE_SEC: u64 = 60;
static PUNCH_REQ_MAX: Lazy<usize> =
    Lazy::new(|| get_arg("MAX_PUNCH_REQUESTS").parse().unwrap_or(100_000));

async fn record_punch_req(from_ip: String, to_ip: String, to_id: String) {
    let max = *PUNCH_REQ_MAX;
    if max == 0 { return; }
    let mut lock = PUNCH_REQS.lock().await;
    let mut dup = false;
    for e in lock.iter().rev().take(30) { // only check recent tail subset for speed
        if e.from_ip == from_ip && e.to_id == to_id {
            if e.tm.elapsed().as_secs() < PUNCH_REQ_DEDUPE_SEC { dup = true; }
            break;
        }
    }
    if !dup {
        if lock.len() >= max { lock.pop_front(); }
        lock.push_back(PunchReqEntry { tm: Instant::now(), from_ip, to_ip, to_id });
    }
}

#[derive(Clone)]
struct Inner {
    serial: i32,
    version: String,
    software_url: String,
    mask: Option<Ipv4Network>,
    local_ip: String,
    sk: Option<sign::SecretKey>,
}

#[derive(Clone)]
pub struct RendezvousServer {
    tcp_punch: Arc<Mutex<HashMap<SocketAddr, PunchSink>>>,
    udp_probes: Arc<Mutex<Probes>>,
    media: Option<Arc<Mutex<media::Observer>>>,
    secondary_probe: bool,
    pm: PeerMap,
    tx: Sender,
    relay_servers: Arc<RelayServers>,
    relay_servers0: Arc<RelayServers>,
    scheduler: Option<Arc<Scheduler>>,
    rendezvous_servers: Arc<Vec<String>>,
    inner: Arc<Inner>,
}

enum LoopFailure {
    UdpSocket,
    Listener3,
    Listener2,
    Listener,
}

impl RendezvousServer {
    #[tokio::main(flavor = "multi_thread")]
    pub async fn start(port: i32, serial: i32, key: &str, rmem: usize) -> ResultType<()> {
        let (key, sk) = Self::get_server_sk(key)?;
        let nat_port = port - 1;
        let ws_port = port + 2;
        let pm = PeerMap::new().await?;
        log::info!("serial={}", serial);
        let rendezvous_servers = get_servers(&get_arg("rendezvous-servers"), "rendezvous-servers");
        log::info!("Listening on tcp/udp :{}", port);
        log::info!("Listening on tcp :{}, extra port for NAT test", nat_port);
        log::info!("Listening on websocket :{}", ws_port);
        let mut socket = create_udp_listener(port, rmem).await?;
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        let software_url = get_arg("software-url");
        let version = hbb_common::get_version_from_url(&software_url);
        if !version.is_empty() {
            log::info!("software_url: {}, version: {}", software_url, version);
        }
        let mask = get_arg("mask").parse().ok();
        let local_ip = if mask.is_none() {
            "".to_owned()
        } else {
            get_arg_or(
                "local-ip",
                local_ip_address::local_ip()
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
            )
        };
        let mut rs = Self {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            udp_probes: Default::default(),
            secondary_probe: false,
            media: (sk.is_some() && mask.is_none() && !media::enabled("DISABLE_MULTIPATH"))
                .then(|| Arc::new(Mutex::new(media::Observer::new()))),
            pm,
            tx: tx.clone(),
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            scheduler: Scheduler::from_env()?,
            rendezvous_servers: Arc::new(rendezvous_servers),
            inner: Arc::new(Inner {
                serial,
                version,
                software_url,
                sk,
                mask,
                local_ip,
            }),
        };
        log::info!("mask: {:?}", rs.inner.mask);
        log::info!("local-ip: {:?}", rs.inner.local_ip);
        std::env::set_var("PORT_FOR_API", port.to_string());
        rs.parse_relay_servers(&get_arg("relay-servers"));
        if let Some(scheduler) = &rs.scheduler {
            if rs.inner.mask.is_some() {
                bail!("RELAY_SCHEDULER_CONFIG cannot be combined with --mask/--local-ip relay overrides");
            }
            log::info!("Adaptive relay scheduling enabled; waiting for healthy node samples");
            scheduler.start();
        }
        let mut listener = create_tcp_listener(port).await?;
        let mut listener2 = create_tcp_listener(nat_port).await?;
        let mut listener3 = create_tcp_listener(ws_port).await?;
        log::info!("MAX_MESSAGE_KB={}", *MAX_MESSAGE >> 10);
        let test_addr = std::env::var("TEST_HBBS").unwrap_or_default();
        if std::env::var("ALWAYS_USE_RELAY")
            .unwrap_or_default()
            .to_uppercase()
            == "Y"
        {
            ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        }
        log::info!(
            "ALWAYS_USE_RELAY={}",
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        rs.start_secondary_probe(nat_port).await;
        if test_addr.to_lowercase() != "no" {
            let test_addr = if test_addr.is_empty() {
                listener.local_addr()?
            } else {
                test_addr.parse()?
            };
            if test_addr.is_ipv6() && test_addr.ip().is_unspecified() {
                tokio::spawn(monitor_hbbs(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), test_addr.port())));
            }
            tokio::spawn(monitor_hbbs(test_addr));
        };
        let main_task = async move {
            loop {
                log::info!("Start");
                match rs
                    .io_loop(
                        &mut rx,
                        &mut listener,
                        &mut listener2,
                        &mut listener3,
                        &mut socket,
                        &key,
                    )
                    .await
                {
                    LoopFailure::UdpSocket => {
                        drop(socket);
                        socket = create_udp_listener(port, rmem).await?;
                    }
                    LoopFailure::Listener => {
                        drop(listener);
                        listener = create_tcp_listener(port).await?;
                    }
                    LoopFailure::Listener2 => {
                        drop(listener2);
                        listener2 = create_tcp_listener(nat_port).await?;
                    }
                    LoopFailure::Listener3 => {
                        drop(listener3);
                        listener3 = create_tcp_listener(ws_port).await?;
                    }
                }
            }
        };
        let listen_signal = listen_signal();
        tokio::select!(
            res = main_task => res,
            res = listen_signal => res,
        )
    }

    async fn io_loop(
        &mut self,
        rx: &mut Receiver,
        listener: &mut TcpListener,
        listener2: &mut TcpListener,
        listener3: &mut TcpListener,
        socket: &mut FramedSocket,
        key: &str,
    ) -> LoopFailure {
        let mut timer_check_relay = interval(Duration::from_millis(CHECK_RELAY_TIMEOUT));
        loop {
            tokio::select! {
                _ = timer_check_relay.tick() => {
                    if self.scheduler.is_none() && self.relay_servers0.len() > 1 {
                        let rs = self.relay_servers0.clone();
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            check_relay_servers(rs, tx).await;
                        });
                    }
                }
                Some(data) = rx.recv() => {
                    match data {
                        Data::Msg(msg, addr) => { allow_err!(forward_udp(socket, msg.as_ref(), addr).await); }
                        Data::RelayServers0(rs) => { self.parse_relay_servers(&rs); }
                        Data::RelayServers(rs) => { self.relay_servers = Arc::new(rs); }
                    }
                }
                res = socket.next() => {
                    match res {
                        Some(Ok((bytes, addr))) => {
                            if let Err(err) = self.handle_udp(&bytes, addr.into(), socket).await {
                                log::error!("udp failure: {}", err);
                                return LoopFailure::UdpSocket;
                            }
                        }
                        Some(Err(err)) => {
                            log::error!("udp failure: {}", err);
                            return LoopFailure::UdpSocket;
                        }
                        None => {
                            // unreachable!() ?
                        }
                    }
                }
                res = listener2.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("listener2.accept failed: {}", err);
                           return LoopFailure::Listener2;
                        }
                    }
                }
                res = listener3.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, true).await;
                        }
                        Err(err) => {
                           log::error!("listener3.accept failed: {}", err);
                           return LoopFailure::Listener3;
                        }
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, false).await;
                        }
                       Err(err) => {
                           log::error!("listener.accept failed: {}", err);
                           return LoopFailure::Listener;
                       }
                    }
                }
            }
        }
    }

    #[inline]
    async fn handle_udp(
        &mut self,
        bytes: &BytesMut,
        addr: SocketAddr,
        socket: &mut FramedSocket,
    ) -> ResultType<()> {
        if bytes.starts_with(media::MAGIC) {
            return self.observe_media(bytes, addr, socket).await;
        }
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() && rp.id.len() <= MAX_PEER_ID_LEN {
                        log::trace!("New peer registered: {:?} {:?}", &rp.id, &addr);
                        self.update_addr(rp.id, addr, socket).await?;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    if rk.uuid.is_empty() || rk.pk.is_empty() {
                        return Ok(());
                    }
                    let id = rk.id;
                    let ip = addr.ip().to_string();
                    if id.len() < 6 || id.len() > MAX_PEER_ID_LEN {
                        return send_rk_res(socket, addr, UUID_MISMATCH).await;
                    } else if !self.check_ip_blocker(&ip, &id).await {
                        return send_rk_res(socket, addr, TOO_FREQUENT).await;
                    }
                    let peer = self.pm.get_or(&id).await;
                    let (changed, ip_changed) = {
                        let peer = peer.read().await;
                        if peer.uuid.is_empty() {
                            (true, false)
                        } else {
                            if peer.uuid == rk.uuid {
                                if peer.info.ip != ip && peer.pk != rk.pk {
                                    log::warn!("Peer IP and key mismatch");
                                    drop(peer);
                                    return send_rk_res(socket, addr, UUID_MISMATCH).await;
                                }
                            } else {
                                log::warn!("Peer UUID mismatch");
                                drop(peer);
                                return send_rk_res(socket, addr, UUID_MISMATCH).await;
                            }
                            let ip_changed = peer.info.ip != ip;
                            (
                                peer.uuid != rk.uuid || peer.pk != rk.pk || ip_changed,
                                ip_changed,
                            )
                        }
                    };
                    let mut req_pk = peer.read().await.reg_pk;
                    if req_pk.1.elapsed().as_secs() > 6 {
                        req_pk.0 = 0;
                    } else if req_pk.0 > 2 {
                        return send_rk_res(socket, addr, TOO_FREQUENT).await;
                    }
                    req_pk.0 += 1;
                    req_pk.1 = Instant::now();
                    peer.write().await.reg_pk = req_pk;
                    if ip_changed {
                        let mut lock = IP_CHANGES.lock().await;
                        if let Some((tm, ips)) = lock.get_mut(&id) {
                            if tm.elapsed().as_secs() > IP_CHANGE_DUR {
                                *tm = Instant::now();
                                ips.clear();
                                ips.insert(ip.clone(), 1);
                            } else if let Some(v) = ips.get_mut(&ip) {
                                *v += 1;
                            } else {
                                ips.insert(ip.clone(), 1);
                            }
                        } else {
                            lock.insert(
                                id.clone(),
                                (Instant::now(), HashMap::from([(ip.clone(), 1)])),
                            );
                        }
                    }
                    if changed {
                        self.pm.update_pk(id, peer, addr, rk.uuid, rk.pk, ip).await;
                    }
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_register_pk_response(RegisterPkResponse {
                        result: register_pk_response::Result::OK.into(),
                        ..Default::default()
                    });
                    socket.send(&msg_out, addr).await?
                }
                Some(rendezvous_message::Union::TestNatRequest(_)) => {
                    if self.udp_probes.lock().await.observe(addr, Instant::now()) {
                        // Keep UDP replies small. Config updates travel on TCP.
                        let mut reply = RendezvousMessage::new();
                        reply.set_test_nat_response(TestNatResponse {
                            port: addr.port().into(),
                            initial_probe: try_into_v4(addr).is_ipv4() && self.initial_enabled(),
                            ..Default::default()
                        });
                        allow_err!(socket.send(&reply, addr).await);
                    }
                }
                Some(rendezvous_message::Union::PunchHoleRequest(_)) => {
                    // UDP PunchHoleRequest is intentionally unsupported.
                    // The supported client path sends PunchHoleRequest over TCP/WS.
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    self.handle_udp_hole_sent(phs, addr).await;
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    self.handle_local_addr(la, addr, Some(socket)).await?;
                }
                Some(rendezvous_message::Union::ConfigureUpdate(mut cu)) => {
                    if try_into_v4(addr).ip().is_loopback() && cu.serial > self.inner.serial {
                        let mut inner: Inner = (*self.inner).clone();
                        inner.serial = cu.serial;
                        self.inner = Arc::new(inner);
                        self.rendezvous_servers = Arc::new(
                            cu.rendezvous_servers
                                .drain(..)
                                .filter(|x| {
                                    !x.is_empty()
                                        && test_if_valid_server(x, "rendezvous-server").is_ok()
                                })
                                .collect(),
                        );
                        log::info!(
                            "configure updated: serial={} rendezvous-servers={:?}",
                            self.inner.serial,
                            self.rendezvous_servers
                        );
                    }
                }
                Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
                    if !self.inner.version.is_empty() && su.url != self.inner.version {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_software_update(SoftwareUpdate {
                            url: self.inner.software_url.clone(),
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[inline]
    async fn handle_tcp(
        &mut self,
        bytes: &[u8],
        sink: &mut Option<Sink>,
        addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> bool {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::MediaRelays(query)) => {
                    if query.version == 1 && query.nodes.is_empty() && !query.backup_control
                        && !query.secondary_probe && !query.predictable_nat && !query.bbr
                        && !query.frame_streams && !query.reseek
                        && query.quic_nodes.is_empty() && query.quic_ticket.is_empty()
                        && matches!(query.quic_pair.len(), 0 | 64)
                        && matches!(sink, Some(Sink::TcpStream(_, Some(_))))
                    {
                        let mut reply = RendezvousMessage::new();
                        let (quic_nodes, quic_ticket) = self.quic_lease(addr, &query.quic_pair)
                            .await.unwrap_or_default();
                        reply.set_media_relays(MediaRelays {
                            quic_nodes,
                            quic_ticket,
                            version: 1,
                            nodes: self.media_nodes(),
                            reseek: self.media.is_some()
                                && !ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                                && media::enabled("MP_RESEEK"),
                            frame_streams: self.media.is_some()
                                && !ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                                && media::enabled("MP_FRAME_STREAMS"),
                            bbr: self.media.is_some()
                                && !ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                                && std::env::var("MP_CONGESTION")
                                    .is_ok_and(|v| v.eq_ignore_ascii_case("bbr")),
                            predictable_nat: self.secondary_probe
                                && !ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                                && media::enabled("MP_PREDICTABLE_NAT"),
                            secondary_probe: self.secondary_probe
                                && !ALWAYS_USE_RELAY.load(Ordering::SeqCst),
                            backup_control: self.media.is_some()
                                && !ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                                && media::enabled("MP_BACKUP_CONTROL"),
                            ..Default::default()
                        });
                        Self::send_to_sink(sink, reply).await;
                    }
                    return false;
                }
                Some(rendezvous_message::Union::IceCandidate(candidate)) => {
                    let returning = matches!(sink, Some(Sink::TcpStream(_, Some(_))));
                    return (sink.is_none() || returning)
                        && self.trickle(addr, candidate, returning).await;
                }
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    if let Some(sink) = sink.take() {
                        self.tcp_punch.lock().await.insert(try_into_v4(addr), PunchSink {
                            sink,
                            ipv6_offered: false,
                            quic_offered: false,
                            udp: None,
                            ice: None,
                        });
                    }
                    allow_err!(self.handle_tcp_punch_hole_request(addr, ph, key, ws).await);
                    return true;
                }
                Some(rendezvous_message::Union::RequestRelay(rf)) => {
                    if let Err(err) = validate_relay_uuid(&rf.uuid) {
                        log::warn!(
                            "Drop RequestRelay from {addr}: {err} (length {})",
                            rf.uuid.len()
                        );
                        return false;
                    }
                    if self.scheduler.as_ref().map(|s| !s.permits_negotiation(&rf.relay_server)).unwrap_or(false) {
                        let mut reply = RendezvousMessage::new();
                        reply.set_relay_response(RelayResponse {
                            refuse_reason: "Relay unavailable; reconnect to select another relay".into(),
                            ..Default::default()
                        });
                        Self::send_to_sink(sink, reply).await;
                        return false;
                    }
                    // there maybe several attempt, so sink can be none
                    if let Some(sink) = sink.take() {
                        self.tcp_punch.lock().await.insert(try_into_v4(addr), PunchSink {
                            sink,
                            ipv6_offered: false,
                            quic_offered: false,
                            udp: None,
                            ice: None,
                        });
                    }
                    if let Some(peer) = self.pm.get_in_memory(&rf.id).await {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_request_relay(relay_request_for_peer(rf, addr));
                        let peer_addr = peer.read().await.socket_addr;
                        self.tx.send(Data::Msg(msg_out.into(), peer_addr)).ok();
                    }
                    return true;
                }
                Some(rendezvous_message::Union::RelayResponse(mut rr)) => {
                    if let Err(err) = validate_relay_response(&rr.uuid, &rr.relay_server) {
                        log::warn!(
                            "Drop RelayResponse from {addr}: {err} (length {})",
                            rr.uuid.len()
                        );
                        return false;
                    }
                    let mut answer = std::mem::take(&mut rr.webrtc_sdp_answer);
                    if !self.check_answer(addr, &rr.socket_addr, rr.id(),
                        matches!(sink, Some(Sink::TcpStream(_, Some(_)))), &mut answer).await {
                        return false;
                    }
                    rr.webrtc_sdp_answer = answer;
                    let addr_b = AddrMangle::decode(&rr.socket_addr);
                    log::debug!(
                        "relay_response control={addr_b} peer_initiated={} ipv6={}",
                        !rr.uuid.is_empty(), !rr.socket_addr_v6.is_empty()
                    );
                    rr.socket_addr = Default::default();
                    // A NAT-symmetric target can initiate relaying without RequestRelay.
                    // Check that path too, including the client's default relay fallback.
                    if !rr.relay_server.is_empty() && self.scheduler.as_ref()
                        .map(|s| !s.permits_negotiation(&rr.relay_server)).unwrap_or(false) {
                        rr.relay_server.clear();
                        rr.refuse_reason = "Relay unavailable; reconnect to select another relay".into();
                    }
                    let id = rr.id();
                    if !id.is_empty() {
                        let pk = self.get_pk(&rr.version, id.to_owned()).await;
                        rr.set_pk(pk);
                    }
                    let mut msg_out = RendezvousMessage::new();
                    if self.scheduler.is_none() && !rr.relay_server.is_empty() {
                        if self.is_lan(addr_b) {
                            // https://github.com/rustdesk/rustdesk-server/issues/24
                            rr.relay_server = self.inner.local_ip.clone();
                        } else if rr.relay_server == self.inner.local_ip {
                            rr.relay_server = self.get_relay_server(addr.ip(), addr_b.ip());
                        }
                    }
                    msg_out.set_relay_response(rr);
                    allow_err!(self.send_to_tcp_sync(msg_out, addr_b).await);
                }
                Some(rendezvous_message::Union::PunchHoleSent(mut phs)) => {
                    if !self.check_answer(addr, &phs.socket_addr, &phs.id,
                        matches!(sink, Some(Sink::TcpStream(_, Some(_)))), &mut phs.webrtc_sdp_answer).await {
                        return false;
                    }
                    let route = AddrMangle::decode(&phs.socket_addr);
                    log::debug!("punch_response control={route} transport=tcp");
                    let msg = self.hole_response(phs, addr, false).await;
                    self.send_to_tcp(msg, route).await;
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    allow_err!(self.handle_local_addr(la, addr, None).await);
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    let mut msg_out = RendezvousMessage::new();
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    msg_out.set_test_nat_response(res);
                    Self::send_to_sink(sink, msg_out).await;
                }
                Some(rendezvous_message::Union::RegisterPk(_)) => {
                    let res = register_pk_response::Result::NOT_SUPPORT;
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_register_pk_response(RegisterPkResponse {
                        result: res.into(),
                        ..Default::default()
                    });
                    Self::send_to_sink(sink, msg_out).await;
                }
                _ => {}
            }
        }
        false
    }

    #[inline]
    async fn update_addr(
        &mut self,
        id: String,
        socket_addr: SocketAddr,
        socket: &mut FramedSocket,
    ) -> ResultType<()> {
        let (request_pk, ip_change) = if let Some(old) = self.pm.get_in_memory(&id).await {
            let mut old = old.write().await;
            let ip = socket_addr.ip();
            let ip_change = if old.socket_addr.port() != 0 {
                ip != old.socket_addr.ip()
            } else {
                ip.to_string() != old.info.ip
            } && !ip.is_loopback();
            let request_pk = old.pk.is_empty() || ip_change;
            if !request_pk {
                old.socket_addr = socket_addr;
                old.last_reg_time = Instant::now();
            }
            let ip_change = if ip_change && old.reg_pk.0 <= 2 {
                Some(if old.socket_addr.port() == 0 {
                    old.info.ip.clone()
                } else {
                    old.socket_addr.to_string()
                })
            } else {
                None
            };
            (request_pk, ip_change)
        } else {
            (true, None)
        };
        if let Some(old) = ip_change {
            log::info!("IP change of {} from {} to {}", id, old, socket_addr);
        }
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_register_peer_response(RegisterPeerResponse {
            request_pk,
            ..Default::default()
        });
        socket.send(&msg_out, socket_addr).await
    }

    #[inline]
    async fn handle_udp_hole_sent(&mut self, mut phs: PunchHoleSent, addr: SocketAddr) {
        let Some(control) = AddrMangle::try_decode(&phs.socket_addr).map(try_into_v4) else {
            return;
        };
        // Match and consume atomically. A duplicate, late or unrelated datagram
        // must never take a different request's sink or trigger a UDP reply.
        let mut pending = self.tcp_punch.lock().await;
        let Some(offer) = pending.get(&control).and_then(|p| p.udp.as_ref()) else {
            return;
        };
        if !offer.matches(&phs.socket_addr, &phs.id, addr)
            || ALWAYS_USE_RELAY.load(Ordering::SeqCst)
        {
            log::debug!("udp_punch result=ignored reason=policy_or_unmatched_peer");
            return;
        }
        phs.relay_server.clone_from(&offer.relay);
        if let Some(request) = pending.get(&control) {
            ice::filter_udp(request, &mut phs);
        }
        let Some(request) = PunchSink::take(&mut pending, control) else { return };
        drop(pending);
        let mut server = self.clone();
        tokio::spawn(async move {
            let mut msg = server.hole_response(phs, addr, true).await;
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                return;
            }
            Self::filter_candidate(&mut msg, control, request.ipv6_offered, request.quic_offered);
            log::debug!("udp_punch control={control} result=matched reply_channel=tcp");
            Self::send_to_sink(&mut Some(request.sink), msg).await;
        });
    }

    fn initial_enabled(&self) -> bool {
        self.secondary_probe && self.inner.sk.is_some()
            && !ALWAYS_USE_RELAY.load(Ordering::SeqCst)
            && media::enabled("MP_INITIAL_PROBE") && media::enabled("MP_PREDICTABLE_NAT")
    }

    async fn hole_response(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
        is_udp: bool,
    ) -> RendezvousMessage {
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: AddrMangle::encode(addr).into(),
            pk: self.get_pk(&phs.version, phs.id).await,
            relay_server: phs.relay_server,
            socket_addr_v6: phs.socket_addr_v6,
            initial_quic: phs.initial_quic,
            webrtc_sdp_answer: phs.webrtc_sdp_answer,
            initial_probe: if is_udp && self.initial_enabled()
                && phs.initial_probe.len() == hbb_common::initial_probe::BUNDLE {
                phs.initial_probe
            } else {
                Bytes::new()
            },
            is_udp,
            ..Default::default()
        };
        if let Ok(t) = phs.nat_type.enum_value() {
            p.set_nat_type(t);
        }
        msg_out.set_punch_hole_response(p);
        msg_out
    }

    #[inline]
    async fn handle_local_addr<'a>(
        &mut self,
        la: LocalAddr,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // relay local addrs of B to A
        let addr_a = AddrMangle::decode(&la.socket_addr);
        log::debug!(
            "{} local addrs response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: la.local_addr.clone(),
            pk: self.get_pk(&la.version, la.id).await,
            relay_server: la.relay_server,
            socket_addr_v6: if socket.is_none() { la.socket_addr_v6 } else { Bytes::new() },
            ..Default::default()
        };
        p.set_is_local(true);
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<(RendezvousMessage, Option<SocketAddr>)> {
        let mut ph = ph;
        if !key.is_empty() && ph.licence_key != key {
            log::warn!("Authentication failed from {} for peer {} - invalid key", addr, ph.id);
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                ..Default::default()
            });
            return Ok((msg_out, None));
        }
        let id = ph.id;
        // punch hole request from A, relay to B,
        // check if in same intranet first,
        // fetch local addrs if in same intranet.
        // because punch hole won't work if in the same intranet,
        // all routers will drop such self-connections.
        if let Some(peer) = self.pm.get(&id).await {
            let (elapsed, peer_addr) = {
                let r = peer.read().await;
                (r.last_reg_time.elapsed().as_millis() as i64, r.socket_addr)
            };
            if elapsed >= REG_TIMEOUT {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::OFFLINE.into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
            
            // record punch hole request (from addr -> peer id/peer_addr)
            record_punch_req(
                try_into_v4(addr).ip().to_string(),
                try_into_v4(peer_addr).ip().to_string(),
                id.clone(),
            )
            .await;

            let mut msg_out = RendezvousMessage::new();
            let peer_is_lan = self.is_lan(peer_addr);
            let is_lan = self.is_lan(addr);
            let relay_policy = if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                Some("server")
            } else if ph.force_relay {
                Some("controller")
            } else if peer_is_lan ^ is_lan {
                Some("lan_mask")
            } else {
                None
            };
            let force_relay = relay_policy.is_some();
            let mut relay_server = self.get_relay_server(addr.ip(), peer_addr.ip());
            if self.scheduler.is_some() && relay_server.is_empty() && force_relay {
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    other_failure: "No healthy relay has available capacity; try again later".into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
            if force_relay {
                if peer_is_lan {
                    // https://github.com/rustdesk/rustdesk-server/issues/24
                    relay_server = self.inner.local_ip.clone()
                }
                ph.nat_type = NatType::SYMMETRIC.into(); // will force relay
            }
            // IPv4 NAT type alone does not disable the client's independent
            // IPv6 path. FetchLocalAddr has no force_relay flag, so forced
            // requests must use PunchHole even when both public IPv4s match.
            let control = try_into_v4(addr);
            let peer_ip = try_into_v4(peer_addr).ip();
            let same_intranet = !force_relay && !ws
                && ((peer_is_lan && is_lan) || control.ip() == peer_ip);
            let socket_addr: Bytes = AddrMangle::encode(addr).into();
            let port = u16::try_from(ph.udp_port).unwrap_or_default();
            let udp_allowed = port > 0 && !force_relay && !ws && !same_intranet
                && control.is_ipv4() == peer_ip.is_ipv4()
                && self.udp_probes.lock().await.observed(control, port, Instant::now());
            let mut pending = self.tcp_punch.lock().await;
            let socket_addr_v6 = crate::ipv6::candidate(
                ph.socket_addr_v6,
                !force_relay && !ws && pending.contains_key(&try_into_v4(addr)),
                if same_intranet { "fetch_local_addr" } else { "punch_hole" },
                addr,
            );
            let mut udp_port = 0;
            let mut initial_quic = Bytes::new();
            let mut webrtc_sdp_offer = String::new();
            if let Some(request) = pending.get_mut(&control) {
                if request.ice.is_some() {
                    bail!("ICE route already bound");
                }
                if !force_relay && !same_intranet {
                    request.ice = ice::Route::attach(&mut request.sink, &ph.webrtc_sdp_offer, peer_addr, &id, &socket_addr);
                    if request.ice.is_some() {
                        webrtc_sdp_offer = ph.webrtc_sdp_offer;
                    }
                }
                request.ipv6_offered = !socket_addr_v6.is_empty();
                // Only a pending desktop punch can carry this optional offer.
                // Both clients independently validate the signed proof before probing.
                request.quic_offered = !force_relay && !ws && !same_intranet
                    && self.inner.sk.is_some() && media::enabled("MP_INITIAL_PROBE")
                    && webrtc_sdp_offer.is_empty()
                    && ph.conn_type.enum_value() == Ok(hbb_common::rendezvous_proto::ConnType::DEFAULT_CONN)
                    && (258..=640).contains(&ph.initial_quic.len());
                if request.quic_offered {
                    initial_quic = ph.initial_quic;
                }
                request.udp = udp_allowed.then(|| Offer {
                    route: socket_addr.clone(),
                    peer: peer_ip,
                    id: id.clone(),
                    relay: relay_server.clone(),
                    created: Instant::now(),
                });
                if request.udp.is_some() {
                    udp_port = i32::from(port);
                }
            }
            drop(pending);
            log::debug!(
                "punch_offer control={control} udp_requested={} udp_forwarded={} ipv6={} ws={ws} lan={same_intranet} relay_policy={} symmetric={} same_family={}",
                ph.udp_port != 0, udp_port != 0, !socket_addr_v6.is_empty(),
                relay_policy.unwrap_or("none"), ph.nat_type.enum_value() == Ok(NatType::SYMMETRIC),
                control.is_ipv4() == peer_ip.is_ipv4()
            );
            if same_intranet {
                log::debug!(
                    "Fetch local addr {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_fetch_local_addr(FetchLocalAddr {
                    socket_addr,
                    relay_server,
                    socket_addr_v6,
                    ..Default::default()
                });
            } else {
                log::debug!(
                    "Punch hole {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                // Only authorize the already observed port on this pending route.
                // Receipt of this extension never authorizes a desktop session.
                let initial_probe = if udp_port > 0 && control.is_ipv4()
                    && webrtc_sdp_offer.is_empty() && !key.is_empty()
                    && ph.conn_type.enum_value() == Ok(hbb_common::rendezvous_proto::ConnType::DEFAULT_CONN)
                    && ph.initial_probe.len() == hbb_common::initial_probe::BUNDLE
                    && self.initial_enabled()
                {
                    self.inner.sk.as_ref().and_then(|sk| {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
                        Some(hbb_common::initial_probe::invite(sk, now, &id, &socket_addr, port, &ph.initial_probe).into())
                    }).unwrap_or_default()
                } else {
                    Bytes::new()
                };
                msg_out.set_punch_hole(PunchHole {
                    initial_quic,
                    initial_probe,
                    socket_addr,
                    nat_type: ph.nat_type,
                    webrtc_sdp_offer,
                    udp_port,
                    relay_server,
                    force_relay,
                    socket_addr_v6,
                    ..Default::default()
                });
            }
            Ok((msg_out, Some(peer_addr)))
        } else {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            });
            Ok((msg_out, None))
        }
    }

    #[inline]
    async fn handle_online_request(
        &mut self,
        stream: &mut FramedStream,
        peers: Vec<String>,
    ) -> ResultType<()> {
        let mut states = BytesMut::zeroed((peers.len() + 7) / 8);
        for (i, peer_id) in peers.iter().enumerate() {
            if let Some(peer) = self.pm.get_in_memory(peer_id).await {
                let elapsed = peer.read().await.last_reg_time.elapsed().as_millis() as i64;
                // bytes index from left to right
                let states_idx = i / 8;
                let bit_idx = 7 - i % 8;
                if elapsed < REG_TIMEOUT {
                    states[states_idx] |= 0x01 << bit_idx;
                }
            }
        }

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_response(OnlineResponse {
            states: states.into(),
            ..Default::default()
        });
        stream.send(&msg_out).await?;

        Ok(())
    }

    #[inline]
    async fn send_to_tcp(&mut self, mut msg: RendezvousMessage, addr: SocketAddr) {
        let mut tcp = self.take_punch_sink(&mut msg, addr).await;
        tokio::spawn(async move {
            Self::send_to_sink(&mut tcp, msg).await;
        });
    }

    async fn take_punch_sink(&self, msg: &mut RendezvousMessage, addr: SocketAddr) -> Option<Sink> {
        let pending = PunchSink::take(&mut *self.tcp_punch.lock().await, try_into_v4(addr));
        let allowed = pending.as_ref().map(|p| p.ipv6_offered).unwrap_or(false)
            && !ALWAYS_USE_RELAY.load(Ordering::SeqCst);
        let quic = pending.as_ref().is_some_and(|p| p.quic_offered)
            && !ALWAYS_USE_RELAY.load(Ordering::SeqCst);
        Self::filter_candidate(msg, addr, allowed, quic);
        if pending.is_none() {
            log::debug!("ipv6_candidate control={addr} result=not_sent reason=no_pending_request");
        }
        pending.map(|p| p.sink)
    }

    fn filter_candidate(msg: &mut RendezvousMessage, addr: SocketAddr, allowed: bool, quic: bool) {
        let candidate = match msg.union.as_mut() {
            Some(rendezvous_message::Union::PunchHoleResponse(p)) =>
                Some((&mut p.socket_addr_v6, &mut p.initial_quic, "punch_hole_response")),
            Some(rendezvous_message::Union::RelayResponse(r)) =>
                Some((&mut r.socket_addr_v6, &mut r.initial_quic, "relay_response")),
            _ => None,
        };
        if let Some((raw, answer, stage)) = candidate {
            if !quic || !(258..=640).contains(&answer.len()) {
                *answer = Bytes::new();
            }
            *raw = crate::ipv6::candidate(std::mem::take(raw), allowed, stage, addr);
        }
    }

    #[inline]
    async fn send_to_sink(sink: &mut Option<Sink>, msg: RendezvousMessage) {
        match sink {
            Some(Sink::Trickle(tx)) => {
                if tx.try_send(msg).is_err() {
                    log::debug!("ICE response channel full or closed");
                }
            }
            Some(Sink::TcpStream(s, cipher)) => {
                if let Ok(bytes) = msg.write_to_bytes() {
                    let bytes = match cipher {
                        Some(cipher) => cipher.enc(&bytes),
                        None => bytes,
                    };
                    allow_err!(s.send(Bytes::from(bytes)).await);
                }
            }
            Some(Sink::Ws(ws)) => {
                if let Ok(bytes) = msg.write_to_bytes() {
                    allow_err!(ws.send(tungstenite::Message::Binary(Bytes::from(bytes))).await);
                }
            }
            None => {}
        }
    }

    #[inline]
    async fn send_to_tcp_sync(
        &mut self,
        mut msg: RendezvousMessage,
        addr: SocketAddr,
    ) -> ResultType<()> {
        let mut sink = self.take_punch_sink(&mut msg, addr).await;
        Self::send_to_sink(&mut sink, msg).await;
        Ok(())
    }

    #[inline]
    async fn handle_tcp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, ws).await?;
        if let Some(addr) = to_addr {
            self.tx.send(Data::Msg(msg.into(), addr))?;
        } else {
            self.send_to_tcp_sync(msg, addr).await?;
        }
        Ok(())
    }

    async fn check_ip_blocker(&self, ip: &str, id: &str) -> bool {
        let mut lock = IP_BLOCKER.lock().await;
        let now = Instant::now();
        if let Some(old) = lock.get_mut(ip) {
            let counter = &mut old.0;
            if counter.1.elapsed().as_secs() > IP_BLOCK_DUR {
                counter.0 = 0;
            } else if counter.0 > 30 {
                return false;
            }
            counter.0 += 1;
            counter.1 = now;

            let counter = &mut old.1;
            let is_new = counter.0.get(id).is_none();
            if counter.1.elapsed().as_secs() > DAY_SECONDS {
                counter.0.clear();
            } else if counter.0.len() > 300 {
                return !is_new;
            }
            if is_new {
                counter.0.insert(id.to_owned());
            }
            counter.1 = now;
        } else {
            lock.insert(ip.to_owned(), ((0, now), (Default::default(), now)));
        }
        true
    }

    fn parse_relay_servers(&mut self, relay_servers: &str) {
        let rs = get_servers(relay_servers, "relay-servers");
        self.relay_servers0 = Arc::new(rs);
        self.relay_servers = self.relay_servers0.clone();
    }

    fn get_relay_server(&self, pa: IpAddr, pb: IpAddr) -> String {
        if let Some(scheduler) = &self.scheduler {
            return scheduler.select(pa, pb).unwrap_or_default();
        }
        if self.relay_servers.is_empty() {
            return "".to_owned();
        } else if self.relay_servers.len() == 1 {
            return self.relay_servers[0].clone();
        }
        let i = ROTATION_RELAY_SERVER.fetch_add(1, Ordering::SeqCst) % self.relay_servers.len();
        self.relay_servers[i].clone()
    }

    async fn check_cmd(&self, cmd: &str) -> String {
        use std::fmt::Write as _;

        let mut res = "".to_owned();
        let mut fds = cmd.trim().split(' ');
        match fds.next() {
            Some("h") => {
                res = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                    "relay-servers(rs) <separated by ,>",
                    "reload-geo(rg)",
                    "ip-blocker(ib) [<ip>|<number>] [-]",
                    "ip-changes(ic) [<id>|<number>] [-]",
                    "punch-requests(pr) [<number>] [-]",
                    "always-use-relay(aur)",
                    "test-geo(tg) <ip1> <ip2>",
                    "relay-status(rst)"
                )
            }
            Some("relay-servers" | "rs") => {
                if self.scheduler.is_some() {
                    return "Adaptive scheduler enabled; edit RELAY_SCHEDULER_CONFIG and restart hbbs".into();
                }
                if let Some(rs) = fds.next() {
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    for ip in self.relay_servers.iter() {
                        let _ = writeln!(res, "{ip}");
                    }
                }
            }
            Some("ip-blocker" | "ib") => {
                let mut lock = IP_BLOCKER.lock().await;
                lock.retain(|&_, (a, b)| {
                    a.1.elapsed().as_secs() <= IP_BLOCK_DUR
                        || b.1.elapsed().as_secs() <= DAY_SECONDS
                });
                res = format!("{}\n", lock.len());
                let ip = fds.next();
                let mut start = ip.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if start < 0 {
                    if let Some(ip) = ip {
                        if let Some((a, b)) = lock.get(ip) {
                            let _ = writeln!(
                                res,
                                "{}/{}s {}/{}s",
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                        if fds.next() == Some("-") {
                            lock.remove(ip);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((ip, (a, b))) = x {
                            let _ = writeln!(
                                res,
                                "{}: {}/{}s {}/{}s",
                                ip,
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                    }
                }
            }
            Some("ip-changes" | "ic") => {
                let mut lock = IP_CHANGES.lock().await;
                lock.retain(|&_, v| v.0.elapsed().as_secs() < IP_CHANGE_DUR_X2 && v.1.len() > 1);
                res = format!("{}\n", lock.len());
                let id = fds.next();
                let mut start = id.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if !(0..=10_000_000).contains(&start) {
                    if let Some(id) = id {
                        if let Some((tm, ips)) = lock.get(id) {
                            let _ = writeln!(res, "{}s {:?}", tm.elapsed().as_secs(), ips);
                        }
                        if fds.next() == Some("-") {
                            lock.remove(id);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((id, (tm, ips))) = x {
                            let _ = writeln!(res, "{}: {}s {:?}", id, tm.elapsed().as_secs(), ips,);
                        }
                    }
                }
            }
            Some("punch-requests" | "pr") => {
                use std::fmt::Write as _;
                let mut lock = PUNCH_REQS.lock().await;
                let arg = fds.next();
                if let Some("-") = arg { lock.clear(); }
                else {
                    let mut start = arg.and_then(|x| x.parse::<usize>().ok()).unwrap_or(0);
                    let mut page_size = fds.next().and_then(|x| x.parse::<usize>().ok()).unwrap_or(10);
                    if page_size == 0 { page_size = 10; }
                    for (_, e) in lock.iter().enumerate().skip(start).take(page_size) {
                        let age = e.tm.elapsed();
                        let event_system = std::time::SystemTime::now() - age;
                        let event_iso = chrono::DateTime::<chrono::Utc>::from(event_system)
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        let _ = writeln!(res, "{} {} -> {}@{}", event_iso, e.from_ip, e.to_id, e.to_ip);
                    }
                }
            }
            Some("always-use-relay" | "aur") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
                    } else {
                        ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
                    }
                } else {
                    let _ = writeln!(
                        res,
                        "ALWAYS_USE_RELAY: {:?}",
                        ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                    );
                }
            }
            Some("relay-status" | "rst") => {
                res = self.scheduler.as_ref().map(|s| s.status()).unwrap_or_else(|| "Adaptive scheduler disabled".into());
            }
            Some("test-geo" | "tg") => {
                if let Some(rs) = fds.next() {
                    if let Ok(a) = rs.parse::<IpAddr>() {
                        if let Some(rs) = fds.next() {
                            if let Ok(b) = rs.parse::<IpAddr>() {
                                res = format!("{:?}", self.scheduler.as_ref().map(|s| s.preview(a, b).unwrap_or_default())
                                    .unwrap_or_else(|| self.get_relay_server(a, b)));
                            }
                        } else {
                            res = format!("{:?}", self.scheduler.as_ref().map(|s| s.preview(a, a).unwrap_or_default())
                                .unwrap_or_else(|| self.get_relay_server(a, a)));
                        }
                    }
                }
            }
            _ => {}
        }
        res
    }

    /// Handles loopback console requests and external NAT or online-status queries.
    async fn handle_listener2(&self, stream: TcpStream, addr: SocketAddr) {
        let mut rs = self.clone();
        let ip = try_into_v4(addr).ip();
        if ip.is_loopback() {
            tokio::spawn(async move {
                let mut stream = stream;
                let mut buffer = [0; 1024];
                if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                    if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                        let res = rs.check_cmd(data).await;
                        if let Err(err) = timeout(1000, stream.write_all(res.as_bytes()))
                            .await
                            .unwrap_or_else(|elapsed| Err(elapsed.into()))
                        {
                            log::warn!("Failed to send the console reply: {err}");
                        }
                    }
                }
            });
            return;
        }
        let mut stream = FramedStream::from(stream, addr);
        stream.codec_mut().set_max_packet_length(*MAX_MESSAGE);
        let Ok(slot) = NAT_SLOTS.try_acquire() else { return };
        tokio::spawn(async move {
            let _slot = slot;
            let mut stream = stream;
            if let Some(Ok(bytes)) = stream.next_timeout(30_000).await {
                if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                    match msg_in.union {
                        Some(rendezvous_message::Union::TestNatRequest(_)) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_test_nat_response(TestNatResponse {
                                port: addr.port() as _,
                                ..Default::default()
                            });
                            stream.send(&msg_out).await.ok();
                        }
                        Some(rendezvous_message::Union::OnlineRequest(or)) => {
                            allow_err!(rs.handle_online_request(&mut stream, or.peers).await);
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    async fn handle_listener(&self, stream: TcpStream, addr: SocketAddr, key: &str, ws: bool) {
        log::debug!("Tcp connection from {:?}, ws: {}", addr, ws);
        let mut rs = self.clone();
        let key = key.to_owned();
        let Ok(slot) = SIGNAL_SLOTS.try_acquire() else { return };
        tokio::spawn(async move {
            let _slot = slot;
            allow_err!(rs.handle_listener_inner(stream, addr, &key, ws).await);
        });
    }

    /// Processes rendezvous messages on an accepted TCP or WebSocket connection.
    #[inline]
    async fn handle_listener_inner(
        &mut self,
        stream: TcpStream,
        addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let mut sink;
        if ws {
            let ws_config = tungstenite::protocol::WebSocketConfig::default()
                .max_message_size(Some(*MAX_MESSAGE))
                .max_frame_size(Some((*MAX_MESSAGE).min(WS_DEFAULT_MAX_FRAME_SIZE)))
                .read_buffer_size(WS_BUFFER_SIZE)
                .write_buffer_size(WS_BUFFER_SIZE);
            let ws_stream = timeout(
                30_000,
                tokio_tungstenite::accept_async_with_config(stream, Some(ws_config)),
            )
            .await??;
            let (a, mut b) = ws_stream.split();
            sink = Some(Sink::Ws(a));
            while let Ok(Some(Ok(msg))) = timeout(30_000, b.next()).await {
                if let tungstenite::Message::Binary(bytes) = msg {
                    if !self.handle_tcp(&bytes, &mut sink, addr, key, ws).await {
                        break;
                    }
                }
            }
        } else {
            let mut framed = Framed::new(stream, BytesCodec::new());
            framed.codec_mut().set_max_packet_length(*MAX_MESSAGE);
            let (a, mut b) = framed.split();
            sink = Some(Sink::TcpStream(a, None));
            let mut secure = SecureTcp::default();
            if !key.is_empty() {
                if let Some(sk) = self.inner.sk.as_ref() {
                    let (state, offer) = SecureTcp::offer(sk);
                    secure = state;
                    Self::send_to_sink(&mut sink, offer).await;
                }
            }
            while let Ok(Some(Ok(mut bytes))) = timeout(30_000, b.next()).await {
                match secure.receive(&mut bytes) {
                    Ok(Some(cipher)) => {
                        if let Some(Sink::TcpStream(_, outbound)) = sink.as_mut() {
                            *outbound = Some(cipher);
                        }
                        continue;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        log::debug!("Invalid TCP frame from {addr}: {err}");
                        break;
                    }
                }
                if !self.handle_tcp(&bytes, &mut sink, addr, key, ws).await {
                    break;
                }
            }
        }
        if sink.is_none() {
            self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        }
        log::debug!("Tcp connection from {:?} closed", addr);
        Ok(())
    }

    #[inline]
    async fn get_pk(&mut self, version: &str, id: String) -> Bytes {
        if version.is_empty() || self.inner.sk.is_none() {
            Bytes::new()
        } else {
            match self.pm.get(&id).await {
                Some(peer) => {
                    let pk = peer.read().await.pk.clone();
                    sign::sign(
                        &hbb_common::message_proto::IdPk {
                            id,
                            pk,
                            ..Default::default()
                        }
                        .write_to_bytes()
                        .unwrap_or_default(),
                        self.inner.sk.as_ref().unwrap(),
                    )
                    .into()
                }
                _ => Bytes::new(),
            }
        }
    }

    #[inline]
    fn get_server_sk(key: &str) -> ResultType<(String, Option<sign::SecretKey>)> {
        let mut out_sk = None;
        let mut key = key.to_owned();
        if let Ok(sk) = base64::decode(&key) {
            if sk.len() == sign::SECRETKEYBYTES {
                log::info!("The key is a crypto private key");
                key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                out_sk = Some(sign::SecretKey(tmp));
            }
        }

        if key.is_empty() || key == "-" || key == "_" {
            let (pk, sk) = crate::common::gen_sk(0)?;
            out_sk = sk;
            if !key.is_empty() {
                key = pk;
            }
        }

        if !key.is_empty() {
            log::info!("Key check enabled");
        }
        Ok((key, out_sk))
    }

    #[inline]
    fn is_lan(&self, addr: SocketAddr) -> bool {
        if let Some(network) = &self.inner.mask {
            match addr {
                SocketAddr::V4(v4_socket_addr) => {
                    return network.contains(*v4_socket_addr.ip());
                }

                SocketAddr::V6(v6_socket_addr) => {
                    if let Some(v4_addr) = v6_socket_addr.ip().to_ipv4() {
                        return network.contains(v4_addr);
                    }
                }
            }
        }
        false
    }
}

async fn check_relay_servers(rs0: Arc<RelayServers>, tx: Sender) {
    let mut futs = Vec::new();
    let rs = Arc::new(Mutex::new(Vec::new()));
    for x in rs0.iter() {
        let mut host = x.to_owned();
        if !host.contains(':') {
            host = format!("{}:{}", host, config::RELAY_PORT);
        }
        let rs = rs.clone();
        let x = x.clone();
        futs.push(tokio::spawn(async move {
            if FramedStream::new(&host, None, CHECK_RELAY_TIMEOUT)
                .await
                .is_ok()
            {
                rs.lock().await.push(x);
            }
        }));
    }
    join_all(futs).await;
    log::debug!("check_relay_servers");
    let rs = std::mem::take(&mut *rs.lock().await);
    if !rs.is_empty() {
        tx.send(Data::RelayServers(rs)).ok();
    }
}

// Probe sockets are independent of the bound listeners owned by io_loop.
async fn monitor_hbbs(addr: SocketAddr) {
    let mut delay = 1;
    loop {
        if let Err(err) = test_hbbs(addr, &mut delay).await {
            log::warn!("UDP self-check {addr} degraded: {err}; retry in {delay}s");
        }
        tokio::time::sleep(Duration::from_secs(delay)).await;
        delay = (delay * 2).min(60);
    }
}

async fn test_hbbs(addr: SocketAddr, delay: &mut u64) -> ResultType<()> {
    let mut addr = addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }

    let mut socket = FramedSocket::new(config::Config::get_any_listen_addr(addr.is_ipv4())).await?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_peer(RegisterPeer {
        id: "(:test_hbbs:)".to_owned(),
        ..Default::default()
    });
    let mut last_time_recv = Instant::now();

    let mut timer = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
          _ = timer.tick() => {
              if last_time_recv.elapsed().as_secs() > 12 {
                  bail!("Timeout of test_hbbs");
              }
              socket.send(&msg_out, addr).await?;
          }
          reply = socket.next() => {
              let Some(packet) = reply else { bail!("UDP probe socket closed"); };
              let (bytes, from) = packet?;
              if from == hbb_common::TargetAddr::Ip(addr) && matches!(RendezvousMessage::parse_from_bytes(&bytes).ok().and_then(|m| m.union),
                  Some(rendezvous_message::Union::RegisterPeerResponse(_))) {
                  if *delay > 1 {
                      log::info!("UDP self-check {addr} recovered");
                      *delay = 1;
                  }
                  last_time_recv = Instant::now();
              }
          }
        }
    }
}

#[inline]
async fn send_rk_res(
    socket: &mut FramedSocket,
    addr: SocketAddr,
    res: register_pk_response::Result,
) -> ResultType<()> {
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_pk_response(RegisterPkResponse {
        result: res.into(),
        ..Default::default()
    });
    socket.send(&msg_out, addr).await
}

async fn create_udp_listener(port: i32, rmem: usize) -> ResultType<FramedSocket> {
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port as _);
    if let Ok(s) = FramedSocket::new_reuse(&addr, true, rmem).await {
        log::debug!("listen on udp {:?}", s.local_addr());
        return Ok(s);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port as _);
    let s = FramedSocket::new_reuse(&addr, true, rmem).await?;
    log::debug!("listen on udp {:?}", s.local_addr());
    Ok(s)
}

async fn forward_udp(
    socket: &mut FramedSocket,
    msg: &RendezvousMessage,
    addr: SocketAddr,
) -> ResultType<()> {
    if msg.compute_size() > MAX_UDP_PAYLOAD {
        log::debug!("dropped a forward too large for a datagram, to {addr:?}");
        return Ok(());
    }
    socket.send(msg, addr).await
}

#[inline]
async fn create_tcp_listener(port: i32) -> ResultType<TcpListener> {
    let s = listen_any(port as _).await?;
    log::debug!("listen on tcp {:?}", s.local_addr());
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[hbb_common::tokio::test]
    async fn forward_udp_skips_a_message_larger_than_a_datagram() {
        let mut socket = FramedSocket::new("127.0.0.1:0").await.unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = peer.local_addr().unwrap();
        let punch_hole = |len: usize| {
            let mut msg = RendezvousMessage::new();
            msg.set_punch_hole(PunchHole {
                socket_addr: vec![0; len].into(),
                ..Default::default()
            });
            msg
        };
        assert!(forward_udp(&mut socket, &punch_hole(70_000), addr)
            .await
            .is_ok());
        let small = punch_hole(16);
        forward_udp(&mut socket, &small, addr).await.unwrap();
        let mut buf = [0; 1024];
        let n = tokio::time::timeout(Duration::from_secs(1), peer.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            RendezvousMessage::parse_from_bytes(&buf[..n]).unwrap(),
            small
        );
    }

    #[test]
    fn quic_answers_require_a_bounded_pending_offer_on_both_paths() {
        let peer = "[::1]:2222".parse().unwrap();
        for (allowed, size, kept) in [(true, 512, 512), (false, 512, 0), (true, 641, 0), (true, 257, 0)] {
            let mut msg = RendezvousMessage::new();
            let initial_quic = Bytes::from(vec![0; size]);
            msg.set_relay_response(RelayResponse { initial_quic: initial_quic.clone(), ..Default::default() });
            RendezvousServer::filter_candidate(&mut msg, peer, false, allowed);
            assert_eq!(msg.relay_response().initial_quic.len(), kept);
            msg.set_punch_hole_response(PunchHoleResponse { initial_quic, ..Default::default() });
            RendezvousServer::filter_candidate(&mut msg, peer, false, allowed);
            assert_eq!(msg.punch_hole_response().initial_quic.len(), kept);
        }
    }

    #[test]
    fn max_message_kb_falls_back_to_default_and_is_capped() {
        assert_eq!(max_message_kb(""), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("0"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("abc"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("256"), 256);
        assert_eq!(max_message_kb(&usize::MAX.to_string()), MAX_MESSAGE_KB_CAP);
    }

    #[test]
    fn default_message_bound_holds_an_online_query_for_5000_ids() {
        let mut msg = RendezvousMessage::new();
        msg.set_online_request(OnlineRequest {
            id: "1234567890".to_owned(),
            peers: (0..5000).map(|i| format!("{i:010}")).collect(),
            ..Default::default()
        });
        let len = msg.write_to_bytes().unwrap().len();
        assert!(len <= DEFAULT_MAX_MESSAGE_KB << 10, "{len}");
    }

    #[test]
    fn relay_uuid_validation() {
        let uuid = "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12";
        assert_eq!(validate_relay_response(uuid, "relay.example"), Ok(()));
        assert_eq!(validate_relay_response("", ""), Ok(()));
        let max_len = "a".repeat(128);
        for value in [
            uuid,
            "E4C181D0-41C7-4AE6-8EF0-36581B6B2B12",
            "e4c181d041c74ae68ef036581b6b2b12",
            "01890a5d-ac96-774b-bcce-b302099a8057",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "a_b-c",
            max_len.as_str(),
        ] {
            assert_eq!(validate_relay_uuid(value), Ok(()), "rejected {value:?}");
        }
        let too_long = "a".repeat(129);
        for value in [
            "",
            "\r\nPING\r\n",
            "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12\n",
            "e4c181d0 41c7",
            "{e4c181d0-41c7-4ae6-8ef0-36581b6b2b12}",
            "e4c181d0\0",
            "é",
            too_long.as_str(),
        ] {
            assert!(validate_relay_uuid(value).is_err(), "accepted {value:?}");
            assert!(validate_relay_response(value, "relay.example").is_err());
        }
    }

    #[hbb_common::tokio::test]
    async fn punch_reqs_bounded() {
        let max = *PUNCH_REQ_MAX;
        // 31 ids keep every request just outside the 30-entry dedupe window;
        // one request at least, so MAX_PUNCH_REQUESTS=0 is exercised too
        for i in 0..(max * 2).max(1) {
            record_punch_req(
                "1.2.3.4".to_owned(),
                "5.6.7.8".to_owned(),
                format!("peer{}", i % 31),
            )
            .await;
        }
        let lock = PUNCH_REQS.lock().await;
        assert_eq!(lock.len(), max);
        if max > 0 {
            // the oldest half is evicted and the newest kept
            assert_eq!(lock.front().unwrap().to_id, format!("peer{}", max % 31));
            assert_eq!(lock.back().unwrap().to_id, format!("peer{}", (max * 2 - 1) % 31));
        }
    }
}
