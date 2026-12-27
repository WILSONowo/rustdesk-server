//! Run the real hbbs with two simulated clients. Requests use the field numbers
//! in the official 1.4.9 through 1.5.5 schemas rather than generated request setters.
//! This verifies signaling, not the reachability of the advertised IPv6 hosts.
use hbb_common::{protobuf::{Message, MessageFull}, rendezvous_proto::*, AddrMangle};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const PEER: &str = "ipv6-test-peer";
const RELAY: &str = "127.0.0.1:21117";

fn bytes_field(field: u8, value: &[u8]) -> Vec<u8> {
    assert!(value.len() < 128);
    let mut wire = vec![(field << 3) | 2, value.len() as u8];
    wire.extend(value);
    wire
}

fn envelope(field: u8, value: &[u8]) -> Vec<u8> {
    // Envelope field numbers exceed 15, so encode their tags as varints.
    let tag = (u16::from(field) << 3) | 2;
    let mut wire = if tag >= 128 { vec![(tag as u8 & 127) | 128, (tag >> 7) as u8] }
        else { vec![tag as u8] };
    assert!(value.len() < 128);
    wire.push(value.len() as u8);
    wire.extend(value);
    wire
}

fn candidate(ip: &str, port: u16) -> Vec<u8> {
    AddrMangle::encode(format!("[{ip}]:{port}").parse().unwrap())
}

fn request(version: &str, v6: &[u8], force: bool) -> Vec<u8> {
    request_with_key(version, v6, force, b"")
}

fn request_with_key(version: &str, v6: &[u8], force: bool, key: &[u8]) -> Vec<u8> {
    let mut ph = bytes_field(1, PEER.as_bytes());
    ph.extend([2 << 3, 1]); // ASYMMETRIC
    ph.extend(bytes_field(3, key));
    ph.extend(bytes_field(6, version.as_bytes()));
    ph.extend([8 << 3, u8::from(force)]);
    ph.extend(bytes_field(10, v6));
    envelope(8, &ph)
}

fn send(stream: &mut TcpStream, bytes: &[u8]) {
    assert!(bytes.len() < 16384);
    let header = if bytes.len() < 64 { vec![(bytes.len() << 2) as u8] }
        else { (((bytes.len() as u16) << 2) | 1).to_le_bytes().to_vec() };
    stream.write_all(&header).unwrap();
    stream.write_all(bytes).unwrap();
}

fn receive_bytes(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = [0; 4];
    stream.read_exact(&mut head[..1]).unwrap();
    let size = (head[0] & 3) as usize + 1;
    stream.read_exact(&mut head[1..size]).unwrap();
    let length = (u32::from_le_bytes(head) >> 2) as usize;
    assert!(length < 65536);
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).unwrap();
    bytes
}

fn receive(stream: &mut TcpStream) -> RendezvousMessage {
    RendezvousMessage::parse_from_bytes(&receive_bytes(stream)).unwrap()
}

struct Server {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl Server {
    fn start(force: bool, mask: bool) -> Self {
        Self::start_with_key(force, mask, "")
    }

    fn start_with_key(force: bool, mask: bool, key: &str) -> Self {
        Self::start_with_options(force, mask, key, false)
    }

    fn start_with_options(force: bool, mask: bool, key: &str, scheduler: bool) -> Self {
        let port = loop {
            // Stay below the normal ephemeral range: a startup probe must not
            // accidentally self-connect before the child binds its listener.
            let random = uuid::Uuid::new_v4();
            let port = 16000 + u16::from_le_bytes([random.as_bytes()[0], random.as_bytes()[1]]) % 14000;
            let Ok(_reservation) = TcpListener::bind(("127.0.0.1", port)) else { continue };
            if TcpListener::bind(("127.0.0.1", port - 1)).is_ok()
                && TcpListener::bind(("127.0.0.1", port + 2)).is_ok()
                && UdpSocket::bind(("127.0.0.1", port)).is_ok()
            { break port; }
        };
        let dir = std::env::temp_dir().join(format!("hbbs-ipv6-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let log = fs::File::create(dir.join("hbbs.log")).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_hbbs"));
        command.current_dir(&dir).args(["-p", &port.to_string(), "-k", key, "-r", RELAY])
            .env("DB_URL", dir.join("peers.sqlite3"))
            .env("TEST_HBBS", "no")
            .env("MP_RELAY_CANDIDATES", "Y")
            .env("MP_BACKUP_CONTROL", if scheduler { "N" } else { "Y" })
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("ALWAYS_USE_RELAY", if force { "Y" } else { "N" })
            .env("RUST_LOG", "info,hbbs=debug")
            .env("TOKIO_WORKER_THREADS", "2")
            .env_remove("RELAY_SCHEDULER_CONFIG")
            .env_remove("RELAY-SCHEDULER-CONFIG")
            .stdout(Stdio::from(log.try_clone().unwrap())).stderr(Stdio::from(log));
        if mask { command.args(["--mask", "127.0.0.1/32"]).env("LOCAL-IP", "127.0.0.1"); }
        if scheduler {
            let config = dir.join("scheduler.json");
            fs::write(&config, serde_json::json!({
                "poll_seconds": 1, "timeout_ms": 100, "stale_seconds": 3,
                "recovery_successes": 2,
                "nodes": [{ "id": "unavailable", "address": "127.0.0.1:9",
                    "metrics_url": "http://127.0.0.1:9/metrics", "token_env": "IPV6_TEST_METRICS_TOKEN",
                    "location": {"latitude": 0, "longitude": 0},
                    "max_sessions": 10, "bandwidth_mbps": 100 }]
            }).to_string()).unwrap();
            command.env("RELAY_SCHEDULER_CONFIG", config)
                .env("IPV6_TEST_METRICS_TOKEN", "local-test-token-not-a-secret-12345");
        }
        let child = command.spawn().unwrap();
        let mut server = Self { child, dir, port };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(server.child.try_wait().unwrap().is_none(), "hbbs exited during startup");
            // A listening port alone does not establish that hbbs is ready to
            // process messages. Require an application response from its loop.
            let ready = (|| -> std::io::Result<bool> {
                let mut probe = TcpStream::connect(("127.0.0.1", port - 1))?;
                probe.set_read_timeout(Some(Duration::from_millis(200)))?;
                probe.set_write_timeout(Some(Duration::from_millis(200)))?;
                probe.write_all(b"relay-servers")?;
                let mut reply = String::new();
                probe.read_to_string(&mut reply)?;
                Ok(reply.contains(RELAY) || reply.contains("Adaptive scheduler enabled"))
            })().unwrap_or(false);
            if ready { break; }
            assert!(Instant::now() < deadline, "hbbs startup timed out");
            thread::sleep(Duration::from_millis(20));
        }
        server
    }

    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        stream
    }

    fn peer(&self, same_public_ip: bool) -> UdpSocket {
        let peer = UdpSocket::bind((if same_public_ip { "127.0.0.1" } else { "127.0.0.2" }, 0)).unwrap();
        peer.connect(("127.0.0.1", self.port)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut message = RendezvousMessage::new();
        message.set_register_pk(RegisterPk {
            id: PEER.into(), uuid: vec![1; 16].into(), pk: vec![2; 32].into(), ..Default::default()
        });
        peer.send(&message.write_to_bytes().unwrap()).unwrap();
        assert_eq!(udp_receive(&peer).register_pk_response().result.enum_value().unwrap(), register_pk_response::Result::OK);
        message.set_register_peer(RegisterPeer { id: PEER.into(), ..Default::default() });
        peer.send(&message.write_to_bytes().unwrap()).unwrap();
        assert!(matches!(udp_receive(&peer).union, Some(rendezvous_message::Union::RegisterPeerResponse(_))));
        peer
    }

    fn reply(&self, route: &[u8], v6: &[u8], kind: u8) {
        let mut reply = bytes_field(1, route);
        match kind {
            10 => { // PunchHoleSent: v6 field 7
                reply.extend(bytes_field(2, PEER.as_bytes()));
                reply.extend(bytes_field(3, RELAY.as_bytes()));
                reply.extend([4 << 3, 1]);
                reply.extend(bytes_field(5, b"1.5.0"));
                reply.extend(bytes_field(7, v6));
            }
            13 => { // LocalAddr: v6 field 6
                reply.extend(bytes_field(2, &AddrMangle::encode("192.168.1.10:12345".parse().unwrap())));
                reply.extend(bytes_field(3, RELAY.as_bytes()));
                reply.extend(bytes_field(4, PEER.as_bytes()));
                reply.extend(bytes_field(5, b"1.4.9"));
                reply.extend(bytes_field(6, v6));
            }
            19 => { // RelayResponse: v6 field 10, unknown fields must survive.
                reply.extend(bytes_field(2, b"relay-session"));
                reply.extend(bytes_field(3, RELAY.as_bytes()));
                reply.extend(bytes_field(10, v6));
                reply.extend(bytes_field(12, b"unoffered-answer"));
                reply.extend(bytes_field(13, b"future-field"));
            }
            _ => panic!("unknown reply fixture"),
        }
        send(&mut self.connect(), &envelope(kind, &reply));
    }

    fn force_relay_now(&self) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port - 1)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream.write_all(b"always-use-relay Y").unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        // The setter has an empty response; query separately to confirm state.
        let mut query = TcpStream::connect(("127.0.0.1", self.port - 1)).unwrap();
        query.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        query.write_all(b"always-use-relay").unwrap();
        query.read_to_string(&mut response).unwrap();
        assert!(response.contains("true"), "{response}");
        let mut query = TcpStream::connect(("127.0.0.1", self.port - 1)).unwrap();
        query.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        query.write_all(b"relay-servers").unwrap();
        response.clear();
        query.read_to_string(&mut response).unwrap();
        assert!(response.contains(RELAY), "toggling relay policy changed the relay list: {response}");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if thread::panicking() {
            eprintln!("hbbs log: {}", fs::read_to_string(self.dir.join("hbbs.log")).unwrap_or_default());
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[track_caller]
fn udp_receive(peer: &UdpSocket) -> RendezvousMessage {
    let mut raw = [0; 65536];
    let n = peer.recv(&mut raw).unwrap();
    RendezvousMessage::parse_from_bytes(&raw[..n]).unwrap()
}

fn probe(server: &Server, ip: &str) -> UdpSocket {
    let socket = UdpSocket::bind((ip, 0)).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    socket.send_to(&envelope(20, &[]), (ip, server.port)).unwrap();
    let mut bytes = [0; 64];
    let (len, from) = socket.recv_from(&mut bytes).unwrap();
    assert_eq!(from.port(), server.port);
    let reply = RendezvousMessage::parse_from_bytes(&bytes[..len]).unwrap();
    assert_eq!(reply.test_nat_response().port, i32::from(socket.local_addr().unwrap().port()));
    assert!(reply.test_nat_response().cu.is_none());
    socket
}

// Encode the official 1.5.5 request independently of the server's .proto.
fn udp_request(port: u16, v6: &[u8], force: bool, key: &[u8]) -> Vec<u8> {
    let mut ph = bytes_field(1, PEER.as_bytes());
    ph.extend([2 << 3, 1]);
    ph.extend(bytes_field(3, key));
    ph.extend(bytes_field(6, b"1.5.5"));
    ph.push(7 << 3);
    let mut n = port;
    while n >= 128 {
        ph.push((n as u8 & 127) | 128);
        n >>= 7;
    }
    ph.push(n as u8);
    ph.extend([8 << 3, u8::from(force)]);
    ph.extend(bytes_field(10, v6));
    envelope(8, &ph)
}

fn udp_reply(socket: &UdpSocket, server: &Server, route: &[u8], id: &str, v6: &[u8]) {
    let mut reply = bytes_field(1, route);
    reply.extend(bytes_field(2, id.as_bytes()));
    reply.extend(bytes_field(3, b"untrusted.example:21117"));
    reply.extend([4 << 3, 1]);
    reply.extend(bytes_field(5, b"1.5.5"));
    reply.extend(bytes_field(7, v6));
    socket.send_to(&envelope(10, &reply), ("127.0.0.1", server.port)).unwrap();
}

#[test]
fn dual_stack_probes_and_udp_rendezvous_allow_direct_datagrams_both_ways() {
    let server = Server::start(false, false);
    let registration = server.peer(false);
    let a = probe(&server, "127.0.0.1");
    let _v6 = probe(&server, "::1");
    let mut client = server.connect();
    let offer = candidate("2001:db8::1", 39001);
    let answer = candidate("2001:db8::2", 39002);
    send(&mut client, &udp_request(a.local_addr().unwrap().port(), &offer, false, b""));
    let msg = udp_receive(&registration);
    let ph = msg.punch_hole();
    assert_eq!(ph.udp_port, i32::from(a.local_addr().unwrap().port()));
    assert_eq!(ph.socket_addr_v6.as_ref(), offer);
    assert_eq!(PunchHole::descriptor().field_by_name("udp_port").unwrap().number(), 4);
    let mut controller = AddrMangle::decode(&ph.socket_addr);
    assert_eq!(controller, client.local_addr().unwrap());
    controller.set_port(ph.udp_port as u16);

    // Registration and punch use different source ports on the controlled host.
    let b = UdpSocket::bind("127.0.0.2:0").unwrap();
    b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    udp_reply(&b, &server, &[0xff; 16], PEER, &answer);
    udp_reply(&a, &server, &ph.socket_addr, PEER, &answer);
    udp_reply(&b, &server, &ph.socket_addr, "other-peer", &answer);
    udp_reply(&b, &server, &ph.socket_addr, PEER, &answer);
    udp_reply(&b, &server, &ph.socket_addr, PEER, &answer);
    let msg = receive(&mut client);
    let result = msg.punch_hole_response();
    assert!(result.is_udp);
    assert_eq!(PunchHoleResponse::descriptor().field_by_name("is_udp").unwrap().number(), 9);
    assert_eq!(result.relay_server, RELAY);
    assert_eq!(result.socket_addr_v6.as_ref(), answer);
    let target = AddrMangle::decode(&result.socket_addr);
    assert_eq!(target, b.local_addr().unwrap());
    assert_eq!(controller, a.local_addr().unwrap());

    a.send_to(b"probe", target).unwrap();
    let mut buf = [0; 32];
    let (n, from) = b.recv_from(&mut buf).unwrap();
    assert_eq!((&buf[..n], from), (&b"probe"[..], controller));
    b.send_to(b"reply", controller).unwrap();
    let (n, from) = a.recv_from(&mut buf).unwrap();
    assert_eq!((&buf[..n], from), (&b"reply"[..], target));
}

#[test]
fn udp_requires_matching_probe_and_policy_and_keeps_tcp_fallback() {
    let server = Server::start(false, false);
    let peer = server.peer(false);
    let a = probe(&server, "127.0.0.1");
    let port = a.local_addr().unwrap().port();
    let unobserved = if port == 65535 { 65534 } else { port + 1 };
    for (requested, force, allowed) in [
        (port, true, false), (port, false, true), (0, false, false), (unobserved, false, false),
    ] {
        let mut client = server.connect();
        send(&mut client, &udp_request(requested, &[], force, b""));
        let msg = udp_receive(&peer);
        let ph = msg.punch_hole();
        assert_eq!(ph.udp_port, if allowed { i32::from(port) } else { 0 });
        assert_eq!(ph.force_relay, force);
        if force {
            server.reply(&ph.socket_addr, &[], 19);
            assert_eq!(receive(&mut client).relay_response().relay_server, RELAY);
        } else {
            // Older peers ignore the UDP offer and answer over TCP.
            server.reply(&ph.socket_addr, &[], 10);
            let result = receive(&mut client);
            assert!(!result.punch_hole_response().is_udp);
            assert!(!result.punch_hole_response().socket_addr.is_empty());
        }
    }
}

#[test]
fn mixed_families_preserve_ipv6_without_advertising_a_mismatched_udp_port() {
    let server = Server::start(false, false);
    let peer = server.peer(false);
    let a = probe(&server, "::1");
    let mut client = TcpStream::connect(("::1", server.port)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let offer = candidate("2001:db8::1", 39001);
    send(&mut client, &udp_request(a.local_addr().unwrap().port(), &offer, false, b""));
    let msg = udp_receive(&peer);
    let ph = msg.punch_hole();
    assert_eq!(ph.udp_port, 0);
    assert_eq!(ph.socket_addr_v6.as_ref(), offer);
    assert!(!ph.force_relay);
    server.reply(&ph.socket_addr, &offer, 19);
    assert_eq!(returned(&receive(&mut client)), offer);
}

#[test]
fn udp_does_not_override_changed_relay_policy() {
    let server = Server::start(false, false);
    let peer = server.peer(false);
    let a = probe(&server, "127.0.0.1");
    let mut client = server.connect();
    send(&mut client, &udp_request(a.local_addr().unwrap().port(), &[], false, b""));
    let msg = udp_receive(&peer);
    let ph = msg.punch_hole();
    assert!(ph.udp_port > 0);
    server.force_relay_now();
    udp_reply(&peer, &server, &ph.socket_addr, PEER, &[]);
    let _barrier = probe(&server, "127.0.0.1");
    server.reply(&ph.socket_addr, &[], 19);
    assert_eq!(receive(&mut client).relay_response().relay_server, RELAY);
}

#[test]
fn relay_keeps_routing_but_drops_credentials_and_client_policy() {
    let server = Server::start(false, false);
    let peer = server.peer(false);
    let mut client = server.connect();
    let mut payload = bytes_field(1, PEER.as_bytes());
    payload.extend(bytes_field(2, b"session-id"));
    payload.extend(bytes_field(4, RELAY.as_bytes()));
    payload.extend(bytes_field(8, b"synthetic-token"));
    payload.extend(bytes_field(9, &[8, 2]));
    payload.extend(bytes_field(10, &[10, 1, 65]));
    payload.extend(bytes_field(11, b"switch-code"));
    send(&mut client, &envelope(18, &payload));
    let msg = udp_receive(&peer);
    let rf = msg.request_relay();
    assert_eq!(rf.uuid, "session-id");
    assert_eq!(AddrMangle::decode(&rf.socket_addr), client.local_addr().unwrap());
    assert!(rf.token.is_empty());
    assert!(rf.unknown_fields().get(9).is_none());
    assert!(rf.unknown_fields().get(10).is_none());
    assert!(rf.unknown_fields().get(11).is_some());
}

fn forwarded(message: RendezvousMessage, lan: bool) -> (Vec<u8>, Vec<u8>, bool) {
    match message.union.unwrap() {
        rendezvous_message::Union::PunchHole(p) if !lan => {
            if p.force_relay { assert_eq!(p.nat_type.enum_value().unwrap(), NatType::SYMMETRIC); }
            (p.socket_addr.to_vec(), p.socket_addr_v6.to_vec(), p.force_relay)
        }
        rendezvous_message::Union::FetchLocalAddr(p) if lan =>
            (p.socket_addr.to_vec(), p.socket_addr_v6.to_vec(), false),
        other => panic!("unexpected forwarded message: {other:?}"),
    }
}

fn returned(message: &RendezvousMessage) -> &[u8] {
    match message.union.as_ref().unwrap() {
        rendezvous_message::Union::PunchHoleResponse(p) => &p.socket_addr_v6,
        rendezvous_message::Union::RelayResponse(r) => &r.socket_addr_v6,
        other => panic!("unexpected response: {other:?}"),
    }
}

#[test]
fn official_wire_candidates_survive_normal_lan_and_relay_response_paths() {
    for lan in [false, true] {
        let server = Server::start(false, false);
        let peer = server.peer(lan);
        for version in ["1.4.9", "1.5.0"] {
            for kind in [if lan { 13 } else { 10 }, 19] {
                let a = candidate("2001:db8::a", 41001);
                let b = candidate("fd12:3456::b", 41002);
                let mut client = server.connect();
                send(&mut client, &request(version, &a, false));
                let (route, actual, forced) = forwarded(udp_receive(&peer), lan);
                assert_eq!(actual, a);
                assert!(!forced);
                server.reply(&route, &b, kind);
                let response = receive(&mut client);
                assert_eq!(returned(&response), b);
                if kind == 19 {
                    let r = response.relay_response();
                    assert_eq!(r.uuid, "relay-session");
                    assert_eq!(r.relay_server, RELAY);
                    assert!(r.webrtc_sdp_answer.is_empty());
                    assert!(r.special_fields.unknown_fields().get(13).is_some());
                } else {
                    assert_eq!(response.punch_hole_response().is_local(), lan);
                    assert!(!response.punch_hole_response().socket_addr.is_empty());
                }
            }
        }
    }
}

#[test]
fn invalid_missing_and_unoffered_candidates_leave_legacy_paths_intact() {
    let server = Server::start(false, false);
    let peer = server.peer(false);
    let valid = candidate("2001:db8::a", 41001);
    let invalid = [vec![], vec![255; 17], candidate("fe80::1", 41001), candidate("2001:db8::1", 0)];
    for offered in &invalid {
        for kind in [10, 19] {
            let mut client = server.connect();
            send(&mut client, &request("1.4.9", offered, false));
            let (route, actual, forced) = forwarded(udp_receive(&peer), false);
            assert!(actual.is_empty());
            assert!(!forced);
            server.reply(&route, &valid, kind);
            let response = receive(&mut client);
            assert!(returned(&response).is_empty());
        }
    }
    for reply in &invalid {
        let mut client = server.connect();
        send(&mut client, &request("1.5.0", &valid, false));
        let (route, _, _) = forwarded(udp_receive(&peer), false);
        server.reply(&route, reply, 10);
        let response = receive(&mut client);
        assert!(returned(&response).is_empty());
        assert!(!response.punch_hole_response().socket_addr.is_empty());
        assert_eq!(response.punch_hole_response().relay_server, RELAY);
    }
}

#[test]
fn forced_relay_blocks_ipv6_and_bypasses_the_same_public_ip_lan_path() {
    for (server_force, client_force, mask, same_ip) in [
        (true, false, false, true), (false, true, false, true),
        (true, false, false, false), (false, true, false, false),
        (false, false, true, false),
    ] {
        let server = Server::start(server_force, mask);
        let peer = server.peer(same_ip);
        for kind in [10, 13, 19] {
            let mut client = server.connect();
            let valid = candidate("2001:db8::1", 41001);
            send(&mut client, &request("1.5.0", &valid, client_force));
            let (route, actual, forced) = forwarded(udp_receive(&peer), false);
            assert!(forced);
            assert!(actual.is_empty());
            // Even a peer that ignores the policy cannot return an IPv6 route.
            server.reply(&route, &valid, kind);
            assert!(returned(&receive(&mut client)).is_empty());
        }
    }
}

#[test]
fn relay_policy_is_rechecked_when_a_pending_response_arrives() {
    let server = Server::start(false, false);
    let peer = server.peer(false);
    let valid = candidate("2001:db8::1", 41001);
    let mut client = server.connect();
    send(&mut client, &request("1.5.0", &valid, false));
    let (route, actual, _) = forwarded(udp_receive(&peer), false);
    assert_eq!(actual, valid);
    server.force_relay_now();
    server.reply(&route, &valid, 19);
    assert!(returned(&receive(&mut client)).is_empty());
}

#[test]
fn websocket_requests_do_not_enable_the_native_ipv6_path() {
    let server = Server::start(false, false);
    let peer = server.peer(true);
    let stream = TcpStream::connect(("127.0.0.1", server.port + 2)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (mut ws, _) = tungstenite::client(format!("ws://127.0.0.1:{}", server.port + 2), stream).unwrap();
    let valid = candidate("2001:db8::1", 41001);
    let a = probe(&server, "127.0.0.1");
    let request = udp_request(a.local_addr().unwrap().port(), &valid, false, b"");
    ws.send(tungstenite::Message::Binary(request.into())).unwrap();
    let message = udp_receive(&peer);
    assert_eq!(message.punch_hole().udp_port, 0);
    let (route, actual, _) = forwarded(message, false);
    assert!(actual.is_empty());
    server.reply(&route, &valid, 19);
    let response = RendezvousMessage::parse_from_bytes(&ws.read().unwrap().into_data()).unwrap();
    assert!(returned(&response).is_empty());
}

#[test]
fn signed_encrypted_api_login_signaling_preserves_ipv6_candidates() {
    encrypted_exchange(false);
    encrypted_exchange(true);
}

fn encrypted_exchange(udp: bool) {
    use hbb_common::bytes::BytesMut;
    sodiumoxide::init().unwrap();
    let server = Server::start_with_key(false, false, "-");
    let peer = server.peer(false);
    let mut client = server.connect();
    let (mut cipher, public) = secure(&server, &mut client);
    let a = candidate("2001:db8::a", 41001);
    let b = candidate("2001:db8::b", 41002);
    let socket = udp.then(|| probe(&server, "127.0.0.1"));
    let request = if let Some(socket) = &socket {
        udp_request(socket.local_addr().unwrap().port(), &a, false, public.trim().as_bytes())
    } else {
        request_with_key("1.5.0", &a, false, public.trim().as_bytes())
    };
    send(&mut client, &cipher.enc(&request));
    let msg = udp_receive(&peer);
    assert_eq!(msg.punch_hole().udp_port != 0, udp);
    let (route, actual, _) = forwarded(msg, false);
    assert_eq!(actual, a);
    if udp {
        udp_reply(&peer, &server, &route, PEER, &b);
    } else {
        server.reply(&route, &b, 10);
    }
    let mut bytes = BytesMut::from(receive_bytes(&mut client).as_slice());
    cipher.dec(&mut bytes).unwrap();
    let response = RendezvousMessage::parse_from_bytes(&bytes).unwrap();
    assert_eq!(returned(&response), b);
    assert_eq!(response.punch_hole_response().is_udp, udp);
    assert!(!response.punch_hole_response().pk.is_empty());
}

#[test]
fn unavailable_relays_do_not_block_direct_ipv6_but_forced_relay_fails_closed() {
    let server = Server::start_with_options(false, false, "", true);
    let peer = server.peer(false);
    let valid = candidate("2001:db8::1", 41001);
    let mut client = server.connect();
    send(&mut client, &request("1.5.0", &valid, false));
    let message = udp_receive(&peer);
    assert!(message.punch_hole().relay_server.is_empty());
    let (route, actual, forced) = forwarded(message, false);
    assert_eq!(actual, valid);
    assert!(!forced);
    server.reply(&route, &valid, 10);
    assert_eq!(returned(&receive(&mut client)), valid);

    let mut client = server.connect();
    send(&mut client, &request("1.5.0", &valid, true));
    let response = receive(&mut client);
    assert!(response.punch_hole_response().other_failure.contains("No healthy relay"));
    assert!(returned(&response).is_empty());
    peer.set_nonblocking(true).unwrap();
    assert_eq!(peer.recv(&mut [0; 256]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
}

fn secure(server: &Server, client: &mut TcpStream) -> (hbb_common::tcp::Encrypt, String) {
    use hbb_common::tcp::Encrypt;
    use sodiumoxide::crypto::{box_, secretbox, sign};
    let offer = receive(client);
    let public = fs::read_to_string(server.dir.join("id_ed25519.pub")).unwrap();
    let pk = sign::PublicKey::from_slice(&base64::decode(public.trim()).unwrap()).unwrap();
    let signed = sign::verify(&offer.key_exchange().keys[0], &pk).unwrap();
    let server_box = box_::PublicKey::from_slice(&signed).unwrap();
    let (client_pk, client_sk) = box_::gen_keypair();
    let key = secretbox::gen_key();
    let sealed = box_::seal(&key.0, &box_::Nonce([0; box_::NONCEBYTES]), &server_box, &client_sk);
    let mut answer = RendezvousMessage::new();
    answer.set_key_exchange(KeyExchange {
        keys: vec![client_pk.0.to_vec().into(), sealed.into()], ..Default::default()
    });
    send(client, &answer.write_to_bytes().unwrap());
    (Encrypt::new(key), public)
}

fn read_encrypted(stream: &mut TcpStream, key: &mut hbb_common::tcp::Encrypt) -> RendezvousMessage {
    let mut bytes = hbb_common::bytes::BytesMut::from(receive_bytes(stream).as_slice());
    key.dec(&mut bytes).unwrap();
    RendezvousMessage::parse_from_bytes(&bytes).unwrap()
}

#[test]
fn media_directory_uses_encrypted_hbbs_and_honors_relay_policy() {
    sodiumoxide::init().unwrap();
    for (force, mask, scheduler) in [(false, false, false), (true, false, false), (false, true, false), (false, false, true)] {
        let server = Server::start_with_options(force, mask, "-", scheduler);
        let mut stream = server.connect();
        let (mut key, _) = secure(&server, &mut stream);
        let mut msg = RendezvousMessage::new();
        msg.set_media_relays(MediaRelays {
            version: 1,
            ..Default::default()
        });
        send(&mut stream, &key.enc(&msg.write_to_bytes().unwrap()));
        let reply = read_encrypted(&mut stream, &mut key).take_media_relays();
        assert_eq!(reply.version, 1);
        assert_eq!(reply.backup_control, !force && !mask && !scheduler);
        if force || mask || scheduler {
            assert!(reply.nodes.is_empty());
        } else {
            assert_eq!(reply.nodes, vec![RELAY]);
        }
    }
}

#[test]
fn encrypted_trickle_binds_candidate_directions_and_keeps_the_answer_channel_open() {
    use hbb_common::tokio::{net::TcpSocket, runtime::Builder};
    sodiumoxide::init().unwrap();
    let server = Server::start_with_key(false, false, "-");
    let peer = server.peer(false);
    let fingerprint = format!("sha-256 {}00", "AB:".repeat(31));
    let sdp = |kind: &str| {
        let json = serde_json::json!({"type":kind, "sdp":format!("v=0\r\na=fingerprint:{fingerprint}\r\n")});
        format!("webrtc://{}", base64::encode(json.to_string()))
    };
    let peer_tcp = || {
        let rt = Builder::new_current_thread().enable_all().build().unwrap();
        let stream = rt.block_on(async {
            let sock = TcpSocket::new_v4().unwrap();
            sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
            sock.connect(([127, 0, 0, 1], server.port).into()).await.unwrap().into_std().unwrap()
        });
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream
    };
    for mode in ["punch", "relay", "udp", "forced"] {
        let mut client = server.connect();
        let (mut key, public) = secure(&server, &mut client);
        let socket = (mode == "udp").then(|| probe(&server, "127.0.0.1"));
        let mut msg = RendezvousMessage::new();
        msg.set_punch_hole_request(PunchHoleRequest {
            id: PEER.into(), licence_key: public.trim().into(),
            udp_port: socket.as_ref().map(|s| i32::from(s.local_addr().unwrap().port())).unwrap_or_default(),
            webrtc_sdp_offer: sdp("offer"), force_relay: mode == "forced", ..Default::default()
        });
        send(&mut client, &key.enc(&msg.write_to_bytes().unwrap()));
        let ph = udp_receive(&peer).take_punch_hole();
        if mode == "forced" {
            assert!(ph.force_relay && ph.webrtc_sdp_offer.is_empty());
            continue;
        }
        assert_eq!(ph.webrtc_sdp_offer, sdp("offer"));
        let mut host = peer_tcp();
        let (mut host_key, _) = secure(&server, &mut host);
        if mode == "relay" {
            let mut answer = RelayResponse {
                uuid: "test-ice".into(), relay_server: RELAY.into(), socket_addr: ph.socket_addr.clone(),
                webrtc_sdp_answer: sdp("answer"), ..Default::default()
            };
            answer.set_id(PEER.into());
            msg.set_relay_response(answer);
        } else {
            msg.set_punch_hole_sent(PunchHoleSent {
                socket_addr: ph.socket_addr.clone(), id: PEER.into(),
                webrtc_sdp_answer: sdp("answer"), ..Default::default()
            });
        }
        if mode == "udp" {
            peer.send(&msg.write_to_bytes().unwrap()).unwrap();
        } else {
            send(&mut host, &host_key.enc(&msg.write_to_bytes().unwrap()));
        }
        let response = read_encrypted(&mut client, &mut key);
        if mode == "relay" {
            assert_eq!(response.relay_response().webrtc_sdp_answer, sdp("answer"));
        } else {
            assert_eq!(response.punch_hole_response().webrtc_sdp_answer, sdp("answer"));
        }

        let mut returning = peer_tcp();
        let (mut return_key, _) = secure(&server, &mut returning);
        let mut unrelated = server.connect();
        let (mut unrelated_key, _) = secure(&server, &mut unrelated);
        for n in 0..2 {
            msg.set_ice_candidate(IceCandidate {
                id: PEER.into(), session_key: fingerprint.clone(),
                candidate: format!("outgoing-{n}"), ..Default::default()
            });
            send(&mut client, &key.enc(&msg.write_to_bytes().unwrap()));
            assert_eq!(udp_receive(&peer).ice_candidate().candidate, format!("outgoing-{n}"));
            if n == 0 {
                msg.set_ice_candidate(IceCandidate {
                    socket_addr: ph.socket_addr.clone(), session_key: fingerprint.clone(),
                    candidate: "wrong-source".into(), ..Default::default()
                });
                send(&mut unrelated, &unrelated_key.enc(&msg.write_to_bytes().unwrap()));
                let mut rejected = peer_tcp();
                let (mut other_key, _) = secure(&server, &mut rejected);
                msg.mut_ice_candidate().session_key = "another-session".into();
                send(&mut rejected, &other_key.enc(&msg.write_to_bytes().unwrap()));
                let mut byte = [0];
                assert_eq!(rejected.read(&mut byte).unwrap(), 0);
                assert_eq!(unrelated.read(&mut byte).unwrap(), 0);
            }
            msg.set_ice_candidate(IceCandidate {
                socket_addr: ph.socket_addr.clone(), session_key: fingerprint.clone(),
                candidate: format!("incoming-{n}"), ..Default::default()
            });
            send(&mut returning, &return_key.enc(&msg.write_to_bytes().unwrap()));
            let back = read_encrypted(&mut client, &mut key);
            assert_eq!(back.ice_candidate().candidate, format!("incoming-{n}"));
        }
    }
}
