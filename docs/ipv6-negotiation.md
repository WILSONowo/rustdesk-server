# Native UDP and IPv6 negotiation on the 1.1.16 baseline

hbbs forwards the existing `socket_addr_v6` fields used by official RustDesk
1.4.9 and newer clients. The beta7 server also supports the native UDP exchange
used by 1.5.5. These features do not require
custom client packages. The negotiated IPv6 data path is UDP/KCP, independently
of whether the clients reach hbbs over IPv4 or IPv6.

The protocol submodule is pinned to a commit in `WILSONowo/hbb_common` based on
the dependency shipped with official Server 1.1.16. It retains upstream wire
numbers for IPv6, relay policy, `PunchHoleRequest.udp_port` (7),
`PunchHole.udp_port` (4) and `PunchHoleResponse.is_udp` (9).

## Native UDP negotiation

1. A controller sends `TestNatRequest` on the hbbs UDP port (21116 by default).
   The reply contains the observed source port. No new listener or STUN service
   is needed. The normal TCP NAT check stays independent.
2. The controller includes this port in its TCP punch request. hbbs checks the
   observed endpoint against the TCP source IP and the peer's address family.
   A different egress IP, an expired probe or a blocked policy suppresses the
   port. The independent IPv6 offer still follows the rules below.
3. The controlled peer sends `PunchHoleSent` from its punch socket. hbbs checks
   the pending route, peer ID and registered IP, then replies once on the
   original control stream with the observed peer address and `is_udp=true`.
   An older peer can still answer over TCP.

Probe endpoints and UDP offers are valid for 12 seconds. The probe cache holds
at most 8,192 endpoints. The server accepts up to 128 probes per source IP and
4,096 in total per one-second window. A shared egress can hit these limits.
The protocol cannot supply a missing client-side IPv6 candidate or override
the client's public STUN list.

## Behavior

- Forward candidates through `PunchHole` and `FetchLocalAddr`, and return them
  through `PunchHoleResponse` or `RelayResponse`.
- Preserve the existing IPv4 addresses, public-key exchange and relay selection.
- Treat absent or invalid candidates as unavailable; keep the legacy paths.
- `ALWAYS_USE_RELAY=Y`, the client's `force_relay`, and the existing LAN mask
  relay policy suppress IPv6 candidates. Forced requests bypass `FetchLocalAddr`
  because that message has no force-relay flag. `PunchHole` carries both the
  explicit flag and the legacy symmetric-NAT indication.
- Toggling `always-use-relay` changes only the policy, preserving the configured
  relay list. The former command accidentally replaced that list with `Y`/`N`.
- WebSocket requests do not enable the native IPv6 path. Per-request candidate
  state expires with the existing pending TCP/WebSocket connection; return
  candidates are accepted only if a valid offer was forwarded. The global
  relay policy is checked again when the response is sent.
- Validate the 18-byte address/port encoding and a nonzero port. Reject
  unspecified, loopback, multicast, IPv4-compatible/mapped and link-local
  addresses. Link-local scope IDs cannot be represented in this format. Routed
  ULA addresses remain usable. Do not equate a candidate with the control
  connection's source address.

## Diagnostics

With debug logging, compare `punch_offer` with `udp_punch`, `punch_response`
and `relay_response` for the same control endpoint. The offer records the
requested and forwarded transports, address-family match and relay policy.
`relay_policy=none` means hbbs did not require a relay. A peer can still request
one. A matched UDP reply confirms signaling only.

Set `RUST_LOG=info,hbbs=debug` when starting hbbs. Look for `ipv6_candidate`:

```text
ipv6_candidate stage=punch_hole control=... result=forwarded
ipv6_candidate stage=punch_hole_response control=... result=omitted reason=invalid_length
ipv6_candidate stage=relay_response control=... result=omitted reason=policy_or_no_offer
```

Stages identify the outgoing message. Reasons also include `absent`, `zero_port`,
`unusable_address` and `no_pending_request`. The control endpoint allows request
and response logs to be correlated; the candidate payload is not logged.
`forwarded` means the signaling field was accepted, **not** that P2P connected.
hbbs cannot observe the subsequent direct client-to-client data path. Use client
logs and actual traffic to distinguish IPv6 success from relay fallback.

## Validation

With native build prerequisites installed, set `DATABASE_URL` to a SQLite build
schema containing the `peer` table (the repository's `db_v2.sqlite3` can be used):

```sh
schema=$(mktemp)
cp db_v2.sqlite3 "$schema"
export DATABASE_URL="sqlite://$schema"
cargo test --locked -p hbb_common --lib test_mangle
cargo test --locked -p hbbs --all-targets -- --test-threads=1
rm -f "$schema"
```

`tests/ipv6_negotiation.rs` starts isolated hbbs processes and simulates official
wire messages over TCP/UDP/WebSocket, including the signed encrypted handshake.
It covers normal, LAN and relay responses, missing/malformed candidates, legacy
fallback fields, forced-relay policies and a policy change during negotiation.
The UDP tests check IPv4 and IPv6 loopback probes, verify that unrelated
replies do not consume a pending request and exchange datagrams in both
directions between two loopback sockets using the negotiated endpoints.
The documentation-prefix IPv6 candidates in these tests are deliberately not
contacted: these tests verify signaling, not Internet reachability.

Before release, test real official clients with two working IPv6 networks,
only one IPv6 endpoint, blocked IPv6 UDP, and IPv4 failure with working IPv6.
Check forced relay, mobile network switching and normal hbbr fallback. No API
or Web business changes are needed; all-in-one images that bundle Server must
eventually pin the reviewed Server release.
