# RFC: UDP Path Layer: Return Routability and Packet Authentication for KCP

**Status:** Draft. Section 8.2 limits capacity eviction to pending paths.
The current Go implementation still permits eviction of ACCEPTED paths
at the global limit.

**Target:** Kamune Protocol Specification before v1.0 (not scheduled)

**Relates to:** §9.2 (UDP via KCP), §9.4 (Connection Contract), §10.1
(Responder Role), §12.7 (Traffic Analysis Resistance), §13 (Constants and
Limits), §14 (Error Conditions); RELAY.md "Broker: STUN-Echo and Signal
Introduction"; RFC006 (overview), RFC007 (handshake), RFC010 (tokens),
RFC011 (broker)

---

## 1. Summary

Put a thin layer, `internal/udppath`, between kamune's UDP sockets and
kcp-go. The layer owns the socket, runs a two-round-trip path handshake per
peer that proves the dialer receives packets at its source address, and then
gives each path its own `net.PacketConn`. kcp-go runs one client-style
session (`kcp.NewConn4`) on each path. kcp-go's `Listener` (`kcp.Listen`,
`kcp.ServeConn`) is no longer used anywhere once group 4b lands and the
broker P2P listeners stop using `kcp.ServeConn`, so its address-keyed
session map, its accept backlog and its in-band `conv`/`sn == 0` reset are
out of the picture. Every KCP packet is sealed with ChaCha20-Poly1305 under
a per-path key and checked against a replay window, and either side can end
a path with an authenticated CLOSE.

Keep the observed IP and port fixed for the lifetime of a path. After
a mapping change, reconnect over a fresh path and run the full peer
handshake. The logical session can continue under
[section 8.7](#87-address-changes-and-reconnection).

The server also gains a three-level handshake rate limit (source, network,
global) in front of the kamune handshake for every transport, and counts a
connection's source address against its per-source cap only when the
connection proves return routability.

This RFC is one part of the pre-v1.0 protocol rework described in RFC006.
Groups 1 to 3 and group 4a have landed. Group 4a is plain UDP and direct
P2P in bus and daemon. Broker P2P (group 4b) waits for RFC011. The path
layer supports knock keys. Mandatory use for paired direct P2P in both
clients awaits RFC010's pairing integration. Group 5 covers docs.
The current library runs peer protocol v2 over the UDP path. The
redesign keeps the path format and requires the RFC007 v3 handshake
on every peer connection, including reconnects.

It closes KAM-11 and the rest of KAM-05 (section 3). The work lives in the
root module, with follow-up changes in `cmd/bus` and `cmd/daemon`.

## 2. Current Behavior

This section describes the tree before this RFC.

Root module (`kamune`):

- `ServeWithUDP` (`server.go`) calls `kcp.Listen(s.addr)` (nil block cipher,
  0 data and 0 parity shards) and wraps the result in `udpListener`. kcp-go's
  `Listener.packetInput` creates a `UDPSession` for the first datagram from
  any new address that it can read a `conv` from: 12 bytes or more for a
  packet typed as FEC OOB (`0xf3` in bytes 4-5), 24 bytes for a plain KCP
  segment. It closes an existing session when a packet from that address
  carries another `conv` with `sn == 0`; an OOB-typed packet carries no `sn`
  and is read as `sn == 0`.
- `DialWithUDP` (`dial.go`) calls `kcp.Dial(addr)`. A dial never fails at the
  UDP level, so an unreachable server shows up only as the 30 s handshake
  timeout (`defaultHandshakeTimeout`).
- `Server.admit` sets `pendingConn.forgeable` from `forgeableAddr`: any
  address whose network starts with `udp` counts against the per-source cap
  only once the dialer has authenticated (`Server.authenticated`,
  InitiatorAuth verified); any other address counts at accept, whatever the
  `Listener`. SPEC §10.1 describes this rule and its gap: a sender that
  forges source addresses from many networks can still push out an
  initiator that has not authenticated.
- kcp-go's listener read loop (`Listener.monitor`) and each client
  session's `readLoop`, batched or not, read into 1,500-byte buffers
  (`mtuLimit`). Any read error ends the loop and reaches every session of
  that listener, or the session itself, through `notifyReadError`. On
  Windows a datagram larger than 1,500 bytes is such an error
  (`WSAEMSGSIZE`, the trigger of REL-01 on the relay's broker port).
- `Server.Close` closes the `udpListener`, and kcp-go's `Listener.Close`
  closes the socket that `kcp.Listen` opened. Sessions already handed to the
  handler read from that socket, so they end too, contrary to the documented
  `Server.Close` contract (SPEC §10.1: "Sessions already handed to the
  handler are not affected").
- KCP packets are not authenticated. SPEC §9.2 says so, and already states
  that FEC and kcp-go packet encryption are off (2a6df97).
- kcp-go v5.6.72 is a direct dependency of the root module, `cmd/bus` and
  `cmd/daemon`, and an indirect one of `cmd/relay` and `cmd/tui`.

Clients (`cmd/bus`, `cmd/daemon`):

| Use | bus | daemon |
| --- | --- | ------ |
| Plain UDP server | `StartServer`: `kamune.ServeWithUDP()` | `startServer`: `listenDirect` calls `kcp.Listen` and wraps sessions with `kamune.NewConn` in `boundListener`, then `ServeWithListener` |
| Plain UDP dial | `ConnectToServer`: `dialUDP` (`dialattempt.go`) calls `kcp.Dial` and `kamune.NewConn`, through `DialWithFunc`; the reconnect function uses `kamune.DialWithUDP()` | `dial`: `kamune.DialWithUDP()` |
| Broker P2P listener | `newP2PListener`: `kcp.ServeConn(nil, 0, 0, punchFilter)`. `punchFilter` hands broker packets to `handleBroker` and passes only packets from IPs that a PEER_MATCHED named within `matchWindow` (1 min) or from the address of a live session | `newP2PListener`: `kcp.ServeConn(nil, 0, 0, &punchConn{...})`. `punchConn` hands broker packets to `handleBroker` and passes only packets from IPs that a PEER_MATCHED named (`admitted`, `matchedPeerIdle`) |
| Direct P2P listener | `newDirectP2PListener`: `kcp.ServeConn` behind a `punchFilter` that passes the peer's IP, any port | `newDirectP2PListener`: `kcp.ServeConn(nil, 0, 0, conn)`, any source |
| Direct P2P listener NAT kicks | `kickFor`, started by `newDirectP2PListener`: a burst every 2 s for 10 s | `natKickLoop`: a burst every 2 s for 10 s |
| Broker P2P listener NAT kicks | `p2pListener.kick` on each PEER_MATCHED: `kickFor`, a burst every 2 s for 10 s (at most `maxMatchedPeers` addresses at once) | one `sendNATKick` burst on each PEER_MATCHED (`p2plistener.go`) |
| Broker P2P dial | `BrokerClient.HolePunch(ctx, punchConn, ip, port)` has no timeout; it starts `sendNATKick` in the background and returns `kcp.NewConn4(...)` at once | `BrokerClient.HolePunch(ctx, punchConn, ip, port, timeout)` sends the kick burst within `timeout` (`DefaultHolePunchTimeout`, 5 s), fails with `ErrHolePunchFailed` only when no kick could be sent, then returns `kcp.NewConn4(...)` at once |
| Direct P2P dial | `directP2PDial(ctx, addr)`: `sendNATKick` under a 5 s context, then `kcp.NewConn4(...)` | `directP2PDial(addr)`: the same, not cancellable |

A burst (`sendNATKick`) is five 1-byte `0x00` datagrams 100 ms apart. Both
clients wrap the KCP session from `HolePunch` and `directP2PDial` with
`kamune.NewConn`. Neither dial waits for the peer, so a failed punch shows up
only as the kamune handshake timeout. The source filters in the clients test
addresses that an off-path sender can forge: they keep scanners out, not
spoofers, and kcp-go behind them still keys sessions by address.

The TUI does not use UDP.

## 3. Motivation and Findings Closed

Findings from `docs/RED_TEAM_REVIEW.md` that this RFC closes:

| Finding | Status | What closes it |
| ------- | ------ | -------------- |
| KAM-11 | Closed | No kcp-go `Listener` (no address-keyed sessions, no in-band reset); a path handshake before any kcp-go state exists; AEAD and a replay window on every KCP packet; socket read errors never reach kcp-go (section 8.1); `UDPWithSourceFilter` and `UDPWithKnockKey` for P2P listeners; every call site moves off `kcp.Listen`, `kcp.Dial`, `kcp.ServeConn` and raw `kcp.NewConn4`. The FEC claim was already removed from SPEC §9.2 (2a6df97); FEC stays off (section 15). Closed for the root. Group 4a moved the clients' plain UDP and direct P2P call sites. Broker P2P still uses `kcp.ServeConn` and raw `kcp.NewConn4` until group 4b. Those sessions are wrapped by `NewConn` and so count as forgeable, which keeps the spoofing gap closed at the server (see the "Raw kcp-go inside kamune" decision in section 15). |
| KAM-05 | Closed | Validate return routability before charging per-source admission at accept. Bound handshake work with source, network and global rate limits. Cap paths per source, per network and in total. Only pending paths can be evicted under section 8.2. |

The global handshake rate can still limit new connections on any
transport. UDP also refuses new paths when no eligible pending path
can make room at capacity. See section 11.

Related findings, not claimed by this RFC:

| Finding | Relation |
| ------- | -------- |
| REL-01 | Fixed on main in the broker loop (`TestRun_SurvivesPacketReadErrors`). RFC011 §10.4 keeps the 65,536-byte server buffer and transient read-error backoff. The endpoint follows the same socket requirements as section 8.1. |
| RC-05, REL-12 | Closed by RFC011 (authenticated matches). This RFC bounds what a dialer sends to an address that never answers (section 11). |
| BUS-17 | Fixed on main in the bus (`punchFilter` passes only the direct peer's IP). The daemon's direct-P2P listener already filtered by peer IP through `punchFilter.direct`. Group 4a moved both clients' filter into the path layer (`UDPWithSourceFilter(isPeerIP)`). The knock key waits for RFC010's `PunchKey` (section 12). |
| DMN-20 | Fixed on main on the current KCP code. This RFC replaces that code: `HolePunch` blocks on `DialUDP` within its timeout, and HELLO retransmissions replace the dialer's kick burst (sections 8.3, 12). |
| BUS-06, DMN-21 | RFC011's endpoint consumes broker datagrams. The listener uses authenticated matches to admit new paths under section 12.4. RFC008 also covers NAT kicks, dial timeouts and separation of path and broker packets. |
| DOC-05 | Fixed on main (2a6df97). SPEC §9.2 is rewritten again here and keeps the statement that FEC is off. |

For BUS-17, DMN-20, BUS-06 and DMN-21 the implementer checks, once this RFC
is implemented, that each fix still holds, and records the result.

## 4. Terminology

| Term | Meaning |
| ---- | ------- |
| Path | One dialer-to-listener association on a UDP socket, created by a completed path handshake and bound to one peer address and port. |
| `cid` | Client id: random, non-zero, 32 bits, picked by the dialer per handshake attempt. Also the KCP `conv` of the path's session. |
| `sid` | Server id: random, non-zero, 32 bits, unique among the server's live paths. |
| `rid` | Receiver's id in DATA and CLOSE: `sid` from client to server, `cid` from server to client. |
| Path address | The fixed remote IP and port, with IPv4-in-IPv6 mapping removed. The listener uses the validated INIT source and the dialer uses its dial target. |
| Cookie | `t \|\| mac` (20 bytes) from COOKIE, proof that the dialer receives packets at its source address. |
| Knock key | A 32-byte secret shared by a confirmed pair. Required for dedicated direct P2P paths between those peers (section 7.4). |
| Return routable | A conn whose remote address has shown that it receives packets: TCP, Unix sockets and path conns. |
| Source key, network key | `SourceKey`: an IPv4 address or IPv6 /64. `NetworkKey`: an IPv4 /24 or IPv6 /48. |
| HALF_OPEN, QUEUED, ACCEPTED | Server path states (section 8.2). |

## 5. Design Overview

```
dialer (client)                                    listener (server)
HELLO   {cid, mac1, pad to 1200}         ------->  stateless: HMAC only
                                         <-------  COOKIE {cid, t, mac}   28 B
INIT    {cid, cookie, c_eph, mac1, pad}  ------->  verify cookie, admit,
         1200 B                                    X25519, create path
                                         <-------  ACCEPT {cid, sid, s_eph, tag}
DATA    {sid, ctr, AEAD(KCP packet)}     <------>  DATA {cid, ctr, AEAD(...)}
CLOSE   {sid, ctr, tag}                  <------>  CLOSE {cid, ctr, tag}
```

- HELLO and COOKIE form a stateless return-routability check, as in DTLS 1.2
  HelloVerifyRequest (RFC 6347 4.2.1), QUIC Retry tokens (RFC 9000 8.1) and
  the WireGuard cookie reply. The cookie covers the source address and
  port, client ID and timestamp. Section 7.1 scopes its local secret to
  the listener or, for broker paths, to one admitted match.
- INIT and ACCEPT form an unauthenticated ephemeral X25519 exchange (Noise
  `NN` shape), run only after the cookie proves the address. Keys come from a
  TLS 1.3 style `HKDF-Expand-Label` over a transcript hash, one key per
  direction.
- Every KCP packet travels in a DATA packet sealed with ChaCha20-Poly1305
  under the path key, with an explicit 64-bit counter and a 2048-packet
  sliding replay window (WireGuard, RFC 6479).
- CLOSE is an authenticated, replay-protected end-of-path message, so a peer
  learns at once that the other side dropped, evicted or expired the path.
- A dedicated listener for a paired direct peer checks the pair's knock
  MAC on every HELLO and INIT before replying or allocating path state.
- Every reply to an unverified source is smaller than the request that
  caused it (HELLO 1200 B, COOKIE 28 B). Every other reply goes to an address
  that has proven it receives packets.

Result: a spoofed datagram can no longer create kcp-go state, start KEM
work, reset or inject into a KCP session, or take a place in the server's
caps. A datagram of any size or content cannot end a session through a
socket read error. The three-level handshake rate limit bounds KEM work
driven from many addresses, for every transport.

## 6. Wire Format

All integers are big-endian. Every packet starts with a 4-byte header:

| Offset | Size | Field | Value |
| ------ | ---- | ----- | ----- |
| 0 | 1 | `type` | `0x01` HELLO, `0x02` COOKIE, `0x03` INIT, `0x04` ACCEPT, `0x05` DATA, `0x06` CLOSE |
| 1 | 1 | `version` | `0x01` |
| 2 | 2 | `reserved` | `0x0000` |

First-byte ranges on a socket the layer reads. This is a wire invariant,
written into SPEC §9.2 and RELAY.md:

| First byte | Owner | Path layer action |
| ---------- | ----- | ----------------- |
| `0x00` | NAT kicks (1-byte datagrams) | drop, count `Kick` |
| `0x01`-`0x0F` | this layer | validate as below |
| `0x10`-`0xFF` | others (broker v3 `"KBRK"` = `0x4B`) | drop, count `Foreign` |

Broker datagrams never reach the path layer: RFC011's endpoint sits closest
to the socket and consumes them (section 13). Anything else outside the
layer's range is dropped.

Receivers drop, with no reply, a packet whose `version` is not `0x01`, whose
`reserved` is not zero, whose `type` is unknown, whose length is not exactly
the one given below (DATA: within its range), or which carries a zero `cid`
or `sid`. An unauthenticated refusal would be a forgeable DoS signal and a
scanning oracle. The layer never replies to a packet it did not expect: the
only replies are COOKIE to HELLO and ACCEPT to INIT.

### 6.1 HELLO (client to server), exactly 1200 bytes

| Offset | Size | Field |
| ------ | ---- | ----- |
| 0 | 4 | header, `type = 0x01` |
| 4 | 4 | `cid`: client id, random, non-zero |
| 8 | 16 | `mac1` (section 7.4); all zero without a knock key |
| 24 | 1176 | zero padding (the receiver checks it is all zero) |

The padding makes the reply to an unverified source smaller than the
request (43:1) and checks that the path carries 1200-byte datagrams (the
data MTU, section 6.5).

### 6.2 COOKIE (server to client), 28 bytes

| Offset | Size | Field |
| ------ | ---- | ----- |
| 0 | 4 | header, `type = 0x02` |
| 4 | 4 | `cid`, echoed |
| 8 | 4 | `t`: server Unix time in seconds at issue |
| 12 | 16 | `mac` |

`cookie` below means bytes 8-27 (`t || mac`, 20 bytes).

### 6.3 INIT (client to server), exactly 1200 bytes

| Offset | Size | Field |
| ------ | ---- | ----- |
| 0 | 4 | header, `type = 0x03` |
| 4 | 4 | `cid` (the same as in the HELLO) |
| 8 | 20 | `cookie` (`t \|\| mac`, copied from COOKIE) |
| 28 | 32 | `c_eph`: client ephemeral X25519 public key |
| 60 | 16 | `mac1` (section 7.4); all zero without a knock key |
| 76 | 1124 | zero padding |

### 6.4 ACCEPT (server to client), 60 bytes

| Offset | Size | Field |
| ------ | ---- | ----- |
| 0 | 4 | header, `type = 0x04` |
| 4 | 4 | `cid` |
| 8 | 4 | `sid`: server id, random, non-zero, unique among the server's live paths |
| 12 | 32 | `s_eph`: server ephemeral X25519 public key |
| 44 | 16 | `tag` = `ChaCha20-Poly1305.Seal(k_s2c, nonce(0), "", AD = bytes 0-43)` |

The tag is key confirmation: only a party that knows the `c_eph` private key
can check it, and only a party that ran X25519 with `c_eph` can produce it.

### 6.5 DATA (both directions), 32 + n bytes, 1 <= n <= 1200

| Offset | Size | Field |
| ------ | ---- | ----- |
| 0 | 4 | header, `type = 0x05` |
| 4 | 4 | `rid`: receiver's id (`sid` client to server, `cid` server to client) |
| 8 | 8 | `ctr`: sender's packet counter, 1 <= ctr < 2^63 |
| 16 | n + 16 | `ChaCha20-Poly1305.Seal(k_dir, nonce(ctr), kcp_packet, AD = bytes 0-15)` |

`nonce(c) = 0x00000000 || uint64be(c)` (12 bytes). Counter 0 is never used
for DATA or CLOSE: under `k_s2c` it is the ACCEPT tag's nonce, and under
`k_c2s` it is simply skipped. Receivers drop `ctr == 0` and `ctr >= 2^63`.

Sizes: the KCP MTU is 1200 on every session, set before any packet is read
or written (section 8.5), so DATA is at most 1232 bytes, which fits the IPv6
minimum MTU (1280 - 40 - 8). `MaxKCPPacket` equals `KCPMTU`; there is no
larger allowance, because no session ever runs at kcp-go's default MTU.

### 6.6 CLOSE (both directions), 32 bytes

| Offset | Size | Field |
| ------ | ---- | ----- |
| 0 | 4 | header, `type = 0x06` |
| 4 | 4 | `rid` |
| 8 | 8 | `ctr` (the same counter space as DATA) |
| 16 | 16 | `ChaCha20-Poly1305.Seal(k_dir, nonce(ctr), "", AD = bytes 0-15)` |

CLOSE goes only to the peer of an existing path, so it is never sent to an
unverified address. The `type` byte is in the AD, so a DATA packet cannot be
turned into a CLOSE.

## 7. Cryptography

Primitives already in the dependency set: `crypto/ecdh` X25519,
`crypto/hmac` with `crypto/sha256`, `crypto/sha512`, `crypto/hkdf` (Go
1.24 and later), `golang.org/x/crypto/chacha20poly1305`, and `hash/maphash`
(limiter slots, section 9.2).

### 7.1 Cookie

```
secret  = 32 random bytes per listener or broker match, never persisted
addr    = As16(src_ip.Unmap()) (16 bytes) || uint16be(src_port)
mac     = HMAC-SHA256(secret,
            "kamune udp cookie v1" || uint32be(t) || cid || addr)[:16]
```

- Plain UDP and dedicated direct listeners draw the secret once in
  `NewServer`. For broker admission draw a separate fresh local secret
  when installing each match. Keep it only with that live admission
  entry, including while claimed. Discard it on retirement. Never copy
  it to the path snapshot, application or broker. HELLO allocates no
  per-packet state. The cookie format and dialer echo remain unchanged.
- The input has a fixed length after a fixed label; the label carries the
  version.
- A cookie is valid if and only if the MAC matches (`hmac.Equal`) and
  `now - 10 <= t <= now + 1` (seconds, server clock).
- No rotation: the MAC covers `t` and the window is 11 s, which already
  gives the return-routability property. A leaked secret lets an attacker
  create HALF_OPEN paths for forged sources but not finish them (ACCEPT goes
  to the forged address), and a memory disclosure that leaks the secret also
  leaks the Ed25519 identity. A restart requires a fresh secret. Broker
  paths also require a new match.
- Binding `cid` ties INIT to the HELLO attempt; binding address and port is
  the return-routability proof. The listener's own address is not bound,
  because no two listeners share a secret.

### 7.2 Path keys

```
th      = SHA-512("kamune udp path v1" || cid || cookie || c_eph
                  || sid || s_eph)
shared  = X25519(own_eph_priv, peer_eph_pub)
          // crypto/ecdh rejects the all-zero result
prk     = HKDF-Extract(SHA-512, salt = th, ikm = shared)
k_c2s   = ExpandLabel(prk, "c2s", 32)
k_s2c   = ExpandLabel(prk, "s2c", 32)

ExpandLabel(s, label, L) = HKDF-Expand(SHA-512, s,
    uint16be(L) || uint8(len(l)) || l || 0x00, L)
    where l = "kamune udp " || label
```

This is the TLS 1.3 `HkdfLabel` layout (RFC 8446 7.1) with an empty
context; the transcript is in the salt. The label `"binding"` is reserved
for a later channel binding (section 15) and is not derived now. Ephemeral
private keys are fresh per path on both sides and dropped once the keys are
derived; the client keeps its `c_eph` private key only until ACCEPT is
verified or the attempt is abandoned.

**Scope of these keys.** The path keys protect the integrity, replay
resistance and availability of KCP packets, and hide KCP headers from
passive observers. They are classical X25519 only. They are not a
confidentiality layer for kamune: every kamune frame is protected end to end
by RFC007's hybrid post-quantum handshake, and no other layer may rely on
the path keys for confidentiality or identity hiding. SPEC §9.2 states this.

Why no ML-KEM here: it adds no confidentiality (above), and the costs are
real. An ML-KEM-768 encapsulation key is 1184 bytes, so INIT would grow past
the 1232-byte IPv6 budget and need fragmentation or a third round trip, and
every path would pay a second KEM on top of RFC007's. Amplification is not
the reason: ACCEPT goes only to a cookie-verified address.

### 7.3 DATA and CLOSE protection, replay

- Sender: `ctr = p.sendCtr.Add(1)` (`atomic.Uint64`, one per path and
  direction). When `ctr >= 2^63` the path closes and `WriteTo` returns
  `ErrPathClosed`.
- Receiver (the reader goroutine of the path's socket, section 8.1): look up
  `rid`; check that the source equals the path address; check `ctr` against
  the window; open; only then update the window. The window is 2048 packets
  (a bitmap of 33 `uint64`, RFC 6479): drop if `ctr + 2048 <= highest` or
  the bit is set. RFC 6479 sizes the bitmap at N/64 words, 32 here, but the
  2048 counters of a window can span 33 words. With 32, the word of the
  highest counter is also the word of counters up to 2047 behind it, so
  clearing it when the window slides would accept those counters again.
- The AEAD also encrypts the KCP header (`conv`, `cmd`, `sn`, `una`, `wnd`),
  which hides it from passive observers and stops on-path tampering. No
  claim is made about content confidentiality (section 7.2).

### 7.4 Direct P2P knock policy

**Decision.** Both endpoints must use the current pair's knock key on
every dedicated direct P2P path between confirmed contacts. Select the
mode locally before listening or dialing. Never infer it from an
incoming packet, a timeout or the peer's IP address.

| Connection | Knock policy |
| ---------- | ------------ |
| Explicit direct first contact before pairing | No knock key. Complete peer verification and pairing separately. |
| Direct P2P for a confirmed pair | Required for every new path, including retries, continued sessions and fresh sessions after session expiry. |
| Public UDP or shared broker P2P listener | No pair knock key. Broker listeners apply [section 12.4](#124-broker-p2p-admission). |

RFC010 derives a separate 32-byte `k_knock` from the confirmed pairing
secret for the current generation under
[RFC006 §5.5](RFC006_protocol-rework.md#55-pairing-and-reconnects).
Keep it separate from rendezvous tokens, session secrets and path keys.
An identity card, a pin or a successful handshake alone is insufficient.
Use `UDPWithKnockKey` for initial configuration. A live listener uses
the admission controller below. Supply only the derived key.

```
mac1    = HMAC-SHA256(k_knock, "kamune udp knock v1" || covered)[:16]
covered = bytes 0-7 of HELLO, or bytes 0-59 of INIT
```

The dialer fills the existing 16-byte `mac1` field on HELLO and INIT,
including retransmissions. The keyed listener checks it with `hmac.Equal`
after parsing, before the source filter and cookie processing. Silently
drop a missing or invalid MAC. In unkeyed modes the sender fills the
field with zeros and the receiver ignores it. Packet sizes and round
trips stay unchanged.

The knock controls admission only. Keep source filtering, cookies,
rate limits and the full
[RFC007 handshake](RFC007_handshake-v2.md#connection-establishment).
Check the expected identity against the complete pin on both sides.
The knock alone proves neither peer identity nor freshness.

**Lifecycle.** Once pairing is confirmed, stop admitting new direct
paths for that contact through the first-contact listener. Apply the
key to subsequent paths without changing the existing connection.
Session expiry leaves the pairing and its knock key intact.

**Live transition.** A dedicated listener owns a replaceable admission
policy and a local revision. Pause admission before publishing a pairing
commit. Atomically install the new key and generation, advance the
revision and invalidate older HALF_OPEN and QUEUED paths. Resume only
with the current key. Keep the socket, source filter and ACCEPTED paths.
A failed key installation blocks new paths. Never reopen unkeyed
admission after confirmation. A failed pairing transaction before any
commit may restore the prior still-authorized policy.

Tag dedicated listener work with this local revision. Recheck it before
sending a cookie, inserting a path, resending ACCEPT and handing off a
queued path. A handed-off connection still awaiting peer verification
must satisfy current pairing policy. Suspension disables new admission
and cancels pending dials. Re-enable only for a cleared or newly
confirmed generation. Public UDP and broker listeners use no such key.

Never retry a failed paired attempt without a key. If the pairing or
key is unavailable, stop paired setup. A timeout alone cannot revoke
the pairing. On revocation or identity replacement, stop the affected
listener and pending dials, discard the old key and invalidate pending
admissions for that generation. Loss of pairing requires explicit
pairing again. A new generation gets a new key. When only one peer
retains the old pairing, use [explicit recovery][recovery] over direct
TCP or a fresh service invitation. Never switch a paired UDP listener
to first-contact mode or silently disable its knock requirement.

[recovery]: RFC010_rendezvous-tokens.md#73-lost-state-and-re-pairing

## 8. State Machines

### 8.1 Socket reader (server and client)

One goroutine per socket owns all reads. It never returns an error to
kcp-go; kcp-go only ever sees a path's `ReadFrom`.

```
buf = make([]byte, 65536)          // one per socket
loop:
    n, from, err = pc.ReadFrom(buf)
    if err != nil:
        if reader halted for socket shutdown: return
        if errors.Is(err, net.ErrClosed):   // socket closed under us
            close every path (reason ErrPathClosed); return
        stats.ReadErrors++; consecutive++
        if consecutive >= 64: sleep(backoff)  // 5 ms doubling to 1 s
        continue
    consecutive = 0; backoff = 0
    src = from.(*net.UDPAddr).AddrPort() with Addr().Unmap()  // else drop
    pkt = buf[:n]
    if n == 0 or pkt[0] == 0x00: Kick++; continue
    if pkt[0] > 0x0F: Foreign++; continue
    validate header, exact length, non-zero ids; else Malformed++; continue
    dispatch by type (8.2 server, 8.3 client)
```

All read errors other than a closed socket are transient: `WSAEMSGSIZE`,
`WSAECONNRESET`, `ECONNREFUSED`, `ENOBUFS`, `io.ErrShortBuffer`, and
deadline errors set by a careless caller. The 65,536-byte buffer holds any
UDP datagram, so an oversize datagram is read whole and dropped by the
length check instead of turning into an error on Windows. The client reader
clears any read deadline once the handshake ends (section 8.3).

### 8.2 Server

Goroutines: the reader (section 8.1), one handshake worker, and one 1 s
sweep ticker. Accepted paths add kcp-go's per-session goroutines.

**Locking.** One `sync.Mutex` guards the path table (`byID`, `byInit`, the
per-source and per-network counts, the pending list, the accept queue) and
each path's `state`. It is held for lookups, inserts and removals, never for
AEAD or X25519 work. The handshake worker is the only goroutine that inserts
paths; others only remove them. `Stats` fields are `atomic.Uint64`, and
`Stats()` returns a snapshot. A path's replay window belongs to the reader.

**Reader dispatch.**

```
HELLO, INIT:
    if closing or admission paused: drop
    copy into a pooled 1200-byte buffer with the admission revision
    push to hsQueue (cap 256)
    if full: HandshakeDropped++ (the client retransmits)
DATA, CLOSE:
    p = byID[rid] (under lock); if p == nil or p.addr != src: NoPath++; drop
    if !p.win.check(ctr): Replay++; drop
    open (fail: BadTag++; drop); p.win.update(ctr); p.lastRecv = now
    if CLOSE: p.close(peerClosed); continue
    if p.state == HALF_OPEN (under lock, re-checked):
        p.state = QUEUED; p.queuedAt = now; append p to acceptQ; wake Accept
    push plaintext (pooled buffer) to p.in (cap 128); if full: InboundDropped++
COOKIE, ACCEPT: Unexpected++; drop
```

`acceptQ` is a list under the lock that holds exactly the QUEUED paths,
oldest first. Appending never blocks, and a path that leaves QUEUED for any
reason leaves the list.

Listener close stops admission. Halt the reader only at socket shutdown.
A transient read error with a handed-off path still uses section 8.1.

**Handshake worker.**

```
HELLO:
    if knock key and mac1 bad: KnockFail++; drop
    if Allow != nil and !Allow(src): Filtered++; drop
    if closing or admission paused or revision changed: drop
    if broker: select unique available match for IP or drop
    send COOKIE under selected secret to src   // stateless per HELLO
INIT:
    if knock key and mac1 bad: KnockFail++; drop
    if Allow != nil and !Allow(src): Filtered++; drop
    if broker: select candidate per 12.4 without claiming or drop
    if !validCookie(cookie, src, cid, secret): BadCookie++; drop
    sweep(now)                                         // expire first
    lock
    if closing or admission paused or revision changed: unlock; drop
    if p = byInit[(src, cid)]:
        if broker and no live claim for this HALF_OPEN path: unlock; drop
        if p.cEph != c_eph or p.closed: unlock; drop
        copy p.acceptBytes; unlock; resend to src; return
    if broker and retired INIT for (src, cid): unlock; drop
    if broker and candidate no longer uniquely available: unlock; drop
    if !initRate.Allow(SourceKey(src)): RateLimited++; unlock; drop
    if pendingFrom(SourceKey(src)) >= MaxPendingPerSource
       or pathsFrom(SourceKey(src)) >= MaxPathsPerSource
       or pathsFrom(NetworkKey(src)) >= MaxPathsPerNetwork:
        PathsFull++; unlock; drop
    sid = freeSIDLocked()             // worker is the only inserter
    unlock
    generate s_eph; X25519 (error -> drop); derive keys; build ACCEPT
    lock
    if closing or admission paused or revision changed: unlock; drop
    v = nil
    if pending >= MaxPending or paths >= MaxPaths:
        v = pendingVictim(src)
        if v == nil: PathsFull++; unlock; drop
    stage p with the current policy revision
    if broker: claim same unique match for p or unlock and drop
    if v != nil: remove v (Evicted)
    insert HALF_OPEN path p into byID, byInit, counts and pending list
    retain src, cid, sid, cEph, match, keys, acceptBytes and creation time
    unlock; send ACCEPT
```

For broker paths the final claim, victim removal and insertion are one
serialized operation. Stage the new path before claiming. Recheck the
same match after key preparation. Refusal consumes no match and evicts
nothing. Retire the claim on first valid DATA or path removal, whichever
comes first, unless already retired under RFC011 §11.2.

Keep a bounded record of a removed broker path's source and CID until
cookies issued before removal can no longer pass validation. Never let
a duplicate of that INIT consume a successor match. Reserve space when
claiming. Refuse new claims if the bound would be exceeded. A fresh
path uses a fresh CID. This record grants no admission or peer rights.

Admission checks run before anything is removed, and an INIT that a cap
refuses removes nothing. A retransmitted INIT is answered from `byInit`
before the rate limiter, so retransmits never use up tokens. Several paths
may share one address (the same socket dialing twice, or a client that
restarted): each is its own kcp-go session and they never mix, because DATA
is routed by `rid` and each kcp-go session writes only to its own `*Path`.
There is no takeover rule between paths of one address.

**Capacity eviction.** Only HALF_OPEN and QUEUED paths are eligible.
Use the same rule at `MaxPending` and `MaxPaths`. An ACCEPTED path
counts toward the total, source and network limits but can never be
evicted to admit another path. Source and network limits still refuse
new paths without eviction.

1. Count pending paths by `NetworkKey`, including the incoming INIT in
   its network's count. If the highest count is below two, refuse the
   INIT. This includes a table filled entirely by ACCEPTED paths.
2. Choose randomly among networks tied for the highest count. Select
   that network's oldest HALF_OPEN path, or its oldest QUEUED path if
   it has no HALF_OPEN paths.
3. Under the same lock as `Accept`, select and remove the pending path
   and insert the replacement. Removing one pending path makes room
   under both limits. Never evict two paths for one INIT. Send any
   CLOSE packets after releasing the lock.

If no eligible path can be removed, increment `PathsFull` and drop the
INIT silently. Leave existing paths and the accept queue unchanged.
No new handshake state or peer identity signal is needed from RFC007.

**Sweep.** Runs on the 1 s ticker, at the start of INIT handling, and in
`Accept`: close HALF_OPEN paths older than 5 s and QUEUED paths older than
10 s since `queuedAt` (reason `Expired`).

**Accept.**

```
loop:
    sweep(now)                       // expired QUEUED paths leave acceptQ
    lock
    if p = pop oldest from acceptQ:
        if stale or paused direct policy: discard p; unlock; continue
        p.state = ACCEPTED; if acceptQ not empty: wake Accept
        unlock; return p
    if closing: unlock; return nil, ErrListenerClosed (wraps net.ErrClosed)
    unlock
    wait for a wake or done (done: return nil, ErrListenerClosed)
```

**Path removal** (`p.close(reason)`, idempotent): remove the path from the
table and the counts; close `p.done`, so that `ReadFrom` returns
`ErrPathClosed` once `p.in` is drained; unless the reason is `peerClosed`,
send CLOSE twice back to back (two counters). Reasons: `Expired`, `Evicted`,
`peerClosed`, `localClose` (the kcp-go session closed), `Shutdown`.

**Close** (`Server.Close`, idempotent): set closing; close `done` (Accept
returns); close every HALF_OPEN and QUEUED path at once (reason `Shutdown`,
which sends CLOSE); stop the handshake worker and the ticker. If no ACCEPTED
path is left, close the socket now; otherwise close it when the last
ACCEPTED path closes. Until then the reader keeps serving ACCEPTED paths,
and HELLO and INIT are dropped. The UDP port therefore stays bound until the
last handed-off session ends; `ServeWithUDP` documents this. Live sessions
keep working, which matches the documented `Server.Close` contract.

Path states:

| State | Entered on | Leaves on | Counts against |
| ----- | ---------- | --------- | -------------- |
| HALF_OPEN | valid INIT | first valid DATA (to QUEUED); 5 s; evicted; policy change; CLOSE; Close | pending, per-source pending, all caps |
| QUEUED | first valid DATA | `Accept` (to ACCEPTED); 10 s; evicted; policy change; CLOSE; Close | pending, per-source pending, all caps |
| ACCEPTED | `Accept` marks it under the path table lock | Local close, valid path CLOSE or underlying socket failure | `MaxPaths`, per-source, per-network |

Capacity protection starts at the transition to ACCEPTED, before the
peer handshake. The path layer sets no idle timeout on ACCEPTED paths.
[RFC007 admission](RFC007_handshake-v2.md#handshake-admission) still
applies independently. The server can close a connection if its peer
handshake is refused, fails or times out. A path close alone cannot
signal a graceful peer close or end logical session eligibility.

### 8.3 Client (dialer)

`Dial` runs the handshake on the caller's goroutine, reading `pc` with read
deadlines, and clears the deadline before it returns, on success and on
every error.

```
start: check raddr (8.6); pick random non-zero cid; send HELLO; HELLO_SENT
HELLO_SENT:
    COOKIE from raddr with matching cid -> store cookie, cookieAt = now,
        helloBudget = 5, new c_eph, send INIT, INIT_SENT (tries = 1)
    timer -> if helloBudget > 0: resend HELLO; helloBudget--
             else: send nothing, wait for ctx
INIT_SENT:
    ACCEPT from raddr, matching cid, tag verifies -> derive keys, ESTABLISHED
    ACCEPT with bad tag -> drop (stay)
    COOKIE -> drop
    timer -> if tries == 3 or now - cookieAt > 8 s:
                 if broker: end this punch with path setup failure
                 new cid, send HELLO, HELLO_SENT (helloBudget counts this send)
             else resend the same INIT bytes, tries++
any state: ctx done ->
    DeadlineExceeded: return fmt.Errorf("%w: %w", ErrUDPHandshakeTimeout, err)
    otherwise:        return fmt.Errorf("udp path handshake: %w", err)
ESTABLISHED: start the reader (8.1) for pc; return the *Path
```

**Broker dial.** Select broker mode explicitly for a matched dial.
Use one CID per match. After the first accepted COOKIE retain the exact
INIT, including its cookie and ephemeral public key. Retransmit those
bytes only, within the three-send limit and the earlier of the punch
and discovery deadlines. Accept a valid reply until the final wait
expires. Never restart HELLO with a new CID under the same match.

Report exhausted attempts as a path setup failure even when the
listener's outcome is unknown. A new attempt needs a fresh broker
match and CID. Recheck policy before retrying a reusable route. A
spent invitation needs a new link. Plain UDP and direct P2P retain
their existing HELLO restart behavior.

For a reusable route, RFC010 §9.3 may authorize a fresh outbound
registration inside the original discovery budget. Follow RFC011 §8.3.
This starts a new match and CID, never a second punch on the old match.

Timers: HELLO at 0, 0.5, 1.5, 3.5 and 7.5 s (500 ms doubling, no ceiling),
so at most 5 HELLOs (6,000 bytes) go to an address that has not answered
with a COOKIE; the budget refills on each COOKIE. INIT retransmit: 250 ms
doubling to a 2 s ceiling. The HELLO schedule spans the 10 s hole-punch
window, which covers the direct-P2P listener's NAT kicks every 2 s for 10 s
(bus `kickFor`, daemon `natKickLoop`, both in `directp2p.go`). On broker
P2P the listener kicks after each match: today the bus kicks for 10 s
(`kickFor`) and the daemon sends one burst, and under RFC011 the listener
kicks `Match.Peer` when the match arrives (RFC011 §11.3). HELLO
retransmissions double as the dialer's NAT kicks, so the dialer no longer
calls `sendNATKick`.

Client reader dispatch after ESTABLISHED: DATA and CLOSE from `raddr` with
`rid == cid` go through the same input step as on the server (section 8.2);
everything else is dropped and counted.

### 8.4 Path as `net.PacketConn`

```
ReadFrom(b): wait for Start; then select p.in (copy, return the pooled buffer,
             return n and p.raddrUDP) or p.done (drain p.in first, then
             return ErrPathClosed)
WriteTo(b, _): 1 <= len(b) <= KCPMTU else error; ErrPathClosed if closed;
             seal into a pooled 1500-byte buffer; pc.WriteTo(raddr)
Close():     server: p.close(localClose)
             client: p.close(localClose), then close pc (stops the reader)
```

`ReadFrom` always returns the same `*net.UDPAddr` (the unmapped path
address), which is the `raddr` given to `kcp.NewConn4`, so kcp-go's
same-source check (`sameUDPAddr` in `readloop.go`) passes. A write error
from `pc.WriteTo` is returned as is; kcp-go then fails the session through
`notifyWriteError`.

### 8.5 kcp-go session setup and close (root package)

```
p := ...  // srv.Accept() or udppath.Dial(...)
sess, _ := kcp.NewConn4(p.Conv(), p.RemoteUDPAddr(), nil, 0, 0, true, p)
sess.SetMtu(udppath.KCPMTU)
sess.SetACKNoDelay(true)
p.Start()
kp := &kcpPath{UDPSession: sess, path: p}
conn := newConn(kp, connOpts...)
```

- The KCP `conv` is `cid` on both ends. kcp-go drops segments with another
  `conv` (`ikcp_input`), and there is no listener to reset.
- `ownConn = true`: `UDPSession.Close` calls `Path.Close`, which removes the
  path and sends CLOSE.
- `Start` after `SetMtu` guarantees that no packet is read or written at
  kcp-go's default MTU of 1400 (`IKCP_MTU_DEF`).
- `SetACKNoDelay(true)` runs after `SetMtu` and before `p.Start()`. Without
  it, kcp-go holds each ACK until its next update tick. The congestion
  window then holds back a close frame queued behind unacked data, and the
  close linger could end before that frame leaves.

**Close linger.** `Transport.Close` sends `RouteCloseTransport` and then
closes the `Conn`; over KCP the send returns once the frame is in kcp-go's
send queue. `UDPSession.Close` flushes once and stops retransmitting.
`kcpPath.Close` therefore waits `clamp(3 * sess.GetSRTT(), 50 ms, 1 s)`
before `sess.Close()`, unless a read or write on the session already failed.
kcp-go v5.6.72 does not export the send queue length on `UDPSession`, so
SRTT is the only signal. Delivery of the peer close is best effort.
If only a path CLOSE arrives, report `ErrConnClosed`. If neither close
arrives, the client may detect the interruption through keepalives or
I/O failures. A read timeout before any bytes arrive can be retried.
Only a verified, in-sequence `RouteCloseTransport` signals a graceful
peer close. Local explicit closure still ends local eligibility.

### 8.6 Dial target check

`udppath.Dial` refuses, with `ErrBadAddr`, an unspecified address, a
multicast address, `255.255.255.255`, and port 0. Loopback and link-local
targets are allowed, because tests and LAN P2P use them. Refusing peer
addresses that should not come from a broker match is the job of RFC011's
match address filter, since only a broker match can come from an untrusted
party.

### 8.7 Address changes and reconnection

**Decision.** Defer live connection migration, including port-only NAT
rebinding. Apply the same rule on plain UDP, dedicated direct P2P and
broker-assisted P2P.

1. Both endpoints drop DATA and CLOSE from any other IP or port. Do
   not reply, update the path address, advance replay state or detach
   the current owner because of an unexpected source. A changed mapping
   during setup requires a cookie for the new source IP and port.
2. If the original connection fails, treat the interruption as a
   transport drop. Keep pairing and any eligible logical session.
   When retrying, obtain a reachable address through the selected
   transport. Never learn a replacement address from a stray packet.
3. Start a new UDP path handshake with fresh path state. Reapply
   source filters, cookies, limits and any required
   [direct knock](#74-direct-p2p-knock-policy). A changed direct peer
   IP requires an updated dial target or listener filter as applicable.
   A [broker listener](#124-broker-p2p-admission) requires a current
   match for the new source IP. An expired match cannot admit a retry.
4. Start a new KCP session and perform the full hybrid peer handshake
   with the same expected identity. Never transfer KCP queues, path
   keys, traffic keys, exporter state or counters to the new connection.
   Apply [RFC007 session decisions](RFC007_handshake-v2.md#session-decisions)
   before attaching it. Retain the ID only on confirmed continuation.

The old path may still appear live to the other endpoint. Respect
[RFC007 ownership](RFC007_handshake-v2.md#concurrent-reconnects).
On busy, back off and retry if still needed. Never displace a live
owner or create a fresh session to bypass contention. A mapping change
alone provides no fallback permission or guarantee of delivery for
messages in flight.

## 9. Go API

### 9.1 `internal/udppath` (new)

```go
package udppath

const (
    Version            = 0x01
    HelloSize          = 1200
    InitSize           = 1200
    CookieSize         = 28
    AcceptSize         = 60
    CloseSize          = 32
    DataOverhead       = 32
    KCPMTU             = 1200
    MaxDatagram        = KCPMTU + DataOverhead // 1232
    CookieLifetime     = 10 * time.Second
    HalfOpenTimeout    = 5 * time.Second
    QueuedTimeout      = 10 * time.Second
    ReplayWindow       = 2048
    MaxHellos          = 5
    HandshakeQueue     = 256
    PathInbound        = 128
)

type Limits struct { // zero field = default; negative = no limit (per-* only)
    MaxPaths            int // default 4096, evict pending paths only
    MaxPathsPerSource   int // default 32
    MaxPathsPerNetwork  int // default 128
    MaxPending          int // default 256, eviction (section 8.2)
    MaxPendingPerSource int // default 4
    InitRate            admit.Rate // per source; default {4, 8}
}

type Config struct {
    Clock    clock.Clock                    // internal/clock; Real() if nil
    Allow    func(from netip.AddrPort) bool // server only; nil = all
    KnockKey []byte                         // nil or 32 bytes
    Limits   Limits                         // server only
}

type Server struct{ /* ... */ }

// NewServer starts the reader, the handshake worker and the sweep ticker.
func NewServer(pc net.PacketConn, cfg Config) (*Server, error)
func (s *Server) Accept() (*Path, error)    // ErrListenerClosed after Close
func (s *Server) Close() error              // section 8.2
func (s *Server) Addr() net.Addr
func (s *Server) Stats() Stats

// Dial runs the client side of the path handshake. On error pc stays the
// caller's, with its read deadline cleared.
func Dial(ctx context.Context, pc net.PacketConn, raddr netip.AddrPort,
    cfg Config) (*Path, error)

// Path is a net.PacketConn bound to one peer.
type Path struct{ /* ... */ }
func (p *Path) ReadFrom(b []byte) (int, net.Addr, error)
func (p *Path) WriteTo(b []byte, _ net.Addr) (int, error)
func (p *Path) Close() error
func (p *Path) LocalAddr() net.Addr
func (p *Path) SetDeadline(time.Time) error      // no-op, nil
func (p *Path) SetReadDeadline(time.Time) error  // no-op, nil
func (p *Path) SetWriteDeadline(time.Time) error // no-op, nil
func (p *Path) Start()
func (p *Path) Conv() uint32                     // cid
func (p *Path) RemoteAddr() netip.AddrPort
func (p *Path) RemoteUDPAddr() *net.UDPAddr      // the value ReadFrom returns
func (p *Path) Stats() Stats                     // client paths: socket stats

type Stats struct { // snapshot of atomic counters, for tests
    Hello, CookieSent, BadCookie, KnockFail, Filtered, RateLimited,
    PathsFull, Evicted, Expired, HandshakeDropped, BadTag, Replay, NoPath,
    InboundDropped, Malformed, Unexpected, Kick, Foreign, ReadErrors,
    CloseSent, CloseReceived uint64
}

var (
    // ErrPathClosed wraps net.ErrClosed so kamune's isConnDrop matches it.
    ErrPathClosed     = fmt.Errorf("udp path closed: %w", net.ErrClosed)
    ErrListenerClosed = fmt.Errorf("udp path listener closed: %w",
        net.ErrClosed)
    ErrBadAddr        = errors.New("udp path: address cannot be dialed")
)
```

There is no periodic `Stats` log; `Stats` exists for tests and debugging.
`isConnDrop` in `transport.go` already lists `net.ErrClosed` among
`connDropErrors`, so a closed path surfaces as `ErrConnClosed`.

### 9.2 `internal/admit` (new)

```go
package admit

// SourceKey: IPv4 address, or IPv6 /64. NetworkKey: IPv4 /24, IPv6 /48.
// Moved unchanged from server.go (sourceKey, networkKey, prefixKey, hostIP).
func SourceKey(addr net.Addr) string
func NetworkKey(addr net.Addr) string
func SourceKeyAddrPort(ap netip.AddrPort) string
func NetworkKeyAddrPort(ap netip.AddrPort) string

type Rate struct {
    PerSecond float64 // 0 disables
    Burst     int
}

// Limiter is a fixed array of token buckets indexed by
// maphash.String(seed, key) % slots, with a random per-process seed.
// Memory is constant (16 bytes per slot); there is no map, no sweep and no
// overflow branch. A collision only makes two keys share one bucket, which
// is stricter, never looser. Safe for concurrent use (one mutex).
type Limiter struct{ /* ... */ }
func NewLimiter(r Rate, slots int, clk clock.Clock) *Limiter
func (l *Limiter) Allow(key string) bool
```

`hash/maphash` with a random seed is unpredictable to an attacker, who
therefore cannot aim collisions at a victim's slot; it is in the standard
library and costs tens of nanoseconds. A bucket is
`{tokens float32; last int64}`, refilled from `clk.Now()`, so tests drive it
with `clock.Fake`.

### 9.3 Root package `kamune`

```go
// errors.go
var ErrUDPHandshakeTimeout = errors.New("udp path handshake timed out")

// udp.go (new)
type UDPOption func(*udpConfig) error

func UDPWithConnOptions(opts ...ConnOption) UDPOption
func UDPWithSourceFilter(fn func(from netip.AddrPort) bool) UDPOption
func UDPWithKnockKey(key []byte) UDPOption // 32 bytes, else error
func UDPWithPathLimits(l UDPPathLimits) UDPOption

type UDPPathLimits struct { // same meaning and defaults as udppath.Limits
    MaxPaths, MaxPathsPerSource, MaxPathsPerNetwork int
    MaxPending, MaxPendingPerSource                 int
}

// ListenUDP runs the path layer on pc and returns a Listener for
// ServeWithListener. It takes over reading and closing pc and clears its
// deadlines first; callers may still call pc.WriteTo (NAT kicks). On error
// pc stays the caller's.
func ListenUDP(pc net.PacketConn, opts ...UDPOption) (Listener, error)

// DialUDP runs the path handshake to raddr on pc and starts a KCP session.
// It returns an error wrapping ErrUDPHandshakeTimeout when ctx's deadline
// passes first. On error pc stays the caller's with its read deadline
// cleared; on success pc belongs to the returned Conn.
func DialUDP(ctx context.Context, pc net.PacketConn, raddr netip.AddrPort,
    opts ...UDPOption) (Conn, error)

// server.go, signature change: ConnOption... -> UDPOption...
func ServeWithUDP(opts ...UDPOption) ServerOptions
// dial.go, signature change; the dial timeout bounds the path handshake
func DialWithUDP(opts ...UDPOption) DialOption

// server.go, new (KAM-05)
type RateLimit struct {
    PerSecond float64 // 0 disables this level
    Burst     int
}
func ServeWithHandshakeRate(source, network, global RateLimit) ServerOptions
```

`ServeWithUDP` binds `s.addr` with `net.ListenUDP("udp", ...)` and calls
`ListenUDP`. The `kcp.Listen` call goes, and so does today's `udpListener`
in `server.go`, which wraps kcp-go's listener as a `net.Listener`.
`DialWithUDP` resolves the address, opens `udp4` for an IPv4 target and
`udp` otherwise, and calls `DialUDP` with a context bounded by
`DialWithDialTimeout` (default 10 s).

`ListenUDP` returns a new unexported type in `udp.go`, `pathListener`,
which wraps the `*udppath.Server`. `pathListener.Accept` and `DialUDP`
do the setup of section 8.5 and return `newConn` of that `*kcpPath`.
`pathListener.Close` calls `srv.Close` (section 8.2). `kcpPath` embeds
`*kcp.UDPSession` and holds the path. It implements the close linger
(section 8.5) and `ReturnRoutable() bool { return true }`, and its
`RemoteAddr` is the embedded session's: the address passed to `NewConn4`
(`p.RemoteUDPAddr()`). The kamune `conn` from `newConn` reports
`RemoteAddr` and `ReturnRoutable` from that wrapped conn.

**Required additions for the next protocol.** The option list above
describes the initial configuration. Add these controls.

- Dedicated direct listeners expose a local admission controller for
  [section 7.4](#74-direct-p2p-knock-policy). Accept a change only for
  the current revision. Support pause and atomic policy replacement on
  the existing socket. Never return the key to callers.
- Broker dialers must select the [single-attempt behavior](#83-client-dialer)
  on `DialUDP` for each authenticated match. Pass the original deadline.
  Surface exhausted INIT retries separately from peer verification failure.
- A broker listener requires a typed admission interface in addition
  to the boolean source filter. Provide cookie scope, conditional claim,
  retry validation and retirement under [section 12.4][handoff].
  Carry an immutable reference from the path through KCP to the returned
  `Conn`. Preserve `ReturnRoutable` and every expected-peer constraint.
  A broker path without the reference cannot enter peer verification.

Keep operations bounded and local. Serialize path changes and match
claims in one lock order. Never run application callbacks or perform
I/O inside that transaction. Finalize Go names with the owning packages.

[handoff]: #124-broker-p2p-admission

A path conn satisfies the connection contract of SPEC §9.4: kcp-go still
delivers frames reliably, in order and without duplicates, and the KCP MTU
of 1200 only changes how a frame of up to `maxFrameSize` (65,471 bytes,
SPEC §4.1) is split into segments.

### 9.4 Server changes for KAM-05

**Return routability is structural.** `forgeable` stays, but it no longer
looks at the address type:

```go
// conn.go: unexported
type returnRoutable interface{ ReturnRoutable() bool }

// (*conn).ReturnRoutable is true when the wrapped net.Conn is a
// *net.TCPConn or *net.UnixConn, or implements returnRoutable and says so.
// kcpPath returns true.

// server.go: replaces forgeableAddr(addr)
p.forgeable = !isReturnRoutable(cn)
```

A connection with an address but without return routability (a custom
`Listener` that wraps raw kcp-go, a test conn) keeps today's rule: it
counts against the per-source cap only once the dialer has shown that it
receives the server's replies, on entering the authenticated stage
(`Server.authenticated`). Path connections and TCP count at
accept. Relay connections report no address and are not counted per
source. `NewConn` stays exported (the TUI's relay entry point in
`cmd/tui/client.go` uses it); its doc drops "P2P hole-punched sockets" and
says that wrapped conns are treated as forgeable unless they implement
`ReturnRoutable`.

**Handshake rate.** Checked first in `admit`, before the conn is recorded
and before any KEM work. Three levels, all `admit.Limiter`:

| Level | Key | Default | Slots |
| ----- | --- | ------- | ----- |
| source | `SourceKey` (IPv4, IPv6 /64) | 8/s, burst 16 | 65,536 |
| network | `NetworkKey` (IPv4 /24, IPv6 /48) | 32/s, burst 64 | 16,384 |
| global | one bucket | `512 * GOMAXPROCS`/s, burst twice that | 1 |

A conn that is forgeable or has no address uses no source or network key of
its own: it is checked against the network-level bucket under the fixed key
`"addressless"`, then against the global bucket. A spoofer therefore cannot
drain a real host's bucket through a forgeable listener. Over any limit,
`admit` returns false, the caller closes the conn, and a `slog.Debug` line
names the level. `RateLimit{}` disables a level; a negative value is an
error. Memory is about 1.3 MiB, allocated on the first `admit`.

Use these rates as measurement baselines. The earlier cost estimate
covered Ed25519 alone for signing. Recheck CPU, memory and queueing
with RFC007's X-Wing exchange, both Ed25519 and ML-DSA-65 proofs and
the larger handshake flights. Include concurrent reconnects after
network changes.

## 10. Limits and Timeouts

| Name | Value | Where |
| ---- | ----- | ----- |
| HELLO, INIT size | 1200 B | wire |
| COOKIE, ACCEPT, CLOSE size | 28 B, 60 B, 32 B | wire |
| DATA size | 33 to 1232 B | wire |
| KCP MTU | 1200 | `SetMtu` before `Start` |
| Read buffer | 65,536 B per socket | section 8.1 |
| Read error backoff | after 64 in a row, 5 ms doubling to 1 s | section 8.1 |
| Cookie validity | `now-10 s <= t <= now+1 s` | server |
| Cookie secret | One per plain or direct listener, one per live broker match. No rotation within a scope. | server |
| HALF_OPEN timeout | 5 s | server |
| QUEUED timeout | 10 s | server |
| Handshake queue | 256 packets, drop when full | server |
| Path inbound queue | 128 packets, drop when full | both |
| Max paths (all states) | 4,096, evict only eligible pending paths under section 8.2 or refuse the INIT | server |
| Max paths per source / per network | 32 / 128 | server |
| Max pending (HALF_OPEN + QUEUED) | 256, same eviction rule as the total cap | server |
| Max pending per source | 4 | server |
| INIT rate per source | 4/s, burst 8 | server |
| Handshake rate: source / network / global | 8/s b16 / 32/s b64 / 512*GOMAXPROCS/s b2x | `Server` |
| HELLO schedule | 0, 0.5, 1.5, 3.5, 7.5 s; at most 5 before a COOKIE | client |
| INIT retransmit | 250 ms doubling to 2 s. Three tries or cookie older than 8 s ends a broker attempt. On other paths restart HELLO. | client |
| Replay window | 2048 packets | both |
| Close linger | `clamp(3 * SRTT, 50 ms, 1 s)` | root |
| CLOSE copies | 2 | both |
| Hole-punch dial timeout (bus, daemon) | 10 s | clients |

The existing `Server` limits stay: the waiting cap of 256 with network
eviction, 16 per source, the 10 s introduction timeout, and the accept
backoff of 5 ms to 1 s.

Only ACCEPTED paths have KCP sessions. Bound pending paths separately
and count all paths against source, network and total limits. When all
slots are ACCEPTED, new paths must wait for capacity to become available.
The server does not queue refused INITs.

## 11. Security Considerations

The path guarantees below assume the classical path exchange and packet
keys remain secure. Under [RFC006 §5.0][failure] assume loss of path
integrity, replay protection, authenticated path close and KCP header
privacy. Availability may degrade. RFC007 must still protect accepted
peer records independently. The encrypted listener proof is visible to
an active dialer before it proves its own identity, as described in
[RFC006 §12.1](RFC006_protocol-rework.md#121-peer-information).

[failure]:
  RFC006_protocol-rework.md#50-review-every-guarantee-after-classical-failure

**Off-path attacker who can forge source addresses** (the KAM-11 and KAM-05
attacker).

- HELLO from a forged source: one HMAC and 28 bytes to the forged address; a
  reflector with 43:1 attenuation, not an amplifier. No state. A flood fills
  the handshake queue at worst; DATA is handled by the reader, never behind
  handshake work.
- INIT with a forged source: it needs a cookie MACed for that address, which
  went to that address. Dropped after one HMAC.
- DATA or CLOSE with a forged source: there is no path with that `rid` and
  address, or the tag fails. A raw KCP packet (KAM-11's 24-byte
  `conv`/`sn = 0` reset, or a 12-byte packet typed as FEC OOB) fails the
  header and length checks or the same lookup and tag check. Dropped;
  kcp-go never sees it, and with no kcp-go `Listener` there is no reset
  branch to reach.
- Any datagram, of any size, to any kamune UDP socket: read whole into a
  65,536-byte buffer or reported as a transient error; it never ends a
  session.
- Forged COOKIE to a dialer: needs the 32-bit `cid`; at worst one INIT round
  fails and the dialer retries. Forged ACCEPT: needs `c_eph`. Forged DATA or
  CLOSE to the dialer: the tag fails.
- Forged sources no longer reach the server's waiting cap or per-source
  counts: a path conn exists only after a completed path handshake, and any
  other conn without `ReturnRoutable` is counted as forgeable.

**Availability at capacity.** Per-source and per-network limits bound
the share of paths a source or network can hold. Pending paths compete
under section 8.2. Once all slots are ACCEPTED, even a dialer from a new
network must retry later. This trade-off protects ongoing conversations
and also protects paths awaiting peer verification. Keep handshake rate
limits, stage limits and deadlines independent of the path table.

**Unanswered addresses.** A dial attempt sends at most five HELLOs
(6,000 bytes) to an address that never answers. This bound also applies
on reconnect. Start KCP and the RFC007 handshake only after path setup.
For broker P2P, require an authenticated match under RFC011.

**On-path attacker that reads traffic and sends with the peer's exact
address.** What it can still do:

- Drop, delay or reorder packets (DoS, as with TCP).
- Race the dialer's path setup: read the COOKIE and send its own INIT with
  the same `cid` first. The server drops the real INIT (`cid` matches,
  `c_eph` differs). After three tries broker dials need another match.
  Other dials restart with a fresh `cid`. Only availability is affected.
- Act as a path-layer MITM from the start (separate path handshakes with
  each end). It can read and alter KCP headers and drop or reorder kamune
  frames, which stay authenticated and encrypted end to end. DoS only.
- A previously valid HELLO may still pass the knock check. Keep all
  source, cookie, INIT and peer authentication checks independent.

What it can no longer do: inject or reset KCP on a path it did not set up,
replay DATA or CLOSE (window), or end a path it did not set up.

**Address changes and restarts.** Follow
[section 8.7](#87-address-changes-and-reconnection)
when a NAT mapping changes or a server restart loses path state. The
peer may need time to detect the interruption. HELLO and INIT remain
recognizable by their fixed sizes. Direct UDP offers no stealth guarantee.

**Scope of the path keys.** See section 7.2: classical, no confidentiality
claim, and no other layer may rely on them.

## 12. Client Changes

The maintainer split group 4. Group 4a, plain UDP and direct P2P in bus
and daemon, landed before RFC009, RFC011 and RFC010, which are still
drafts with no code. Group 4b is broker P2P only. It waits for RFC011's
`Endpoint`, which will own every broker punch socket and consume the
broker's datagrams, replacing the broker half of bus `punchFilter` and
daemon `punchConn`. The knock-key wiring for direct P2P waits for
RFC010's `PunchKey`, in its own commits, not in 4b. 4b is two commits,
`bus: hole-punch over the kamune udp path layer` and `daemon: hole-punch
over the kamune udp path layer`. Each item below is marked landed in 4a,
as is, or waiting for 4b. kcp-go stays a direct dependency of bus and
daemon until 4b. Broker P2P keeps working, because both of its ends are
still raw kcp-go. Its sessions are wrapped by `NewConn`, so they count
as forgeable.

**Required follow-up for both clients.** Implement
[section 7.4](#74-direct-p2p-knock-policy) on dedicated direct paths.
For a confirmed pair, pass `UDPWithKnockKey` to both `ListenUDP` and
`DialUDP`, including when rebuilding a path after a drop. Resolve the
current pairing generation on each attempt. Transition a live listener
under section 7.4 on first pairing or replacement. Keep its source
filter. Never reuse the unkeyed first-contact configuration for retries.

### 12.1 bus (`cmd/bus`)

- `directp2p.go` (landed in 4a). `newDirectP2PListener` serves
  `kamune.ListenUDP` with `UDPWithSourceFilter`:

  ```go
  kamune.ListenUDP(conn, kamune.UDPWithSourceFilter(isPeerIP))
  ```

  `isPeerIP` admits the peer's unmapped IP on any port. The dialer binds
  port 0, so its source port is never known in advance. The example
  shows the current unkeyed configuration. Paired paths require the
  additional option above. The kick loop (`kickFor`) stays and writes
  1-byte `0x00` kicks with `conn.WriteTo`. `Accept` returns the path
  listener's `kamune.Conn`. `Close` stops the kicks and closes the path
  listener, not the socket. The path layer closes the socket with the
  last accepted path, and the server stop closes the sessions itself.
  `directP2PDial` drops `sendNATKick` and `kcp.NewConn4`. It calls
  `kamune.DialUDP` under the attempt's context, bounded by
  `directP2PDialTimeout` (10 s), and closes the socket on error. The bus
  did not gain `ErrHolePunchFailed` or `DefaultHolePunchTimeout`. Those
  stay with the broker `HolePunch` change (4b). The dial's conn is not
  wrapped in `punchSession`. `DialUDP` returning shows that the peer
  answered, so a later handshake failure is `dial_failed` or
  `verification_rejected`. A `directP2PDial` error is still
  `hole_punch_failed`.
- `punchFilter` (landed in 4a). It lost its `direct` field. Only the
  broker P2P listener uses it now.
- `p2plistener.go` (waiting for 4b). RFC011's endpoint owns the punch
  socket (`brokerClient.NewEndpoint(conn)`); pass `ep.PacketConn()` to
  `kamune.ListenUDP`. Broker traffic (REGISTER refresh replies,
  PEER_MATCHED) is consumed by the endpoint before the path layer sees it.
  The deadline reset before `serve`, `serve`/`serveWith`, and the
  `heldSession` wrapper go. `Close` first closes every broker
  `Registration` (WITHDRAW, RFC011), then the kamune listener, which
  closes the endpoint's `PacketConn` and with it the endpoint once the
  last path ends. No knock key here: one listener socket serves every
  contact registered on it, and `UDPWithKnockKey` takes one key per
  listener. Pass the [broker source filter](#124-broker-p2p-admission)
  to `kamune.ListenUDP`.
- `broker.go` `HolePunch` (waiting for 4b). Today it takes no timeout and
  returns at once. It becomes a call that returns `(kamune.Conn, error)`
  from `kamune.DialUDP(ctx, ep.PacketConn(), peer, ...)` and takes a
  timeout (`timeout <= 0` means `DefaultHolePunchTimeout`, as in the
  daemon). Add `DefaultHolePunchTimeout` (10 s) and `ErrHolePunchFailed`
  to the bus; 4a added neither. Drop `sendNATKick` from the dial side,
  the conv id and `kcp.NewConn4`. Wrap failures in `ErrHolePunchFailed`,
  so `ConnectToServer` returns `hole_punch_failed` and the relay-fallback
  dialog opens within the punch timeout instead of after the 30 s
  handshake timeout. Rewrite the doc comments that describe kcp-go
  dropping non-KCP frames.
- `dialattempt.go` (landed in 4a). `dialUDP` became `dialUDPWithin(ctx)`.
  It binds `udp4` or `udp` the same way the root's `DialWithUDP` does,
  then runs `kamune.DialUDP` under the attempt's context, bounded by
  `dialTimeout`.
- `network.go`. Direct P2P landed in 4a: `ConnectToServer` and its
  reconnect function pass the `directP2PDial` conn through `DialWithFunc`
  with no `punchSession` and no `NewConn`, and both block for up to
  `directP2PDialTimeout`. Broker P2P is waiting for 4b: `ConnectToServer`
  still wraps the `HolePunch` result in `punchSession` and
  `kamune.NewConn`, and `HolePunch` still returns at once. In 4b that
  wrap goes and `HolePunch` blocks for up to 10 s; the reconnect function
  must absorb the wait (it already runs off the UI goroutine). As is:
  `StartServer`'s `kamune.ServeWithUDP()` and the reconnect function's
  `kamune.DialWithUDP()` compile unchanged (variadic).
- `go.mod` (waiting for 4b). `kcp-go` stays direct until broker P2P
  moves, and then becomes indirect.

### 12.2 daemon (`cmd/daemon`)

- `directp2p.go` (landed in 4a). As the bus, with these differences.
  `newDirectP2PListener` already filtered by the peer's IP, through
  `punchFilter.direct`. 4a kept that filter and moved it into the path
  layer (`UDPWithSourceFilter(isPeerIP)`). It did not gain a filter it
  lacked. `natKickLoop` stays. Add the paired option as in Bus.
  `directP2PDial` takes a context and calls `kamune.DialUDP` under
  `directP2PDialTimeout` (10 s). Every error it returns wraps
  `ErrHolePunchFailed`. `Close` stops the kicks and closes the path
  listener, not the socket. The path layer closes the socket with the
  last accepted path, and `stopServer` closes the sessions itself.
- `punchFilter` (landed in 4a). It lost its `direct` field. Only the
  broker P2P listener uses it now.
- `p2plistener.go` (waiting for 4b). Replace the raw KCP listener and
  `punchFilter` with `kamune.ListenUDP` on `ep.PacketConn()`. Use the same
  [broker source filter](#124-broker-p2p-admission) and close order as Bus.
- `broker.go` `HolePunch` (waiting for 4b). It already honours its
  timeout; the timeout will bound `DialUDP`, and
  `DefaultHolePunchTimeout` rises from 5 s to 10 s. It stays at 5 s until
  this change. The synchronous kick burst and `kcp.NewConn4` go; it
  returns a `kamune.Conn`, and every failure wraps `ErrHolePunchFailed`
  (today only a burst that sent no kick does).
- `network.go`. `listenDirect` for `udp` landed in 4a: it binds with
  `net.ListenUDP` and serves with `kamune.ListenUDP`. `boundListener`
  holds a `kamune.Listener` and the bound address, for both tcp and udp.
  It reports that address from `pc.LocalAddr()` for udp and from the TCP
  listener's `Addr()` for tcp. As is: the `udp` case of `dial` keeps
  `kamune.DialWithUDP()`. Direct P2P landed in 4a:
  `dial` and `makeReconnectFn` pass the `directP2PDial` conn through
  `DialWithFunc` with no `NewConn`, and the dial blocks for up to
  `directP2PDialTimeout`. Broker P2P is waiting for 4b: `dial` still
  wraps the `HolePunch` result with `kamune.NewConn`. That wrap goes in
  4b, and the `p2p` case then blocks for up to 10 s, including the
  reconnect path.
- `DAEMON.md` transport table (as is; group 5 docs): the `udp` row reads
  "`listenDirect` (`kamune.ListenUDP`) + `ServeWithListener`" (it says
  `ServeWithUDP` today, which the daemon does not use); the `p2p` row
  reads "`newP2PListener` (`kamune.ListenUDP`) + `ServeWithListener`" (it
  also says `ServeWithUDP` today) and "`WaitMatch` + `HolePunch`
  (`kamune.DialUDP`) via `DialWithFunc`"; the `direct-p2p` row likewise.
- `go.mod` (waiting for 4b). `kcp-go` stays direct until broker P2P
  moves, and then becomes indirect.

### 12.3 tui, relay

TUI: no change (TCP and relay only). Relay: no change; RFC011 keeps the
first byte of every broker datagram at `0x10` or above (`"KBRK"` already
is).

### 12.4 Broker P2P admission

**Decision.** Require a recent authenticated broker match to open a
path on a broker-assisted listener. Apply this rule in both Bus and the
daemon when they adopt RFC011's shared socket. Plain UDP and direct
P2P retain their own admission policies.

1. Keep a bounded set of matches per listener. Install an entry only
   after RFC011 authenticates the notification, validates `Match.Peer`
   and associates it with a local registration. Expire entries
   automatically. A new match gets a separate lifetime. Follow the
   [RFC011 ownership rules][lifetime] for retirement and supersession.
2. Pass `UDPWithSourceFilter` to `ListenUDP`. On every HELLO and INIT,
   including retries, require at least one live admission entry for the
   normalized source IP. Allow any source port at this check. Silently
   drop an unmatched packet. A COOKIE alone cannot authorize an INIT
   once the match expires.
3. Keep the cookie bound to the actual source IP and port. Apply all
   path limits and bind each admitted path to its validated address
   and port. A change of port during setup requires a new cookie.
4. Process DATA and CLOSE using the existing path checks alone. Match
   expiry or removal never tears down a path or changes its deadlines.
   An open path cannot authorize another path from the same address.

**Match capacity.** Use the provisional window and IP limit in
[section 16](#16-proposed-defaults). Remove expired matches first.
If a new IP still needs a slot, remove the oldest remaining match
by local receipt time. Repeat only until a slot is free. A shared IP
occupies one slot while any of its matches remain. Ordinary packets
never refresh a match or affect removal order. Removing a match has
no effect on existing paths.

A match only permits path setup. Keep the expected identity and expiry
of each match independent, including when contacts share an IP. If an
attempt cannot be associated with the required identity constraints,
stop it. Never remove a pin requirement because another match has no
pin. RFC011 owns the bounded match table and registration association
with RFC010. Preserve these rules across both clients.

**Cookie scope.** For HELLO select the unique available entry only if
it is the sole live entry for that IP. For INIT select the original
claim for an existing source and CID, otherwise the sole live entry,
which must be available. Look up this candidate without mutation.
Check the cookie under that entry's secret only. Recheck the same entry
after validation and at claim or resend. Never try another match on
failure. Even a first INIT delayed until after rematching carries the
old cookie and cannot claim the successor. No extra packet field or
per-HELLO record is required.

**Local handoff.** The boolean IP check is only the initial filter.
For a new broker INIT after cookie validation require exactly one live
entry for the normalized IP and require it to be available. Never select
by port. Capture the immutable registration instance, match ID, role and
identity constraints. Atomically claim the same entry at path insertion.
A retransmission requires the original live claim, source, CID and
client ephemeral key for that HALF_OPEN path. Never claim again for a
retry. A new path needs another match. Other listeners need no claim.

[lifetime]: RFC011_broker-v2.md#112-listener-admission-and-shared-addresses

Preserve this local reference through Accept, KCP and the expected-peer
check. Do not repeat the IP lookup at Accept or attach a replacement
match. Expiry after admission cannot strip a pin. Recheck current trust
and generation separately before peer acceptance. Follow
[RFC011](RFC011_broker-v2.md#112-listener-admission-and-shared-addresses).
Keep this handoff outside the UDP wire format.

Require the full
[RFC007 handshake](RFC007_handshake-v2.md#connection-establishment)
on every connection, including reconnects. Follow
[RFC006 §5.4](RFC006_protocol-rework.md#54-udp-and-broker-setup) for
transport failure and peer close semantics.

## 13. Interfaces With Other RFCs

- **RFC007 peer connections.** Apply the handshake rate limit at
  `admit` before peer key establishment on every attempt. Count
  return-routable paths at accept under section 9.4. Keep
  [RFC007 admission](RFC007_handshake-v2.md#handshake-admission)
  independent of path state. Path keys and address validation grant
  no peer identity or continuation rights.
  - KCP carries the [peer frames](RFC007_handshake-v2.md#wire-layout)
    over the established path. Test the fixed 6,619-byte second
    flight and 13,759-byte total handshake without changing the UDP
    payload ceiling.
  - On interruption, use [section 8.7](#87-address-changes-and-reconnection)
    and RFC007's fresh handshake, ownership and continuation rules.
- **RFC010 pairing.** RFC010 owns the `p2p-punch` derivation and vectors
  for the confirmed, exporter-derived pairing secret. Both clients
  require this dependency for paired direct P2P. Keep expected-peer checks
  on the connections returned by `ListenUDP` and `DialUDP`.
- **RFC011 (broker):**
  - Broker v3 uses `4b 42 52 4b 03 type` (hex) before its own fields.
    Consume broker packets under RFC011 §10.3 before path dispatch.
    `0x00` is reserved for NAT kicks and `0x01`-`0x0F` for this layer.
    Written into SPEC §9.2 and RELAY.md.
  - Clients use RFC011's `Client.NewEndpoint(conn)` on every broker punch
    socket and pass `Endpoint.PacketConn()` to `ListenUDP` and `DialUDP`.
    That `PacketConn` must: honour read deadlines (`DialUDP` uses them);
    deliver every non-broker datagram of up to 1,500 bytes unchanged with
    its source (it drops larger ones; no path-layer packet exceeds 1,232
    bytes); return only `net.ErrClosed`-wrapped or deadline errors from
    `ReadFrom`; read the socket with a buffer of at least 65,536 bytes and
    treat other read errors as transient (the rule of section 8.1); and
    close the socket on `Close`.
  - Use a separate socket, endpoint and channel for each concurrent
    outbound dial from registration onward. A listener may share its
    channel across listener registrations. Never pass one packet queue
    to two dialers or to a listener and a dialer. See RFC011 §10.1.
  - RFC011 delivers an authenticated `Match{Peer, Self}` to listener and
    dialer, and drops a MATCHED whose `Peer` fails its match address filter.
    Apply section 12.4 to HELLO and INIT. After installing admission,
    the listener sends one 1-byte `0x00` kick to `Match.Peer` through
    `PacketConn().WriteTo` on first accepted delivery only.
  - Neither RFC011's endpoint nor the broker replies to a packet it did not
    expect.
- **RFC009 (relay leg):** none. The relay leg is TCP or WebSocket and relay
  conns have no `RemoteAddr`; they use the `"addressless"` rate bucket
  (section 9.4).

## 14. Test Plan

All tests use `a := require.New(t)`, real implementations, and table-driven
cases where there are several. `internal/udppath/udptest` provides an
in-memory packet network: `udptest.Net`, `Net.Listen(addr) net.PacketConn`,
`Net.Inject(from, to, pkt)` (send from any source, which is how spoofing is
tested without raw sockets), and
`Net.SetFilter(func(from, to netip.AddrPort, pkt []byte) int)` returning how
many copies to deliver (0 drops, 2 duplicates). Root tests import it.

`internal/clock.Fake` gains a `sync.Mutex`: the layer reads `Now()` on its
own goroutines while tests call `Advance`, and without the mutex `-race`
fails. Path expiry and limiter tests use `clock.Fake` and call the sweep
directly. Client retransmit timers use real time; the tests that take real
seconds are named below.

### 14.1 `internal/udppath` unit tests

- Replay the [path vectors](testdata/v3/components.json). For
  `path.cookie` compare all 28 COOKIE bytes using the normalized source
  and issue time. For `path.reserved` append the CID and indicated zero
  bytes to the header. Drop the 1,200-byte HELLO without replying.
- Force an initial server ID collision. Select the free ID before
  constructing ACCEPT. Check the same ID in the path context, response
  and routing table.

- Cookie (table): valid at t and t+10 s; invalid at t+12 s and t-2 s; other
  IP; other port; other `cid`; one MAC bit flipped; IPv4 and IPv4-mapped
  IPv6 give the same result; a new `Server` rejects the old server's cookie.
- Header and length (table): HELLO of 1199 and 1201 bytes; non-zero
  padding; version 2; non-zero reserved; type `0x07`; zero `cid`; zero `sid`
  in ACCEPT; DATA with `ctr = 0` and `ctr = 2^63`; DATA of 33 and 1233
  bytes: no reply, counted, no state.
- First-byte rule: a `0x00` datagram counts `Kick`; `"KBRK..."` counts
  `Foreign`; neither creates state.
- Amplification invariant: for every datagram from an unverified source, the
  bytes sent in reply are no more than the bytes received. Checked in each
  test and in the fuzz target.
- Knock (table): server with a key, HELLO without `mac1`: no COOKIE; with a
  wrong key: none; with the right key: COOKIE; INIT with a valid cookie but a
  bad `mac1`: no ACCEPT; a server without a key ignores a non-zero `mac1`.
- INIT: valid gives one ACCEPT and one path; a duplicate gives identical
  ACCEPT bytes, still one path, no second X25519 (counter), and no limiter
  token used; the same `cid` with another `c_eph` is dropped; all-zero and
  small-order `c_eph` are dropped, no path; `Allow` false gives no COOKIE
  and no ACCEPT.
- With a fake clock, check refusal of the fifth pending INIT from one
  source, the ninth immediate INIT, the 33rd path from one source and
  the 129th from one /24. Check HALF_OPEN expiry at 5 s and QUEUED
  expiry at 10 s. `Accept` never returns an expired path.
- Fill `MaxPending`, `MaxPaths` and both together. Count only pending
  paths plus the incoming INIT when selecting a network. Check oldest
  HALF_OPEN before oldest QUEUED within that network. At most one path
  leaves per admission. Preserve ACCEPTED paths even when they are the
  oldest or belong to the largest network.
- With no eligible pending path, check that refusal increments
  `PathsFull` without changing `Evicted` or sending ACCEPT or CLOSE.
  Race `Accept` against replacement of a QUEUED path. An evicted path
  cannot be returned and a returned path cannot be evicted.
- Two paths from one address: both carry DATA; DATA for one never reaches
  the other; an old session cannot write on a new path; closing one leaves
  the other working.
- DATA (table): unknown `rid`; right `rid` from another address; bad tag;
  replay of an accepted counter; a counter older than the window; out of
  order within the window, accepted once; a far jump, accepted, and the
  window slides. Only valid ones reach `Path.ReadFrom`.
- CLOSE: a valid CLOSE ends the path, `ReadFrom` returns the queued DATA
  then `ErrPathClosed`, and no CLOSE is sent back; a CLOSE replayed after a
  new path from the same address does nothing (other `rid`); a CLOSE with a
  bad tag is dropped; eviction, expiry and `Server.Close` each send 2 CLOSEs
  to the client, whose `Path.ReadFrom` then returns `ErrPathClosed`;
  `errors.Is(ErrPathClosed, net.ErrClosed)`.
- Read errors: a fake `net.PacketConn` returns `io.ErrShortBuffer`, a
  `syscall.Errno` standing in for `WSAEMSGSIZE`, and deadline errors between
  valid datagrams; an established path keeps working and `ReadErrors`
  counts them. 100 errors in a row trigger the backoff, then traffic
  resumes. `net.ErrClosed` from the socket closes every path. A 1501-byte
  and a 65,000-byte datagram are dropped as `Malformed` and an established
  path keeps working.
- Plain and direct client: COOKIE ignored in INIT_SENT, bad ACCEPT
  ignored. After 3 unanswered INITs send a new HELLO with a new `cid`
  (real time, about 1.75 s).
  ctx deadline gives `errors.Is(err, ErrUDPHandshakeTimeout)` (root) and
  `context.DeadlineExceeded`; ctx cancel gives `context.Canceled` and not
  `ErrUDPHandshakeTimeout`; `ErrBadAddr` for `0.0.0.0:1`, `224.0.0.1:1` and
  port 0; the read deadline is cleared after success and after failure.
- HELLO budget: dialing a sink that never answers, with a 9 s context,
  sends exactly 5 HELLOs and 6,000 bytes (real time, about 9 s; skipped
  under `-short`).
- Close: `Server.Close` with paths in HALF_OPEN and QUEUED and no `Accept`
  caller: they get CLOSE, and `runtime.NumGoroutine()` returns to its value
  before `NewServer` (polled for up to 2 s). With one ACCEPTED path: it
  keeps working, the socket closes after its `Close`, and binding the same
  port then succeeds.
- Concurrency: 8 paths sending both ways at once under `-race`.
- Fuzz: `FuzzServerInput` (random datagrams, including empty and
  65,535-byte ones, from random sources: no panic, amplification invariant,
  no path without a valid cookie) and `FuzzClientInput` (no panic, never
  ESTABLISHED without a valid tag), in their own commit.
- Benchmarks: `BenchmarkSealOpen1200`, and `BenchmarkDataUnderHelloFlood`
  (DATA latency while HELLOs flood the handshake queue). The second is a
  benchmark, not a pass/fail test, since its result depends on the machine.

### 14.2 `internal/admit` tests

- `SourceKey` and `NetworkKey`: the existing `TestSourceKey` table moves
  here.
- Limiter (fake clock, table): burst then refill; `PerSecond = 0` always
  allows; 5,000 keys from one /48 cannot exceed the network rate together;
  memory does not grow with distinct keys (no allocation per key after
  `NewLimiter`, checked with `testing.AllocsPerRun`).

### 14.3 Root package tests

- KAM-11 regression (`udp_test.go`, `udptest.Net`): establish a session
  through `ListenUDP` and `DialUDP`; from the dialer's address inject a raw
  24-byte KCP header with `conv = 1, sn = 0`, a valid-looking KCP PUSH, and a
  forged CLOSE; then exchange a message both ways. Assert that the session
  works and that `Stats` shows `Foreign`, `Malformed`, `NoPath` and `BadTag`
  grew. The same toward the dialer from the server's address: no effect.
- Spoof flood against a real dialer: 20,000 HELLOs and INITs with bogus
  cookies from forged addresses in 1,000 /24s while a real dialer connects;
  the dialer succeeds, no path exists besides the dialer's, and the
  `Server`'s waiting list never held a forged source.
- Revise `TestUDPExhaustionFromManySources`. Fill a small `MaxPaths`
  with ACCEPTED paths across several networks. Include a live chat
  and a handshake waiting for verification. A new dial from another
  network must leave both intact. Check that chat still works and
  `Evicted` stays unchanged. Let the pending handshake time out and
  verify that a subsequent dial can use the freed slot.
- Per-source accounting: a path conn counts against
  `ServeWithMaxPendingPerSource` at accept; a conn without `ReturnRoutable`
  (`newUDPSourceConn`, now a conn type without the method) counts at the
  authenticated stage.
  `TestPendingCapsByTransport` is rewritten on this basis.
- `ServeWithHandshakeRate` (fake clock, through `server.admit`, no
  production hooks): 17 calls with `newSourceConn(nil, "10.0.0.1:N")` in one
  second, and the 17th returns `ok == false`; another source is unaffected;
  65 sources in one /24 are stopped by the network level; the global level
  with a low setting; addressless and forgeable conns share the
  `"addressless"` bucket; `RateLimit{}` disables a level; a negative rate is
  an error.
- Existing tests that dial `127.0.0.1` more than 16 times a second pass
  `ServeWithHandshakeRate(RateLimit{}, RateLimit{}, RateLimit{})`. The
  handshake-rate change audits root, bus and daemon tests for this.
- Unreachable server: `DialWithUDP` with a 500 ms dial timeout to a bound
  socket that never answers fails with `ErrUDPHandshakeTimeout` in under 1 s.
- Server drops the path after ESTABLISHED: a `udptest` filter drops all
  client-to-server DATA; the server expires the HALF_OPEN path at 5 s and
  sends CLOSE; the dial fails with `ErrConnClosed` within about 5 s instead
  of the 30 s handshake timeout.
- Large frame: a 65,471-byte frame round-trips (KCP splits it into
  1200-byte segments).
- `Server.Close` on UDP leaves a session already handed to the handler
  working; `Shutdown` waits for it as with TCP.
- A re-dial from the same socket after the first session ended completes a
  kamune handshake on a new path.
- Dual stack: `ServeWithUDP` on `[::]:0` with one `udp4` dialer and one
  `[::1]` dialer; both work and the IPv4 one is keyed unmapped (skipped when
  IPv6 loopback is unavailable).
- Close linger: on a lossless `udptest.Net`, `Transport.Close` on one side
  makes the other side's `Receive` return `ErrPeerDisconnected`; with a
  filter that drops the close frame's DATA, the other side gets
  `ErrConnClosed` from CLOSE.

### 14.4 End-to-end test (real loopback sockets)

`TestUDPEndToEnd`: `NewServer("127.0.0.1:0", ..., ServeWithUDP())` and
`NewDialer(..., DialWithUDP())` with real storage, through a UDP forwarder
goroutine (its own socket between dialer and server) that re-sends each
DATA datagram once more from the path address. An attacker goroutine on
its own socket sends HELLOs, garbage, raw KCP headers, oversize datagrams
and copies of captured DATA to the server port. Steps, in order:

1. Establish a new session for a confirmed pair. Run both verifiers.
   Exchange 100 messages each way, then ping and pong.
2. Change only the forwarder's source port. Repeat the test with a
   different IP. Check both directions. DATA and CLOSE from the new
   address cannot alter the old path or its replay window. The original
   address still works until the path drops.
3. Interrupt the original path without a logical close. Check that a
   reconnect while the remote owner is still attached returns busy.
   Verify that no extra session or history is created.
4. After detachment, establish a new path and KCP session. Verify both
   peers again and continue the eligible ID. Check fresh keys, counters
   starting at one and empty capability state. Delayed old packets
   cannot affect the new connection. Exchange a message each way.
5. On lossless loopback, send a valid peer close. Require
   `ErrPeerDisconnected` and verify that the closed ID cannot continue.

Require at least one reply to the extra socket, at most one reply per
datagram and at most `udppath.CookieSize` bytes per reply. Check that
`Stats.Replay`, `Stats.NoPath`, `Stats.Malformed` and `Stats.Foreign`
increase. The handler must receive exactly two connections for one ID,
both from addresses used by the forwarder.

RFC011's broker end-to-end test gains a `DialUDP` variant on
`ep.PacketConn()`, and RFC006's cross-RFC run uses `ListenUDP` and
`DialUDP` on the endpoint with RFC010's `ExpectPeer` on both conns.

### 14.5 Client tests

Add the following paired direct P2P cases to both clients with RFC010.

- Complete explicit first contact without a key. Confirm pairing and
  require the knock on the next path. Repeat after a drop and after
  logical session expiry. Check both packet types and retransmissions.
- Pair while exchanging data. Keep the accepted chat alive and admit
  another keyed path on the same port. Delay an old INIT and queued
  handoff across the switch. Test stale revisions, a failed key install,
  suspension, resumption after explicit approval and a new generation.
- Close a listener with an accepted path. Inject a transient read error,
  deliver data, then close the socket. Only socket shutdown halts reads.
- Reject missing, incorrect and previous-generation knocks. Check that
  neither side switches to unkeyed operation after a timeout. Reject a
  mismatched peer identity even when the knock succeeds.
- Revoke or replace the pairing during setup. Check cancellation, old
  listener shutdown and use of a new key after explicit re-pairing.
  Verify public UDP and shared broker listeners remain unkeyed.

Keep the existing group 4a tests for unkeyed operation.

- bus `TestConnectToServerUDP` dials a plain UDP server and gets one
  session. `TestCancelConnectUDP` cancels a connect to a UDP server that
  never answers and ends within 2 s with no session.
- daemon `TestDaemonDialsUDPServer` dials a plain UDP server and restarts
  that server on the same port.
- bus `TestDirectP2P*` (`directp2p_test.go`): the listener accepts the
  peer from a port of its own; a socket bound to `127.0.0.2` is not
  accepted (skipped when that bind fails); an unanswered dial fails with
  `ErrUDPHandshakeTimeout` inside a second; a cancelled dial fails at
  once; closing the listener leaves an accepted session able to pass one
  message.
- daemon `TestDirectP2P*` (`directp2p_test.go`): the listener accepts
  only its peer's IP (skipped when the extra loopback bind fails), and
  every `directP2PDial` error wraps `ErrHolePunchFailed`.
  `TestDaemonDialsDirectP2P` dials another daemon's direct-P2P server,
  and stopping the server ends the client's session.

Waiting for 4b (broker P2P):

- In both clients, verify that missing, unauthenticated and expired
  matches admit no new paths. Check expiry between HELLO and INIT,
  including an INIT retry. Traffic cannot extend the match window.
- Admit a matched IP from a different port than the broker reported.
  A port change invalidates the old cookie. After INIT exhaustion
  require a new match and cookie, even for a port-only change.
- Expire the match during an established conversation. Exchange data
  in both directions and process path CLOSE normally. Verify that a
  second path requires a current match even while the first is active.
- Fill the match table and add a new IP. Remove expired entries before
  the oldest live match. Verify that another match for an existing IP
  needs no new IP slot and that removal leaves established paths intact.
  Use independent routes A1 and A2 on one IP. With two IP slots,
  insert A1, B1, A2, C1 in receipt order. Reject ambiguous INIT before
  C1 arrives. Remove A1 then B1, retaining A2 and C1. Check independent
  deadlines. Replace a match between INIT and Accept and verify that
  the path retains its original constraints. Deliver duplicate
  notifications and check only one listener kick per admitted match.
- On a broker dial lose every INIT, every ACCEPT, then only the last
  expected ACCEPT. Check bounded identical retransmissions, no second
  CID and a path failure on exhaustion. Deliver a valid reply during
  the final wait. Delay the first INIT for M1 until after M2 replaces
  it on the same IP and port. Only M2's own cookie can claim M2.
- Rematch the same route during the old admission window. Change the
  match during key preparation, before a duplicate INIT and after
  queueing. Retry a removed path's INIT during cookie validity.
  Check the retired INIT bound and expiration. Never move a claim to
  the new match. Test refusal at a cap without consuming a match.
  Require a single path per admission.
- bus and daemon `HolePunch` to a port with no listener, timeout 500 ms:
  returns `ErrHolePunchFailed` in under 1 s.
- bus `p2plistener_test.go`: with RFC011's endpoint on the punch socket, a
  broker datagram is consumed by the endpoint, and a KCP session still
  establishes on the same socket.

### 14.6 Existing tests to delete or rewrite

Root (`server_test.go`):

- `TestKCPFloodFromManySourcesDoesNotDropDialer`: uses `kcp.Listen`,
  `kcpPush` and `&udpListener{Listener: kl}`. Rewritten as the spoof flood
  of section 14.3, reusing its loopback sources (`127.1.x.y`) for the
  real-socket variant.
- `TestPendingCapsByTransport` (udp case) and `newUDPSourceConn`: rewritten
  on `ReturnRoutable`.
- `TestSourceKey`: moves to `internal/admit`.

bus:

- `TestHolePunch_HappyPath` and `TestHolePunch_KicksAfterReturn`
  (`p2p_test.go`): they assert that `HolePunch` returns at once with a KCP
  session and keeps kicking after it returns; rewritten to the blocking
  behaviour.
- `TestDirectP2PListener_AcceptsOnlyPeer` (`directp2p_test.go`),
  `TestP2PListener_AcceptsOnlyMatchedPeer` and
  `TestP2PListener_PeerMatchedWhileStarting` (`p2plistener_test.go`): they
  dial with raw `kcp.NewConn4` or depend on kcp-go reading the punch socket;
  rewritten to dial with `kamune.DialUDP`.
- `newP2PListenerNoBroker` (`p2plistener_test.go`): starts kcp-go through
  `serve`; rewritten.
- Move the matched-peer cases in `punchfilter_test.go` to the broker
  admission tests in section 14.5 when removing `punchFilter`.

daemon:

- `TestHolePunchSendsKickBurst` and `TestHolePunchFailsWithoutKick`
  (`broker_test.go`): rewritten for `HolePunch` over `DialUDP`.
- Rewrite `TestP2PListenerHandlesPeerMatched` for the path listener.
  Cover expiry and removal of matched entries under section 14.5.

### 14.7 Verification outside the test suite

The repository has no CI configuration. The root integration commit is also
checked with `GOOS=windows go vet ./...`, and the oversize-datagram test is
run once on Windows by hand. The fix does not depend on the platform: the
reader treats every non-close error as transient whatever its code, which
the fake-`PacketConn` test checks on any OS, and the 65,536-byte buffer
removes the Windows trigger.

## 15. Decisions

| Question | Decision |
| -------- | -------- |
| Rollout | **In progress.** Draft, targeted before v1.0. Groups 1 to 3 and group 4a have landed (section 18). Group 4b waits for RFC011 and RFC010. Group 5 docs are next. A wire-incompatible hard cut, as RFC004 is, with no version negotiation and no backward compatibility (section 17). |
| Where KCP packets are authenticated | In the layer, every packet from the first DATA, with the path key. Rejected: kcp-go `BlockCrypt` (fixed at session creation, before the kamune handshake; kcp-go's AEAD mode uses random nonces and has no replay check); rekeying from a kamune exporter after the handshake (needs an agreed switch point while KCP retransmits older packets, and adds nothing against an off-path attacker). Cost: one ChaCha20-Poly1305 operation per packet. |
| kcp-go `Listener` | Not used. One `NewConn4` session per path. Cost: one channel hop and one copy per inbound packet, and kcp-go's `readLoop` goroutine per server session. kcp-go's `recvmmsg`/`sendmmsg` batching (`newBatchConn` in `platform_linux.go`) needs a `*net.UDPConn`-like socket, so any wrapper loses it, as the clients' `punchFilter` and `punchConn` already do. |
| Several paths from one address | Allowed, with no takeover rule. DATA is routed by `rid`, and each kcp-go session holds its own `*Path`, so kcp-go never keys anything by address. |
| Path-layer confidentiality | None claimed; path keys are classical and no layer may rely on them (section 7.2). |
| ML-KEM in the path handshake | No (section 7.2). |
| Channel binding to RFC007 | Deferred. Follow section 11 for the limits of path protection and listener disclosure. RFC007 takes no transport input into its transcript, and making it depend on the transport type adds a cross-RFC dependency for no property. The `"binding"` label is reserved, so `ExpandLabel(prk, "binding", 32)` can be added later without a wire change. |
| Stateless reset | Deferred. Use normal failure detection and reconnect under section 8.7 after a restart. |
| FEC | Stays off. No finding requires it; the layer sits below kcp-go, so FEC can be added later per session without changing this wire format. |
| NAT rebinding and connection migration | Defer live migration, including port-only changes. Use a new UDP path, KCP session and full RFC007 handshake. Continue an eligible logical session only by mutual agreement. |
| Path version negotiation | No negotiation packet. Keep the path version independent of the peer handshake version. |
| Cookie secret rotation | None (section 7.1). |
| HELLO flood handling | A separate handshake worker behind a 256-packet queue that drops when full. A global COOKIE budget was rejected: it would be a global lockout (20,000 1200-byte HELLOs a second, 24 MB/s from forged sources, would deny COOKIEs to every real dialer), while the queue drops under the same load with no tuned number. |
| Global INIT budget | None. X25519 work runs on one goroutine and never delays DATA, so a global budget would only add a lockout reachable by about 250 real addresses at 4 INIT/s each. |
| Rate limiter slot index | `hash/maphash` with a random per-process seed, not HMAC: the same property (an attacker cannot predict or aim collisions) at a fraction of the cost and with no key management. |
| Bounding KEM work | A rate bucket in `admit`, not a semaphore of concurrent `exchange.Accept` calls. A semaphore would sit inside RFC007's handshake code, where the responder also waits on the network and on the verifier (150 s), so a slow peer would hold a slot; the bucket bounds the same work from outside and is testable with the fake clock. |
| Owner of the handshake rate limit | This RFC; RFC007 adds none. |
| HELLO budget | 5 HELLOs at 0, 0.5, 1.5, 3.5 and 7.5 s (6,000 bytes). Four HELLOs on a 250 ms schedule would end at 1.75 s, and a punch whose listener-side kick lands later (the direct-P2P listener kicks every 2 s for 10 s) would fail. |
| Dial target check | Refuses unspecified, multicast, broadcast and port 0; allows loopback and link-local (section 8.6). |
| Direct-P2P source filter | Keep the peer IP filter on any source port, including for paired contacts. |
| Direct-P2P knock key | Mandatory for confirmed pairs on every dedicated path. Explicit first contact is unkeyed. Never fall back automatically (section 7.4). |
| Broker P2P source filter | Require a recent authenticated match by IP on HELLO and INIT. Established paths continue independently of the match window (section 12.4). |
| Knock key on broker P2P listeners | None: one socket serves many contacts, and the key is per listener. |
| Raw kcp-go inside kamune | `NewConn` stays exported (the TUI's relay entry point, and it takes any `net.Conn`). With `ReturnRoutable`, a raw kcp-go conn wrapped by `NewConn` is forgeable and counted late, so the spoofing gap stays closed without removing the API. bus and daemon stop importing kcp-go directly. |
| Capacity eviction | Only HALF_OPEN and QUEUED paths are eligible. Protect every ACCEPTED path immediately. Refuse new paths if no eligible pending path can make room. No peer handshake callback is required. |
| Broker datagrams on a shared socket | RFC011's Endpoint (`Client.NewEndpoint(conn)`) demultiplexes in front of the path layer: it consumes broker datagrams and hands the layer a plain `net.PacketConn` (`Endpoint.PacketConn()`, requirements in section 13). The layer drops every datagram outside its first-byte range and has no hook for broker traffic. Rejected: a foreign-packet handler in the layer (`UDPWithForeignHandler`) feeding a socket-free broker API (`HandlePacket(pkt, from) (Event, error)`). The Endpoint needs no hook API in this layer, keeps RFC011's source and authentication checks inside RFC011, and gives one integration for listeners and dialers. |
| `Stats` | Snapshot for tests and debugging; no periodic log. |

## 16. Proposed Defaults

Adopt these provisional defaults for Bus and the daemon. Validate
them under load before finalizing the release values. The path
wire format already fixes the 1,200-byte KCP packet ceiling and the
1,232-byte maximum DATA datagram. Retain both on every new path.

| Setting | Provisional default | Notes |
| ------- | ---------------- | ----- |
| Broker match window and capacity | 60 s, 64 matched IPs per listener | Starting values from the existing clients. The window is independent of invitation lifetime and path deadlines. |
| Total and pending paths | 4,096 total, 256 pending | Recheck admission latency and memory with the eviction policy in section 8.2. |
| Paths per source / per network | 32 / 128 | These limits cover pending and ACCEPTED paths. Operators can adjust them with `UDPWithPathLimits` for networks where many users share an address. |
| Pending paths per source, INIT rate per source | 4 pending, 4/s, burst 8 | Independent of the peer handshake limit. |
| Pending path deadlines | 5 s HALF_OPEN, 10 s QUEUED | See section 8.2. |
| Unanswered HELLOs | At most 5 per dial to a silent address | Keep the retransmission schedule in section 8.3. |
| Handshake rate per source / per network | 8/s burst 16 / 32/s burst 64 | Raised or disabled with `ServeWithHandshakeRate`. |
| Global handshake rate | On, `512 * GOMAXPROCS`/s, burst twice that | Benchmark under section 9.4. Operators can disable the global level with `RateLimit{}`. |
| Hole-punch dial timeout | 10 s for direct and broker P2P | Direct P2P already uses 10 s in both clients. Apply the same budget to broker P2P in group 4b, after matching and before the peer handshake. |

## 17. Compatibility

Carry peer version `0x03` over the existing UDP path version `0x01`.
The path layout and domains stay unchanged. Keep the exact label
expansions in section 7, independent of the RFC006 §6.2 registry.
The peer version alone fixes the RFC007 cipher suite. No path field
selects it.
Never fall back to raw KCP or a legacy peer handshake on a failed dial
or reconnect. A valid path cannot authorize peer protocol v2. Follow
[RFC007](RFC007_handshake-v2.md#optional-application-version) for
optional software version disclosure. Software release differences
do not determine path or peer protocol compatibility.

## 18. Implementation Plan

**Baseline.** References below to a landed RFC007 switch describe the
existing version `0x02` only. The hybrid identity revision remains draft.
For pending work follow the
[RFC006 gates](RFC006_protocol-rework.md#101-review-gates).
Validate path vectors and measure admission limits with the updated
implementation before client integration. Group 4b gates broker P2P
integration only. Direct sessions can install RFC010 reconnect roots
as soon as their RFC007 attachment transaction is implemented.

**Pending change to group 2.** Apply the pending-path selection rule
at both caps in `internal/udppath/server.go` and `victim.go`. Update
the limit comments, path tests and the root capacity test in sections
14.1 and 14.3. The existing implementation still selects from all path
states at the total cap. This change requires no wire or API changes.

Commits follow AGENTS.md (`kamune:`, `bus:`, `daemon:`, `docs:`), each
small, in the order below. Groups 1 and 2 have landed, after RFC007's
switch (`kamune: switch to handshake v2`, 58b2c1c). Group 1 is b63fbd0,
e169d1e, ef0da3f and 861aa43. Group 2 is 5c8c678, 98fd341 and 7049afa.
Group 3 is 1eccd27, 29f3b00, 9e8b845, e3f4086, 0164eab, bdc0d6b, fc3b4d5
and 5b19acc. Group 4a is 1bcc8c5, 2732adb, 2a95f8a and 1c69c5e.
`kamune: move source and network keys into internal/admit` (e169d1e)
edited the switched `server.go` and `server_test.go`: it moved
`sourceKey`, `networkKey`, `prefixKey` and `hostIP` into `internal/admit`
and moved `TestSourceKey`. The fake-clock commit edited only
`internal/clock/fake.go`, which this RFC owns, but the tests of the other
RFCs depend on it, so it has landed first as a shared prerequisite of the
whole rework (RFC006).

| Group | Module | Commits, in order | Depends on |
| ----- | ------ | ----------------- | ---------- |
| 1. Prerequisites | root | `kamune: guard the fake clock with a mutex`; `kamune: move source and network keys into internal/admit`; `kamune: add fixed-memory keyed rate limiter to internal/admit`; `kamune: add in-memory packet network for udp tests` | nothing; landed (b63fbd0, e169d1e, ef0da3f, 861aa43); the fake-clock commit is a shared prerequisite of the whole rework and landed first |
| 2. Path layer | root (`internal/udppath`) | `kamune: add udp path handshake with return-routability cookies`; `kamune: seal udp path packets with a replay window and close`; `kamune: add udp path server with caps, eviction and accept` (each with its unit tests) | group 1; landed (5c8c678, 98fd341, 7049afa) |
| 3. Root integration | root | `Makefile: fuzz the handshake v2 frame parsers`; `kamune: fuzz udp path input`; `kamune: run udp listeners and dialers over the path layer` (`ListenUDP`, `DialUDP`, the new `ServeWithUDP` and `DialWithUDP`, `ErrUDPHandshakeTimeout`, close linger, KAM-11 regression); `kamune: trust source addresses only from return-routable conns`; `kamune: rate-limit handshakes per source, network and in total`; `kamune: add udp end-to-end test`; `kamune: tighten udp spoof flood, shutdown and rate tests`; `kamune: count server accepts in the f1 flood test` | group 2; landed (1eccd27, 29f3b00, 9e8b845, e3f4086, 0164eab, bdc0d6b, fc3b4d5, 5b19acc). `kamune: fuzz udp path input` (29f3b00) was listed in this group but landed before the rest of it, after the Makefile fuzz commit (1eccd27). fc3b4d5 and 5b19acc are the test fixes after the end-to-end test. `errors.go` after RFC010's `ErrPeerKeyMismatch` (it exists already); RFC007's root switch has landed, and group 3 built on the switched `server.go`, `dial.go` and `errors.go`: the rate check goes first in the switched `admit` and `forgeable` is computed from `ReturnRoutable` |
| 4a. Plain UDP and direct P2P | bus, daemon | `bus: dial udp servers over the kamune path layer`; `daemon: serve udp over the kamune path layer`; `bus: punch direct p2p over the kamune path layer`; `daemon: punch direct p2p over the kamune path layer` | group 3; landed before RFC009, RFC010 and RFC011, which are still drafts (1bcc8c5, 2732adb, 2a95f8a, 1c69c5e). No knock key: RFC010's `PunchKey` does not exist yet |
| 4a follow-up. Direct admission | root, bus, daemon | Add the section 9.3 controller and transition tests before enabling RFC010 knocks in the clients | Group 4a and the pairing lifecycle |
| 4b prerequisite. Broker admission | root | Add section 9.3 match capture, claim, retirement and transport through KCP with tests | RFC011 match ownership contract and RFC010 combined expectations |
| 4b. Broker P2P | bus, daemon | `bus: hole-punch over the kamune udp path layer`; `daemon: hole-punch over the kamune udp path layer` | waits for RFC011's `Endpoint` and the root admission prerequisite. Broker P2P only. The knock-key wiring for direct P2P is not these two commits: it lands after RFC010's `PunchKey`, in its own commits. |
| 5. Docs | docs | `docs: describe the udp path layer in SPEC 9.2`; `docs: update server limits, constants and errors for udp paths`; `docs: update daemon transport table and broker socket text`; `docs: list admit and udppath internal packages` | the code groups; SPEC after RFC007's SPEC edits, which have landed (`docs: match the docs to the current handshake`, 41b91e9); the RELAY.md broker text after RFC011's rewrite of that section; DAEMON.md after RFC007's DAEMON.md edits, which have landed (41b91e9), and after RFC009, RFC011 and RFC010 |

Files shared with other RFCs, and the order of changes:

| File | Order | This RFC changes |
| ---- | ----- | ---------------- |
| `server.go` | RFC007, then RFC008 | `ServeWithUDP` body (binds and calls `ListenUDP`), `ServeWithHandshakeRate`, the rate check at the top of `admit`, `p.forgeable = !isReturnRoutable(cn)`, removal of `forgeableAddr` and of today's `udpListener` (`ListenUDP` returns the new `pathListener` in `udp.go`); group 1 (e169d1e) already moved `sourceKey`, `networkKey`, `prefixKey` and `hostIP` to `internal/admit` |
| `dial.go` | RFC007, then RFC008 | `DialWithUDP` |
| `conn.go` | RFC008, then final cleanup | `returnRoutable`, `(*conn).ReturnRoutable`, `NewConn` doc |
| `errors.go` | RFC007, RFC010, then RFC008 | `ErrUDPHandshakeTimeout` |
| `server_test.go` | RFC007, then RFC008 | KCP flood test rewrite, `TestPendingCapsByTransport` udp case, rate-limit opt-outs; group 1 already moved `TestSourceKey` |
| bus and daemon `broker.go`, `p2plistener.go`, `directp2p.go`, `dialattempt.go` (bus), `network.go`, `punchfilter.go` | RFC007, then group 4a, then RFC009, RFC011 and RFC010, then group 4b | 4a changed `directp2p.go`, `dialattempt.go` (bus), `network.go` and `punchfilter.go` before RFC009 to RFC011. 4b's broker lines stay after them (section 12) |
| `AGENTS.md` | RFC008, then final cleanup | `admit`, `udppath` in the root `internal/` list |

Rate-limit opt-outs that bus and daemon tests need go in their own `bus:`
and `daemon:` commits in the same merge as the handshake-rate commit.

## 19. Documentation Updates

- `docs/SPEC.md` §9.2: replace with "UDP (KCP over the path layer)": 9.2.1
  overview and diagram; 9.2.2 packet formats and the first-byte table
  (section 6); 9.2.3 cookie and knock MAC (sections 7.1, 7.4); 9.2.4 path
  keys, DATA, CLOSE, and the statement that path keys are classical, carry
  no confidentiality claim and that no layer may rely on them (sections 7.2,
  7.3); 9.2.5 state machines and timeouts, including the per-dial HELLO
  budget of 6,000 bytes (sections 8, 10); 9.2.6 security notes (section 11).
  Keep the statement that FEC is off.
- `docs/SPEC.md` §10.1: drop "Over UDP, where a source address can be
  forged, a connection counts only from its introduction"; say that
  per-source counting at accept needs return routability; add the three
  handshake-rate levels; replace the first gap ("Over UDP a sender that
  forges source addresses ...") with the real-address residual; add the UDP
  path limits and `UDPWithPathLimits`. Document that ACCEPTED paths
  cannot be displaced by new INITs, even during the peer handshake.
- `docs/SPEC.md` §12.7: KCP headers are encrypted on the wire; HELLO and
  INIT are fingerprintable. Document the paired direct P2P admission
  policy and its limits under section 7.4.
- `docs/SPEC.md` §13: add the constants of section 10.
- `docs/SPEC.md` §14: "the UDP path handshake does not complete before the
  dial deadline: `ErrUDPHandshakeTimeout`"; "a path-layer packet fails
  validation or authentication: dropped silently". A path CLOSE maps
  to `ErrConnClosed` regardless of the sender's reason. Capacity
  eviction and expiry apply only to pending paths.
- `docs/DAEMON.md`: the transport table (section 12.2) and the hole-punch
  prose.
- `docs/RELAY.md`, section "Broker: STUN-Echo and Signal Introduction": the
  first-byte rule, and replace the paragraph under `REGISTER (peer → broker)`
  that tells clients to read NOTIFYs on the punch socket with
  `Client.ReadNotify` with the endpoint arrangement of section 13, together
  with RFC011's rewrite of that section.
- `AGENTS.md`: add `admit` and `udppath` to the root `internal/` list
  (`docs:` commit).
- Go doc comments: `ServeWithUDP` (the port stays bound until the last
  session ends), `DialWithUDP`, `ListenAndServe`,
  `ServeWithMaxPendingHandshakes`, `ServeWithMaxPendingPerSource`,
  `ServeWithListener` (`ReturnRoutable`), `NewConn`, and the new functions.
- `CHANGELOG.md` is not touched unless the maintainer asks.

## 20. Review outcome and follow-up

The architecture is settled for this revision. Live migration, channel
binding and stateless reset remain deferred.

- Applications choose failure detection, keepalive timing, reaction to
  network changes and reconnect backoff within
  [RFC007's ownership rules](RFC007_handshake-v2.md#concurrent-reconnects).
  Measure interruption detection separately from UDP setup.
- Validate [section 16](#16-proposed-defaults) under realistic load,
  including hybrid authentication and simultaneous reconnects.
- Complete broker match management in RFC011 with RFC010, following
  [section 12.4](#124-broker-p2p-admission). The numerical defaults
  remain provisional. The admission and identity checks are required.
