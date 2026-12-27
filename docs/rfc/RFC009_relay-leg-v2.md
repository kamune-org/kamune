# RFC009 — Hybrid relay authentication and access control

**Status** Draft for relay protocol version `0x03`. The architecture
below replaces the static X25519 relay proposal. Test vectors,
performance measurements and independent review remain outstanding.
[RELAY.md](../RELAY.md) describes the running service.

## 1. Scope and decisions

The relay leg connects one client to one relay. Each peer opens its own
leg. After registration and matching, the relay forwards opaque peer
frames between the two legs. The peers run [RFC007](RFC007_handshake-v2.md)
over that connection. Neither client trusts the relay to verify its peer.

| Decision | Rule |
| -------- | ---- |
| Relay identity | Use one persistent Ed25519 and ML-DSA-65 deployment identity across enabled relay and broker roles. |
| Relay handshake | One ClientHello and one ServerHello. Send the complete deployment identity every time. Require fresh X-Wing, both signatures and relay key confirmation. |
| Client access | No permanent client identity on this leg. A deployment may require one generated 32-byte relay access key and a binder. |
| First contact | Obtain the identity in ServerHello. Trust requires an approved mechanism under RFC006. No separate key fetch or automatic enrollment. |
| Registration | No token in the handshake and no early data. The first encrypted client record is Register. It confirms possession of the traffic key to the relay. |
| Carriers | Support TCP, TLS, WS and WSS with identical inner checks. Default to WSS. |
| Reconnect | Authenticate every new relay connection independently. RFC007 owns logical peer session continuity. |

Apply [RFC006 §5](RFC006_protocol-rework.md#5-decisions) on every path.
Reject a missing component or incompatible version without a legacy retry.
A public relay has the same identity requirements as a private relay.

## 2. Implementation status

The [dialer](../../pkg/relayconn/dial.go),
[listener](../../pkg/relayconn/listener.go) and
[relay handler](../../cmd/relay/internal/handlers/ws_handler.go) still
use `pkg/exchange`. The optional password travels in an Auth frame.
This active protocol does not implement the decisions above.

The [relayleg package](../../pkg/relayconn/relayleg/doc.go) implements
the previous draft. Its static key, handshake, schedule and vectors must
change before integration. Reuse the carrier adapters, framing checks,
generated key support, channel lifecycle and tests where applicable.
Adapt the [address parser](../../pkg/relayconn/address.go) and
[key store](../../pkg/relayconn/keystore.go) to the new trust model.

## 3. Deployment identity and service roles

Use the
[RFC007 identity block](RFC007_handshake-v2.md#canonical-public-identity)
unchanged. Its 1,986 bytes contain the header `01 01` (hex), the
32-byte Ed25519 public key and the 1,952-byte ML-DSA-65 public key. Generate
the signing pairs independently. Keep the identity format independent
of the relay handshake version. Never convert signing keys into agreement
keys or use the identity as secret input to a key derivation.

One installation has one identity, including a broker-only installation.
Enabling a new role preserves it. Different installations have independent
identities even if run by the same operator. Keep the verified deployment
separate from selected endpoints and enabled roles.

- Bind the relay role in the signed transcript, signing context, key
  schedule and service ID. Give the broker distinct contexts, an
  independent authenticated hybrid exchange and a different service ID.
- Expose role-specific signing operations and the public identity.
  Retire `StaticKey()`, static DHKEM and `ExtractShared`. Never hand a
  broker the relay's traffic secrets or a generic private-key accessor.
- A verified deployment pin can be reused after the requested role
  proves itself. Selecting a relay never selects its broker. Clients
  may use separate deployments for the two services.
- Persist the complete identity atomically under `server.data_dir` with
  owner-only permissions. Distinguish initial creation from restart.
  Missing, partial, malformed or legacy state on restart stops startup.
  Never silently regenerate one key or replace the deployment.
- A change to either key requires explicit verification of the complete
  replacement. Invalidate dependent state for both roles at that
  deployment, including outstanding registrations and derived routes.
  Leave independent deployments and peer pairings intact.

## 4. Addresses, fingerprints and trust

### 4.1 Address format

Use one parser across Bus, daemon and TUI. Preserve canonical host,
port and WebSocket path handling. Default to `wss`, ports 443 for WSS
and 80 for WS, and path `/ws` for WebSockets. Require explicit ports on
TCP and TLS. Reject duplicate or unknown parameters, user information,
fragments, malformed pins and paths on raw stream carriers.

Normalize DNS names to lowercase ASCII using A-labels, strip a single
trailing dot and validate label lengths. Use canonical IP literals,
unmap IPv4-mapped IPv6, bracket IPv6 hosts and reject zone identifiers.
Require parse and serialization to round-trip. Preserve separate
endpoint associations for distinct schemes, ports and routed paths.
Do not silently repoint a saved endpoint at a different deployment.

A shared relay address carries a versioned 32-byte deployment fingerprint.
A manually entered endpoint can omit it for discovery. Compute the
deployment fingerprint under
[RFC006 §6.2](RFC006_protocol-rework.md#62-domain-assignments).
Both roles use this fingerprint in addresses. Render only the four
sentences for human comparison. The address encoding is machine-readable.
Store all 1,986 public bytes after verification.

**Address encoding.** Use `dp=d1-<digest>` with 52 lowercase unpadded
Base32 characters. Require canonical encoding and exact length. The
prefix identifies the fingerprint format. Retire `rk1-` and reject
legacy addresses. Reject nonzero unused bits by re-encoding the digest.
Use this same spelling in RFC010 and RFC011.

Never place an access key, pair secret or rendezvous token in the relay
endpoint. RFC010 owns the surrounding invitation link and QR code. The
inviter's fingerprint and one-time token are separate from the deployment
fingerprint. Only export a deployment fingerprint from verified state.

### 4.2 First contact and pin changes

Treat an imported address as a constraint. A matching digest in an
untrusted address, a successful TLS connection, a PSK, an invitation
or a self-consistent ServerHello cannot independently enroll a service.

Applications choose which of these mechanisms to support.

1. A securely provisioned deployment pin or complete fingerprint.
2. Comparison of all four sentences over an independently authenticated
   channel, followed by explicit approval.
3. A specific deployment recommendation from an already verified peer
   over an authenticated hybrid session. Require explicit approval for
   that deployment. It grants no authority over future changes.

For ordinary setup, read the pin store before dialing. Reject conflicts
between a known pin and supplied constraints. Fail closed on read errors.
On every handshake verify both deployment proofs, relay role, Finished
and every expected identity byte. For an enrolled installation use
the stored pin. First enrollment requires independent approval and
an absent pin at commit. Changing a pin requires the separate replacement
procedure below.

If the proofs are valid but trust is missing, close without registration.
Return the endpoint and candidate identity for verification. Keep this
candidate separate from trusted pins. After approval, retry with the
approved fingerprint as a required constraint and a fresh handshake.
No interactive decision holds a network connection open.

Stage a new full pin only after the trust checks succeed. Commit it
after validating Registered, rechecking the expected store state
atomically. Adopt the winning leg and its registration under the new
revision. No second handshake is needed for that leg. A refusal or
failure before commit never creates or replaces a pin.
Serialize conflicting changes and prevent stale approvals from
overwriting a pin. Incognito clients keep pins only in memory.

If committing the pin fails after registration, close the leg, report
a storage error and preserve any previous pin. Do not assume the token
remains unused. Never silently switch a persistent store to memory.

A mismatch stops the operation. Replacement is a separate user action
requiring full re-verification. No retry, delegated recommendation,
certificate change, address import or background task can replace a pin.

### Replacement across roles

Treat replacement as a separate operation for a selected installation.
It also applies to [broker setup](RFC011_broker-v2.md#31-endpoint-and-trust).
An ordinary mismatch closes the attempt. Only explicit, independent
approval of the complete replacement can start a fresh attempt using
the candidate as its expected identity. Keep the old pin and revision
as the required store precondition. Check the candidate against every
other constraint, including any supplied address fingerprint. Never
retry an old invitation, unverified recommendation or background job
against the candidate.

An explicitly selected installation can be replaced through an
endpoint with no saved association. Verify the new identity and
requested role on that exact endpoint. Recheck that the endpoint
remains unbound and commit its association to the selected installation
in the same transaction as the new pin. Reject an endpoint bound to
another installation. Keep existing associations to the selected
installation. They grant no channel rights and do not change service
preferences or override supplied constraints.

Serialize both roles against the same deployment revision. A relay
commits after validated Registered and a broker after authenticated
channel readiness before releasing a RID. Allow the replacement relay
attempt to register only a fresh route explicitly requested for the new
deployment. Never transfer the old registration or access credential.
At commit recheck the exact approved identity and old revision. Replace
the pin and invalidate both roles' old handles, channel authorization
and routing state atomically. Retire stale channels and prevent old
callbacks from publishing state. Adopt the freshly authenticated winning
channel under the new revision for its proven role only. A winning relay
leg retains its fresh registration, original invitation instance and
deadline. Publish it only after commit. A winning broker channel can
now release a RID. Neither needs to authenticate twice.

Close old and losing service channels. Require fresh authentication for
the other role and every subsequent channel. Preserve unrelated deployments,
independent peer paths and peer pairings. If retiring an old relay leg
interrupts a peer stream, handle a transport drop under RFC007. Never
translate it into revocation or an authenticated peer close.

Before commit, cancellation, failed proof, refusal, storage failure or
a concurrent change must leave the current pin intact. A lost race
requires a fresh trust check. Never undo another successful commit.

## 5. Relay access

Public mode requires no client credential. Private mode requires one
generated, nonzero 32-byte access key for the deployment's relay service.
Keep the same access policy on all its carriers. The key grants relay
access only. It conveys no peer identity, operator trust or broker access.

Generate the key with a cryptographic random source. Supply it separately
from addresses and invitations. Refuse passwords, legacy access formats
and invalid configuration. Never silently start in public mode after
a configuration error. Provide a dedicated key generation command.
Keep the key out of logs, diagnostics, share links and command output
except for explicitly requested key generation.

Encode a generated key as `psk2-` followed by exactly 52 lowercase
unpadded Base32 characters. Check the decoded size, reject zero and
require exact re-encoding. Reject `psk1-`. Use only the decoded bytes
in section 6.3. This spelling is for configuration only.

In private mode the client sends a keyed binder over its fresh hello.
The relay checks it before encapsulation or signing. Bind the selected
access mode and binder to the authenticated handshake. The server's
Finished must also confirm the configured access mode and key. The key
itself never travels. In public mode, fill the reserved binder field
with zeros and reject a nonzero value. Require an explicit access mode.
Never automatically retry with a different mode, key or service.

A valid binder alone cannot authorize registration or create persistent
client state. Apply admission limits even to well-formed hellos.
Require an authenticated first record on this connection before acting.

## 6. Two-message handshake

Use relay version `0x03` and new relay domain labels on every carrier.
Reject `0x02` and all other unsupported versions. The relay protocol
and version identify one mandatory suite under
[RFC006 §6.1](RFC006_protocol-rework.md#61-wire-assignments). Neither
hello carries a suite selector. The requested role and access mode
remain explicit. Public and private access use the same cipher suite.

Each message occupies one bounded frame with one fixed length per type
for this version. Specify unambiguous field encodings and reject unknown,
duplicate, mixed, missing or trailing fields. Keep this exchange separate
from the four-flight peer handshake.

```text
Client                                            Relay
  |  ClientHello                                    |
  |  Version, relay role, fresh X-Wing public key,  |
  |  nonce, access mode and fixed binder field      |
  | ----------------------------------------------> |
  |                                                 |
  |  ServerHello                                    |
  |  Fresh X-Wing response, deployment identity,    |
  |  relay proofs and Finished                      |
  | <---------------------------------------------- |
  |                                                 |
  |  Check role, proofs, keys and deployment trust   |
  |  Stop here if verification is incomplete         |
  |                                                 |
  |  Encrypted Register, client record 0             |
  | ----------------------------------------------> |
  |  Encrypted Registered or Refused, relay record 0 |
  | <---------------------------------------------- |
```

A trusted deployment needs one handshake round trip and one registration
round trip after carrier setup. The first encrypted registration serves
as client key confirmation. There is no standalone client Finished,
identity signature, key request, key hint, early registration or 0-RTT.

### 6.1 ClientHello

Generate fresh ephemeral X-Wing material and a fresh random nonce on
each attempt. Include the version and requested relay role.
Send no peer identity, application version, capability list, session ID,
invitation, token or address fingerprint. A client using an access key
must be explicitly configured to use it at this endpoint.

### 6.2 ServerHello

Validate framing, role, version, admission policy and access mode before
expensive work. Use a fresh X-Wing encapsulation on every connection.
Return the exchange response, full canonical identity, both signatures
and Finished on every success, including repeated connections.

The relay signs the same role-specific transcript commitment with
Ed25519 and ML-DSA-65. Cover the complete ClientHello, protocol, version,
role, access mode, fresh exchange and deployment identity. Bind
the ordered proofs into Finished. Require both signatures and successful
key confirmation before trust or token processing. An identity conveyed
by the handshake is a candidate until section 4.2 succeeds.

### 6.3 Key separation and sizes

Use SHA-512 and HKDF-SHA512 with separate versioned contexts for the
binder, handshake, Finished and each direction of relay traffic. Use
the fresh hybrid secret and, in private mode, the access key under its
own purpose. Bind traffic keys to the completed handshake. Keep no
relay resumption secret. Discard ephemeral and intermediate secrets as
soon as their use ends. Destroy traffic keys on close.

Use the [shared schedule][schedule] under `relay/3`. Encode both hellos
in clear with five-byte header `4b 52 03 type 01` (hex). The last byte
selects the relay role. Use type `03` for ClientHello and `04` for
ServerHello. Retire key requests, responses, hints and old alerts.
Generate a fresh random 32-byte nonce on each side.

[schedule]: RFC006_protocol-rework.md#shared-transcript-and-key-schedule

| Message | Offsets and fields | Bytes |
| --- | --- | ---: |
| ClientHello | 0 header[5], 5 mode, 6 nonce[32], 38 X-Wing public key[1216], 1254 binder[32] | 1,286 |
| ServerHello | 0 header[5], 5 mode, 6 nonce[32], 38 X-Wing response[1120], 1158 identity[1986], 3144 Ed25519[64], 3208 ML-DSA-65[3309], 6517 Finished[64] | 6,581 |

Use mode byte `01` for public and `02` for private on both messages.
Require the locally configured mode and an exact echo. Reject any other
value. In public mode require 32 zero binder bytes and an empty mix.
In private mode, let `prefix` be the first 1,254 bytes of ClientHello.
Use the full configured access key as `access`.

```text
binder = MAC(access, D(access-binder) || prefix)[0:32]
mix    = MAC(access, D(access-mix) || ClientHello)
```

Verify the binder in constant time before encapsulation. Let `C` be
the complete ClientHello and `S` the complete ServerHello. Slices start
at zero and exclude the end offset.

```text
proof input = SignInput(server-sign,T(C,S[0:3144]))
Finished    = Finish(server-finished,T(C,S[0:6517]))
Tfinal      = T(C,S)
```

**Record zero.** At this checkpoint the relay can derive provisional
record keys. The client does so after verifying both signatures and
Finished. Complete the applicable deployment trust checks before
releasing a token. The first client record, Register at sequence zero,
is the relay's client key confirmation. Authenticate it with the
provisional receive key and validate its framing and registration
before any registration effect. Neither hello confirms the client.
On failed authentication discard the keys without replying. For an
authenticated refusal send Refused at server sequence zero and close.
On success send Registered at server sequence zero. Continue each
direction at one with the same keys. Never reset the counters at
confirmation or pin commit.

TCP and TLS prepend a big-endian u16 count of following bytes. WS and
WSS carry one binary message per hello. Require exactly 1,286 inbound
bytes at the relay and 6,581 at the client before parsing. Bound reads
before allocation. These lengths exclude carrier framing.

## 7. Registration and forwarding

Apply the same sequence in `Dial` and `Listen`, including automatic
reconnects. A successful relay handshake authorizes contact with the
relay only. A successful match does not approve either peer.

1. Validate local configuration and pin constraints before dialing.
   Establish the requested carrier. Complete sections 4 through 6.
2. Derive the relay service ID from the proven deployment identity
   using the relay service ID label in RFC006 §6.2. Recheck
   the active trust decision before releasing credentials. Only now
   may the client call `TokenFunc` or submit an existing token.
3. Send exactly one encrypted Register as client record zero. The
   relay authenticates that record and validates the registration
   before acting. A handshake alone cannot consume an invitation.
4. The relay sends Registered or Refused as its first encrypted record.
   On success require a valid 32-byte token and an exact echo when
   the client supplied one. Validate lifetimes against the request
   and RFC010 policy. Reject any mismatch before exposing
   a connection or committing a new pin.
5. On Refused, close the leg and report the authenticated reason.
   Never retry a weaker handshake, modify a pin or turn a refusal
   into a token from another service. An interrupted request has an
   unknown outcome. Follow RFC010's one-time redemption rules.
6. On a one-time listener leg, after Registered send exactly one
   encrypted Matched upon the successful join. Bind the accepted
   invitation instance, effective expiry and unique match ID. Serialize
   it before the first forwarded peer Message. Never send it on reusable
   routes or dialer legs. No extra reply from the listener is required.
7. The inviter validates Matched before its local deadline under
   [RFC010 §4.2](RFC010_rendezvous-tokens.md#42-time-limits). Reject a
   duplicate, premature, late or inconsistent event and any peer Message
   received before the required event. Close on failure. An interrupted
   write or delayed notification cannot undo a committed join.
8. Otherwise allow only state-appropriate Message, Ping and Pong frames.
   Forward peer frames unchanged. Do not interpret peer routes, names,
   signatures, capabilities or session IDs.

Keep the [protobuf envelope](../../pkg/relayconn/pb/relay.proto)
with the RFC006 §6.1 checks. Require exactly one recognized alternative.
Apply these v3 changes to the schema. Field numbers are decimal.
`bytes[n]` is a length-delimited value of exactly n bytes. Use protobuf
varints for enums, unsigned integers and UTC Unix seconds.

| Field | Alternative | Inner fields in number order |
| ----- | ----------- | ---------------------------- |
| 1 | Register | 1 token bytes[32], 2 mode enum, 3 use enum, 4 created uint64, 5 expiry uint64, 6 invitation instance bytes[16] |
| 2 | Registered | 1 token bytes[32], 2 ttl_seconds uint32, 3 session_ttl_seconds uint32, 4 use enum, 5 effective expiry uint64, 6 invitation instance bytes[16] |
| 3 | Message | 1 data bytes, exactly one complete peer frame |
| 4, 5 | Ping, Pong | Empty messages |
| 6 | Reserved | Remove Auth and reserve the name `auth` |
| 7 | Refused | 1 reason enum from RFC010 §8.1 |
| 8 | Matched | 1 invitation instance bytes[16], 2 effective expiry uint64, 3 match ID bytes[16] |

Require token, mode and use on Register. Require token and use on
Registered. Use the role and use numbers in RFC010 §4.1. Keep existing
TTL semantics. Require creation and expiry on one-time requests, with
an instance only on join. Require instance and effective expiry on both
one-time successes. Omit all invitation fields on reusable routes.
Require all Matched fields and a fresh nonzero match ID. Reject zero
tokens, unknown codes, duplicate registrations and unexpected responses.
A Refused with a missing or unknown reason is terminal.

[RFC010](RFC010_rendezvous-tokens.md) owns invitation consumption,
expiry, paired tokens, reconnect routing and refusal codes. Respect
the 24-hour invitation maximum and any shorter service policy.
Use client-generated tokens for both creation and joining. Apply the
[one-time match rules](RFC010_rendezvous-tokens.md#81-relay).

**One-time offer cutoff.** A relay leg cannot renew its waiting offer.
At creation cap the effective expiry at the earliest of the requested
expiry, the RFC010 maximum, service policy and the actual nonrenewable
offer deadline. Round down to UTC Unix seconds. Reject issuance if
no positive interval remains. Echo that absolute expiry unchanged on
join and in Matched. A remaining TTL can decrease. It cannot move
the cutoff or start a new offer. Distinguish the paired session TTL.
For example, a ten-minute offer cannot yield a 24-hour invitation.

**One-time listener handoff.** On timely acceptance of Matched,
`relayconn` stops the invitation clock and immediately offers the
connection to [RFC007 admission](RFC007_handshake-v2.md#handshake-admission).
Start the ClientHello deadline at that same instant. Pass the remaining
budget through Accept, including any queue delay. The relay listener
enforces the deadline until the peer reader takes ownership. Close on
admission refusal, timeout or cancellation. Never wait for a first
Message before offering the connection. Ping and Pong cannot reset
the clock. Keep the invitation spent.

The ordered relay leg permits exactly one Matched. A second event
closes the leg even if identical. Broker notification retries follow
RFC011 separately. Reusable relay listeners retain their first-message
handoff and separate dialer grace.

**Reusable forwarding.** Under RFC010 §8.1, commit the first dialer
Message to the listener's bounded forwarding queue, fix the two legs
under a unique local owner and release the token slot in one operation.
Check current ownership first. Ping and Pong cannot trigger this change.
If enqueue fails, close the failed legs without publishing a stream.
Once committed, route by stream owner alone. Keep charging both legs and
their queues against capacity and session lifetime limits. A later write
failure ends that stream without changing any successor.

An enabled shared listener can now register the same reusable token
on a fresh leg while earlier streams continue. Each leg still registers
once. One-time matches remain spent under the separate rules above.

## 8. Record layer

Use directional XChaCha20-Poly1305 keys and nonce bases. Each direction
starts at sequence zero for registration. Use the existing implicit
sequence design with one counter per direction across all record types.
Use the RFC006 §6.2 service nonce and authenticate exactly
`D(record-ad) || 4b 52 03 01 || direction:u8 || u64(sequence) || Tfinal`
under `relay/3`. The four hex bytes encode KR, version and role. Send only
ciphertext and tag. Keep the peer and relay keys and counters independent.
RFC007 peer frames have their own counters starting at one.

- Carry one serialized relay frame per encrypted record. Use one binary
  WebSocket message per record on WS and WSS. Use a two-byte big-endian
  length prefix on TCP and TLS. Check the length before allocation
  and the encoded size before sealing.
- Serialize writes in wire order. A local size rejection before sealing
  leaves the counter unchanged. Once sealing starts, spend the sequence.
  A failed or uncertain write permanently breaks the channel.
- Open in order using the next expected sequence. Reject invalid tags,
  malformed frames, truncation and invalid state transitions by retiring
  the connection. Never retry at another sequence or dispatch a partial
  record.
- Count records and plaintext bytes for each traffic key, including
  registration and keepalives. Check remaining budgets before use.
  Retire the leg before exceeding either limit or wrapping a counter.
  Reconnect with fresh keys if communication continues.

**Provisional limits.** Evaluate `2^30` records or `2^40` plaintext
bytes per direction, whichever comes first, as in
[RFC007](RFC007_handshake-v2.md#traffic-key-limits). Review relay
traffic independently before fixing the numbers.

**Framing budget.** Retain the current 16-byte tag. With eight bytes of
protobuf wrapping at the maximum payload, a 65,535-byte carrier limit
allows 65,511 peer bytes. RFC007's largest 65,447-byte peer
record fits. Verify these calculations against the final encodings and
all adapters. Keep the existing smaller limit when a carrier requires it.
Do not truncate a frame or split a peer record silently.

**Padding.** Add no second layer of padding to v3 relay records.
Preserve RFC007's padding inside the opaque peer frame.
Document visible record sizes and measure overhead before revisiting.

## 9. Connection lifecycle and failures

A relay leg ends on carrier failure, shutdown, cancellation during setup,
a fatal protocol error or traffic-key exhaustion. Release registrations
under RFC010. Do not translate relay loss into an authenticated peer
close. Only the peer protocol interprets `RouteCloseTransport`.

Every retry uses a fresh leg. A successful re-registration still
requires [RFC007 continuity checks](RFC007_handshake-v2.md#session-decisions)
before a replacement peer connection can attach. Respect busy, closure,
expiry, pairing generation, continuation-only requests and revocation.
Never infer delivery, restore old counters or silently replace history.

| Event | Client action |
| ----- | ------------- |
| Unknown deployment with valid proofs | Stop before token use. Return an untrusted candidate for explicit verification. |
| Pin mismatch, unsupported relay version, invalid proof or Finished | Stop. Preserve pins and report the specific local failure. |
| Missing or rejected access, unexpected reply or silent close | Report rejection or interruption. Silence alone cannot diagnose a wrong key. |
| Authenticated Refused | Report the RFC010 result. Follow its retry policy only for eligible reasons. |
| Token mismatch or invalid registration reply | Close, report failure and leave trust unchanged. |
| Transport drop after registration | Report interruption. Apply the normal peer reconnect policy. |

Background operations never enroll or replace identities. Stop a
multi-token loop on the first trust, access configuration or protocol
failure. Do not try another token to resolve a deployment mismatch.
Keep error causes usable by callers without logging credentials.

Preserve the `kamune.Conn` contract, bounded forwarding queues,
backpressure and deadline behavior. On disconnect release only the
resources still owned by that leg. Before first forward a departing
reusable dialer leaves the waiting listener available. Afterward close
both legs of its stream. Never remove a replacement registration.

### 9.1 Admission and timing

Apply source rate limits, bounded pending work and handshake deadlines
before costly operations. Cap simultaneous handshakes and all queued
work. Use separate limits for handshake frames, initial registration
and normal records. Release resources on cancellation and shutdown.

- Private relays send no relay protocol reply before a valid binder.
  Silent rejection cannot conceal TCP, TLS or WebSocket setup.
- Close silently on any failed pre-authentication check in either
  mode. Send no alert and introduce no deliberate delay.
- Keep the 30-second setup budget through Registered or Refused.
  The client budget includes carrier setup. Cancellation of the setup
  context after success must not close a handed-off connection.
- During automatic reconnects cap setup at the remaining
  [RFC010 phase deadline](RFC010_rendezvous-tokens.md#93-bounded-rediscovery).
  Registered at expiry cannot start a peer handshake. On a timely join
  pass the original deadline and registration time to the caller.
  Handoff to peer timing requires a validated inbound hello. Apply
  RFC010 §9.3 provisionally on a shared listener. Keep the
  one-time Matched clock and reusable dialer grace separate.

## 10. TLS and network transports

The full inner handshake is mandatory on all carriers, including through
TLS-terminating proxies. TLS can supply additional carrier protection
and CDN compatibility. No TLS result authorizes a deployment pin or
changes access requirements. No TLS exporter binding is required.

**Carrier policy.** Use TLS 1.3 or later on WSS and TLS.
Verify the endpoint using the system trust store or an independently
configured exact certificate pin. Keep certificate pins local. Reject
`cert=` on imported v3 addresses. A deployment fingerprint
cannot resolve a certificate failure. Reject `tls=skip`, legacy insecure
flags and conflicting TLS options. Never switch to clear TCP or WS on
a TLS failure. Explicit TCP and WS remain supported with all inner
checks.

[RFC008](RFC008_udp-path-layer.md) governs UDP paths. It contributes no
keys or source authorization to a relay leg. The shared broker socket,
match filter and direct P2P knock policy stay outside this channel.
Changing carriers always preserves the expected peer and service policy.

## 11. Required guarantees after classical failure

Apply RFC006 §5.0 and its
[metadata matrix](RFC006_protocol-rework.md#12-metadata-confidentiality).
These are release requirements, pending independent review.

| Property | Required result |
| -------- | --------------- |
| Deployment identity and relay role | Unaffected. Check both signatures with the verified full identity and require the ML-DSA-65 proof on every connection. |
| Enrollment | Unaffected. Each trust mechanism must remain authentic independently of classical TLS or classical signatures alone. |
| Traffic keys and forward secrecy | Unaffected. Fresh X-Wing, complete key confirmation and disposal of ephemeral secrets are mandatory. |
| Registration and access control | Unaffected. Do not expose a token before verification. Keep the generated access key private and require its binder in private mode. |
| Peer security | Unaffected. Every relayed connection still requires RFC007 authentication, AEAD, signatures, sequencing and consent checks. |
| Outer carrier protection | May degrade. Lost TLS protection cannot weaken any required inner check. Delivery can fail. |

Stop if a required component is unavailable. Any successful path that
depends on classical-only service authentication blocks release.

The relay sees network addresses, registration tokens, matches, timing,
sizes and repeated use of stable tokens. It must never receive peer
private keys, pair secrets, broker credentials or decrypted peer traffic.
The broker receives only its own registration identifier. Do not promise
anonymity or unlinkability. Treat the deployment identity, access mode
and protocol identification as potentially observable metadata.

## 12. Implementation plan

Keep `relayleg` responsible for framing, handshake proofs and record
protection. Let `relayconn` handle endpoint selection, trust, token
callbacks and registration. Neither a successful cryptographic proof
nor a callback supplied by an application can bypass the other checks.

1. **Shared contracts.** Check the RFC007 identity, RFC006 domains,
   RFC010 registration fields and wire vectors. Coordinate role-specific
   signing and storage with [RFC011](RFC011_broker-v2.md).
2. **Library.** Replace the previous relayleg handshake and schedule.
   Keep bounded framing, directional channel lifecycle and typed errors.
   Use a deployment pin store with separate endpoint associations.
   Add tests and interoperability vectors with each protocol change.
3. **Relay.** Load the deployment identity before starting either role.
   Support an operator command that prints the public fingerprint and
   shareable endpoints without creating keys. Replace password handling
   with generated access keys. Switch all carriers and hub connections
   together. Sample authentication failures separately from rate limits.
4. **Registration.** Update the protobuf schema and regenerate bindings
   with RFC010. Connect the verified service ID to the token callback.
   Replace active `exchange.Initiate` and `exchange.Accept` call sites.
   Remove obsolete password and Auth paths after updating every caller.
   Switch the one-time listener handoff and its deadline with the
   Matched event on both sides.
5. **Clients.** Use one parser and shared `Dial` and `Listen` behavior.
   Replace the relay password field with a separate access-key input.
   Keep daemon events and schemas, Bus bindings and screens, and TUI
   verification consistent. Show deployment and peer verification
   separately. Retain explicit service selection and cancellation.
6. **Release.** Apply the fresh database, keychain and configuration
   boundary in RFC006 §5.1.
   Refuse legacy keys, access secrets, pins, configurations and wire
   protocols. Never overwrite a legacy database. Update SPEC, RELAY,
   DAEMON and client documentation when the implementation lands.

Keep access keys, tokens, token-derived strings and private material out
of logs and telemetry. Redact invitation links and configuration secrets.
Protect stored credentials under the application's local storage policy.
Never persist traffic secrets, counters or unverified candidates as pins.

## 13. Acceptance tests

Run these against the revised implementation before enabling the protocol.

1. Publish deterministic identity, fingerprint, transcript, signature,
   Finished, record and service ID vectors. Cover the binder, private
   mix, provisional keys and record nonces. Include malformed inputs.
2. Exercise all four carriers in public and private mode. Check exact
   frame sizes, one handshake round trip, registration ordering and no
   permanent client identity or rendezvous token in either hello.
3. Test every supported enrollment mechanism. Without independent trust,
   valid TLS, a copied URL, an invitation and an access key must each
   leave the deployment unpinned and the token callback unused.
4. Require both signatures, the relay role, supported version, full
   expected identity and key confirmation. Test both keys changing
   independently, missing components and broker proof rejection. Reject
   unsupported versions and extra suite bytes in either hello. Verify
   the same suite applies in both access modes.
5. Verify independent service IDs and traffic state despite the shared
   pin. Test an installation with either role, both roles, restarts,
   role changes, identity replacement and a separate deployment.
6. Check private-mode silence and binder validation before expensive
   work. Check missing or unexpected access keys, deadlines, cancellation,
   malformed first records and cleanup of rejected connections.
7. In both access modes, disconnect before Register and check that no
   registration takes effect. Authenticate and validate Register at zero.
   Check Registered or Refused at server sequence zero, exact token echo
   on success and both counters continuing at one. Refusal closes the leg.
   Check interrupted replies and no pin change on failure. Exercise
   concurrent enrollment, storage errors and incognito shutdown.
8. Check record ordering, directional counters, size rejection, partial
   writes, truncation, invalid tags and independent budget exhaustion.
   Verify maximum peer frames on every carrier.
9. Run [RFC006 §9](RFC006_protocol-rework.md#9-test-plan-across-rfcs)
   with a one-time invitation, relayed peer authentication, dropped
   transport, busy retry, continuation, expiry and revocation. Confirm
   application state resets correctly and no relay event closes a peer
   session gracefully.
10. Measure peak pending work, bytes, latency and memory at admission
    and under concurrent reconnects. Check logs and client errors for
    credential disclosure. Run module tests and vet across all clients.
11. Race broker enrollment against relay replacement. Test cancellation,
    failed storage, stale callbacks and approval of a second candidate.
    Only the committed deployment may retain authorized channels.
    Verify that the winning leg can redeem its newly issued invitation
    without re-registration. A late broker completion cannot publish
    state. Reauthenticate that role separately. Reverse the winner and
    repeat on first enrollment. Check unrelated peer paths remain live.
    Replace the explicitly selected installation through an unbound
    endpoint. Race a competing association and simulate a failed commit.
    Check that only the winner binds the endpoint and that the pin and
    association change together. Reject a foreign association.
12. Deliver Matched before, at and after expiry. Delay the first peer
    frame independently. Reject a duplicate or wrong instance and a
    peer frame arriving first. Check that reusable legs never receive
    Matched and that an abandoned one-time join stays consumed.
13. Accept Matched just before expiry. Delay Accept, send nothing or
    send only keepalives. Close at the original ClientHello deadline.
    Reject late data. Allow a valid hello after invitation expiry but
    before that deadline. Check queue refusal and cancellation. Repeat
    with a duplicate Matched and require closure without reopening.
14. Race the first reusable Message with departure and dialer replacement.
    Keep the winning stream open. Register the same token again, serve a
    second stream and close the first. Verify isolation, quota accounting
    and protection of a successor from stale callbacks. Repeat with a full
    queue and a failed write. A one-time join never releases a reusable slot.

## 14. Implementation and review

Apply [RFC006 §10.1](RFC006_protocol-rework.md#101-review-gates).
Review the design before implementation. Before integrating clients,
complete the following checks with the relay and library builds.

- Verify the hello, binder, transcript, channel and registration vectors
  with the Go client and relay. Check access-key round trips.
- Review the TLS policy, silent rejection timing, record
  budgets and padding. Measure admission and timeout defaults.
- Finalize storage encoding, enrollment and registration failure tests,
  client error mapping and the RFC010 and RFC011 contracts.

Require independent implementation review before release.

Defer overlapping deployment key rotation, human passwords and PAKE,
per-client access credentials, TLS exporter binding and traffic-analysis
resistance. None permits an exception to hybrid authentication.
