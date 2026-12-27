# RFC011 — Hybrid broker signaling over UDP

**Status** Draft for broker protocol version `0x03`. This is a
design and integration plan. The
[current codec](../../pkg/relayconn/broker/codec.go)
and [broker](../../cmd/relay/internal/broker/broker.go) still implement
version `0x01` as described in [RELAY](../RELAY.md).

## 1. Decisions

| Area | Decision |
| ---- | -------- |
| Channel | One authenticated hybrid channel per endpoint and selected broker. Multiplex independent registrations on it. |
| Broker identity | Share the deployment's Ed25519 and ML-DSA-65 signing identity and fingerprint across enabled roles. Require both broker proofs. |
| Key establishment | Fresh ephemeral X-Wing for each channel. Separate broker transcript, traffic keys, replay state and service ID. No resumption, early registration or classical fallback. |
| Client access | Public broker. No permanent client identity, password or relay access key. Enforce return routability, admission limits and registration ownership. |
| Socket | One endpoint reads the UDP socket. Deliver peer datagrams to RFC008 through `Endpoint.PacketConn()`. Keep IPv4 initially. |
| Discovery | Match one listener and one dialer by a service-specific RID. Never transmit the underlying token to the broker. |
| Invitations | One live listener instance, one atomic match, no automatic replacement or resurrection. |
| Recovery | Fresh channel on loss or address change. Restore only eligible reusable registrations. Keep established peer paths independent. |

A broker introduces endpoints. It never authorizes a peer, issues a
pairing credential or controls logical session continuity. Broker
signaling needs independent hybrid protection because registration and
matching happen before the peer handshake. The subsequent UDP path has
the separate security model in
[RFC006 §5.4](RFC006_protocol-rework.md#54-udp-and-broker-setup).

## 2. Scope and implementation status

Keep UDP, the `KBRK` discriminator, listener and dialer roles, bounded
leases, explicit withdrawal and the shared punch socket. Retire the v1
wire and duplicated client codecs together. Reject legacy packets,
unsupported versions and missing components without negotiation or retry
under a weaker protocol. The broker and peer versions are independent.

The shipped service still handles STUN echo, registration and notification
with the old token format. The previous draft's static X25519 deployment
key, per-registration key exchange, fixed packet sizes, chained ephemeral
keys and test vectors do not apply to this revision. Keep the existing
server read buffer and transient error handling. Broker-assisted peer
paths still need the RFC008 integration in section 11.

## 3. Deployment identity and first contact

Use the [canonical identity](RFC007_handshake-v2.md#canonical-public-identity)
and [deployment lifecycle][deployment] unchanged. Apply the deployment
fingerprint and broker service ID rules in
[RFC006 §6.2](RFC006_protocol-rework.md#62-domain-assignments) to the same
identity. Both roles share the identity and fingerprint. Each has a
distinct service ID.

One installation has one persistent signing identity, even
with only the broker enabled. Use a broker-specific signer. Never expose
a general private-key accessor, convert signing keys to agreement keys
or share relay traffic keys. Distinct installations have separate pins.

[deployment]: RFC009_relay-leg-v2.md#3-deployment-identity-and-service-roles

### 3.1 Endpoint and trust

- Use a canonical UDP endpoint with host and explicit port. Share the
  versioned deployment fingerprint with the
  [RFC009 address format](RFC009_relay-leg-v2.md#41-address-format).
  Use `udp://host:port?dp=d1-<digest>`. Reject duplicate
  or unknown fields, legacy `rk` addresses, user information, paths,
  fragments, invalid hosts and invalid ports. Resolve to IPv4 initially.
- Manual discovery may omit the fingerprint. An imported address or
  invitation constrains the result. Neither can independently enroll
  a broker. Keep the inviter fingerprint and invitation token outside
  the service address. Do not select a relay by selecting a broker.
- Read trust state before setup. Fail closed on read errors.
  For ordinary setup enforce all supplied constraints, both
  signatures, the broker role, key confirmation and the complete stored
  pin on each channel. A verified deployment pin can be reused across
  roles only after the requested role proves itself.
- Use [RFC009's trust choices][trust].
  For an unknown, self-consistent identity return a candidate for
  independent verification. Release setup state without registration.
  On approval require a fresh handshake with the approved constraint.
  No user interaction holds a handshake open.
- **Pin commit point.** After the authenticated channel-ready
  reply in section 5, atomically recheck trust and commit the approved
  full 1,986-byte identity before releasing any RID. Stop on storage
  errors. Incognito pins stay in memory. A stale reply, failed proof
  or failed write cannot replace a pin. Replacement requires explicit
  re-verification and invalidates both roles' dependent state at that
  installation. Preserve independent pairings. Apply the shared
  [replacement transaction](RFC009_relay-leg-v2.md#replacement-across-roles)
  for an approved candidate. Require absence on first enrollment or
  the exact old pin and revision on replacement. Adopt the winning
  fresh broker channel at commit without repeating setup. Only this
  role gains authorization. Retire old and losing channels. A relay
  must authenticate separately. Never close independent peer paths
  on the shared socket. No background channel may authorize replacement.

[trust]: RFC009_relay-leg-v2.md#42-first-contact-and-pin-changes

### 3.2 Public access and privacy

The client proves possession of this channel's keys. It sends no
long-term peer identity, peer fingerprint or relay access credential.
A private relay in the same deployment does not restrict broker access.
Operators must enable the broker separately. Defer private broker access.

The broker can link registrations on one channel, observe their roles,
lifetimes, source addresses and matched endpoints, and recognize repeated
RIDs. It can deny introductions. It receives no invitation link, token,
pair root, contact name, logical session ID or peer messages. Observers
may see addresses, the protocol, timing and traffic sizes. No anonymity
guarantee is made. Apply the
[RFC006 metadata rules][metadata].

[metadata]: RFC006_protocol-rework.md#122-routing-and-traffic-observations

**Size disclosure.** Section 7 encrypts role and use. A passive
observer can infer use and, on a one-time Register, role from the
UDP payload length. The following lengths include the 46 bytes of
protected record framing and tag. A reusable Register has the same
length on both roles.

| Operation | Reusable | One-time listener | One-time dialer |
| --- | --- | --- | --- |
| Register | 105 | 121 | 137 |
| Registered | 97 | 121 | 121 |
| Matched | 116 | 140 | 140 |

Keep the section 8 encodings unchanged. Packet length supplies no
authority to classify a request or select a registration. Authenticate
and validate each operation in its original context.

## 4. Channel lifetime and ownership

An endpoint owns a single socket reader and at most one active channel
to its selected broker. Coalesce setup for listener registrations on
the same endpoint. Allocate each concurrent outbound dial its own UDP
socket, endpoint and fresh channel before registration. Never share
a dial socket with a listener or pool channels across sockets, broker
endpoints, deployments or roles.

A channel is scoped to its setup instance, both validated UDP addresses
and traffic keys. Give it a fresh opaque identifier. Multiplex independent
registration handles, timers, operation IDs, outcomes and cancellation.
A refused registration does not interrupt unrelated registrations.
Bound pending work by endpoint, channel and service. Prevent any one
registration from monopolizing queues or starving renewals.

Keep a channel while in use, subject to hard age, idle and per-direction
record and byte limits. Stop accepting work before any limit is exceeded.
On idle retirement, shutdown, trust change, address change or exhaustion,
discard keys and replay state. A new channel always starts from section 5.
No prior channel credential authenticates a new one. See section 9 for
the effect on registrations and established paths.

## 5. Setup over UDP

Use broker version `0x03` for setup and channel traffic. Reserve `0x02`
for the superseded draft's incompatible layout. Reject both `0x01` and
`0x02` without replying or passing their packets to the UDP path layer.

Use a broker-specific transcript. Each broker version fixes one mandatory
suite under [RFC006 §6.1](RFC006_protocol-rework.md#61-wire-assignments).
Authenticate the broker protocol and version. No probe, fragment, hello
or confirmation carries a separate suite field. Changing the mandatory
algorithms requires a new broker version.

One logical flight may span bounded datagrams under section 6. Keep
setup on the punch socket so the broker observes the actual mapping.
No peer session, KCP stream, relay leg or RFC008 path is required for
this exchange.

```text
Endpoint                                          Broker
   |---- Probe, fresh attempt and hello commitment -->|
   |<--- Cookie, observed source ---------------------|
   |---- ClientHello fragments with cookie ---------->|
   |<--- BrokerHello fragments, proofs and Finished --|
   |---- Client key confirmation -------------------->|
   |<--- Authenticated channel ready -----------------|
   |<=== Protected registration and match records ===>|
```

### 5.1 Return routability

Prepare the fresh client hello before sending its commitment. The
initial probe carries no registration or client identity. Limit replies
to a short stateless challenge no larger than the probe. Bind
the cookie to the source IP and port, attempt, hello commitment, broker
version and a short lifetime. Use a rotating service-local cookie secret
independent of relay, path and deployment keys. A cookie grants no trust.

Return the observed address with the challenge. Bind that observation
and the original client hello to the validated exchange. Verify the
claimed address against the datagram source. A changed mapping requires
a new probe. Require the cookie on each ClientHello fragment before
allocating reassembly state. Perform no asymmetric work for an unvalidated
source. Reject invalid or expired cookies and enforce setup budgets
before expensive work. A retry cannot prolong an expired attempt.

### 5.2 Broker authentication and confirmation

1. The client generates a fresh X-Wing key pair for this channel. Bind
   its public key, fresh attempt, broker role and version into the hello.
   Verify the probe commitment against that exact reassembled hello.
   Carry the cookie and observed address outside the committed hello
   and bind them separately into the authenticated setup transcript.
   Do not include a RID, token, client pin, invitation or access key.
2. The broker validates the complete hello and returns a fresh X-Wing
   encapsulation, its complete canonical deployment identity, Ed25519
   and ML-DSA-65 proofs, and Finished. Both signatures cover the same
   broker-specific commitment to the exchange, identity and preceding
   transcript. Bind the ordered proofs into Finished.
3. The endpoint checks the broker's source, transcript, both proofs,
   Finished and section 3 trust constraints before confirming. The
   broker requires valid client key confirmation before installing a
   channel or accepting any operation. Close incomplete setup on timeout.
4. The broker confirms readiness under the established channel keys.
   The endpoint validates that reply, the assigned channel and applicable
   limits. Finish the pin check and derive the broker service ID
   per [RFC010 §7.4](RFC010_rendezvous-tokens.md#74-service-and-role-binding).
   Only then permit registration or token derivation callbacks.

Use SHA-512 and HKDF-SHA512 with distinct versioned purposes for the
transcript, confirmation, directional traffic keys and nonce bases.
Bind traffic secrets to the completed hybrid exchange. Discard ephemeral
private keys and intermediate secrets promptly. Retransmit cached setup
bytes only for the identical attempt. Never perform a second independent
encapsulation or signature exchange as a fragment retry. Use a fresh
attempt and keys if the original state is gone.

## 6. Datagram and reassembly budgets

**Wire limits.** Cap UDP payloads at 1,232 bytes including broker
framing. Never rely on IP fragmentation. Stop setup if this profile
cannot fit. A smaller split needs a separate assignment. Keep the
65,536-byte socket read buffer independent of these limits.

Each datagram starts with `4b 42 52 4b 03 type` (hex). Types `01`–`06`
then carry the same fresh, nonzero random 16-byte attempt ID. Type `07`
uses the assigned channel ID instead. Use RFC006 §6.1. Each address is
four network-order IPv4 bytes and a nonzero u16 port.

| Type | Packet | Fields after header and ID | Bytes |
| ---- | ------ | -------------------------- | ----- |
| `01` | Probe | Role `02`, hello commitment[64] | 87 |
| `02` | Cookie | Observed address[6], cookie[32] | 60 |
| `03` | ClientHello fragment | Observed address[6], cookie[32], hello commitment[64], fragment header[4], body | 128 + body |
| `04` | BrokerHello fragment | Fragment header[4], body | 26 + body |
| `05` | Client confirmation | Finished[64] | 86 |
| `06` | Ready | Channel ID[16], ciphertext[32], tag[16] | 86 |
| `07` | Protected operation | Sequence u64, ciphertext, tag[16] | 46 + plaintext |

Use fresh nonces and the fixed role byte `02`. Each logical hello
repeats the outer attempt ID. Require equality. The outer version is
bound by the Probe and Cookie events below. The following offsets
start at zero after reassembly.

| Logical hello | Fields | Bytes |
| ------------- | ------ | ----- |
| ClientHello | 0 role, 1 attempt[16], 17 nonce[32], 49 X-Wing public key[1216] | 1,265 |
| BrokerHello | 0 role, 1 attempt[16], 17 nonce[32], 49 X-Wing response[1120], 1169 identity[1986], 3155 Ed25519[64], 3219 ML-DSA-65[3309], 6528 Finished[64] | 6,592 |

Each fragment header is `index:u8 || count:u8 || total:u16`.
Index from zero. Require the exact total above. Send 1,024 bytes per
fragment except for the final remainder. Require two client fragments
(1,024 and 241 bytes) and seven broker fragments (six full and 448
bytes). The largest datagrams are 1,152 and 1,050 bytes respectively.
The general 8,192-byte and eight-fragment ceilings never authorize a
different split or total. Keep controls and operations unfragmented.

- Allow one incomplete hello per direction per attempt with a fixed
  setup deadline. Validate lengths and the source before allocation.
- Bind each fragment to source, attempt, direction, flight, index, count
  and complete message length. Require an unambiguous layout. Reject
  conflicting duplicates, overlaps, gaps at completion, invalid lengths
  and cross-attempt mixing. Ignore identical duplicates. Reassemble in
  canonical order and verify the complete transcript before acting.
- Bound pending attempts, reassembly and cached reply bytes per source,
  network and globally. Expire incomplete state independently of traffic.
  Never allow duplicate fragments to extend a deadline or redo signing.
- Retry a whole cached flight under the same attempt with bounded
  backoff. There are no selective acknowledgments. Duplicate confirmation
  can recover the identical cached Ready. Never restart indefinitely.

### 6.1 Setup inputs

Use the [shared schedule][schedule] under `broker/3`. Let C and S be the
logical ClientHello and BrokerHello. Use exact complete Probe P and
Cookie B datagrams. Use the same P and B throughout one exchange.

[schedule]: RFC006_protocol-rework.md#shared-transcript-and-key-schedule

```text
commitment = H(D(hello-commitment) || 03 || C)
stamp      = u64(issue time in UTC Unix seconds)
cookie     = stamp || MAC(secret,D(cookie) || P || address || stamp)[0:24]
proof input = SignInput(server-sign,T(P,B,C,S[0:3155]))
server Finished = Finish(server-finished,T(P,B,C,S[0:6528]))
client Finished = Finish(client-finished,T(P,B,C,S))
Tfinal = T(P,B,C,S,F)
```

Here `03` is the single version byte, address is the observed source
and F is the complete type `05` datagram. Repeat the commitment in
every client fragment so the broker can reconstruct P and check the
source-bound cookie before storing any bytes. Require one consistent
challenge tuple. Reject future stamps and ages of 60 seconds or more.
Use the original challenge selected for the first fragment. Ignore
subsequent challenges on this attempt. Compare MACs in constant time.
After reassembly recompute the commitment over C and compare before
encapsulation. Cache one S and one Ready per successful attempt. Never
include packet arrival order or duplicate fragments in the transcript.

For Ready assign a fresh nonzero random channel ID unique among live
and retained channels. Use `K(hs,ready,Tfinal,32)` once with a 24-byte
zero nonce and the first 38 datagram bytes as associated data. Seal
four positive u64 limits in order, maximum age in seconds, idle seconds,
records per direction and plaintext bytes per direction. Check local
caps and apply the smaller limits. Retransmit only the original sealed
bytes. Ready uses no operation sequence. The client installs traffic
state only after checking Ready and local trust. Ignore duplicate Ready
packets after installation. Never reset a sequence or extend a deadline.

**Channel clocks.** Use local monotonic time. At the broker start age
and idle clocks on first issuance of Ready. At the client start both
at first transmission of client confirmation, including time spent
waiting for Ready. Discard a Ready received at or after either local
limit. Reset only the idle clock on a fresh authenticated operation
record sent or accepted locally. Setup retries and duplicate records
reset neither clock. Age never resets. At equality retire the channel
before processing more work. Each side enforces its own earlier limits.

For design background see
[DTLS fragmentation](https://www.rfc-editor.org/rfc/rfc9147.html#section-5.5)
and [UDP sizing](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.2).
Verify the flight encoding and retry budgets before release.

## 7. Protected records and operation ordering

Give each direction independent XChaCha20-Poly1305 keys, nonce base,
record sequence and bounded replay window. Bind the broker protocol,
version, channel, direction, sequence and framing into authenticated
record processing. Keep operation type, RID, roles, registration data,
results and matched addresses inside the encrypted payload. Reject
invalid lengths, wrong sources and unknown channels without replying.

Use an explicit sequence so a lost packet cannot block later records.
Never reuse a key and nonce for different plaintext. Authenticate before
advancing the replay window or processing an operation. Drop duplicates,
invalid tags and records outside the window without changing state.
Budget records and bytes in both directions. Retire keys before sequence
exhaustion or a traffic limit. Apply the authenticated Ready limits.

Start each direction at sequence one. Use the RFC006 service nonce and
`D(record-ad) || direction:u8 || header[30] || Tfinal` as associated
data. The 30 bytes include type, channel ID and transmitted sequence.
Use a 64-record sliding window per direction. Admit a higher authenticated
sequence by shifting the window and marking it received. Within the
window accept only unseen sequences. Never accept zero or wrap. Enforce
the record limit on sequence numbers as well as accepted record count.
Bound plaintext to 1,186 bytes per datagram.

### 7.1 Retries and duplicate suppression

Record replay checks and operation ordering serve different purposes.
A retry of a registration operation uses a **fresh protected record**
with the same operation ID and exactly the original request. A repeated
protected datagram alone cannot cause another mutation. Keep response
correlation separate from packet numbers.

- Bind each operation to its channel, registration and operation ID.
  Serialize mutations per registration. Use ordered request numbers
  within that registration and reject stale, conflicting or out-of-order
  mutations. Never use a client timestamp or cookie as the ordering key.
- Scope creation IDs to the channel. Keep a bounded history of accepted
  creation IDs with a rejection floor so a late create cannot reopen a
  released registration. Reject reuse with different input. Retain
  sufficient replay state until older requests are inadmissible.
- Commit the result with the state transition before replying. A duplicate
  may recover the same authenticated result. Never refresh a lease twice,
  repeat a match, or execute an uncertain operation as a new one if the
  cached result is gone. Return outcome unknown (`08`) if correlation
  is still possible, otherwise stop without asserting non-consumption.
- Bound pending requests, result retention and retry counts. Back off
  with jitter on transient loss. A delayed reply must not revert newer
  state. Isolate invalid operations from other registrations.

**Cached replies.** Cache the logical outcome and original timing
information. For every repeat Registered, Refused, Withdrawn or Matched,
seal the same operation body and correlation tuple under the next
outbound record sequence. Never replay type `07` ciphertext. This applies
even when other registrations have advanced the window. Type `06` Ready
remains an identical cached setup datagram under section 6.1.

## 8. Registration and matching

Follow [RFC010's broker contract](RFC010_rendezvous-tokens.md#82-broker).
Apply [RFC010 §7.4](RFC010_rendezvous-tokens.md#74-service-and-role-binding)
as the sole RID definition. Use the full nonzero 32-byte token as the
MAC key and the authenticated broker service ID in the input. Send the
first 32 bytes of the MAC output. Never shorten the token input, derive
from public identities alone or send the token to the broker. The local
registration retains the expected peer constraints. Never accept a pin
or identity supplied by the broker.

| Operation | Required behavior |
| --------- | ----------------- |
| Register | Carry RID, role, one-time or reusable use, operation ID and applicable invitation fields. Validate the source mapping and quotas before admission. |
| Registered | Return the owner-bound registration reference, observed address, lease and applicable effective invitation deadline and instance. |
| Refresh | Require the same live owner and immutable registration parameters. Renew within all applicable limits. |
| Withdraw | End only the caller's registration. Acknowledge the outcome. A late withdrawal cannot remove a successor. |
| Matched | Return the match ID, registration reference, observed self and validated peer address on each participant's channel. Include the committed operation association and, for invitations, the accepted listener instance and effective expiry. |
| Acknowledge match | Stop delivery retries for this receiver only. The match has already committed. |
| Refused | Distinguish invalid, stale, occupied, unavailable, expired, capacity, quota and unknown outcomes. Retry only eligible transient refusals. |

### Operation encoding

Inside each type `07` record encode exactly one operation. All integer
fields use RFC006 §6.1. The common prefix is 25 bytes.

```text
kind:u8 || create:u64 || number:u64 || operation:u64
```

The client assigns strictly increasing nonzero create IDs per channel.
Start counters at one. Never wrap a counter. Within a channel, a create
ID identifies one registration for its entire lifetime. Keep it fixed
on refresh, withdrawal, replies and match notifications.
Use number one for registration and increment by one per subsequent
mutation of that registration. Use a fresh nonzero operation ID per
request. Retry the exact tuple and body. Replies echo all three numbers.
A Matched notification refers to this receiver's original creation
tuple. Acknowledge it by echoing that tuple and its match ID. This
acknowledgment is idempotent and consumes no mutation number.

Use `ref` for a nonzero 16-byte owner reference from the broker, `addr`
for a six-byte address and `match` for a unique nonzero 16-byte match
ID. Use RFC010 §4.1 role and use bytes. Append the listed fields in order.
Brackets around an invitation suffix indicate conditional presence.
In Matched, role always echoes the recipient's original registration
role. Send `01` to the listener and `02` to the dialer. Each endpoint
compares that byte with its own request before accepting the result.
Self and peer addresses use that same recipient's perspective.
Require the exact body length for each code and original use.

| Hex | Operation | Body after prefix |
| --- | --------- | ----------------- |
| `01` | Register | RID[32], role u8, use u8, [created u64, expiry u64, instance[16] on dial only] |
| `02` | Registered | ref, addr, lease seconds u32, [instance[16], effective expiry u64] |
| `03` | Refresh | ref |
| `04` | Withdraw | ref |
| `05` | Matched | ref, match, role u8, self addr, peer addr, [instance[16], effective expiry u64] |
| `06` | Acknowledge match | ref, match |
| `07` | Refused | reason u8 |
| `08` | Withdrawn | ref |

Use Registered for a successful refresh. Require invitation suffixes
exactly for one-time operations, determined from the original registration.
On one-time creation send both times and no instance. On dial send both
times and the target instance. Responses use the listener's instance
even on a dialer's own reference. Check the original request, channel,
creation tuple, role and all known reference and invitation constraints.
A valid Matched received first establishes the reference for that result
only and completes the operation immediately. No Registered is required.
Never infer a renewable lease or use an invitation instance as an owner ref.
Reject extra or missing fields.

#### Refusal and retry decisions

A definitive refusal describes an operation that did not commit. A
missing cached result is different. Use `08` for uncertainty about a
previous outcome. Silence has the same uncertainty. Never reinterpret
either as a definitive absence. Codes below are hexadecimal.

| Code | Meaning | Client action |
| ---- | ------- | ------------- |
| `01` | Invalid | Stop and report a request error. |
| `02` | Stale | Stop this operation. Never modify a newer owner. |
| `03` | Occupied (busy) | Keep the owner. Back off only for an eligible reusable attempt. |
| `04` | Unavailable | Definitive absence before commit. End an invitation attempt. An eligible reusable route may retry. |
| `05` | Expired | Retire this registration. Never extend or restore an invitation. |
| `06`, `07` | Capacity, quota | Back off within applicable budgets only for a definitive pre-commit refusal. |
| `08` | Outcome unknown | Stop and report uncertainty. Require a new invitation for a one-time attempt. |
| Other | Unsupported | Stop and report a protocol error. |

For a lost response on a live channel retry only the original operation
under section 7.1. A permitted retry after a definitive refusal is a
new operation. Use a fresh create ID on Register. For Refresh or
Withdraw retain the same live owner and use the next mutation number.
For a valid next mutation a definitive refusal consumes its number
once. Stale, conflicting or out-of-order requests never advance the
counter. Never retry against an expired or replaced owner.
An unconfirmed withdrawal remains
uncertain. A match acknowledgment uses only its original tuple and match
ID. No refusal authorizes a second match. Apply RFC010 §5 to one-time
requests, including the live-listener requirement for dial retries.

#### Lease timing

At the broker start the lease at the first successful commit of Register
or Refresh. At the client record the first monotonic send time of that
operation. Use it as the origin for both the returned lease duration
and section 12 renewal interval. A retry retains the original origin.
Cap by channel lifetime and any invitation cutoff. Never move the
absolute invitation expiry. Use positive whole lease seconds, rounded
down to the remaining service budget. Refuse if none remain.

A cached Registered cannot extend the lease. Ignore it after a newer
mutation, terminal match or expiry of the local registration. Discard
a Registered at or after its own calculated lease deadline. A Refresh
reply must also precede expiry of the lease it would renew.
If renewal is due and the lease is still valid, renew immediately.
For example, a 20-second lease
first requested at second 0 with a renewal due at second 10 requires
immediate renewal on acknowledgment at second 12. Its conservative
deadline remains second 20.

#### Match delivery deadlines

At the broker require both registrations live at the atomic match,
strictly before either lease expires. Expiry ends eligibility for new
matches and renewals. Preserve an already committed result separately
for bounded delivery. Start the broker's delivery timer at commit.

At each client use monotonic time and the section 12 match wait W.
Accept the first authenticated Matched strictly before the following
local deadline, even when Registered was lost or reordered.

| Registration | Delivery deadline |
| ------------ | ----------------- |
| Dialer, either use | First Register transmission plus W. Neither retries nor renewal move it. |
| Listener awaiting initial acknowledgment | First Register transmission plus W. A first Registered must also arrive before this deadline. |
| Listener with an acknowledged lease | End of the last timely acknowledged local lease plus W. Only a timely renewal updates the lease end. |

After local lease expiry retain only bounded correlation state for
delivery. Stop refreshing, advertising availability and installing
lease replies. The extra interval permits receipt of a result already
committed by the broker. It grants no right to match or renew. The
client cannot infer the broker's commit time from packet arrival.

Apply earlier channel, invitation and applicable RFC010 discovery
deadlines on both roles. Cancellation, channel retirement, loss of trust
or supersession ends local acceptance immediately. Check these conditions
atomically with delivery. At equality the deadline wins. A timely match
ends this wait and starts section 11 path timing. Ignore all subsequent
lease replies. If the wait expires first, end the operation, ignore late
lease replies and never act on a late match beyond acknowledgment.
A committed invitation stays spent even on lost delivery.

### 8.1 Ownership

Keep at most one live listener and one live dialer per RID and use.
Reject a class change on an existing route. Match only opposite roles.
Prevent an endpoint from matching itself. Bind a registration to the
specific validated channel and a fresh registration instance. The
public invitation instance identifies the target. It gives no authority
to refresh, withdraw or replace the listener.

A newer cookie, matching RID, address, later timestamp or different
channel cannot displace a live owner. Return busy for a competing
same-role registration. Release ownership on withdrawal, match, lease
expiry or retirement of its channel at the broker. Reusable registration
on another channel may have to wait for the prior lease to expire.
Recheck ownership during cleanup. Do not evict active owners to admit
new work. A refused or cancelled registration cannot close the channel.

### 8.2 Invitations

Use [RFC010 issuance and expiry](RFC010_rendezvous-tokens.md#4-invitations)
and its [atomic redemption rules][redemption].
Only the inviting client generates the random token. Enforce an absolute
expiry at most 24 hours from creation and any shorter service limit.
Keep the lease, invitation lifetime and admission window separate.
Expose the effective deadline before sharing. A lease renewal cannot
move the invitation deadline.

Use RFC010's 16-byte registration instance for the invitation link.
Only the service creates that instance for a new listener. Require a
dialer to present the matching instance and deadline with its RID.
For a new dial use unavailable for a missing or retired instance and
expired for a known elapsed deadline. For a retry resolve the original
operation first under section 7.1. Never queue an invitation dial
against a nonexistent listener. After a restart reject
old instances even if a new listener presents the same RID.

Serialize redemption, refresh, cancellation, expiry and owner loss.
At commit require a live listener and a valid dial strictly before the
deadline. Bind both addresses, consume the invitation, retire both slots
and record one outcome atomically before sending either notification.
Cancel or expire first and there is no match. Match first and neither
withdrawal nor a failed handshake can undo it. For each participant
require first valid Matched before both the effective invitation expiry
and its [delivery deadline](#match-delivery-deadlines).
Serialize acceptance with local cancellation. Never
install admission or kick a peer for a late first delivery. Acknowledge
a spent outcome only to stop retransmission. Timely notification allows
path setup and the peer handshake to finish after invitation expiry.
No retry may alter the match ID, instance or deadline.

[redemption]: RFC010_rendezvous-tokens.md#5-registration-and-atomic-redemption

### 8.3 Reusable contacts and notification loss

For a confirmed contact derive the directional token for the listener
from the current pairing generation. A dialer may wait for its matching
listener. Match atomically as above. Retire both slots. Only a reusable
listener may maintain a standing registration automatically. Recheck
current service selection, trust, unsuspended pairing and application
policy before each new instance.

A reusable dialer may start a fresh registration after a transient
failure or retryable Busy within the original RFC010 §9.3 discovery
budget. Require continuing eligibility, backoff, a fresh create ID,
a new match and a fresh CID. If a new socket or channel is required,
scope the create ID to that channel. Never repeat the old punch, extend
the phase, start a standing dial or reuse a consumed invitation.
Re-registration alone cannot change an existing path's
expected identity. Apply section 11.2 when a successor match arrives.

Retain the committed result for both participants within bounded delivery
budgets. Retransmit the **same match** independently to either side until
acknowledged or timed out. Re-seal each retry with a fresh record number.
Permit an authenticated retry of the same operation to recover its
result. Once matched, never answer a repeated create with an instruction
to revive the prior slot. Ignore late lease acknowledgments.

Deliver at most once per channel, registration and match ID. Repeated
notifications can be acknowledged again without a second path attempt,
NAT kick or admission window extension. Never deduplicate solely by IP
or port. Keep the operation association long enough to process a match
that arrives before the registration acknowledgment. A terminal match
wins over a delayed registration acknowledgment.

If the outcome cannot be established, report uncertainty and end the
attempt. A one-time invitation requires a new link. Retrying a reusable
route requires a fresh eligible registration. Neither client nor service
may reopen an invitation because a dialer stayed silent.

## 9. Channel loss and recovery

| Event | Required behavior |
| ----- | ----------------- |
| Packet loss on a live channel | Bounded retry of the same operation under section 7. |
| One lease expires | End matching and renewal. Preserve only bounded delivery of committed results under section 8. Other registrations keep their deadlines. |
| Channel loss or broker restart | Retire the local channel and its outstanding operations. Establish a fresh hybrid channel before registering again. |
| NAT rebinding or broker address change | Revalidate the new address and start fresh setup. No channel migration or transfer of ownership. |
| Unknown trust, pin mismatch, invalid proof or incompatible version | Stop. Never enroll, change role or use a weaker retry in the background. |
| Socket closure | End endpoint operations and report the transport interruption. Apply RFC007 to any peer reconnect. |

Drop packets from an unexpected source. An unauthenticated packet cannot
move an address, retire a channel or change a registration. If a new
mapping is needed, discard the old channel locally. A broker unaware of
the loss may retain its live registrations until timeout. Bound leases
by channel lifetime. Stopping a local task alone does not prove remote
withdrawal.

Recheck the unsuspended confirmed pair, deployment, service preference
and listener policy before restoring a reusable route. Use fresh
registration instances and stagger retries. Never migrate a pending
invitation, restore a consumed one or extend its deadline. Require a
fresh link when the live owner is lost. If a channel cannot support a
requested invitation lifetime, report a shorter effective expiry before
sharing or refuse issuance.

Keep the socket reader running while established RFC008 paths need it.
Loss of broker signaling alone does not close those paths, revoke a
pairing or signal peer closure. An actual socket loss can interrupt
peer transport. Only RFC007 decides logical session continuation after
fresh peer authentication. Never assume that a broker reconnect resumes
peer traffic keys or chat history.

## 10. Endpoint and socket contract

### 10.1 Ownership

`Client.NewEndpoint(conn)` takes ownership of one unconnected UDP socket
on success. It owns the only reader and all broker operations, including
setup. Multiplex only listener registrations on a shared channel.
Give each endpoint exactly one RFC008 consumer of its packet queue,
either one ListenUDP or one DialUDP. Follow section 4 from registration
onward. Do not start a new socket reader for refresh, address discovery,
retries, a match or a peer connection. Closing one dial must leave the
listener and all other dials running.

### 10.2 Registration interface

Expose separate registration handles with cancellation, lease status,
match delivery and explicit closure. Keep local UI identifiers independent
of wire credentials. Expose the complete invitation only for intentional
sharing. Return an authenticated match to its originating registration.
Bound all queues. Never redirect a full queue's result to another caller.
Cancellation must unblock waiting callers even if the network is silent.

### 10.3 Demultiplexing

Keep `KBRK` with a first byte at least `0x10`. Reserve `0x00` for NAT
kicks and `0x01` through `0x0f` for RFC008. Consume broker packets before
path processing. Drop invalid, unexpected, wrong-source and unsupported
broker packets without replying or passing them through as path traffic.
Preserve the source and payload of other datagrams up to 1,500 bytes.
Drop larger packets. Use a bounded queue, initially 256 entries, and
count drops without blocking broker reads.

### 10.4 Read buffers, deadlines and close

Use a **65,536-byte read buffer per socket** on the server and endpoint.
Check protocol size separately after reading. Preserve the server's
backoff on persistent read errors. Only closure ends the endpoint read
loop. Count other errors as transient and back off on sustained failure
under [RFC008](RFC008_udp-path-layer.md). Reset backoff on success.

- `Endpoint.PacketConn()` implements the RFC008 socket contract. Return
  each queued datagram with its original source. A short caller buffer
  truncates the delivered datagram as with UDP.
- Honor deadlines, including changes while blocked and zero to clear.
  Keep path read deadlines independent of the socket reader. Serialize
  shared writes and deadline changes so path deadlines cannot silently
  disable broker traffic. Surface only deadline and closed errors from
  path reads. Support concurrent writes and report the local address.
- Close registrations before closing the listener. Send bounded
  withdrawals where possible. Report an uncertain cancellation if no
  authenticated outcome arrives. Release the socket when the last path
  ends. Closing the endpoint's packet connection closes the endpoint.
  Unblock waiters on shutdown. A single channel retirement must never
  close a socket still serving paths.

## 11. Peer admission and client integration

### 11.1 Match validation

On both roles require the expected broker source, authenticated channel,
valid operation, registration instance, role and fresh match. Require
`Self` to equal the observed endpoint authenticated during channel setup,
including its port. That mapping may differ from the local socket
address. A mapping change requires fresh setup under section 9.
Drop a rejected match before listener admission, a NAT kick or dialing.
Apply the same checks to repeated deliveries.

- Require a unicast IPv4 peer and nonzero ports. Normalize IPv4-mapped
  addresses before local comparisons. Reject a `Peer` equal to `Self`
  or the selected broker endpoint. Compare the full address and port.
  Peers can share an IP.
- Exclude destinations in `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`,
  `224.0.0.0/4` and `240.0.0.0/4`, including `255.255.255.255`. Keep
  controlled loopback tests separate from production policy.
- Reject known subnet-directed broadcast destinations using available
  local network information. Use the actual broadcast subnet prefix.
  A final octet of 255 alone cannot identify a broadcast.
- Configure `AllowPrivatePeers` locally per broker. It defaults to
  `false`. Treat `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and
  `100.64.0.0/10` as one group. Permit a destination in this group only
  when the option is enabled and the authenticated observed `Self`
  address also belongs to the group. The two addresses may be in
  different ranges within it. A public mapping always prohibits such
  destinations. A broker response can never change local policy.
- A match cannot supply a pin, change an endpoint preference or select
  a relay. Never log the RID, peer constraints or matched address pair.

### 11.2 Listener admission and shared addresses

Implement [RFC008 §12.4](RFC008_udp-path-layer.md#124-broker-p2p-admission)
in both Bus and daemon. Keep a bounded set per listener. Start with a
60-second maximum and 64 normalized peer IPs. Bound entries per IP and in
total separately. Expire old entries first. When a new IP needs space,
remove the oldest individual match by local receipt order. Repeat only
until one IP slot is free. Count a shared IP once until its last match
leaves. Serialize inserts to break timestamp ties. Keep registrations
and expiries independent. Reject excess entries at separate per-IP or
total entry caps without weakening an existing identity constraint.

**Match lifetime.** Keep delivery history separate from admission.
Only the first validated delivery can install admission. Serialize
changes per listener. For reusable routes order attempts by local
registration ownership for the same service, direction, identity pair
and generation. Never infer succession from a shared IP, port or RID.
Ignore callbacks from older owners. When a successor match is accepted,
atomically retire its predecessor from admission before installing the
new entry, even across IP changes. Do not remove an independent match.

| Local state | Permitted use | End of admission |
| ----------- | ------------- | ---------------- |
| Available | One new path after a unique match and valid cookie | Claim at path insertion, abandonment, supersession, expiry or eviction |
| Claimed | Only a retransmitted INIT for that same HALF_OPEN path | First valid DATA, path removal or any earlier retirement event |
| Retired | No new path or retry. Preserve any captured constraints. | Retain only bounded delivery history and outstanding path references. |

On failure, cancellation or local punch timeout retire the attempt
immediately. Without a local terminal signal the window bounds waiting.
A successor need not wait out that window. Neither release nor eviction
makes a claimed match available again. Keep retirement callbacks scoped
to the exact registration, match and path. Recheck current ownership
before dispatch. A retry of a retired result cannot reopen admission,
send another kick or replace the new owner's entry.

Check `UDPWithSourceFilter` on every HELLO and INIT, including retries.
Require a fresh authenticated match for the source IP. Allow a different
source port at this check. Bind the RFC008 path cookie to the actual IP
and port. A cookie alone cannot admit INIT after match expiry. Ordinary
traffic never renews admission. Removing a match leaves established
paths and their deadlines intact.

Use [RFC008 §7.1](RFC008_udp-path-layer.md#71-cookie) for the local
cookie secret of each live entry. Before issuing a cookie require a
single available match with no competing live entry. Validation of
a delayed INIT must use that same match. A successor never inherits
its predecessor's secret. Identical notifications keep the original
entry and deadline. Retirement discards the secret without affecting
a path already established.

**Decision.** The IP filter is a preliminary check. At admission of a
new INIT, after cookie validation, take a consistent snapshot of the
live entries for the normalized source IP. For a new path require
exactly one live entry and require it to be available. Decline setup
when ambiguous, even if a port seems to match.
This may delay concurrent contacts behind one NAT. Never merge their
constraints or let an invitation waive another registration's pin.

Bind an immutable local reference to the accepted match ID, registration
instance, role and expected identity constraints, including any required
generation, to the pending path before sending ACCEPT. Revalidate and
claim the same unique entry atomically with insertion after all limits
pass. A failed insertion consumes no match. On a duplicate INIT require
the original live claim and exact pending path. Never rebind to a
new match. Carry the reference through the accept queue and KCP wrapper
to RFC010's expected-peer checks. Use no new wire field or lookup by
current IP at Accept. Reject a missing association on broker paths.

Retirement, eviction or listener re-registration cannot change this
snapshot or terminate an established path. A new path must pass fresh
admission. Recheck live pins, revocation, pairing, suspension and policy
before peer acceptance. An old snapshot cannot override a trust change.

### 11.3 Connecting peers

1. On the first accepted match install listener admission before sending
   a bounded one-byte `0x00` NAT kick to `Match.Peer` through the endpoint.
   The dialer selects [RFC008 broker mode][dial]. Use HELLO retries,
   then the identical INIT under one CID. Never start another path
   or a second kick loop on that match. Report exhausted retries as
   path failure. Require a new match for a reusable route or a new
   invitation after one-time consumption.
2. Use `ListenUDP` and `DialUDP` over `Endpoint.PacketConn()`. No pair
   knock key on the shared broker listener. Keep the separate mandatory
   knock key on dedicated paired direct P2P. Preserve the 10-second
   hole-punch budget after the broker match.
   For automatic rediscovery, limit all setup work to the remaining
   [RFC010 budget](RFC010_rendezvous-tokens.md#93-bounded-rediscovery).
   At expiry stop the attempt without disturbing unrelated registrations.
3. Run the [full peer handshake][peer] over the established path. Apply
   [RFC010 §6][expect] on both roles before their verifiers. The dialer
   checks the listener before disclosing its identity. A match cannot
   approve a peer, create a pairing or authorize continuation.

[dial]: RFC008_udp-path-layer.md#83-client-dialer
[expect]: RFC010_rendezvous-tokens.md#6-expected-peer-and-client-policy
[peer]: RFC007_handshake-v2.md#connection-establishment

### 11.4 Client work

Move Bus and daemon to one broker client and endpoint implementation.
Remove duplicated echo, notification, token assignment and raw KCP
paths. Close registrations on removal. Synchronize handlers, errors,
daemon schemas, UI events and Bus bindings. Report broker trust, setup,
busy, quota, match, path and peer verification outcomes separately.
Keep the TUI's current transport scope.

Use local handles for status and removal. Redact tokens, RIDs, deterministic
handles, invitations, keys and private channel state in logs, diagnostics
and default serialization. Share only explicit invitation links or their
identical QR encoding. Apply the same rules in the server and test logs.

## 12. Resource policy and proposed defaults

Keep independent broker limits. Enforce quotas before charging memory,
asymmetric work, reply bandwidth and registry mutations. Bound live and
pending channels, setup work, retransmission queues, operation history,
match delivery and admission entries independently. Expire stale state
without depending on another packet. Reject excess work without removing
live owners or forgetting required replay state.

| Item | Starting value or decision |
| ---- | -------------------------- |
| Registration lease | 60 seconds, configurable from 20 seconds to 1 hour, capped by channel and invitation deadlines |
| Listener renewal | Half of lease or 30 seconds, whichever is earlier, with bounded jitter before expiry |
| Waiting reusable dialer renewal | 5 seconds with jitter, within the match deadline |
| Broker match wait W | 30 seconds under section 8, separate from setup and path establishment. Bound broker delivery retries by W from match commit. |
| Cookie validity | 60 seconds, rotated local secrets with bounded prior-key acceptance |
| UDP read buffer | 65,536 bytes per socket |
| Live slots | 256 per source IP and 2,048 per IPv4 /24 |
| Registry | 100,000 entries including retained state |
| Recent operation cache | 200,000 entries with independent byte and per-channel caps |
| Listener match admission | At most 60 seconds and 64 IPs, subject to RFC008 measurements |

The lease, timing and capacity numbers are initial budgets for testing.
Do not reuse the old per-X25519 throughput estimates for hybrid setup.
Measure full handshake cost, concurrent reassembly, channel keys, replay
windows, cache retention, registrations behind shared NAT and renewal
bursts after restart. Set finite cookie reply rates, channel age and idle
limits, traffic budgets and per-source, per-network and global work caps
before enabling the protocol. Keep broker limits separate from path and
relay limits. Document configuration defaults and rejection behavior.

## 13. Security model

Under [RFC006 §5.0][model], required broker trust,
registration confidentiality and authenticated matches must survive
loss of classical public-key protection. Require full hybrid verification
on every channel. No classical-only enrollment, registration, refresh
or recovery path is permitted. Target forward secrecy per broker channel
by using fresh hybrid setup and discarding ephemeral secrets. This goal
requires independent review of the final schedule and implementation.

A channel compromise can expose all registrations sharing that channel.
Bound its lifetime and never reuse traffic state. A compromised service
can observe or disrupt matching. Only RFC007 authenticates the peer.
A failure of RFC008's supplementary path protection can affect reachability
without changing the peer or broker trust requirements. Availability,
anonymity and concealment of the operator's own routing observations are
outside this guarantee.

[model]:
  RFC006_protocol-rework.md#50-review-every-guarantee-after-classical-failure

## 14. Release checks

Use real implementations, a controlled clock and an in-memory datagram
network for repeatable loss and reordering. Include loopback integration
and both clients. Extend the
[RFC006 test plan](RFC006_protocol-rework.md#9-test-plan-across-rfcs).

1. Verify one persistent deployment pin across roles and restarts.
   Reject relay proofs in broker setup and the reverse. Check separate
   service IDs, key schedules and replay state. Test missing and changed
   components, first contact, trust cancellation and storage failure.
   Reject legacy `0x01`, reserved `0x02`, any other unsupported version,
   inconsistent versions across fragments and any extra suite field.
   Verify the broker role remains explicit.
   Race first enrollment and replacement against relay setup. A winning
   ready broker can register immediately without a second setup. A losing
   one releases no RID. Keep active peer paths on the shared socket.
   Repeat replacement through an unbound UDP endpoint for an explicitly
   selected installation. Commit its association and pin together.
   Reject a changed binding or an endpoint owned by another installation.
2. Measure complete packet sizes and flight counts. Check response
   budgets before validation. Reorder, duplicate, lose and truncate
   fragments. Test invalid lengths, expired cookies, conflicting pieces,
   setup timeout, cache pressure and late confirmation. Check bounded
   memory and work. No RID may appear before verified readiness.
3. Start many concurrent listener registrations on one endpoint. Check
   one channel setup, independent deadlines, an isolated refusal,
   duplicate suppression, reordered records and exhausted key limits.
   Confirm that only a fresh setup can replace a lost channel.
   Add two concurrent outbound dials. Require three sockets, readers,
   endpoints and channels in total. Close one dial and verify the other
   dial and all listener registrations keep working.
4. Race registration, refresh, withdrawal and match. Check live owner
   protection, stale cleanup, quota accounting, lease expiry and restart.
   Lose each reply independently. Recover one result or report uncertainty
   without repeating a mutation. Deliver a match before the registration
   acknowledgment.
5. Race two invitation redemptions. Cover cancellation, exactly 24 hours,
   deadline equality, a silent dialer, failed verification, restart,
   refresh after consumption and lost replies to both parties. Ensure
   one match and no reactivation. Test paired listener reuse separately.
6. Exercise broker loss with an active peer path and then actual socket
   loss. Test NAT changes, delayed old-channel replies, trust replacement
   and recovery with automatic rendezvous disabled. Preserve independent
   pairings and apply RFC007 session ownership.
7. Exercise transient read errors including 100 in a row, oversized
   datagrams, deadlines during a blocked read, queue overflow and shutdown.
   Verify original sources and payloads through `PacketConn()`.
8. Test both boundaries of every §11.1 range and both opt-in settings
   with public, private and shared-carrier mappings. Include cross-range
   matches, NAT, exact endpoint collisions, known broadcasts outside
   /24 subnets and unicast addresses ending in .255. A rejected match
   must cause no admission, kick or dial.
   Check invalid match addresses, shared public IPs, independent expiry,
   a changed source port, ambiguous associations and eviction between
   HELLO and INIT. Test the wrong identity before the verifier on both
   roles. Confirm that accepted paths outlive admission expiry.
9. At capacity two, admit matches A1, B1, A2 then C1, where A1 and
   A2 are independent routes sharing an IP. Reject ambiguous INIT before
   C1 arrives. Retain A2 and C1. Replace a match between INIT and
   Accept and verify that the original path cannot inherit its
   successor's identity. Check one kick per match.
10. Test delayed first Matched at each expiry boundary, independent
    path delay and cancellation. Race deployment replacement through
    both roles. On failed commit send no RID.
11. Match M1, then rematch the same route and IP after 10 seconds.
    Repeat after success and drop, an abandoned punch and a failure
    known only to the dialer. M2 must admit within its own punch budget.
    Delay M1's delivery retry, INIT retry and cleanup past M2. None may
    claim M2 or change an existing path. Check one claim per match,
    admission refusal before insertion and two independent contacts
    behind one NAT. Restart with a suspended pair and verify no restore.
12. Lose all INITs or all ACCEPTs. Require a new match before another
    CID and a fresh link after one-time consumption. For an eligible
    reusable dial, require a fresh registration, match and CID within
    the original discovery budget. Permit no retry at expiry. Deliver
    M1's first INIT only after M2 replaces it. Verify M2 remains available,
    including when the source port and cookie timestamp are identical.
13. Publish positive and rejection vectors for each flight, context,
    record, RID and operation. Verify redaction, CPU and memory bounds
    and interoperability with the RFC008 and RFC010 integration tests.
14. Encode and decode both one-time Matched bodies in
    [components.json](testdata/v3/components.json). Check each recipient's
    tuple, reference, role and address order. Exercise every refusal
    under section 8, including an unavailable listener, an outcome
    evicted from the cache and silence. Only a definitive refusal
    establishes that the operation did not commit.
15. With zero jitter, send Register at second 0 and deliver a 20-second
    lease at second 12. Renewal was due at 10, so renew immediately.
    The original deadline stays at 20. Repeat for Refresh and discard
    Registered replies arriving at expiry. Delay Ready and verify that setup
    retries never reset age or idle limits.
16. Lose each kind of operation reply in turn. Advance the receive
    window by 64 records on other registrations. Recover the cached
    outcome and tuple in a fresh record without repeating a mutation.
    Duplicate client confirmation must recover byte-identical Ready.
17. Start at second 0 with W = 30 and a 20-second lease. Lose renewal,
    commit at 19 and deliver at 21. Both roles accept once if otherwise
    eligible. Refuse a new match at lease expiry. On separate runs test
    first delivery just before, at and after 30 for the dialer and 50
    for the acknowledged listener. Delay the original broker datagram
    in transit independently of the broker retry window. Repeat before
    Registered on each role with the initial deadline at 30. A late
    Registered cannot install or revive a lease. Repeat with earlier
    cancellation, channel loss, invitation expiry and discovery expiry.

## 15. Implementation order and remaining work

Follow the [RFC006 gates](RFC006_protocol-rework.md#101-review-gates).

1. Independently review setup, forward secrecy, record and replay rules.
2. Implement the codec, admission and channel manager, registry, endpoint
   and socket adapter with their tests. Use the shared deployment signer,
   pin store and role separation from RFC009. Publish and verify vectors.
3. Test operation ordering, match delivery and instance binding with
   RFC010. Finalize the local admission API and error mapping. Benchmark
   section 12 and freeze retry, lifetime, queue and retention budgets.
4. Complete the RFC008 root admission interface and carry the claimed
   match through KCP and core verification before switching either client.
5. Switch the relay service and both clients. Remove legacy code, update
   SPEC, RELAY, daemon documentation and deployment configuration, then
   run the cross-RFC checks.

Defer IPv6, private broker access, channel migration, batching multiple
RIDs in one operation and traffic-analysis resistance. Mandatory hybrid
signaling and safe one-time redemption belong to the initial revision.
