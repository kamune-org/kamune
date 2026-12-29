# Kamune Protocol Specification

**Status:** Experimental

**Suite:** X-Wing, Ed25519 + ML-DSA-65, HKDF-SHA512, XChaCha20-Poly1305

**Authors:** Kamune core team

---

## Table of Contents

1. [Overview](#1-overview)
2. [Terminology](#2-terminology)
3. [Cipher Suite](#3-cipher-suite)
4. [Wire Format](#4-wire-format)
   - 4.1 [Length-Prefixed Framing](#41-length-prefixed-framing)
   - 4.2 [Handshake Frames](#42-handshake-frames)
   - 4.3 [Encrypted Messages](#43-encrypted-messages)
5. [Routes](#5-routes)
   - 5.1 [Route Validation Rules](#51-route-validation-rules)
   - 5.2 [Capabilities and Session Data](#52-capabilities-and-session-data)
6. [Protocol Flow](#6-protocol-flow)
   - 6.1 [Hellos](#61-hellos)
   - 6.2 [Authentication](#62-authentication)
   - 6.2.1 [Fingerprints](#621-fingerprints)
   - 6.3 [Confirm](#63-confirm)
   - 6.4 [Permanent Pairing](#64-permanent-pairing)
   - 6.5 [Communication](#65-communication)
   - 6.6 [Session Teardown](#66-session-teardown)
   - 6.7 [Keep-Alive](#67-keep-alive)
   - 6.8 [Session Continuity](#68-session-continuity)
7. [Encryption and Key Derivation](#7-encryption-and-key-derivation)
   - 7.1 [Transcript](#71-transcript)
   - 7.2 [Hybrid KEM](#72-hybrid-kem)
   - 7.3 [Handshake Secrets](#73-handshake-secrets)
   - 7.4 [Labels and Checkpoints](#74-labels-and-checkpoints)
   - 7.5 [Traffic Keys and Exporter](#75-traffic-keys-and-exporter)
8. [Message Integrity and Replay Protection][integrity]
   - 8.1 [Digital Signatures](#81-digital-signatures)
   - 8.2 [Sequence Numbers](#82-sequence-numbers)
   - 8.3 [AEAD Authentication](#83-aead-authentication)
   - [Inspecting a chat in Go](#inspecting-a-chat-in-go)
9. [Transport Layer](#9-transport-layer)
   - 9.1 [TCP](#91-tcp)
   - 9.2 [UDP (via KCP)](#92-udp-via-kcp)
   - 9.3 [Relay](#93-relay)
   - 9.4 [Connection Contract](#94-connection-contract)
10. [Endpoint Roles](#10-endpoint-roles)
    - 10.1 [Responder Role](#101-responder-role)
    - 10.2 [Initiator Role](#102-initiator-role)
    - 10.3 [Role Summary](#103-role-summary)
11. [Storage and Persistence (Implementation Profile)][storage]
    - 11.1 [Database](#111-database)
    - 11.2 [Database Encryption](#112-database-encryption)
    - 11.3 [Stored Entities](#113-stored-entities)
    - 11.4 [Expiration and Revocation](#114-expiration-and-revocation)
    - 11.5 [Upgrades and Deleted Data](#115-upgrades-and-deleted-data)
    - 11.6 [Sessions Without Persistence](#116-sessions-without-persistence)
12. [Security Properties](#12-security-properties)
    - 12.1 [Confidentiality](#121-confidentiality)
    - 12.2 [Integrity](#122-integrity)
    - 12.3 [Authentication](#123-authentication)
    - 12.4 [Forward Secrecy](#124-forward-secrecy)
    - 12.5 [Post-Quantum Resistance](#125-post-quantum-resistance)
    - 12.6 [Replay Protection](#126-replay-protection)
    - 12.7 [Traffic Analysis](#127-traffic-analysis)
13. [Constants and Limits](#13-constants-and-limits)
14. [Error Conditions](#14-error-conditions)
15. [RFCs](#15-rfcs)
16. [Appendix A. Key-Schedule Vector](#appendix-a-key-schedule-vector)

[integrity]: #8-message-integrity-and-replay-protection
[storage]: #11-storage-and-persistence-implementation-profile

---

## 1. Overview

Kamune connects two peers for real-time, end-to-end encrypted messaging.
The peers can open a direct stream, meet through a UDP broker or exchange
frames through a relay. All three paths run the same peer handshake.
The relay forwards peer frames unchanged, including the clear hellos.
The broker leaves the data path once it has introduced the peers.

<picture>
  <img src="../assets/diagrams/protocol-overview.svg"
       alt="Direct, relayed and broker-assisted peer connections">
</picture>

Each connection starts with four flights (§6). Two clear hellos establish
fresh keys. The peers then prove their identities, verify each other and
agree on a session. Once attached, they sign and encrypt each record (§8).
After a network failure, paired peers can continue the same conversation
over a fresh connection (§6.8). They always repeat the full handshake.

Bus, the terminal client and the daemon share the [Go client][client].
This specification describes the implemented protocol. The [RFCs](#15-rfcs)
define its requirements. [Release validation][release] remains open.

[client]: ../pkg/client/client.go
[release]: rfc/release-validation.md

---

## 2. Terminology

| Term | Definition |
| --- | --- |
| **Initiator (dialer)** | Peer that sends ClientHello. |
| **Responder (listener)** | Peer that answers ClientHello. |
| **Identity** | The complete canonical public encoding of both signing keys. |
| **Pin** | A locally approved identity bound to a contact or deployment. |
| **Connection** | One authenticated exchange with fresh traffic keys and counters. |
| **Session** | A logical conversation with an ID and at most one active local owner. |
| **Attachment** | A local commitment binding one connection to one session. |
| **Pairing** | Mutual authorization for future contact, scoped to two identities and a generation. |
| **Generation** | A fresh 32-byte identifier for a pairing attempt. Zero denotes absence in the handshake. |
| **Deployment** | A service installation with one identity and distinct relay and broker roles. |
| **Carrier** | The stream or relay channel that transports complete peer frames. |

`||` concatenates bytes. `u8`, `u16`, `u32` and `u64` are unsigned
big-endian integers outside protobuf. `field[n]` occupies n bytes.
Offsets start at zero and slice ends are exclusive. Two-digit codes
in byte layouts are hexadecimal. Route numbers are decimal.

---

## 3. Cipher Suite

Each protocol fixes one suite. Reject incompatible versions, incomplete
proofs and alternate encodings. Never negotiate a weaker suite or retry
with a different version after failure.

| Protocol | Version byte | Protection |
| --- | --- | --- |
| Peer | `0x03` | Hybrid mutual authentication and signed, encrypted records |
| UDP path | `0x01` | Cookie, ephemeral X25519 and authenticated packet protection below KCP |
| Relay | `0x03` | Deployment proof and independent protection on each client leg |
| Broker | `0x03` | Deployment proof and protected UDP signaling |

| Purpose | Algorithm | Sizes in bytes |
| --- | --- | --- |
| Peer key exchange | HPKE base mode with X-Wing (X25519 and ML-KEM-768) | Public key 1,216, response 1,120, export 64 |
| Identity proof | Ed25519 followed by ML-DSA-65 | Signatures 64 and 3,309 |
| Record signature | Ed25519 | 64 |
| Transcript, key derivation and Finished | SHA-512, HKDF-SHA512 and HMAC-SHA512 | Digest and MAC 64 |
| Peer encryption | XChaCha20-Poly1305 | Key 32, nonce 24, tag 16 |
| Fingerprints and service IDs | SHA-512/256 with distinct domains | 32 |

<picture>
  <img src="../assets/diagrams/cipher-suite.svg"
       alt="Both public keys and the two required signatures">
</picture>

The [public identity][identity] is exactly 1,986 bytes. At offsets 0
and 1 put `01` for the format and `01` for the identity suite. Append
the raw Ed25519 public key at offset 2 and the raw ML-DSA-65 public
key at offset 34. The 3,373-byte proof contains both signatures over
the same role-specific input in the order above. Use pure Ed25519 and
pure ML-DSA-65 with an empty algorithm context. Require both to verify.

[identity]: rfc/RFC007_handshake.md#canonical-public-identity

---

## 4. Wire Format

### 4.1 Length-Prefixed Framing

TCP and KCP carry `u16(len(frame)) || frame`. The length excludes the
two-byte prefix. A relay Message carries exactly one unprefixed peer
frame. Apply the state-specific size bound before reading the body.
Reject truncation and trailing bytes within a frame.

### 4.2 Handshake Frames

<picture>
  <img src="../assets/diagrams/wire-format.svg"
       alt="Byte widths of the two hellos and encrypted peer frames">
</picture>

The peer version and type each occupy one byte. The first two frames
are clear. The other three carry a fresh random nonce, a fixed-length
ciphertext and a tag. Sizes below exclude carrier framing.

| Flight | Sender | Type | Frame | Bytes | Fields after the header |
| --- | --- | --- | --- | ---: | --- |
| 1 | Dialer | `01` | ClientHello | 1,282 | nonce[32], random tag[32], X-Wing public key[1216] |
| 2 | Listener | `02` | ServerHello | 1,154 | nonce[32], X-Wing response[1120] |
| 2 | Listener | `03` | ResponderAuth | 5,465 | nonce[24], ciphertext[5423], tag[16] |
| 3 | Dialer | `04` | InitiatorAuth | 5,620 | nonce[24], ciphertext[5578], tag[16] |
| 4 | Listener | `05` | Confirm | 238 | nonce[24], ciphertext[196], tag[16] |

Authenticate before parsing encrypted fields. These offsets count from
the first byte of the decrypted plaintext.

| Frame | Offsets and fields |
| --- | --- |
| ResponderAuth | 0 identity[1986], 1986 Ed25519[64], 2050 ML-DSA-65[3309], 5359 Finished[64] |
| InitiatorAuth | 0 identity[1986], 1986 name[65], 2051 app version[33], 2084 request[1], 2085 ID[24], 2109 generation[32], 2141 Ed25519[64], 2205 ML-DSA-65[3309], 5514 Finished[64] |
| Confirm | 0 outcome[1], 1 reason[1], 2 name[65], 67 app version[33], 100 generation[32], 132 Finished[64] |

A text slot contains a one-byte length, that many UTF-8 bytes and zero
fill to its fixed width. Omission fills the slot with zeros. For example,
the app version `1.2` encodes as `03 31 2e 32` and 29 zero bytes.
Reject invalid text or nonzero slack. The optional app version is
informational. Feature selection uses explicit advertisements (§5.2).

### 4.3 Encrypted Messages

A peer record carries only ciphertext and the 16-byte authentication
tag. Its plaintext is a [SignedTransport](../internal/box/box.proto)
protobuf message. All four outer fields use the bytes wire encoding.

| Field | Number | Contents |
| --- | ---: | --- |
| Data | 1 | Exact route payload. Omit for empty data. |
| Signature | 2 | Required 64-byte Ed25519 signature (§8.1). |
| Metadata | 3 | Required serialized Metadata, at most 60 bytes. |
| Padding | 4 | Random bytes chosen after signing. Omit when no padding is needed. |

All four Metadata fields must be present.

| Field | Number | Encoding |
| --- | ---: | --- |
| ID | 1 | String of 26 uppercase, unpadded Base32 characters from 16 fresh random bytes. Require identical re-encoding. |
| Timestamp | 2 | Protobuf Timestamp with seconds from −62,135,596,800 through 253,402,300,799 and nanos from 0 through 999,999,999. |
| Sequence | 3 | Positive uint64 for this direction and connection. |
| Route | 4 | Permitted core enum value (§5). |

Require canonical encoding at every level. Use ascending field numbers,
shortest varints and omitted default scalars. Reject duplicate, unknown
or out-of-order fields. Omit zero Timestamp members. At the Unix epoch
the required nested Timestamp therefore encodes as `12 00`. Check only
its syntax. Use local time for history and expiration. Only the sequence
governs record replay.

Choose a representable plaintext size from §13. Account for the Padding
tag and length varint when filling the gap. Skip sizes that cannot be
encoded exactly. The baseline sender stays at the smallest fitting size
80% of the time and advances one, two or three sizes with probabilities
15%, 4% and 1%, capped at the largest representable size. Receivers
check the encoding and length. See [session padding][padding].

[padding]: rfc/RFC007_handshake.md#session-frame-padding

---

## 5. Routes

| Route | Value | Data |
| --- | ---: | --- |
| `RouteExchangeMessages` | 7 | Application message bytes |
| `RouteCloseTransport` | 8 | Empty |
| `RoutePing` | 9 | Eight random bytes |
| `RoutePong` | 10 | Exact echo of a Ping |
| `RouteSessionData` | 13 | One extension envelope |
| `RouteCapabilities` | 14 | One feature advertisement |
| `RoutePairing` | 15 | One pairing message (§6.4) |

### 5.1 Route Validation Rules

Zero is invalid. Values 1–6 and 11–12 are reserved. Authenticate the
entire record before selecting a decoder. All routes share one sequence
per direction. An invalid core route or malformed Ping, Pong or Close
ends the connection. An invalid operation inside an otherwise valid
pairing, capability or extension record consumes its sequence and leaves
unrelated chat running (§14).

### 5.2 Capabilities and Session Data

```
advertisement = count:u8 || entry[count]
entry         = idBytes:u8 || id || n:u8 || version:u16[n]
envelope      = idBytes:u8 || id || version:u16 || messageType:u16 || payload
```

An identifier contains a namespace, a dot and a feature name, at most
64 ASCII bytes in total. Each dot-separated label starts and ends
with a lowercase letter or digit. Interior hyphens are allowed. Reserve
`kamune.` for standardized features. A publisher can use a name such
as `com.example.whiteboard`. Compare the exact bytes.

Each direction may advertise once per connection, even after chat starts.
Require at most 64 entries in strictly ascending identifier order and
1–16 strictly increasing nonzero versions per entry. Bound the payload
at 8,192 bytes and consume it exactly. The largest valid encoding
occupies 6,273 bytes. Silence differs from the explicit empty list `00`.
The first authenticated attempt spends the opportunity even if invalid.

Once both lists are installed, select the highest common version for
each shared identifier. Require that exact version and a defined nonzero
message type. The remaining bytes are the payload. Before acting, check
current feature availability and any required user consent separately.
Availability changes leave the selection intact. Each extension defines
whether ongoing operations finish, pause or stop. A new connection
starts discovery again. See the
[capability lifecycle](rfc/RFC007_handshake.md#capability-lifecycle).

---

## 6. Protocol Flow

<picture>
  <img src="../assets/diagrams/handshake-flow.svg"
       alt="The four flights and the points where peers commit pins">
</picture>

### 6.1 Hellos

The dialer generates a fresh X-Wing key pair, nonce and random tag for
every attempt. ClientHello contains no identity, session ID or contact
hint. The listener checks the entire hello, encapsulates to the public
key and returns ServerHello with its own fresh nonce. It immediately
follows with ResponderAuth as a separate frame in flight 2. Both peers
use the two complete hellos to start the transcript (§7).

### 6.2 Authentication

1. The dialer opens ResponderAuth and verifies the canonical identity,
   both signatures and Finished. It checks all expected identity and
   fingerprint constraints, obtains any required approval and commits
   the listener pin before disclosing its own identity.
2. The dialer sends InitiatorAuth. Its signatures bind the display name,
   app version, request, ID and pairing generation, including absent
   values. The listener verifies the proof and Finished before applying
   trust policy. It commits the dialer pin before accepting.
3. Both peers recheck the pin before attachment. A committed pin survives
   a later failure to establish the session. A conflict requires explicit
   replacement and verification of the full new identity.

A peer name is a display hint. Neither an invitation nor a successful
service match approves the peer. A caller can learn the listener's
identity before the listener has accepted that caller.

### 6.2.1 Fingerprints

Hash the length-prefixed ASCII domain and full canonical public identity
with SHA-512/256. Use a one-byte domain length. The domains for peers
and deployments are `kamune/fingerprint/1/peer` and
`kamune/fingerprint/1/deployment`. The service ID domains
`kamune/service/1/relay` and `kamune/service/1/broker` are separate.

Render the 32 fingerprint bytes directly as four sentences of eight
bytes each. At positions 0 and 5 in each group, render the byte plus
two in decimal. Use the other six bytes in order as zero-based indices
in the six columns of the [English dictionary][words]. Join tokens with
one space, end each sentence with a period and separate sentences with
a single LF. For example, `0a 00 00 00 00 05 00 00` gives

```text
12 curious foxes quietly carried 7 golden lanterns.
```

Compare all four sentences over an independently authenticated channel.
For peers, compare each person's own fingerprint with the other person's
view of that identity, in both directions. See [verification][english].

[words]: ../pkg/fingerprint/english_v1.txt
[english]: rfc/RFC007_handshake.md#english-fingerprints

### 6.3 Confirm

The listener binds its decision to InitiatorAuth with Finished. Encode
an absent ID as 24 zero bytes and an absent generation as 32 zero bytes.
Only the following combinations can succeed.

| Request | ID slot | Permitted success |
| --- | --- | --- |
| `01` New | Absent | New, with matching generations or both absent |
| `02` Explicit recovery | Absent | Restricted Recovery with different generations and mutual approval |
| `03` Continue or start new | Prior ID | Continue or authorized New under §6.8 |
| `04` Continue only | Prior ID | Continue that session |
| `05` Request fallback | Prior ID | Authorized New when the dialer's record is missing or expired |

| Outcome | Meaning |
| --- | --- |
| `01` New | Attach a fresh session and keep histories separate. |
| `02` Continue | Attach the requested session on a fresh connection. |
| `03` Recovery | Attach a restricted conversation with a fresh ID. |
| `04` Busy | Another owner or pending attempt holds the reservation. Leave it intact. |
| `05` Stop | Reject the request without attachment. |

Require reason `00` except on Stop. Stop reasons are `01` generic
rejection, `02` pairing mismatch, `03` continuation unavailable,
`04` recovery declined and `05` policy refusal. Busy and Stop have empty
text slots. Generic rejection also has a zero generation and conveys no
pairing information. Before verifier approval the listener may send
only a generic rejection. The dialer checks the actual generation in
every current, verified, non-generic Confirm, including Busy and Stop.
Verify Finished even on refusal. A malformed handshake gets no reply.

The listener reserves the result and any fresh ID before writing
success. It must finish the entire write. The dialer requires a complete,
verified success consistent with its request. On each side recheck
ownership, trust, eligibility and cancellation. Atomically install the
session, owner, active checkpoint, any eligible routing root and related
state changes. Only then expose chat or history. Each attachment is
local. Writing Confirm cannot prove delivery or remote commitment.

### 6.4 Permanent Pairing

A verified conversation can remain unpaired. Pairing requires separate
approval from each user for the exact identities, intent and attempt.
Order the two complete identities lexicographically by unsigned byte.
Reject equality. The lower identity coordinates, regardless of who
dialed. The higher identity can ask it to propose.

| Type on route 15 | Remaining fields | Total bytes |
| --- | --- | ---: |
| `01` Request | intent[1] | 2 |
| `02` Proposal | intent[1], generation[32] | 34 |
| `03` Authorization | generation[32], signer[1], hybrid proof[3373] | 3,407 |
| `04` Confirmation | generation[32], signer[1], MAC[64] | 98 |
| `05` Outcome | generation[32], result[1] | 34 |
| `06` Cancellation | generation[32] | 33 |

Signer `01` denotes the lower identity and `02` the higher. Results
`01`, `02`, `03` and `04` mean declined, busy, already paired and
stale. An Outcome never signals success. A zero generation is valid
only on an Outcome or Cancellation for the sole outstanding request
before a Proposal.

Use intent `01` to establish a first pairing and `02` to replace a
mismatched pair after approved recovery. Generate a fresh, cryptographically
random, nonzero 32-byte generation for every attempt. Reject collisions
with current or retained state. Never deliberately reuse or restore a
generation. Discard aborted attempts without storing a generation log.

[RFC010 §7.1][pairing] binds both authorizations to the selected
connection and derives a candidate pairing root from its exporter and
the exact proofs. Verify both authorizations and key confirmations before
committing. Pending work grants no rights. Only the selected live
conversation can gain continuation rights when the pair commits.
A matching pair keeps its existing generation.

[pairing]: rfc/RFC010_rendezvous-tokens.md#71-permanent-pairing

### 6.5 Communication

<picture>
  <img src="../assets/diagrams/message-pipeline.svg"
       alt="Signing, padding and sealing one peer record">
</picture>

After attachment each sender creates metadata, signs it with the payload,
pads the envelope and seals it under its directional key. The receiver
checks the expected sequence, authenticates and verifies the whole
record before dispatch. Chat, controls and extensions follow the same
pipeline. The [Go inspection API](#inspecting-a-chat-in-go) can expose
signed chat bytes and the negotiated features of a live connection.

### 6.6 Session Teardown

An explicit local close or a verified, in-sequence peer Close ends
continuation for that session. Retire the connection keys. A broken
stream, a UDP path close or a relay disconnect alone indicates transport
loss. Detach the owner and preserve any eligible session. Neither event
by itself revokes the pair or erases history.

### 6.7 Keep-Alive

Answer a valid peer Ping with a Pong echoing all eight bytes. Match
outstanding requests by value. Ignore a late or unmatched well-formed
Pong after normal record processing. Expire unanswered requests locally.
Relay Ping and Pong have empty payloads and operate on the relay leg.

### 6.8 Session Continuity

<picture>
  <img src="../assets/diagrams/session-phases.svg"
       alt="Close, transport loss and authenticated reconnect outcomes">
</picture>

#### 6.8.1 Identity and ownership

A new session, including fallback or recovery, uses

```text
ID = Base32(H(D(session-id) || Tfinal)[0:15])
```

Use 24 uppercase `A-Z2-7` characters without padding. Reject collisions
with retained sessions or the requested ID. Continuation keeps the
original ID. Every request carrying an ID requires matching nonzero
generations and a confirmed, unsuspended pair at both ends. Each endpoint
checks the full identities, protocol and generation against its own
ownership record. A requested ID cannot create a missing record.

#### 6.8.2 Eligibility and crashes

Both peers must be less than 24 hours idle and less than seven days from
creation. Measure idle time from the later of successful attachment
and transport end. Equality expires eligibility. A failed attempt
refreshes neither clock. Neither limit interrupts a live connection.

While attached, the current owner periodically checkpoints activity.
On clean detach, record the end and clear the active flag together.
After a crash, preserve the uncertainty of the end time. With reliable
clocks, seven days from creation establishes expiry. Otherwise an unclean
attachment needs a valid checkpoint less than 24 hours old to establish
eligibility. Missing or older evidence cannot establish expiry from idle
time alone. Stop automatic continuation and fallback on uncertainty,
including clock rollback. See [restart rules][crash].

#### 6.8.3 Fallback and a lost Confirm

The default reconnect asks to continue or start new. Either side can
forbid fallback. Only a missing or expired session with retained evidence
of ownership and policy can qualify. Closure or replacement rules still
apply. Before sending a successful fallback Confirm the listener durably
marks A replaced by B and reserves B's outcome together. The dialer
records replacement only with verified attachment.

A retry of A while B is pending or attached returns Busy. After B
detaches or the result becomes uncertain, reject retries of A. Never
use A to create C or silently attach it to B. A lost reply cannot undo
the listener's committed replacement. See [fallback][fallback].

#### 6.8.4 Suspension and recovery

A verified, current generation mismatch suspends any local confirmed
pair. A persisted pair also requires a durable check before the dialer
sends its generation or the listener evaluates the authenticated request.
An unresolved check after restart blocks automatic use.

To recheck agreement, explicitly connect over direct TCP or use a fresh
invitation with New. Require approval at each suspended endpoint. Only
matching nonzero generations and successful local attachment can clear
suspension this way. A real mismatch, including one absent generation,
requires a separate, mutually approved Recovery request. It opens a
restricted conversation without prior history, paired routes or
continuation rights. Re-pairing requires fresh approval under §6.4.

[crash]: rfc/RFC007_handshake.md#eligibility-after-a-crash
[fallback]: rfc/RFC007_handshake.md#fallback-and-a-lost-confirm

---

## 7. Encryption and Key Derivation

<picture>
  <img src="../assets/diagrams/key-derivation.svg"
       alt="From the X-Wing export to the directional traffic keys">
</picture>

### 7.1 Transcript

Use the [shared schedule][schedule] with the [peer checkpoints][points].
Let `H` be SHA-512, `MAC` be HMAC-SHA512, and `Extract` and `Expand`
be HKDF-SHA512, salt first for Extract. `empty` is the zero-length
string. Each purpose below is a literal ASCII suffix.

```text
label(p)     = "kamune/peer/3/" || p
D(p)         = u8(len(label(p))) || label(p)
entry(x)     = u32(len(x)) || x
T(x, ...)    = H(D(transcript) || entry(x) || ...)
K(k,p,c,n)   = Expand(k, D(p) || entry(c), n)
```

Start with the complete ClientHello and ServerHello as separate events.
Each subsequent event is `header[2] || nonce[24] || plaintext`, including
the complete text slots. Exclude carrier prefixes, ciphertext, tags and
retries. A partial event replaces the current event at a checkpoint.
Never append the partial and complete versions together.

[schedule]: rfc/RFC006_protocol-rework.md#shared-transcript-and-key-schedule
[points]: rfc/RFC007_handshake.md#transcript-checkpoints

### 7.2 Hybrid KEM

Use HPKE base mode with X-Wing KEM `0x647a`, HKDF-SHA512 `0x0003` and
export-only AEAD `0xffff`. The listener encapsulates to the dialer's
ephemeral public key. Use `D(kex-info)` for HPKE info. Both peers obtain
the same export from their HPKE context. The peer extract has an empty
mix, including on continuation.

```text
ss = Export(D(kex-export), 64)
hs = Extract(D(handshake-secret), ss)
```

### 7.3 Handshake Secrets

Let `prior` contain the completed events before the current frame.
Use the transmitted nonce and derive one key per encrypted frame.

```text
key = K(hs, keyPurpose, T(prior), 32)
ad  = D(handshake-ad) || T(prior) || header || nonce
```

At each signature or Finished checkpoint take exactly the first n
plaintext bytes for that row. Finished covers both signatures when
present. Verify each proof against the role's authenticated identity.

```text
t              = T(prior, header || nonce || plaintext[0:n])
signatureInput = D(signPurpose) || t
Finished       = MAC(K(hs, finishedPurpose, empty, 64), t)
```

### 7.4 Labels and Checkpoints

| Frame | Key purpose | Signing purpose and n | Finished purpose and n |
| --- | --- | --- | --- |
| ResponderAuth | `responder-auth-key` | `responder-sign`, 1,986 | `responder-finished`, 5,359 |
| InitiatorAuth | `initiator-auth-key` | `initiator-sign`, 2,141 | `initiator-finished`, 5,514 |
| Confirm | `confirm-key` | No signature | `confirm-finished`, 132 |

### 7.5 Traffic Keys and Exporter

After successful Confirm, `Tfinal` covers all five complete events,
including the outcome and the final Finished value.

```text
traffic  = K(hs, traffic-secret, Tfinal, 64)
c2s      = K(traffic, c2s-key, empty, 32)
s2c      = K(traffic, s2c-key, empty, 32)
exporter = K(traffic, exporter, Tfinal, 64)
```

Use `c2s` from dialer to listener and `s2c` in reverse. Pairing and
reconnect routing use distinct purposes under [RFC010][routing]. Retire
connection secrets when their use ends. A session ID never restores
keys, counters or an exporter.

[routing]: rfc/RFC010_rendezvous-tokens.md

---

## 8. Message Integrity and Replay Protection

### 8.1 Digital Signatures

Sign this exact byte sequence with the sender's Ed25519 key.

```text
D(frame-sign) || varint(len(metadata)) || metadata || data
```

Use the shortest unsigned protobuf varint. Take metadata and data from
the original field values without their enclosing tags. Padding is
outside the signature and inside the authenticated ciphertext.

### 8.2 Sequence Numbers

Each direction starts at one and increments by one across all routes.
Serialize sends in wire order. Failure before encryption leaves the
sequence available. Starting encryption spends the sequence. On a
sealing failure or incomplete or uncertain write, retire both keys
immediately. Never retry or send a Close under them.

On receive derive the nonce from the next expected sequence. Check the
tag, outer encoding, padding, signed sequence, signature and route before
advancing. A timeout before any bytes arrive leaves the sequence intact.
Never try adjacent counters. Charge a valid record once even if its
inner operation is declined.

### 8.3 AEAD Authentication

Seal the complete padded protobuf with XChaCha20-Poly1305. Use direction
`01` for dialer to listener and `02` for listener to dialer. `ID` is
the attached session's 24-byte ASCII ID. The version byte is `03`.

```text
nonce = zero[16] || u64(sequence)
ad    = D(record-ad) || 03 || ID || direction || u64(sequence)
wire  = ciphertext || tag[16]
```

The counter and nonce stay off the clear wire. Before sealing or opening,
check both budgets in §13. Count the padded plaintext, excluding the tag
and carrier. An exact fit is allowed. Retire both keys before exceeding
either limit or wrapping the sequence. Further traffic requires a fresh
handshake. Key retirement alone leaves the logical session open.

#### Inspecting a chat in Go

The [client inspection API](../pkg/client/inspection.go) works on the
same event stream as `NextChat`. Use keyed fields when constructing
`client.ChatEvent` literals because the event contains a private field.

**Signed messages.** Call `c.SetSignedMessages(profileID, true)` before
starting a chat. Check the returned error. Each chat handle keeps its
choice across automatic reconnects. Opening any profile, including the
same file again, resets the preference to off.

For an accepted incoming message, `event.SignedMessage()` returns a
detached copy when requested. Otherwise it returns nil. The copy
contains the exact metadata, payload, signing context, signature and
public identity. Its `Verify()` method checks the context and Ed25519
signature even after closing the client or disabling history. Only the
Ed25519 component signs these bytes. Verify trust in the complete peer
identity separately. The signature cannot establish delivery, timestamp
accuracy or completeness of a conversation.

Applications choose whether to keep a copy. To retain the complete
public identity, use `Signer.MarshalBinary()`. Ordinary history and
event JSON omit the signed envelope.

**Capabilities.** Call `c.Capabilities(profileID, chatID, attachment)`
on a live chat. For `StartPaired`, take `attachment` from `RequestID` on
the latest `new` or `continued` event. Use an empty string for other
chat handles. A reconnect invalidates the old attachment even when
`SessionID` stays the same. Discard stale snapshots.

`Local` and `Remote` preserve the advertised order. A nil list means
no valid list has arrived. A non-nil empty list offers no features.
`RemoteSpent` with a nil `Remote` identifies a rejected first attempt.
`Selected` is nil until both lists are installed. It then contains the
highest common version per exact identifier. A peer can advertise
after chat begins, so inspect again when needed. Reading a snapshot
sends no frame and grants no authorization. The shipping clients
currently advertise no extensions. See the
[capability lifecycle](rfc/RFC007_handshake.md#capability-lifecycle).

---

## 9. Transport Layer

### 9.1 TCP

A direct TCP connection carries a reliable ordered byte stream. The
dialer sends the first length-prefixed peer frame. No service identity
or registration is required. Both peers still verify the full identity.

### 9.2 UDP (via KCP)

Bus and the daemon support paired direct UDP and broker-assisted UDP.
The terminal client supports direct TCP and relay connections.

- For a direct paired path, require the configured source and the
  [authenticated knock][knock] before admission.
- For a broker match, use the same IPv4 socket for signaling and the
  peer path. One reader separates broker datagrams from path traffic.
  Check both authenticated endpoints, nonzero ports, inequality and the
  [local address policy][policy] before admission, NAT kicks or dialing.
  Each match authorizes one path attempt.
- Establish the UDP path before allocating KCP state. A cookie checks
  return routability. An ephemeral X25519 exchange establishes packet
  protection. Apply authentication and replay checks below KCP. Disable
  KCP's own packet encryption and forward error correction (FEC).
  Run the full peer handshake over the resulting stream.

[knock]: rfc/RFC008_udp-path-layer.md#74-direct-p2p-knock-policy
[policy]: rfc/RFC011_broker.md#111-match-validation

### 9.3 Relay

TCP, TLS, WS and WSS all carry the authenticated relay protocol. Each
peer separately verifies the deployment and establishes fresh leg keys
before registration. Public access still requires that handshake.
Private access adds a locally provisioned 32-byte endpoint credential.
Keep it out of invitation links. The UDP broker is public.

A one-time invitation constrains the deployment and inviter. The relay
receives the token. A broker receives a derived registration ID. A
committed match spends the invitation even if the peer handshake fails.
A reusable registration requires pairing and local route permission.

Eligible peers use their previous local roles for up to three pool
indices. The dialer advances on a missing or occupied token or a
first-frame timeout. The listener advances only on a stale occupied
slot. If ClientHello times out after the first forwarded Message, the
listener closes the attempt, backs off and restarts at zero within the
original deadline. On expiry or exhaustion, eligible peers can use
bounded stable discovery on the same deployment. The lower identity
listens and the higher dials.
Skip an unavailable pool at startup if the stable direction is enabled.
See [relay and broker operation](RELAY.md).

### 9.4 Connection Contract

Deliver complete peer frames in order. A carrier must bound reads and
report a failed or uncertain write. No carrier can approve an identity,
restore a session or bypass the peer handshake. A terminal protocol
or verification failure stops automatic retries on every carrier.

---

## 10. Endpoint Roles

### 10.1 Responder Role

Reserve capacity for the next stage before starting its work. Release
the preceding slot on transition. Clean up on cancellation, timeout,
failure and shutdown. The [admission budgets][admission] are provisional.

| Stage | Work | Starting budget |
| --- | --- | --- |
| Waiting | Read a bounded ClientHello. | 256 connections, 10 seconds |
| Hello | Validate the hello before expensive work. Keep the caller here through verification of both InitiatorAuth signatures and Finished. | Separate pool of 256, 180 seconds |
| Authenticated | Check the expected identity and verifier decision before committing acceptance. | 16 per attributable source, 150 seconds for verification and 30 seconds to finish |

The first two pools evict from the most represented networks. Enforce
source quotas only with reliable attribution. Bound relayed work even
when no peer source address is available. Earlier stages cannot evict
authenticated attempts. The Go listener limits the authenticated pool
to 256. On a one-time relay leg, the waiting clock starts on acceptance
of authenticated Matched and includes time in the queue. Refuse the
incoming attempt if the waiting pool is full.

[admission]: rfc/RFC007_handshake.md#handshake-admission

### 10.2 Initiator Role

Select the contact, route and session policy locally. Check the expected
deployment and peer independently. Send the approved request only after
verifying the listener. Validate the entire Confirm, including the
permitted outcome and generation, before making the session available.

### 10.3 Role Summary

| Responsibility | Dialer | Listener |
| --- | --- | --- |
| Key exchange | Generates the ephemeral key pair | Encapsulates to the public key |
| First identity proof | Verifies ResponderAuth | Produces ResponderAuth |
| Session decision | Requests a permitted mode | Reserves the result and sends Confirm |
| Attachment | Commits after verified success | Commits after a complete successful write |
| Pairing coordination | Lower identity coordinates | Same rule, independent of role |

---

## 11. Storage and Persistence (Implementation Profile)

<picture>
  <img src="../assets/diagrams/storage-hierarchy.svg"
       alt="Unlocking and validating an encrypted profile">
</picture>

### 11.1 Database

The [built-in engine](../internal/engine/store.go) uses bbolt. Create
exclusively at a fresh location. Reopen checks the selected store
read-only, validates the format, identity and records, then verifies the
same file and contents before writable use. Never adopt an empty file,
replace a failed open with a new profile or accept a pre-opened backend.

### 11.2 Database Encryption

A persistent profile requires a nonempty passphrase. The OS keychain can
remember it at the user's request. The clear header in `kamune/store/3`
contains format bytes `03 01 01 05`, a 32-byte store ID and a 32-byte
salt. The bytes identify the schema, identity format, identity suite
and local layout revision respectively.

1. Derive 32 bytes with Argon2id using the passphrase, salt, three
   passes, 64 MiB of memory and four lanes.
2. Derive the wrapping key with HKDF-SHA512 using the store ID as salt
   and `kamune/store/3/wrap` as info. Unwrap a random 32-byte secret.
3. Derive the data key from that secret using the same HKDF and store
   ID with `kamune/store/3/data` as info. Use 32-byte keys and
   XChaCha20-Poly1305 with a fresh random 24-byte nonce per value.
   Associated data binds the value to its purpose and store. The two
   private signing records also bind the full local public identity.

### 11.3 Stored Entities

| State | Responsibility |
| --- | --- |
| Local identity | Canonical public identity and private signing material |
| Contact and deployment pins | Approved complete identities and their local associations |
| Pair and session records | Generations, routing state, ownership, checkpoints, closure and replacement decisions |
| Client data | Settings, permitted routes and optional history |

A full peer identity belongs to one contact. Reject duplicate enrollments
and ambiguous aliases. Explicit replacement keeps the old history in
a separate read-only archive labeled with the old fingerprint. A full
history preserves saved messages and warns when another cannot be saved.
History never supplies trust, ownership or reconnect rights.

### 11.4 Expiration and Revocation

Continuation expiry leaves the pair and saved messages intact. Revocation
disables paired use and invalidates affected live work. Check owner
and pair revisions before processing delayed callbacks. Keep enough
closure and replacement evidence to reject stale retries (§6.8).

### 11.5 Upgrades and Deleted Data

There is no automatic import or in-place upgrade. Leave incompatible
stores untouched. Create a fresh profile, verify contacts and deployments
again and issue fresh invitations. Deletion from the active profile
cannot guarantee erasure of copies, backups or filesystem snapshots.

### 11.6 Sessions Without Persistence

Incognito creates a separate identity and keeps its state in memory for
the profile lifetime. It follows the same pin, pairing and attachment
rules. Closing the profile discards its state. See the
[storage contract](rfc/RFC006_protocol-rework.md#64-storage-keys).

---

## 12. Security Properties

### 12.1 Confidentiality

The hellos are clear. Handshake authentication frames and all session
records are encrypted. The listener discloses its identity to a caller
that completes the initial key exchange. The dialer discloses its
identity only after approving the listener.

### 12.2 Integrity

AEAD authenticates the padded envelope in its session and direction.
The inner signature covers the exact metadata and payload. A recipient
can retain transferable evidence of those bytes. It cannot establish
timestamp accuracy, delivery or the completeness of a history.

### 12.3 Authentication

Authentication depends on protecting the endpoints and approving the
correct complete identities. A path cookie, deployment proof, service
match and feature offer each have limited scope. Peer trust, pairing
and consent for a particular operation require separate decisions.

### 12.4 Forward Secrecy

Each connection uses an ephemeral exchange. Erase ephemeral and traffic
secrets after use. Continuation repeats the exchange. This property
does not protect saved plaintext or copies retained by a recipient.

### 12.5 Post-Quantum Resistance

The handshake combines X25519 and ML-KEM-768 and requires both identity
signatures. A standalone record signature uses Ed25519 only. It offers
no post-quantum authorship guarantee. UDP path protection also uses
classical keys. End-to-end protection depends on the peer exchange.

### 12.6 Replay Protection

Fresh transcript-bound keys, exact directional sequences and bound
session IDs protect the live stream. There is no peer replay window.
A valid archived signature cannot reinsert a message into a connection.

### 12.7 Traffic Analysis

Fixed handshake sizes and padded records leave timing, direction and
sizes visible. A relay can observe addresses, tokens and matches. A
broker observes endpoints, registration IDs and channel associations.
Registration lengths can reveal role and use. See [metadata exposure][meta].

[meta]: rfc/RFC006_protocol-rework.md#12-metadata-confidentiality

---

## 13. Constants and Limits

| Quantity | Value |
| --- | --- |
| Handshake, excluding carrier | 4 flights, 5 frames, 13,759 bytes |
| Display name and optional app version | 64 and 32 UTF-8 bytes, respectively |
| Session ID and message ID | 24 and 26 uppercase Base32 characters, respectively |
| Padded peer plaintext | 512, 1,024, 4,096, 16,384, 32,768 or 65,431 bytes |
| Largest protected peer record | 65,447 bytes including the tag |
| Directional traffic budget (provisional) | `2^30` records or `2^40` padded plaintext bytes, whichever comes first |
| Continuation window | Less than 24 hours idle and less than seven days from creation |
| Invitation | At most 834 ASCII bytes and 24 hours original lifetime |
| Relay pool and stable discovery (provisional) | Three indices within 30 seconds, then at most 120 seconds for eligible stable discovery |

---

## 14. Error Conditions

| Condition | Action |
| --- | --- |
| Bad handshake framing, proof, Finished or transcript | Abort silently. Never disclose a session decision. |
| Pin conflict or failed expectation | Stop. Require explicit resolution. |
| Busy or Stop in a verified Confirm | Leave the session unattached. Apply the generation checks in §6.8. |
| Failed record authentication, signature, sequence, encoding or padding | Retire the connection without an error or Close frame. |
| Unknown core route or malformed Ping, Pong or Close | End the connection. A malformed Close cannot end the logical session. |
| Invalid pairing operation | Discard affected pending work. Preserve confirmed pairs and unrelated traffic. |
| Invalid or repeated advertisement | Reject the whole attempt. Preserve any installed list. |
| Unselected extension, unsupported operation or denied consent | Reject the operation. Keep unrelated traffic running. |
| Uncertain attachment or unreadable ownership | Block automatic reuse until the state is resolved. |

See [peer error handling](rfc/RFC007_handshake.md#error-handling)
for the boundary between connection failures and operation failures.

---

## 15. RFCs

| Document | Scope |
| --- | --- |
| [RFC006](rfc/RFC006_protocol-rework.md) | Shared decisions, domains, storage and release gates |
| [RFC007](rfc/RFC007_handshake.md) | Peer identity, handshake, records, extensions and continuity |
| [RFC008](rfc/RFC008_udp-path-layer.md) | UDP path admission, packet protection and KCP |
| [RFC009](rfc/RFC009_relay-leg.md) | Relay deployment authentication, registration and forwarding |
| [RFC010](rfc/RFC010_rendezvous-tokens.md) | Invitations, permanent pairing and reconnect routing |
| [RFC011](rfc/RFC011_broker.md) | UDP broker signaling, matching and socket ownership |

Use the [frozen interoperability vectors](rfc/testdata/v3/) with the
[acceptance cases](rfc/RFC006_protocol-rework.md#9-test-plan-across-rfcs).
Tests read these fixtures without rewriting them. The [release validation
map][release] covers live exchanges, native storage checks, measurements
and the separate independent implementation review.

---

## Appendix A. Key-Schedule Vector

Use case `peer.new` in [peer-new.json](rfc/testdata/v3/peer-new.json)
for the complete synthetic inputs, handshake frames and intermediate
checkpoints. The last two values below come from the first dialer chat
record, `peer.c2s.chat` in [peer-records.json][records]. Its sequence is
one. Concatenate lines within each value. Values are hexadecimal except
for the session ID.

```text
T(ClientHello, ServerHello)
71f1df55b387d18f27dfecec68fb83e11cb7a261783133980b9152068d8b26da
88a56894df97c20bd308ad3f032d10c443a580fd98dba75a0844cb65591d6877

ss
e48b5f8b52a8678b04703cad40801bcb0a070fbcb1e6362d764a1e445c1735ac
4aaff4a99dabf1975918845d0571fe4e5675cd9911b2d70c7da491681f7ae508

hs
1f14f53ac67914da4a461d1d730b83445e5465cdb8d441e07b30e536596b801c
9c12a610a931de3daff2a31e81536c3ab0e6d1388d1ca4e44361181ef2faa553

Tfinal
cecbbe6852706f029e89de55eccecfdfa586d3845ba187e63816294a45bb80e7
f1e6a5c26842be82d9657c332c41153895aa4e08c4afb3804b3e597dfb728af3

traffic
107298dfe961915bde8296bdf372ded31d234feecd50fb9b8f2c54af8016216b
fac3761d13a6637599fc081f4d29ddcf0e963d043a6134bd114af2e7009b1db7

c2s
ebcf84a6171d407bd3ccf6dfb264d45c8859f57b3f074c5291aad27098f68433

s2c
161a8071c30e13aaf9f0687976946959ad66d70fc722f3384bd6835b685f792c

exporter
3dfc694881a85de42f41ad0033c45b240f9d4da5c6a0123623c24272be521b94
daab4422d1f914584dc982984a959b99b34e6d83adab67d7c6bd1f6cb13c0d8f

ID (ASCII)
KDWH3W6LP7ZB6RZNXC56RTME

nonce
000000000000000000000000000000000000000000000001

ad
176b616d756e652f706565722f332f7265636f72642d6164034b445748335736
4c50375a4236525a4e5843353652544d45010000000000000001
```

[records]: rfc/testdata/v3/peer-records.json
