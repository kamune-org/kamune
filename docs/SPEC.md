# Kamune v3 protocol specification

**Experimental.** Bus, the terminal client and the daemon use peer
version `0x03`. The Go application entry point is
[client.New](../pkg/client/client.go). The v2 root API, peer
resumption secrets and automatic database upgrades have been removed.

[RFC006](rfc/RFC006_protocol-rework.md) defines the shared contracts.
RFC007 through RFC011 define the individual protocols. This guide maps
the implemented paths to those specifications. The
[release checks](rfc/RFC006_protocol-rework.md#101-review-gates)
remain open. The [archived v2 specification](SPEC-v2.md) applies only
to previous installations.

## Versions and framing

| Protocol | Version | Framing |
| --- | --- | --- |
| [Peer](rfc/RFC007_handshake-v2.md#fixed-handshake-frames) | `03` | TCP and KCP prefix each frame with its two-byte big-endian length. A relay Message holds one unprefixed peer frame. |
| [UDP path](rfc/RFC008_udp-path-layer.md#17-compatibility) | `01` | RFC008 datagrams protect KCP packets. |
| [Relay](rfc/RFC009_relay-leg-v2.md#6-two-message-handshake) | `03` | TCP, TLS, WS and WSS carry the same inner handshake and protected records. |
| [Broker](rfc/RFC011_broker-v2.md#5-setup-over-udp) | `03` | UDP signaling shares a socket with the peer path. |

Versions are hexadecimal and independent. Each fixes one suite. Reject
any incompatible version or missing mandatory component. Never retry an
older protocol after a failure. The UDP path version remains `01`.
A cookie checks return routability. Ephemeral X25519 establishes path
keys for packet protection before KCP starts. FEC is off. Peer
authentication and message confidentiality depend on the full peer
protocol even after a successful path handshake.

## Identity and verification

The [canonical identity](rfc/RFC007_handshake-v2.md#canonical-public-identity)
is exactly 1,986 bytes. The first two bytes are `01 01`, followed by
the raw Ed25519 key (32 bytes) and ML-DSA-65 key (1,952 bytes). A hybrid
proof requires both signatures over the same commitment, in that order.
Reject alternate encodings and incomplete proofs.

Pin the complete identity. Peer fingerprints, deployment fingerprints,
relay service IDs and broker service IDs use
[distinct domains](rfc/RFC006_protocol-rework.md#62-domain-assignments).
For manual approval compare all four [English sentences][english] over
an independently authenticated channel. Check both directions. A display
name, service match or invitation alone cannot approve an identity.
An explicit replacement requires verifying the new identity.

[english]: rfc/RFC007_handshake-v2.md#english-fingerprints

## Peer handshake

Every connection uses fresh ephemeral X-Wing keys and four flights.
Each row below is a separate frame. Sizes exclude the carrier. The
[wire layout](rfc/RFC007_handshake-v2.md#wire-layout) specifies all
offsets, slots, signature inputs and padding rules.

| Flight | Sender | Type | Bytes | Content |
| --- | --- | --- | ---: | --- |
| 1 | Dialer | `01` ClientHello | 1,282 | Clear nonce, random tag and ephemeral public key |
| 2 | Listener | `02` ServerHello | 1,154 | Clear nonce and X-Wing response |
| 2 | Listener | `03` ResponderAuth | 5,465 | Encrypted identity, both signatures and Finished |
| 3 | Dialer | `04` InitiatorAuth | 5,620 | Encrypted identity, name, optional version, session request, generation, both signatures and Finished |
| 4 | Listener | `05` Confirm | 238 | Encrypted outcome, reason, name, optional version, generation and Finished |

```text
Dialer                                          Listener
  |---------------- ClientHello ------------------->|
  |<--------------- ServerHello --------------------|
  |<--------------- ResponderAuth ------------------|
  | Verify and commit listener pin                  |
  |---------------- InitiatorAuth ----------------->|
  |                  Verify and commit dialer pin   |
  |<--------------- Confirm ------------------------|
```

The dialer verifies the listener and commits the pin before disclosing
its own identity. Each side rechecks its pin before attachment.
A committed pin survives a failed session attempt. A caller can learn
a public listener's identity before the listener accepts it. A malformed
handshake ends without a reply. See
[admission](rfc/RFC007_handshake-v2.md#handshake-admission)
and [error handling](rfc/RFC007_handshake-v2.md#error-handling).

### Key schedule

Use the [shared schedule][schedule] with the [peer transcript][transcript].
HPKE base mode uses X-Wing, HKDF-SHA512 and export-only AEAD. The
listener encapsulates to the dialer's fresh public key. The 64-byte
export enters the peer handshake extract with an empty mix. Hash each
ordered, length-framed transcript event once with SHA-512. Exclude
carrier prefixes. Each encrypted handshake frame has its own random
24-byte nonce. Check the exact frame size and authenticate before
parsing any plaintext.

The final transcript binds the session outcome. Derive the directional
traffic keys and connection exporter from this exchange. Pairing and
reconnect routing use separate exporter purposes. Discard connection
secrets at retirement. A session ID never restores key material.

[schedule]: rfc/RFC006_protocol-rework.md#shared-transcript-and-key-schedule
[transcript]: rfc/RFC007_handshake-v2.md#transcript-checkpoints

## Session records

Every route uses the same [signed envelope](../internal/box/box.proto).
The Ed25519 signature covers the frame domain, shortest unsigned varint
length of the metadata, exact metadata bytes and payload. Metadata
contains a fresh message ID, timestamp, sequence and route. Check
[canonical encoding](rfc/RFC007_handshake-v2.md#session-metadata)
before dispatch.

Seal the padded envelope with XChaCha20-Poly1305. Each direction starts
at sequence one and advances by one across all routes. The nonce is 16
zero bytes followed by the big-endian 64-bit sequence. Associated data
binds the record domain, version, session ID, direction and sequence.
Only ciphertext and the 16-byte tag travel inside the carrier. Verify
authentication, signature, sequence and route before acting on a record.

- Plaintext buckets are 512, 1,024, 4,096, 16,384, 32,768 and 65,431
  bytes. The largest protected record is 65,447 bytes.
- The provisional [directional limits][limits] are `2^30` records and
  `2^40` padded bytes. An exact fit is valid. Retire both keys before
  exceeding either budget and run a fresh handshake for further traffic.
- A recipient can retain signed bytes. Standalone Ed25519 evidence
  neither proves the entire history nor provides post-quantum authorship
  assurance. See [signed message access][signed].

[limits]: rfc/RFC007_handshake-v2.md#traffic-key-limits
[signed]: rfc/RFC007_handshake-v2.md#signed-message-access

### Inspecting a chat in Go

The [client inspection API](../pkg/client/inspection.go) works on the
same event stream as `NextChat`. Use keyed fields when constructing
`client.ChatEvent` literals. The type now has a private field. Its JSON
representation and the daemon schema are unchanged.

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
[capability lifecycle](rfc/RFC007_handshake-v2.md#capability-lifecycle).

## Pairing, continuation and recovery

First contact can use a direct connection or a [one-time link](RELAY.md).
Both peers must approve [permanent pairing][pairing] separately.
Each attempt uses a fresh random nonzero 32-byte generation. Check
against available and retained state. Discarded attempts confer no rights.

A new logical ID encodes 15 derived bytes as 24 uppercase unpadded
Base32 characters. Continuation retains the ID after a fresh handshake
and agreement on the full identities, pairing generation, ownership and
eligibility. Each endpoint requires less than 24 hours idle and less than
seven days since creation. Equality expires eligibility. These clocks
govern reconnects and never end a live chat.

[Session decisions][decisions] distinguish continuation, new sessions,
restricted recovery, busy and stop. A missing or expired record permits
a new session only under the requested fallback policy. A generation
mismatch requires explicit recovery. Never infer acceptance from a lost
Confirm or a service match. Preserve [atomic local attachment][attach],
including when the previous connection ended in a crash.

[pairing]: rfc/RFC010_rendezvous-tokens.md#71-permanent-pairing
[decisions]: rfc/RFC007_handshake-v2.md#session-decisions
[attach]: rfc/RFC007_handshake-v2.md#local-attachment

## Local storage and migration

Keep the old executable, configuration and database together, separate
from v3. Leave the old database in place. Start with a fresh profile,
verify each contact and deployment again and issue new invitations.
There is no import or upgrade path.

Persistent profiles require a nonempty passphrase. Saving it in the OS
keychain is optional. The [built-in engine](../internal/engine/store.go)
checks format and identity before writable reopen. Creation is exclusive.
Incognito uses a separate in-memory identity. A failed reopen cannot
create a replacement profile.

Each full peer identity belongs to one contact. An explicit identity
replacement keeps the old history in a read-only archive labelled by
its fingerprint. A full history preserves existing messages and warns
when a new one cannot be saved. History cannot establish trust or grant
reconnection rights. See [storage boundaries][storage].

[storage]: rfc/RFC006_protocol-rework.md#64-storage-keys

## Interoperability

Use the [frozen Go vectors](rfc/testdata/v3/) with the
[acceptance cases](rfc/RFC006_protocol-rework.md#9-test-plan-across-rfcs).
Start with `components.json` and `english.json`. Check `peer-new.json`,
`peer-outcomes.json` and `peer-records.json` before pairing, reconnect
and service vectors. Normal tests read the fixtures without rewriting
them. Release validation also requires live exchanges, native storage
checks, performance measurements and independent implementation review.
See the [release validation map](rfc/release-validation.md) for the
corresponding tests, CI jobs and open release gates.
