# RFC: Protocol Rework Before v1.0 (Overview)

**Status:** Draft. Architecture and wire contracts recorded. See
[section 10.1](#101-review-gates) for review and validation requirements.

**Target:** Next incompatible protocol revision before v1.0

---

## 1. Summary

**Decisions for the next protocol**

1. Every required security guarantee must survive loss of classical
   public-key security. Never downgrade a peer or service handshake.
   Each protocol version fixes one mandatory cipher suite. No handshake
   carries a suite selector or negotiates algorithms.
2. Give each peer one identity with two independently generated signing
   key pairs, Ed25519 and ML-DSA-65. Verify both signatures on every
   connection. Keep ephemeral X-Wing for peer key establishment.
   Keep the four flights, the existing ClientHello layout and listener-first
   authentication. Use peer version `0x03` with one fixed size per
   handshake frame type and authenticated zero padding. Each peer may
   omit its application version. It is informational when present.
3. Keep the Ed25519 signature over each peer frame's data and metadata
   inside session AEAD. Both checks are mandatory. Session security must
   hold even if Ed25519 contributes no protection. Send random nonces on
   encrypted handshake frames. Derive session frame nonces from the
   sequence in each direction and omit them from the wire.
4. Start with a new database, new identities and no inherited trust.
   Leave old databases untouched.
5. Share a one-time invitation for the first chat through a service.
   Applications choose the default lifetime within a protocol maximum
   of 24 hours. Every invitation includes the inviter's full fingerprint.
   Reserve QR codes for invitation links. Automatic rendezvous requires
   an unsuspended confirmed pair. Applications choose when to use it. Pairing
   lasts until explicit revocation or a change to either peer's identity.
   Start over if pairing is interrupted.
6. Give each deployment one hybrid identity and fingerprint. Authenticate
   the relay and broker independently and let clients select each service
   separately, even when both use the same identity.
7. Treat all transports as untrusted. Keep RFC008's ephemeral X25519
   path exchange and packet protections. The peer handshake provides
   end-to-end security over UDP just as it does over TCP.
8. Use one fixed 1,986-byte public identity format for peers and
   deployments. Version it independently of the handshake. Use SHA-512/256
   over the complete identity with a domain label for its kind.
   Display the full fingerprint as four sentences, initially in English.
   An identity card shows only those sentences and an optional display
   name. Compare the complete fingerprint and pin both public keys.
   Verify again explicitly if either key changes.
9. Applications choose which trust mechanisms to support. Allow a user
   to explicitly trust a specific deployment recommended by an already
   verified peer. Never grant trust automatically through a recommendation.
10. Keep the logical session ID across eligible reconnects. Authenticate
    the same confirmed pair afresh. Use fresh keys and enforce forward
    secrecy per connection. Retire peer resumption secrets and binders.
    Defer per-message ratcheting and post-compromise recovery to RFC004.
11. Keep frame verification mandatory. Give applications optional access
    to verified signed messages. Applications decide whether to retain
    or export them.
12. Protect peer identities and message metadata from passive observers
    and forwarding services. Section 12 defines the limits for routing,
    correlation and listener identity disclosure.
13. After mutual authentication, each peer may send one optional
    `RouteCapabilities` advertisement per connection, with no deadline.
    Advertised support and selected versions stay fixed. Applications
    may change feature availability at any time. Core messaging never
    waits for an advertisement.
14. Carry standardized Kamune and application-specific extension messages
    in a common envelope on `RouteSessionData`. Use the same namespaced
    textual feature identifier on both routes. Advertise explicit version
    lists and select the highest version both peers offer for each feature.

The goal covers both passive recording for later decryption and active
impersonation by a quantum-capable adversary. It covers first contact,
reconnects, data and control frames, direct UDP, relay access, rendezvous and
broker signaling. A hybrid peer key exchange alone covers only part of this
goal. A capability is unavailable until its entire path meets the policy.

### 1.1 Decisions to keep and change

The table applies those decisions to the five drafts. See
[section 5](#5-decisions) for the rationale,
[section 10](#10-implementation-plan) for the order of work and
[section 12](#12-metadata-confidentiality) for metadata confidentiality.

| Owner | Keep | Change before integration |
| ----- | ---- | ------------------------- |
| [RFC007](RFC007_handshake-v2.md) | Four flights, ClientHello layout, listener-first authentication, ephemeral X-Wing, transcript, key confirmation, verifier, logical session ID, exporter and RFC002 signed frames | Replace peer PSK resumption with fresh authentication of the same confirmed pair. Bind both signing keys to one identity. Require both handshake signatures. Apply the live frame guarantees in section 5.3. |
| [RFC008](RFC008_udp-path-layer.md) | X25519 path keys, cookies, source checks, rate limits, replay window and KCP | Finish the broker P2P integration using the same path layer. Document transport degradation separately from peer security. |
| [RFC009](RFC009_relay-leg-v2.md) | Generated access keys, pin store, address parser, ephemeral hybrid exchange | Pin the deployment identity. Require a hybrid proof for the relay role before releasing a token, even over verified TLS. |
| [RFC010](RFC010_rendezvous-tokens.md) | Directional 32-byte tokens, service binding, expected-peer checks and reconnect exporter | Use one-time invitations and verified pair state in place of signing-key conversion. |
| [RFC011](RFC011_broker-v2.md) | Cookies, quotas, ordered registration and one socket reader | Authenticate the broker role under its deployment identity before registration. Give the broker its own channel and service ID. |

### 1.2 Scope and status

Section 2 describes the [v2 baseline](../SPEC-v2.md) at `fa3e404`.
[SPEC](../SPEC.md) documents the experimental v3 implementation.
Sections 5, 6 and 12 define its requirements. Sections 9 and 10 cover
testing and implementation.
The wire assignments target interoperable prototypes. The shared
schedule, proof inputs and state transitions still require independent
review and interoperability testing before release.

The guarantee depends on authentic distribution of pins, protected endpoints,
sound randomness and correct implementations. It excludes traffic analysis,
availability, endpoint compromise and data already disclosed. A relay still
sees routing information and a broker still sees matched addresses. A public
listener can still reveal its identity to a connecting party. Outer services
such as DNS, proxies and TLS termination may observe connection metadata.

## 2. Current Behavior

This section records the original v2 baseline. File names refer to
`fa3e404`. The v3 clients and services no longer implement these paths.

**Peer handshake** (SPEC §6). Four flights, `ver` `0x02`. The dialer sends
ClientHello in the clear. Its 1,282 bytes contain
the protocol version, frame type, random nonce, random reserved tag and
a fresh X-Wing public key. ServerHello is also clear. ResponderAuth,
InitiatorAuth and Confirm are encrypted. The relay leg still uses
`pkg/exchange`. The peer handshake (`hsframe.go`) uses X-Wing for key
establishment and Ed25519 alone for identity proofs. Session frames carry
Ed25519 signatures over metadata and data in `serde.go`.
The library version is `0.9.0`.

**Resumption.** Version `0x02` uses a per-role secret during a full
handshake. The next revision retains logical session IDs across eligible
reconnects and retires those secrets. See section 5.5.

**UDP.** The root, Bus and daemon use the RFC008 path layer for plain UDP
and direct P2P. It checks return routability and authenticates KCP packets
with ephemeral X25519-derived keys. Broker P2P still uses raw KCP in Bus
and daemon. See `udp.go` and RFC008 §18.

**Relay leg** (SPEC §9.3, RELAY.md "Protocol" and "Authentication Modes").
`relayconn` runs `exchange.Initiate` against the relay's `exchange.Accept`.
This exchange has no persistent relay identity. If a relay password is set,
the client sends it in an `Auth` frame (`pb.Frame` field 6), then sends
`Register`. A relay-generated token is 16 bytes, a listener-chosen one
32 bytes. Clients can add TLS (wss, tls) and
pin the relay certificate: `relayconn` pinning, the bus `?pin=` address
parameter, the daemon `relay_pin` field and the TUI fingerprint field.

The original `relayleg` package exists. The active v2 dialer and
listener still use `pkg/exchange`.

**Rendezvous and broker.** The current static relay tokens derive from
public identity keys. Reconnect tokens depend on X25519. Broker
registrations carry a token and public key in the clear, and the client
cannot authenticate the broker from the match notification.

## 3. Motivation

The current peer handshake uses a hybrid key exchange and relies on
Ed25519 alone to identify the signer. Kamune needs authentication that
survives loss of classical public-key security on every supported path.
Peer verification, service enrollment, pairing and reconnects must meet
that requirement together.

The [implementation review](../RED_TEAM_REVIEW.md) documents the earlier
baseline. Section 9 defines the evidence required for this revision.

## 4. How the Parts Fit Together

### 4.1 Layers

The peer handshake authenticates peers end to end over any `kamune.Conn`.
It owns identity disclosure, the verifier, session keys and the exporter.
A successful relay, broker or path exchange cannot approve a peer.

| Path | What must finish before sensitive traffic flows |
| ---- | ---------------------------------------------- |
| Direct TCP | Peer handshake before application data |
| UDP and direct P2P | RFC008 address validation and X25519 path setup before KCP, then the full hybrid peer handshake over KCP. |
| Relay | Authenticate the pinned relay and confirm hybrid traffic keys before sending a token. Run the peer handshake over the paired channel. |
| Broker P2P | Authenticate the pinned broker and establish hybrid traffic keys before registration. Run the UDP path and peer handshakes after a match. |

The path layer authenticates packets under its own keys. Until the peer
handshake completes, a path alone proves no identity.
RFC011's `Endpoint` remains the sole reader of a broker punch socket. It
delivers path packets through `Endpoint.PacketConn()`. The broker cannot
supply a peer pin or replace the configured relay.

### 4.2 First chat and reconnect

1. Alice verifies the deployment under section 5.2 and asks her client
   for an invitation. The client opens a listener with a fresh random
   single-use token. Alice shares the link privately with Bob as text
   or a QR code. It identifies the service and carries Alice's fingerprint
   and the token. The pair secret and relay access key stay out of the link.
2. Bob verifies the deployment before redeeming the invitation. Alice's
   invitation alone cannot establish trust in the deployment. For a relay
   the service joins the two connections. For a broker it returns a match
   and the peers establish the UDP path. Neither outcome verifies Alice
   or Bob.
3. Alice proves her identity first. Bob checks both proofs, the invitation
   fingerprint and any pin. He verifies Alice through an independent
   channel if needed. Only after approval does Bob send his own identity
   and proofs. Alice verifies Bob before accepting. After mutual approval,
   the clients confirm and save the pair state described in section 5.5.
   If pairing is interrupted, Alice shares a fresh invitation to try again.
4. If both applications use automatic rendezvous for a later connection,
   they derive matching directional tokens for the chosen service and
   check each other's stored identity automatically.
   They run the full hybrid handshake and verifier. If both agree to
   continue the session, they keep its ID and history with fresh connection
   keys. They can also start a new session without another invitation.

### 4.3 Relation to earlier RFCs

- **RFC001** remains superseded. RFC007 replaces v2 peer PSK resumption
  with logical session continuity in the next revision.
- **RFC002** (signed metadata, merged) remains the description of v2 frames.
  Keep its signature coverage in the next protocol. Section 5.3 defines
  the role of the signature alongside session authentication.
- **RFC003** (sequence replay window, withdrawn): duplicates and gaps stay
  fatal to the connection. A network interruption alone cannot revoke
  pairing or close the logical session.
- **[RFC004](RFC004_double-ratchet.md)** owns future ratcheting and
  post-compromise recovery. Its draft depends on retired v1 handshake
  inputs and X25519-only updates. Revise it separately to use a dedicated
  RFC007 exporter purpose and require hybrid public-key updates. Any
  recovery guarantee must still hold under section 5.0.
- **[RFC005](RFC005_message-fragmentation.md)** must replace its R12
  minor-version check with a standardized file-transfer capability.
  Revise its §4.1 to carry transfer messages inside the common extension
  envelope on `RouteSessionData`. The recipient still approves each offer.

## 5. Decisions

### 5.0 Review every guarantee after classical failure

Assume Ed25519, X25519 and classical certificate signatures still run but
provide no security. Assume ML-DSA, ML-KEM, the symmetric primitives and
the random source remain secure. Consider both recorded traffic and active
impersonation during a new connection. Include pin enrollment, recovery,
reconnects and transport changes in the review.

For each guarantee, the owning RFC must explain what still enforces it
under those assumptions and classify the outcome.

| Outcome | Acceptance rule |
| ------- | --------------- |
| Unaffected | The guarantee still holds. Required protections must meet this bar whenever the operation succeeds. |
| Degraded | Only a supplementary benefit is lost or an optional path becomes unavailable. Identify the loss and preserve every required check. |
| Defeated | An operation can succeed without a required guarantee. Block release of that design. |

| Decision | Expected outcome and condition |
| -------- | ------------------------------ |
| Peer identity and session keys | Unaffected if the complete identity was verified independently, both proofs are required and fresh X-Wing keys protect each session. |
| Forward secrecy per connection | Later disclosure of identity signing keys must leave recorded traffic from earlier connections confidential. Each handshake needs fresh ephemeral hybrid secrets and timely disposal of obsolete keys. |
| Fingerprint verification | Unaffected if the comparison covers both keys and the independent channel remains authentic. Relying solely on a classical signature to authenticate a shared fingerprint would defeat first-contact verification. |
| Metadata confidentiality | Section 12's confidentiality requirements must hold without classical TLS or UDP path protection. Routing information, timing, sizes, the inferences in §12.2 and the stated listener exposure remain observable. |
| Live peer frames | Unaffected for confidentiality, integrity and ordering under the session keys and sequence checks. Degraded for separate evidence of authorship under Ed25519. |
| Feature advertisement | Unaffected under the session frame guarantees. Missing or incompatible features can limit optional functionality. No advertisement may alter mandatory protection or grant permission. |
| Session continuity | Unaffected if both peers require fresh hybrid authentication of the same confirmed pair. The ID selects the session. Continuation makes no claim about possession of previous secrets or message delivery. |
| Invitations and pairing | An exposed invitation may cost a match. It must never approve a contact. Only mutual verification can establish a pair. |
| Relay and broker | Unaffected only if service trust and signaling survive independently of classical TLS. A classical-only enrollment path would defeat service authentication. |
| Explicit trust delegation | Unaffected if the recommending peer was already verified, the recommendation arrives through an authenticated hybrid session and the user approves that specific deployment. The user relies on the peer to identify the right deployment. |
| UDP path | Degraded. Assume loss of path packet integrity, replay protection, authenticated path closure and KCP header privacy. Delivery may fail. Peer authentication and the confidentiality, integrity, ordering and replay checks of accepted session frames must remain unaffected. |

Loss of security and loss of implementation support have different effects.
An unavailable required algorithm stops the operation. A successful check
cannot establish whether a classical algorithm is still trustworthy.
There is no runtime switch to skip a required signature.

### 5.1 Hybrid protection and a fresh start

1. **Require hybrid protection.** Use both classical and post-quantum
   components for peer and service key establishment. Require both
   signatures for identity proofs and for any operation that authorizes
   a new long-term credential. A frame signature cannot approve a key
   change, grant trust or authorize a weaker suite. Secret-key
   operations such as AEAD, HKDF and relay access binders remain symmetric.
   No PSK, wrapper or admission check substitutes for hybrid authentication.
2. **Make a clean break.** Assign new versions to changed protocols,
   signing contexts, KDF domains, share formats, pins and storage.
   Authenticate the protocol and version in each transcript to bind the
   suite under section 6.1.
   Reject missing, unknown, duplicate, mixed or legacy components before
   accepting a proof. No negotiation down, legacy retry or insecure mode.
   A new session must use the same mandatory suite and expected identity.
   This applies across transport switches and automated reconnects.
3. **Start fresh.** Every persistent client uses a new database path, marker
   and keychain namespace. Generate a new local identity and storage keys.
   Never upgrade, overwrite or silently reset an existing legacy database.
   An explicitly supplied old path fails with a clear error before writes.
   Carry over no keys, history, contacts, approvals, pins, resume secrets,
   pair state, reconnect roots, tokens or settings. Verify all contacts
   and deployments anew. Generate one fresh identity per deployment.
   Refuse legacy service keys, access secrets and configurations.
4. **Protect local secrets.** Cover private identity keys, pair
   state and reconnect credentials with the storage encryption policy.
   Persistent clients require encryption and a nonempty passphrase.
   There is no unencrypted v3 store. A password does not acquire the
   entropy of a generated key. Saving it in the OS keychain is optional.
   This protects the passphrase under the OS account's access policy.
   An application with access to that item can unlock a copied database.
   Incognito state must stay in memory. Avoid secrets in logs, exports,
   telemetry, addresses and crash diagnostics.

### 5.2 Peer and deployment identity

**Peer suite.** Keep ephemeral X-Wing (ML-KEM-768 + X25519) for key
establishment. Generate one Ed25519 and one ML-DSA-65 signing key pair
independently for each peer identity. Require both for authentication.
Retain SHA-512, HKDF-SHA512 and XChaCha20-Poly1305 with 256-bit keys.
Use the Go standard library and the existing
[AEAD package](https://pkg.go.dev/golang.org/x/crypto/chacha20poly1305).
Never convert identity signing keys into agreement keys.

**Decided.** ML-DSA-65 is the only ML-DSA parameter set for peer and
deployment identities. Require Ed25519 and ML-DSA-65 together on every
identity proof and critical credential authorization. Reject any other
parameter set without negotiation or retry. ML-DSA-65 and the ML-KEM-768
component of X-Wing both target NIST category 3. The larger signature
affects handshake size without increasing ordinary session frame size.

See [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) for the primitives.
[Go 1.27](https://go.dev/doc/go1.27) includes ML-DSA.
[Go HPKE](https://pkg.go.dev/crypto/hpke#MLKEM768X25519) implements the
draft hybrid KEM. Freeze its exact encoding and vectors before release.
[RFC 9794 §5](https://www.rfc-editor.org/rfc/rfc9794.html#section-5)
distinguishes hybrid confidentiality from hybrid authentication. These
references do not certify Kamune's protocol composition.

**One identity, two keys.** Peers and deployments share the fixed
[RFC007 identity format](RFC007_handshake-v2.md#canonical-public-identity).
Encode format version `0x01` and identity suite ID `0x01` as one byte
each, followed by the raw 32-byte Ed25519 public key and the raw
1,952-byte ML-DSA-65 public key, in that order. Reserve `0x00` as invalid
for both identifiers. Reject every other combination in this revision.

Use the same 1,986 bytes in authentication transcripts, verified pins and
fingerprint inputs. Check the full pin on every reconnect. Changing either
key changes the identity and requires explicit verification. A name or
truncated hint cannot identify a peer.

**Independent versions.** The identity format describes how to read
the public identity. The handshake version describes the exchange.
Authenticate both in the transcript. A handshake-only upgrade that keeps
the identity format, identity suite and keys leaves pins and fingerprints
unchanged. This does not import legacy v2 identities or relax section 5.1.

**Optional application version.** Each side independently chooses whether
to disclose its software release on each connection. Treat the value as
encrypted, authenticated metadata supplied by the peer. An absent or
different release has no effect on protocol acceptance, session
continuation, identity verification or pairing. The wire version
determines the mandatory suite. Never infer feature support from a
release number. See
[RFC007](RFC007_handshake-v2.md#optional-application-version).

**Peer handshake order.** Keep these four flights on every transport,
including reconnects. Clear and encrypted refer to the peer
protocol, regardless of any outer transport protection.

| Flight | Direction | Peer frames |
| ------ | --------- | ----------- |
| 1 | Dialer → listener | Clear `ClientHello` with a fresh ephemeral public key |
| 2 | Listener → dialer | Clear `ServerHello` followed by encrypted `ResponderAuth` with the listener's identity, both signatures and Finished |
| 3 | Dialer → listener | Encrypted `InitiatorAuth` with the dialer's identity, both signatures, Finished, request mode, pairing generation and any prior session ID |
| 4 | Listener → dialer | Encrypted `Confirm` with the session decision, listener pairing generation and Finished on every outcome |

**Fixed handshake frames.** Assign one exact wire length to each peer
handshake frame type per protocol version. Apply it to all transports
and reconnects. Pad unused plaintext bytes with zeros inside the
authenticated encryption. Reject incorrect lengths, invalid field
boundaries and nonzero padding. Use the same size for every Confirm
outcome and for InitiatorAuth with or without a continuation request.
See [RFC007 framing](RFC007_handshake-v2.md#fixed-handshake-frames)
for exact sizes and validation. Session records use separate rules.

**Handshake nonces.** Send a fresh random 24-byte AEAD nonce with each
encrypted ResponderAuth, InitiatorAuth and Confirm. Keep handshake keys
separate from session traffic keys. The clear hello nonces and reserved
tag have their own fields and do not consume session sequence numbers.

**Peer ClientHello.** Keep the existing 1,282-byte frame layout, excluding
transport framing. The first two bytes are `03 01` in hexadecimal.
Reject the previous peer version `0x02` even though the layout matches.

| Offset | Bytes | Field |
| ------ | ----- | ----- |
| 0 | 1 | Peer protocol version `0x03` |
| 1 | 1 | ClientHello frame type `0x01` |
| 2 | 32 | Fresh random nonce |
| 34 | 32 | Fresh random tag |
| 66 | 1,216 | Fresh ephemeral X-Wing public key |

Include the entire frame in the transcript. Accept any 32 bytes at
offsets 34–65. The random tag has no admission or identity semantics.
Never put a fingerprint, long-term key, signature, name, application
version, token or session ID in ClientHello. Use the same layout and
fresh randomness on reconnect.
The listener cannot identify a paired contact from ClientHello.
Apply peer-specific checks to the authenticated identity in InitiatorAuth.
Section 12 describes what each party learns. These rules cover the peer
handshake. RFC009 and RFC011 specify their own service exchanges.

**Handshake admission.** Keep separate waiting, hello and authenticated
stages. Bound concurrent work before encapsulation and signing. Require
both initiator signatures and Finished before granting authenticated
status. Re-measure the
[RFC007 budgets](RFC007_handshake-v2.md#handshake-admission) with hybrid
proofs. Admission never substitutes for verifier approval.

**Hybrid proofs.** Both signatures cover the same role-specific transcript
commitment. Include the protocol, version, complete signer identity,
fresh exchange and all preceding flights. Bind both identities in the
completed peer transcript and key confirmation. Verify both proofs, check
any expected identity, then run the verifier. Authenticate the responder
before disclosing the initiator identity. Keep these checks on reconnect.
Never reuse one signature in a different protocol, role or suite. Use the
proof order in section 6.1, the functions in section 6.2 and the
transcript checkpoints in each owning RFC.

Keep the Finished checks. Bind the requested mode, any session ID and
the listener's decision into the transcript at their respective flights.
Confirm the outcome before attaching the connection to a session. Never
authorize early application data. Section 5.5 defines eligibility.

**Forward secrecy per connection.** Every handshake uses fresh ephemeral
X-Wing key material and derives separate traffic keys for each direction.
Discard ephemeral private keys, shared secrets and
intermediate handshake secrets as soon as their use ends. Never persist
traffic keys. Discard them when the connection ends. Keep pairing secrets
separate from traffic keys.

Later disclosure of long-term signing keys alone must not reveal past
traffic. This applies independently to each connection, including those
sharing a session ID. Exposure of a live traffic key may reveal earlier
and later frames under that key in its direction. This
revision promises no recovery within that connection. Stored copies of
messages depend on local storage protection.

**Trust on first contact.** Applications choose which trust mechanisms to
support. Allow securely provisioned pins and full fingerprint comparison
over an independently authenticated channel. For deployments, also allow
explicit trust delegation as described below. Each supported mechanism
must meet section 5.0. If none establishes trust, stop the connection.

Keep unverified imports separate from verified identities. A first
connection, a digest in an untrusted URL, a successful TLS connection,
an invitation or a PSK alone cannot enroll or replace a key. Remove
Auto-Accept. A mismatch stops the connection.
Never rotate a pin automatically. Require explicit re-verification of the
entire new identity before replacement. Invalidate dependent state when
the replacement succeeds.

**Explicit trust delegation for deployments.** An already verified peer
may recommend a specific relay or broker deployment over their authenticated
hybrid session. The recommendation identifies the deployment and its
complete fingerprint. The recipient must explicitly approve relying on
that peer for that deployment. No separate comparison with the operator
is required. Approval grants no standing authority over other deployments,
future recommendations, key changes or peer identities.

The approved fingerprint is the expected identity for the service
handshake. Check both deployment signatures, the full fingerprint and
the requested role. Confirm the service keys before releasing a token or
registration. Pin both public keys after successful verification. A
recommendation cannot overwrite a pin or select another service role.
See [RFC009 replacement](RFC009_relay-leg-v2.md#replacement-across-roles)
for explicit replacement through either service.

**One fingerprint per identity.** Use one textual representation across
all clients. Each peer independently compares the entire fingerprint
against the one computed locally from the presented identity. Never
accept a partial match. Remove emoji fingerprints, generated pseudonyms
and alternative text formats.

**Identity card.** The card is a shareable visual presentation of the
four sentences with an optional display name. The name has no authority.
Changing it leaves the fingerprint and trust status unchanged. The card
contains no QR code, public keys, connection details or invitation token.
Sharing it neither creates an invitation nor starts a connection.

A user can verify a fingerprint independently before connecting. During
the handshake, check both proofs and match the locally computed digest
against any expected fingerprint. A mismatch stops the connection.
Only pin the complete keys after verification. Receiving a card alone
never creates or replaces a pin.

For peers, persist the independently verified full identity under
[RFC007](RFC007_handshake-v2.md#peer-pin-commit) before relying on it.
Keep that pin after remote refusal or a lost Confirm. A failed write
stops setup. A pin by itself grants no pairing or session rights.

**Fingerprint format.** Use SHA-512/256 and four sentences for both
peer and deployment identities. Ship English first.

1. Apply [SHA-512/256](https://pkg.go.dev/crypto/sha512#Sum512_256) to
   the exact domain prefix and canonical identity in
   [section 6.2](#62-domain-assignments). Exclude handshake and application
   versions, handshake suite, service IDs and enabled roles. Keep SHA-512 and
   HKDF-SHA512 in the handshake.
2. Read the 32 digest bytes in order as four groups of eight. Each group
   produces one sentence. Each word position has a fixed dictionary of
   256 words. All 1,536 English words must be distinct across the six
   dictionaries. Both number positions use the same range. All clients
   use the same versioned English lists and template. Use plural nouns
   and past-tense verbs.

   `number adjective noun adverb verb number adjective noun`

Future languages may define their own versioned lists and grammar.
Each must preserve all 32 bytes in a deterministic, reversible encoding.
For manual comparison, both people select the same language and version.
Changing the display language leaves the digest, stored keys and
verification status unchanged.

Use [RFC007's English dictionaries and rendering rules][english].
Both count positions map byte values 0–255 to numbers 2–257.
The [shared example](testdata/v3/english.json) renders as follows.

[english]: RFC007_handshake-v2.md#english-fingerprints

> 12 curious foxes quietly carried 7 golden lanterns.\
> 43 brave sailors carefully opened 19 wooden boxes.\
> 86 tiny rabbits happily collected 32 purple flowers.\
> 24 clever monkeys suddenly discovered 15 hidden caves.

**One identity per deployment.** Each installation of `kamune-relay`
generates one Ed25519 key pair and one ML-DSA-65 key pair and persists
both. The relay and broker in that installation share those long-term
signing keys and one fingerprint. Enabling or disabling a role leaves
the identity intact.
Separate installations generate independent identities, even under one
operator. This applies to relay-only and broker-only installations too.

The deployment pin covers the complete identity. Bind the service role
separately in the signed transcript, signature context, key schedule and
service ID. Each role authenticates its own fresh hybrid exchange with both
signatures. Never share ephemeral secrets, traffic keys, replay state or
rendezvous tokens across roles. Confirm the intended role and its keys
before releasing a token, registration identifier or match data.

One fingerprint simplifies enrollment. Replacement or compromise of the
deployment signing identity affects both roles. On replacement, invalidate
old state for both roles at that deployment. On enrollment or replacement
adopt only the winning freshly authenticated service channel under the
new pin revision. Require separate fresh authentication for the other
role. Keep peer pairings and independent peer paths. If a retired relay
leg carried a peer stream, report a transport interruption.
An operator who needs independent key rotation must use two deployments.

Replace the static X25519 DHKEM and shared `ExtractShared` API. Keep the
optional generated 32-byte relay access key and binder for access control.
No passwords. TLS and WSS can protect the outer connection independently.
The inner protocol enforces the same checks on every carrier.

### 5.3 Handshake signatures and session frames

**Decided.** Keep the [RFC002](RFC002_signed-metadata.md) Ed25519
signature inside the encrypted envelope on every peer session route,
including chat, ping, pong, capability advertisements, extension messages
and close. ML-DSA-65 signs handshake proofs and critical credential
authorizations. Ordinary frames carry one
64-byte signature ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html)).
Relay records, broker datagrams and UDP path packets have their own rules.

1. Sign the exact encoded metadata and data with the peer's Ed25519 key.
   Cover the message ID, timestamp, sequence and route. Keep
   `SignedTransport.Signature` and use the `peer/3` purpose `frame-sign`
   from section 6.2, separate from all hybrid authorizations.
2. Seal the entire envelope, including the signature and padding, with
   directional session AEAD. Use fresh traffic keys on each handshake.
   Bind the protocol, session, direction and sequence to the authenticated
   record. Keep the signed sequence inside the encrypted envelope.
3. Authenticate the AEAD before decoding the envelope. Require a valid
   frame signature under the Ed25519 key from the verified hybrid identity.
   Check the next sequence and allowed route before advancing state,
   delivering data or acting on a control frame. Reject any failed check,
   including a missing signature. Never retry with fewer checks.

**Generation agreement.** The coordinator proposes a fresh generation
on the encrypted pairing route. Later handshakes compare it inside
InitiatorAuth and Confirm. Never expose a generation in a clear hello.
It provides a consistency check only. An automatic connection must stop
on disagreement. See [section 5.5](#55-pairing-and-reconnects).

**Session nonces.** Derive the 24-byte nonce from the sequence under
each fresh directional key. All routes in one direction share one
counter, starting at one. The receiver uses the next expected sequence.
Transmit neither a nonce nor a clear sequence number. Never reuse a
sequence under a key, even after a failed write. End the connection
before counter wrap or a key usage limit. A continued session starts
fresh counters only under fresh keys. See
[RFC007](RFC007_handshake-v2.md#session-frame-nonces) for failure handling.

**Padding and key limits.** Pad every session route to a permitted
bucket inside the AEAD. Count all records and padded plaintext bytes
against separate budgets for each directional key. Before either limit
would be exceeded, retire the connection. Continue only after a fresh
handshake. Review the bucket distribution and key limits in RFC007.

**Error handling.** End the connection if framing, authentication or
sequence checks fail, the route is unknown or a keepalive or close
message is malformed. Once a record passes the outer checks, consume
its sequence exactly once. Reject an invalid capability advertisement
or extension operation without interrupting chat. A failed connection
alone cannot assert a logical close or revoke pairing. See
[RFC007 error handling](RFC007_handshake-v2.md#error-handling).

**Security boundary.** The signature is mandatory on the wire and
supplementary in the security argument. Even granting no security to
Ed25519, the hybrid handshake, session AEAD and sequence checks must
protect live traffic. A valid signature alone never authenticates a
session, a contact or a stored credential.

**Optional capabilities.** After mutual authentication, each peer may
send at most one bounded `RouteCapabilities` advertisement during the
connection. There is no deadline. Silence leaves the peer's support
unknown. Every implementation recognizes this core route, even if it
advertises nothing. Keep capabilities out of all four handshake flights.
Use route 14 and the RFC007 bounds of 8,192 bytes, 64 identifiers and
16 versions per identifier. The largest valid encoding is 6,273 bytes.
Reject the whole list on any malformed or repeated entry. An invalid
first advertisement uses the sender's opportunity. Reject a second
advertisement without changing the first.

**Feature identifiers.** Use one lowercase ASCII identifier of at most
64 bytes, including the namespace and dots. Reserve `kamune.` for
standardized features such as `kamune.file-transfer`. Application
publishers use reverse-domain names such as `com.example.whiteboard`.
Match the complete identifier byte for byte without normalization or
case folding. Keep version numbers separate from the name. A namespace
grants no trust or authority. See the
[RFC007 naming rules](RFC007_handshake-v2.md#feature-identifiers-and-versions).

**Feature versions.** For each advertised identifier, list the versions
offered on this connection as strictly increasing, nonzero unsigned
16-bit integers. Gaps are allowed. Each peer independently selects the
highest number present in both advertised lists for that exact name.
No further round trip is required. Never assume support for an unlisted
version. See [RFC007](RFC007_handshake-v2.md#feature-version-selection).

Ignore well-formed unknown entries. A feature requires a common version
in both advertisements. Once selected, its version stays fixed until
disconnect. Clear advertisements and selections on every reconnect,
even when the logical session continues.

**Availability and consent.** The advertisement describes protocol
support. Applications may enable or disable an advertised feature
without renegotiating it. Each extension defines how to report temporary
unavailability and handle active operations. Check authorization for
each operation independently. No capability or availability change
grants consent, changes trust or weakens the mandatory suite. See
[RFC007](RFC007_handshake-v2.md#capability-lifecycle).

**Extension messages.** Use `RouteSessionData` for the common extension
envelope. Carry the full textual identifier and the single selected version
in every message. Reject a different version before dispatch, even if both
peers support it. The feature defines its message types and payloads.
Keep these fields inside the signed, encrypted session frame. Extension
messages cannot advertise capabilities or override core protocol rules.
Adding a feature requires no new core route. See
[RFC007 routing](RFC007_handshake-v2.md#session-routes-and-extension-envelope).

**Signed message history.** After all receive checks succeed, the core
library lets an application obtain the original signed message envelope
on request. Preserve the exact signed metadata and payload bytes, the
signature, its signing context and the public key used for verification.
Never expose session secrets through this interface. This choice requires
no negotiation and leaves the wire format and verification rules unchanged.

Applications decide whether to discard, retain or export signed messages.
The default [chat history](../../pkg/client/v3_history_integration.go)
stores ordinary local records without signed envelopes. Verification
requires no persistent history.

Anyone with the signed bytes, signing context, signature and public key
can check the signature while Ed25519 remains trustworthy. A recipient
can keep a copy, so Kamune cannot promise deniability. A valid signature
does not establish that a history is complete or a sender's timestamp
is accurate. It provides no durable post-quantum proof of authorship or
guarantee of protection after traffic-key compromise.

### 5.4 UDP and broker setup

**Transport independence.** Treat every `kamune.Conn` as untrusted,
including TCP, UDP/KCP, relay and custom transports. A transport may
expose, alter, replay, reorder or drop bytes and interrupt delivery.
The peer protocol must enforce its own identity checks, confidentiality,
integrity, replay protection and forward secrecy. Never derive peer
session keys or trust decisions from a path key or source address.
Return routability can inform admission and resource accounting only.

**UDP decision.** Keep [RFC008](RFC008_udp-path-layer.md) for plain UDP,
direct P2P and broker-assisted P2P. Retain its ephemeral X25519 exchange,
cookies, source filtering, admission limits, packet AEAD, replay window
and authenticated path close. Keep the existing packet layout and
1,232-byte UDP payload ceiling. No second hybrid exchange is required.

These checks stay mandatory in the path implementation. Their protection
is supplementary under section 5.0. Losing it may expose KCP headers or
interrupt a connection. A path close is a transport event. Only a verified
peer session frame can signal an authenticated peer close. A retry on
another transport must preserve the expected identity and full suite.

**Broker signaling.** A broker uses UDP to carry its own service protocol.
It handles registrations and match information before any peer session
exists. Require a separately authenticated hybrid channel to the broker
for registration, notifications, refresh, replacement and withdrawal.
Use fresh ephemeral hybrid secrets and discard ephemeral private keys
after setup. The resulting peer path still uses RFC008.

When setup carries the identity and both signatures, budget 5,359 bytes
per signer before framing and other fields. This includes both one-byte
identity fields and 5,357 bytes of raw keys and signatures. The
[ML-DSA-65 key and signature](https://pkg.go.dev/crypto/mldsa#pkg-constants)
take 1,952 and 3,309 bytes. Ed25519 adds 32 and 64 bytes respectively.
Measure bytes, latency and memory for new sessions and reconnects.

Peer flights run over the established KCP stream. Broker setup runs
directly over UDP. RFC011 §6 splits the two logical hellos into two
and seven bounded datagrams respectively. Budget retransmission,
reassembly memory, timeouts and bytes sent before address validation.
Measure CPU and memory limits separately from RFC008 path setup.

### 5.5 Pairing and reconnects

**Decided.** First contact through a relay or broker requires a one-time
invitation even when both people have exchanged public identity cards.
A direct connection can also establish a pairing after mutual verification.

**Automatic rendezvous.** Unsuspended confirmed pairs can meet through
a mutually selected service without a separate agreement or a new
invitation. Each application decides when to listen or dial, for
which contacts and through which verified services. Pairing alone never
starts a listener, registers a token or contacts a service. Applications
can keep using one-time invitations or direct connections instead.
Stopping registration leaves the pairing and identity pins intact.
A reusable relay token identifies one waiting slot. At first forward
release that slot and keep the stream under its own owner. This lets
several chats reconnect through one stable route under RFC010 §8.1.

**Invitation links and QR codes.** Every invitation link carries the peer
protocol version (`0x03`), transport, service endpoint, one-time token and the
inviter's full 32-byte fingerprint. Reserve QR codes for invitations.
The QR code encodes exactly the link offered for copying. Copying and
scanning share the same token and expiry.

Reject a missing or malformed fingerprint. Check it locally against the
inviter's proven handshake identity before disclosing the dialer's
identity. Stop on any mismatch with the link, an independently verified
fingerprint or a stored pin. A match with the link alone cannot approve
the inviter. Never send the inviter's fingerprint to the relay or broker
as part of invitation redemption. Parse the link locally. Register the
token over the verified relay channel or derive the broker registration
identifier locally and register only that identifier. Never forward the
whole link to either service.

**Privacy trade-off.** Anyone who sees multiple invitations can link
them by the public fingerprint, even after expiry. We accept this for
the current revision. The one-time token still requires private sharing.

**Invitation lifetime.** An unused invitation expires at most 24 hours
after creation. Each application chooses its default. The protocol sets
no default. Services may impose a shorter lifetime. Reject requests for
unlimited validity or more than 24 hours. Enforce the deadline in the
inviting client and at the service. Copying a link, retrying registration
or refreshing a broker registration cannot extend the original deadline.

**Redemption.** Scope a fresh 32-byte random token to the service and
invitation purpose. Show the effective expiry and allow cancellation.
Reject a match at or after the deadline. Consume the invitation atomically
on the first successful match. The inviter must accept the authenticated
match notification before its local deadline. A late notification leaves
the invitation spent. After timely acceptance the handshake runs under
its own timeouts even past expiry. A replay cannot displace
the match or reopen the listener. A silent dialer cannot cause a consumed
invitation to become valid again. RFC010 defines the atomic match
event for each service. Expiry before a match, cancellation or failed
verification requires a new invitation. A link holder can consume the
invitation but cannot approve a peer. Redact invitations in logs,
diagnostics and exports.

On the broker both roles must accept Matched within the applicable
invitation and [delivery limits](RFC011_broker-v2.md#match-delivery-deadlines).
Lease expiry ends matching and renewal. Delivery of an earlier commit
may still complete without creating a lease or extending any deadline.

**Pairing confirmation.** The fourth flight, Confirm, completes the
peer handshake on success. It cannot establish a pairing on its own.
When establishing a new pairing, derive a fresh pairing secret from the
peer session exporter. Bind it to the suite, both complete identities in
canonical order and a fresh random nonzero 32-byte generation identifier
chosen by the coordinator. Bind it to both hybrid authorizations.
Require mutual approval and confirmation of the same generation before
enabling automatic rendezvous. Only the live session selected for pairing
can acquire an initial reconnect root at that commit.
Keep pending state in memory only. Never give the pair root to a service.
Reconnecting with a confirmed pairing leaves its generation intact.

**Interrupted pairing.** Abort incomplete attempts on refusal, timeout
or interruption before mutual confirmation. Discard pending secrets.
Never resume a pending pairing or reuse a consumed invitation. Require
a fresh handshake and generation with a new service invitation or
direct connection. Invalidate older chats for pairing requests.
After mutual confirmation a drop alone permits saving the pair without
associating the session. Serialize cancellation with local commitment
under [RFC010 §7.1][pair-races]. Retain independently verified pins.
They cannot establish pairing on their own.

[pair-races]: RFC010_rendezvous-tokens.md#simultaneous-pairing-attempts

One client may save a confirmed generation while the other loses the
final confirmation or its local state. A local record alone cannot
restore the missing state. If the peers lack a matching confirmed
generation, they must pair again. Allow a fresh restricted conversation
only through explicitly approved
[RFC007 recovery](RFC007_handshake-v2.md#pairing-generation-agreement).

**Suspension.** Before checking a persisted generation, durably mark
the attempt under RFC010. Resolve that marker atomically with the
outcome. A failed suspension write must leave detectable uncertainty
across restart. Block automatic use until explicit resolution. On
verified current disagreement retain the confirmed record and pins.
Suspend the affected generation under
[RFC010 §7.3](RFC010_rendezvous-tokens.md#73-lost-state-and-re-pairing).
Stop automatic work, paired routing and continuation across failed
recovery and restart. Reject stale work without changing a newer pair.
A fresh explicit New check can clear suspension if the peers already
agree and the user approves. Otherwise require replacement or revocation.
Declining recovery leaves verified disagreement in force. Suspend any
affected local generation even when consent is withheld. A refusal
without evidence of disagreement, including a generic rejection, or a
routing failure alone leaves the generation unchanged.

**Pairing lifetime.** A confirmed pairing has no inactivity or absolute
expiry. It lasts until explicitly revoked or either peer's identity
changes. Inactivity, session expiry, restarts, outages and changing the
relay or broker leave persisted pair state intact. Incognito clients
lose their in-memory state when their context ends and must pair again.
Verify any new deployment separately. A failed identity check cannot
revoke or replace an existing pairing. Require explicit verification of
a changed identity and fresh pairing.

| Local event | Attached peer conversations | Future use |
| ----------- | --------------------------- | ---------- |
| Session expiry | Continue | No continuation after expiry. Apply the fallback rules below. |
| Suspension | Continue | Block automatic use until resolved. Apply the same block after restart on an unresolved generation check. |
| Explicit revocation | End all affected chats at local commit, even offline | Keep the independent pin unless explicitly removed. Require fresh pairing for paired use. |
| Approved peer identity replacement | End all chats using the old identity at commit | Install the approved pin. Require fresh pairing. |
| Deployment identity replacement | Preserve independent paths. An old relay leg can drop. | Keep the newly verified winning channel. Authenticate the other role separately. |

Apply [RFC007](RFC007_handshake-v2.md#revocation-and-live-connections)
to sends, queued deliveries, concurrent attempts and shared transports.

**Rendezvous privacy.** Derive stable tokens from the private pairing
secret, scoped to the deployment, service role and ordered listener and
dialer roles. The same service can associate repeated registrations
using the same identifier. Accept this correlation for automatic
rendezvous. Keep periodic rotation deferred. A match never substitutes
for peer authentication.

**Logical session continuity.** A session groups successive connections
under one ID so that an interruption need not split the chat history.
Each connection has its own traffic keys, exporter and sequence counters.
Every connection runs the full hybrid handshake and verifier.

The dialer may request an existing ID in encrypted InitiatorAuth after
verifying the listener. Continue only if both peers still recognize the
same confirmed pairing, both full identities match and both consider
the session eligible. Compare the 32-byte generation in the encrypted
final two flights, including for fallback. Zeros mean absent. A generation
grants no authority. The listener confirms the decision in encrypted
Confirm. Keep the 120-bit ID encoded as 24 uppercase Base32 characters
without padding. The ID selects a record and grants no authority. There
is no peer resumption PSK, binder, previous-session proof or pairing-secret
proof. Neither a stored ID nor a rendezvous token can replace these
identity and pairing checks.

Eligibility ends at 24 hours idle or 7 days from session creation,
whichever comes first. Measure idle time from the later of the last
successful attachment and its transport end. Failed attempts refresh
neither clock. Neither limit interrupts a live connection. Explicit
closure ends eligibility. A drop alone leaves it intact. Neither
closure nor expiry revokes the pairing.

Record the last known active time while attached. After an unclean end
follow [RFC007](RFC007_handshake-v2.md#eligibility-after-a-crash).
Never use restart time to renew a session. When eligibility cannot be
established, stop automatic continuation and fallback. Known expiry
can permit a replacement using an enabled stable route and retained
ownership evidence. Erase the expired reconnect pool.

Default to allowing a fresh ID for a missing or expired session with
the same confirmed pair. Either endpoint can prohibit fallback. Include
the prior ID even if only the dialer needs fallback, so the listener
can enforce its policy. Never fall back on explicit closure, contention,
mismatched ownership, unreadable state or a failed trust check.
Keep minimal ownership, closure and replacement records independently
of chat history. Missing ownership evidence stops automatic fallback.
Follow [RFC007](RFC007_handshake-v2.md#fallback-and-a-lost-confirm)
if a replacement decision is lost. Report a fresh session separately
and keep histories distinct.
Continuing an ID gives no delivery or retransmission guarantee.

Allow only one active connection per logical session. Reserve ownership
atomically. A competing attempt receives a retryable busy result and
cannot displace the owner. Ignore stale close and refresh events. See
[RFC007](RFC007_handshake-v2.md#concurrent-reconnects).

Follow [RFC007 local attachment](RFC007_handshake-v2.md#local-attachment).
After the full Confirm write on the listener or verified success on the
dialer, commit ownership, checkpoint, eligible root and any approved
suspension clearance atomically before exposing the connection. Keep
the earlier durable fallback decision even if attachment fails.

**Reconnect progress.** Last local roles can diverge if Confirm is lost.
Bound both listener and dialer waits. On a routing timeout or exhausted
pool use [RFC010 §9.3](RFC010_rendezvous-tokens.md#93-bounded-rediscovery)
only on an enabled route. The lower identity listens and the higher
dials. End with an explicit interruption if discovery fails. Neither
a routing miss nor expiry of this wait can authorize a new session.

Before validation of the first inbound peer hello, enforce the earliest
applicable setup, first-frame and discovery deadline. Equality expires.
After timely validation RFC007 owns the connection's handshake. On a
shared listener record the handoff time provisionally. Associate it
with a session only after verified InitiatorAuth under RFC010 §9.3.
Never reserve an ID or stop other sessions' timers at ClientHello.
A failed attempt never resets its phase clock.

Keep direct-P2P knock keys and RFC010 reconnect roots separate from
persistent pair tokens. These help establish a path. None is an input
to peer authentication or the new traffic keys. See
[RFC007](RFC007_handshake-v2.md#logical-session-continuity) for the flow.

### 5.6 Other proposed defaults

Keep the following defaults for evaluation. Measure resource usage
and independently review traffic key limits before fixing the numbers.

| RFC    | Item | Proposed default |
| ------ | ---- | ---------------- |
| RFC007 | Session padding | Measure the six v2 buckets and 80/15/4/1% distribution against the smallest fitting bucket. |
| RFC007 | Directional traffic key | At most `2^30` records or `2^40` padded plaintext bytes, whichever comes first. |
| RFC007 | Daemon error codes for handshake errors | `self_connection`, `handshake_rejected`, `unsupported_protocol`, `verification_failed`. Missing or differing software releases produce no protocol error. |
| RFC008 | UDP path caps | 4,096 paths in total, 32 per source (IPv4 address, IPv6 /64), 128 per network (IPv4 /24, IPv6 /48); 256 pending, 4 pending per source; INIT 4/s, burst 8 per source |
| RFC008 | Handshake rate (`ServeWithHandshakeRate`) | On by default: source 8/s burst 16, network 32/s burst 64, global `512 * GOMAXPROCS`/s with a burst of twice that |
| RFC008 | KCP MTU | 1,200 (DATA at most 1,232 bytes, within the IPv6 minimum MTU) |
| RFC010 | Relay `dialerGrace` | 10 s before replacing a silent dialer on a reusable registration. Never reopen a consumed invitation. |
| RFC010 | Reconnect pool | 3 tokens per session |
| RFC010 | Reconnect wait | 30 s for the pool, then up to 120 s for stable discovery. Measure both independently of in-progress peer handshakes. |
| RFC011 | Broker limits | Keep registration TTLs, IP and network quotas. Benchmark limits for the revised handshake and bounded reassembly. |

## 6. Shared Constants and Domain Separation

Use the following sections together for the first v3 implementation.
The format and domain assignments are fixed for interoperability tests.
The detailed cryptographic inputs and service state transitions are a
draft for independent review. Matching wire bytes alone cannot establish
the guarantees in section 5.0.

| Contract | Owning section |
| -------- | -------------- |
| Binary fields, proofs, domain names and shared key schedule | [§6.1](#61-wire-assignments) and [§6.2](#62-domain-assignments) |
| Peer frames and transcript events | [RFC007 wire layout](RFC007_handshake-v2.md#wire-layout) and [checkpoints](RFC007_handshake-v2.md#transcript-checkpoints) |
| Peer payloads and continuity | [RFC007 routes](RFC007_handshake-v2.md#session-routes-and-extension-envelope) and [decisions](RFC007_handshake-v2.md#session-decisions) |
| UDP path, separate from broker setup | [RFC008 compatibility](RFC008_udp-path-layer.md#17-compatibility) |
| Relay hellos, binder and records | [RFC009 §6.3](RFC009_relay-leg-v2.md#63-key-separation-and-sizes) through §8 |
| Invitation bytes and routing codes | [RFC010 wire assignments](RFC010_rendezvous-tokens.md#wire-assignments) |
| Pairing, exporter and routing inputs | [RFC010 pairing payloads](RFC010_rendezvous-tokens.md#pairing-payloads) and [§7.4](RFC010_rendezvous-tokens.md#74-service-and-role-binding) |
| Broker fragments and protected operations | [RFC011 §6](RFC011_broker-v2.md#6-datagram-and-reassembly-budgets) and [operation encoding](RFC011_broker-v2.md#operation-encoding) |

### 6.1 Wire assignments

**Decision.** Each peer, relay and broker protocol version defines exactly
one mandatory cipher suite. The protocol and its authenticated version
fully identify that suite. Use the protocol's own transcript domain and
bind the version. Assign no separate handshake suite code point. Omit
handshake suite fields, lists and selection messages from all three
exchanges. Never try another suite or version on failure.

Use these one-byte wire versions for this revision.

| Protocol | Version | Compatibility |
| -------- | ------- | ------------- |
| RFC007 peer | `0x03` | Reject peer `0x02` on every transport. |
| RFC008 UDP path | `0x01` | Keep the existing path layout and domains. |
| RFC009 relay | `0x03` | Reject relay `0x02` in both access modes. |
| RFC011 broker | `0x03` | Retire `0x01` and reserve `0x02` for the superseded draft. Reject both. |

Version each protocol independently. Changing a mandatory algorithm
requires a new version of the affected protocol. Equal version numbers
across protocols imply no shared transcript, keys or compatibility.
The identity suite byte in section 5.2 remains part of the canonical
identity and fingerprint. It cannot select the handshake algorithms.
Application releases, extension versions and relay access modes cannot
alter the suite either.

RFC007 defines the length rules for the five handshake frame types.
Measure the complete second flight as the sum of ServerHello and
ResponderAuth. Exclude carrier framing from these sizes.
On direct TCP and KCP streams prefix each peer frame or record with
the u16 length of the following bytes. The two frames in flight 2
have separate prefixes. On relay legs carry one unprefixed peer frame
per Message inside the RFC009 framing. Do not coalesce peer frames.

Keep RFC008's UDP path assignments and socket demultiplexing rules.
Peer frames travel inside a `kamune.Conn`. RFC011 must distinguish broker
datagrams from RFC008 path traffic on a shared socket. RFC009 owns the
relay channel framing over TCP and WebSocket.

**Binary encoding.** Offsets start at zero. Concatenate fields in the
listed order. Lengths count bytes. Use unsigned big-endian integers
`u8`, `u16`, `u32` and `u64` of 1, 2, 4 and 8 bytes respectively.
`B[n]` means exactly n bytes. Byte strings and code tables marked hex
use hexadecimal. Protobuf fields retain their schema's wire encoding.

Encode `slot(n)` as `u8(length) || value || zero[n-length]`. A zero
length means absent. Check the length before slicing. Require valid
UTF-8 for text and zero in every unused byte. Never normalize, truncate
or strip the transmitted bytes. Authenticate the exact encoding.
Reject malformed lengths, trailing bytes, unknown mandatory codes and
nonzero fields explicitly reserved as zero. The random ClientHello tag
is outside that rule. Ignore well-formed unknown capabilities under
RFC007. Carrier framing is separate from all inner lengths.

**Hybrid proof.** Encode exactly 3,373 bytes. Sign the same commitment
with pure Ed25519 and pure ML-DSA-65 with an empty algorithm context.
Concatenate the 64-byte Ed25519 signature and the 3,309-byte ML-DSA-65
signature in that order. No tags or lengths intervene. Require both
verifications. Apply this order to peer, service and pairing proofs.

**Protobuf validation.** Retain the peer and relay containers specified
in RFC007 and RFC009. For these outer schemas and their nested messages
require minimal varints, declared wire types, ascending field numbers
and at most one occurrence per field. Reject reserved or unknown fields,
multiple oneof alternatives, explicit default scalars, overflows, invalid
UTF-8 strings and trailing data. Encode empty bytes by omission. An
empty selected message still has a tag and zero length. Check bounds
and mandatory fields before dispatch. Preserve raw signed bytes. These
rules do not interpret opaque application payloads. Every session
route requires [v3 metadata](RFC007_handshake-v2.md#session-metadata)
with a canonical message ID, timestamp, sequence and route.

### 6.2 Domain assignments

**Identity domains.** Use the following permanent assignments for
fingerprints and service IDs. Let `I` be the entire 1,986-byte
[canonical public identity](RFC007_handshake-v2.md#canonical-public-identity),
including its two header bytes. Use a peer identity for the first row
and the deployment identity for the other three.

| Output | Exact ASCII label | Length byte |
| ------ | ----------------- | ----------- |
| Peer fingerprint | `kamune/fingerprint/1/peer` | `0x19` |
| Deployment fingerprint | `kamune/fingerprint/1/deployment` | `0x1F` |
| Relay service ID | `kamune/service/1/relay` | `0x16` |
| Broker service ID | `kamune/service/1/broker` | `0x17` |

```text
domain = uint8(len(ASCII(label))) || ASCII(label)
output = SHA-512/256(domain || I)
```

`||` concatenates bytes. The single length byte counts only the label.
Use the literal case and slashes shown, with no terminator, whitespace
or additional fields. Use all 32 output bytes. Each row hashes `I`
directly with its own prefix. Never use a fingerprint as the input to
a service ID or append a role byte. The service label selects the role.

The `1` in each label is an ASCII digit independent of protocol versions.
Keep these labels stable across handshake upgrades. Changing an endpoint,
transport, display name, software release or enabled roles leaves all
four values unchanged for a fixed identity. Both roles share one
deployment fingerprint. A service ID alone cannot authenticate a role.

**Interoperability vector.** For testing only, use the 32 consecutive
bytes `00` through `1f` (hex) as the Ed25519 seed and `20` through `3f`
as the ML-DSA-65 key generation seed. Encode their public keys once
with header `01 01`. Apply all four labels to those same bytes to check
domain separation. These hexadecimal outputs are for tests only.

| Output | Expected digest (hex) |
| ------ | --------------------- |
| Peer fingerprint | `937a10168c9c0db81536e4fbcbc10fe79870ff0706c87f09409bee9aff52538c` |
| Deployment fingerprint | `7f7471194493dce3cdd9c2d119e1ed7d02da71b1d32bef0bdb06e6acbeae9022` |
| Relay service ID | `b8bec15e08e598d2bcb610159dcd65e62b8e2c6a2999f7faab8ab25199fc7be8` |
| Broker service ID | `8a0944178239103728d663731380750cf106da678bea410cca5d372db6141584` |

**Protocol domains.** Together with the four rows above, the table
below assigns 66 names. For each suffix form the ASCII name
`kamune/<family>/<version>/<suffix>`. Use the same one-byte length
prefix as above. Denote the result by `D(suffix)` in the owning family.
The version in the name is a decimal ASCII digit. Use each prefix once
at the specified input position. Do not repeat it in a signature API's
context parameter. For example, the peer transcript label is
`kamune/peer/3/transcript`.

| Family and version | Purpose suffixes |
| --- | --- |
| `peer/3` | `transcript`, `kex-info`, `kex-export`, `handshake-secret`, `traffic-secret`, `record-ad`, `responder-sign`, `initiator-sign`, `responder-finished`, `initiator-finished`, `confirm-finished`, `handshake-ad`, `responder-auth-key`, `initiator-auth-key`, `confirm-key`, `session-id`, `exporter`, `frame-sign`, `c2s-key`, `s2c-key` |
| `relay/3` | `transcript`, `kex-info`, `kex-export`, `handshake-secret`, `traffic-secret`, `record-ad`, `server-sign`, `server-finished`, `access-binder`, `access-mix`, `c2s-key`, `c2s-nonce-base`, `s2c-key`, `s2c-nonce-base` |
| `broker/3` | `transcript`, `kex-info`, `kex-export`, `handshake-secret`, `traffic-secret`, `record-ad`, `hello-commitment`, `cookie`, `server-sign`, `server-finished`, `client-finished`, `ready`, `c2s-key`, `c2s-nonce-base`, `s2c-key`, `s2c-nonce-base` |
| `pair/1` | `commitment`, `lo-sign`, `hi-sign`, `lo-confirm`, `hi-confirm`, `root` |
| `routing/1` | `reconnect-root`, `relay-static`, `broker-static`, `relay-reconnect`, `p2p-punch`, `broker-rid` |

In `peer/3`, `c2s` means initiator to responder. In `relay/3` and
`broker/3` it means client to service. `s2c` reverses the direction.
Use direction byte `01` for c2s and `02` for s2c in authenticated
records. RFC010 orders the full identities for `pair/1` and uses
its own routing direction codes for `routing/1`.

Leave RFC008's literal inputs `kamune udp cookie v1`, `kamune udp path v1`,
`kamune udp knock v1`, `kamune udp c2s` and `kamune udp s2c` unchanged.
Never apply this prefix rule to them. Keep the path binding reserved.
Retire previous peer, relay, broker and classical token contexts.

#### Shared transcript and key schedule

Use this draft profile independently in each v3 handshake. The owning
RFC defines the ordered events. All names below refer to that protocol's
family. Let `H` be SHA-512, `MAC` HMAC-SHA512 and `Extract` and `Expand`
[HKDF-SHA512](https://www.rfc-editor.org/rfc/rfc5869.html) with salt
first for Extract. Concatenate the following entries in order.

```text
entry(x)      = u32(len(x)) || x
T(x, ...)     = H(D(transcript) || entry(x) || ...)
K(k,p,c,n)    = Expand(k, D(p) || entry(c), n)
SignInput(p,t)= D(p) || t
Finish(p,t)   = MAC(K(hs,p,empty,64), t)
```

Here `empty` is the zero-length string. A transcript digest always
starts from the first event. Add each event once, excluding carrier
prefixes, fragmentation and retries. For a partial event use only the
specified prefix as one entry. Replace it with the full event at the
next checkpoint. The transcript never includes its own output.

Use [HPKE base mode](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.3)
with ephemeral X-Wing as in [v2 SPEC §7.2](../SPEC-v2.md#72-hybrid-kem),
KEM `0x647a`, HKDF-SHA512 `0x0003` and export-only AEAD `0xffff`.
The server encapsulates to the client's ephemeral public key. Use
`D(kex-info)` as info and `Export(D(kex-export), 64)` as `ss`. All
later encryption uses XChaCha20-Poly1305 with 16-byte tags.

```text
hs      = Extract(D(handshake-secret), ss || mix)
traffic = K(hs,traffic-secret,Tfinal,64)
key     = K(traffic,<direction>-key,empty,32)
base    = K(traffic,<direction>-nonce-base,empty,24)
```

Unless stated otherwise, slices are zero-based and exclude their end
offset. Each bare two-digit hex constant in a formula denotes one byte.
Only a private relay has a nonempty `mix` (RFC009 §6.3). Use `base`
only for relay and broker records. XOR it with `zero[16] || u64(seq)`
to form the nonce. Peer records follow RFC007. Direction in a label
means the literal `c2s` or `s2c`. Derive traffic keys at the owning
protocol's transcript completion point. For RFC007 require a successful
Confirm. RFC011 uses the complete client confirmation before Ready.
In RFC009 the two hellos permit provisional record keys. The relay
checks encrypted Register with the provisional receive key to confirm
the client before acting on the request. Never install application
traffic state for a failed attempt.
Require independent review and shared positive and negative vectors
for these inputs before release.

### 6.3 Keys and permitted uses for the proposed revision

| Key | Owner | Permitted use |
| --- | ----- | ------------- |
| Peer ML-DSA-65 key | RFC007 | Handshake proofs and critical credential authorizations together with Ed25519 |
| Peer Ed25519 key | RFC007 | The same hybrid proofs and authorizations, plus RFC002 frame signatures in a separate context |
| Deployment signing keys | RFC009, RFC011 | One Ed25519 and ML-DSA-65 identity per installation. Sign relay and broker proofs in distinct contexts. |
| Ephemeral hybrid keys | RFC007, RFC009, RFC011 | One exchange in one role and protocol, never reused |
| Ephemeral X25519 path keys | RFC008 | One UDP path only. No peer or service authentication, session secrets or pairing state. |
| Relay access key | RFC009 | Access control only |
| Cookie secrets | RFC008, RFC011 | Separate local address validation secrets. RFC008 scopes broker-assisted path cookies to one match. |
| Pair state | RFC010 | Separate directional and service-specific rendezvous tokens and direct-P2P knock keys |
| Exporter | RFC007 | Distinct registered purposes and contexts for RFC010. Preserve a separate purpose for future RFC004 integration. Never expose traffic keys. |

Use the assigned domains for each protocol, role and key purpose. Test
the registry for collisions, including with retired contexts. Never use
a deployment pin, token handle or signature key as secret input to a KDF.

### 6.4 Storage keys

Define a new versioned schema. Bind each record to its purpose, suite,
local and remote identities and, where applicable, service, direction,
session and generation. Store both public keys in each verified pin.
Record session ownership, pairing generation, closure and time limits
without storing a peer resumption secret. Keep private credentials
separate. Clear dependent secrets and continuation eligibility on identity
replacement, revocation or deletion. Expire session routing credentials
and invitations separately from confirmed pair state. Persist only
confirmed pairings, including any suspension. Store RFC010's unresolved
check markers separately from pairing attempts. Restore their restrictions
before enabling automatic routes. Keep RFC007 attachment checkpoints and
ownership records independent of optional chat history.
A missing or invalid secret never selects a legacy derivation.
The storage implementation owns the physical layout and transaction
mechanism. Preserve the commit and restart rules in RFC007, RFC009,
RFC010 and RFC011 across all backends.

**Opening a store.** Enforce the new format at the engine boundary
before any writable open, mode change, bucket creation or upgrade.
Check existing paths read-only and ensure the same validated file is
opened. Use exclusive creation for a new store. Fail closed on a
legacy, unrecognized or unreadable store. Require equivalent checks for
injected backends. The initial client API supports only the built-in
engine and rejects already-open injected backends before calling them.
Apply the guard to defaults, explicit paths, environment overrides and
daemon reopen. Never consult the old keychain namespace.

**Contacts.** Within one store, each complete remote identity belongs
to at most one contact. Reject duplicate enrollment atomically and
refuse a stored table with ambiguous aliases. Bind each attempt to the
original local contact and pin revision, including an absent pin. An
enrollment by another attempt cannot provide this attempt's approval.
Revoking one relationship must preserve unrelated sessions and routes.

**Local identity.** Distinguish first initialization from reopening an
existing client store. Publish the store as ready only after both signing
keys and their canonical public identity are durably associated with it.
Concurrent initializers may commit only one identity. On reopen, require
the existing store and verify that both keys match the recorded identity
before using its pins, pairings or sessions. If initialization is
incomplete or required key material is missing, unreadable or inconsistent,
report the error and leave the store intact. Never silently generate a
replacement key, create a new identity or switch to incognito on a failed
reopen.

**Incognito.** Each incognito context owns an isolated in-memory
identity, pins, pairing records, suspensions and session state. Share
the context across its listeners and dialers. Apply the same atomic
state transitions and eligibility rules in memory. Do not consult or
write persistent credentials, contacts, sessions or history. Switching
modes ends the context. Stop its listeners, connections and pending
work before the switch takes effect. Discard all ephemeral state on
exit or switch and reject late callbacks. Never transfer live state
between contexts. An application may require a restart to switch.

### 6.5 Sizes and timeouts that cross RFCs

Initial budgets for measurement. The revised packet formats and measured
limits must agree before release.

| Constant | Value | Defined by | Used by |
| -------- | ----- | ---------- | ------- |
| Rendezvous token | 32 B | RFC010 (`rendezvous.TokenSize`) | RFC009 carries the token inside the verified relay channel. RFC011 uses it locally as input to `DeriveRID`. Only the derived identifier goes to the broker. |
| Unused invitation lifetime | 24 h maximum from creation. Applications choose the default. | RFC010 | Inviting client, relay and broker |
| Pairing generation ID | 32 B, nonzero when confirmed | RFC010 | RFC007 encrypted peer requests and outcomes |
| Peer or deployment pin | 1,986 B including the format version and identity suite ID | RFC007 | Peer, relay and broker identity checks on every handshake |
| Fingerprint | 32 B SHA-512/256 digest displayed as four sentences | RFC007 | Peer and deployment verification |
| Relay access key | 32 B secret | RFC009 | RFC009 access control |
| Peer handshake timeouts | handshake 30 s, verify 150 s, accept to ClientHello 10 s, hello stage 180 s | RFC007 | RFC010's reconnect watchdog (first valid inbound hello within 10 s or the remaining phase time, whichever is shorter). |
| Session continuation window | 24 h idle, 7 days from session creation | RFC007 | RFC010 session reconnect routes expire with eligibility |
| Relay-leg handshake | 30 s (`session.handshake_timeout`, `WithHandshakeTimeout`) | RFC009 | RFC010 (`Register` and `Refused` fall inside it) |
| Relay dialer grace | 10 s | RFC010 | Reusable registrations only, subject to section 5.5 |
| UDP hole-punch dial | 10 s (`DefaultHolePunchTimeout`), subject to the remaining phase budget | RFC008 | RFC011 uses one CID per match. Exhaustion requires a fresh match. |
| Broker match wait W | 30 s from first Register for dialers and unacknowledged listeners, from the last acknowledged lease end for listeners and from commit for broker delivery | RFC011 | RFC010 and clients, subject to earlier cutoffs |
| UDP path cookie lifetime | 10 s (valid for `now - 10 s <= t <= now + 1 s`) | RFC008 | |
| Broker cookie lifetime | 60 s | RFC011 | |
| Largest non-broker datagram RFC011's `Endpoint` forwards | 1,500 B | RFC011 | RFC008 (largest path packet 1,232 B) |
| `Endpoint` and path-layer socket read buffer | 65,536 B; every read error other than `net.ErrClosed` is transient | RFC008 rule | RFC011 |
| Peer handshake | 13,759 B across five frames, 6,619 B in flight 2 | RFC007 | Every peer transport |
| Invitation | 512 B endpoint, 613 B binary, 834 B link maximum | RFC010 | Copying and QR |
| Broker v3 hello fragments | Client 1,152 and 369 B, broker 6 × 1,050 and 474 B | RFC011 | Broker setup only, before the RFC008 path |
| Relay pre-authentication frame limit | 1,286 B ClientHello, 6,581 B ServerHello | RFC009 | All relay carriers |

## 7. Interfaces Between the Parts

### 7.1 Provider and user

| Provider | Contract required by consumers |
| -------- | ------------------------------ |
| RFC007 → all | Canonical identity, role-specific signing contexts, full pins and a verifier that runs after proof and expected-peer checks on both roles. |
| RFC007 → applications | Optional access to the original verified signed message and public verification information under section 5.3. No storage or export requirement. |
| RFC007 → applications and extensions | Expose the fixed advertised lists and selected versions for this connection. Applications control availability. Each extension defines its consent rules and the effect of availability changes on active operations. |
| RFC007 → RFC005 and other extensions | Use the shared extension envelope on `RouteSessionData`. Dispatch only by the full textual identifier and its highest mutually advertised version. Keep capability discovery on `RouteCapabilities`. |
| RFC007 → RFC010 | A fresh exporter per connection. Separate pairing and routing purposes from one another and from traffic keys. |
| RFC008 → RFC007 | Address validation and handshake rate limits. Preserve the broker admission snapshot through Accept and KCP. `ReturnRoutable` never implies an authenticated peer. |
| RFC009 → RFC010 | `Dial` and `Listen` release a token only after service verification and key confirmation. A refusal cannot change trust. |
| RFC009 and RFC011 → RFC010 | Derive distinct service IDs from the authenticated deployment identity and the requested role. Expose role-specific signing operations without exporting the private keys. |
| RFC010 → RFC007 | Enforce all applicable expectations together before invoking either verifier. Wrappers preserve prior constraints and source attribution, including on reconnect. |
| RFC010 → RFC008 | A separately derived direct-P2P knock key for paired peers. |
| RFC011 → RFC008 | One socket reader. Deliver non-broker datagrams and source addresses unchanged. Honour deadlines, handle transient errors and close registrations before closing the listener. |

### 7.2 Public Go API changes

RFC010 and the applications define how callers supply relay tokens and
expected identities. Applications decide whether to add checks beyond
the library's mandatory verification. Section 5.5 applies to every API.

The owning RFCs define API names and types. Expose the confirmed session
ID and distinguish continuation from a new session. Preserve cancellation
and distinguish peer rejection from relay rejection. Retire the peer
resumption secret API and legacy token derivations. Coordinate storage,
verifier and identity changes across the library and its callers.

Use one typed retry decision across clients. Distinguish terminal stop,
owner busy, next pool index, restart from zero and stable rediscovery.
Include the phase and remaining budget. A boolean retry flag alone
cannot express [RFC010 §9](RFC010_rendezvous-tokens.md#9-reconnection).

## 8. Client Changes

### 8.1 Rules that combine several RFCs

All clients enforce section 5.2. Each application chooses which trust
mechanisms to offer and how to present pending imports. Update CLI
flags, GUI prompts, QR and import links, daemon schemas and machine-readable
errors together with key representations. Display the new database location,
explain the fresh start, and leave old files alone. Keep an existing pin
on any failed or cancelled replacement. Never silently accept a new identity.

**Approval scope.** Bind each interactive trust decision to one pending
request in the current identity context. Keep the operation, candidate
identity and applicable pin or pairing revision with that request.
Accept a response at most once. Ignore late or duplicate responses,
including after cancellation, timeout, store reopen or context switch.
Recheck the binding before commit. Peer verification alone cannot
authorize pairing, recovery or replacement. For service enrollment,
carry the approved constraint into the fresh handshake under
[RFC009 §4.2](RFC009_relay-leg-v2.md#42-first-contact-and-pin-changes).
Report a pin or pairing as saved only after its own commit.

Each application sets its own verification prompt policy, including
concurrency, rate and priority. If required verification fails, times out
or is cancelled, the handshake must stop. A busy application cannot
approve a peer by default.

A random invitation is a bearer secret. Only reveal it for explicit sharing.

- **Identity display.** Label the local and remote fingerprints clearly.
  Use the same format on verification screens and shared identity cards.
  Keep contact names separate from verification. Remove generated
  pseudonyms from contact lists, history and default names.
- **Invitation sharing.** Generate one link for both copy and QR actions.
  Parse both through the same validation path. Keep invitation sharing
  separate from the public identity card.
- **Reconnect loops** (daemon and Bus). Retry only for confirmed pairs.
  Stop on cancellation, suspension, revocation, unresolved state,
  identity change or loss of pairing.
  Never retry an interrupted pairing as a session reconnect.
  - Stop without retrying on RFC007's final errors (`ErrVerificationFailed`,
    `ErrHandshakeRejected`, `ErrPeerKeyMismatch`, `ErrSelfConnection`,
    `ErrUnsupportedProtocol`), a final continuation
    refusal or a relay trust error under RFC009.
  - If the last pool role is disabled when reconnection begins, skip
    the pool. Use only the same relay's enabled stable direction under
    RFC010 §9.3 or report interruption. Disabling the active route
    during the search stops it.
  - In the relay pool the dialer advances to the next index on
    `relayconn.ErrTokenNotFound`, `relayconn.ErrTokenInUse` or a
    first-frame timeout waiting for a valid ServerHello. The listener
    advances only on a stale occupied slot. If ClientHello times out
    after the first forwarded Message, the listener closes the failed
    connection, backs off and restarts at index 0.
  - Both roles keep the original pool deadline through backoff and
    retries. When the pool deadline is reached or the indices run out,
    enter bounded stable rediscovery only if still eligible. Ignore
    delayed callbacks from earlier attempts. Protocol and verification
    failures always stop retries, including at expiry.
  - On session busy, keep any active owner. Retry with randomized
    backoff only if the session still needs a connection.
  - On other transient errors, back off. Restart at index 0 only during
    the pool phase.
    Within discovery retry transient misses on the selected route only.
    Stop on expiry. Apply RFC010 §9.3 to in-progress handshakes.
  - On confirmed continuation, replace the transport and retain the
    session ID and history. On an agreed new session, start a separate
    history without displacing another owner. Manage routing credentials
    under RFC010 independently of whether the ID changed.
- **Peer pins.** Enforce the expected peer on every connection with a
  known identity, including relay, broker, direct P2P and reconnects.
  Supplying a token cannot override an invitation fingerprint or pin.
- **Error mapping.** Report a relay handshake rejection as
  `relay_handshake_rejected` and a peer rejection as `handshake_rejected`.
- **Automatic rendezvous.** Keep application preferences separate from
  confirmed pair state. Disabling rendezvous for a contact stops the
  associated registrations without revoking the pairing.
- **Service selection.** Store the verified deployment pin separately from
  the user's choice of relay and broker endpoints. Either role can use
  another deployment. Selecting a relay never enables its broker or the
  reverse. Reuse a verified pin only after authenticating the requested
  role. A broker match cannot change the selected relay.
- **Addresses.** Share a versioned deployment pin. Never include relay access
  keys or derived pair secrets. An imported pin must match the stored pin
  or pass the enrollment or replacement checks in section 5.2 before use.
- **Client integration.** Keep daemon schemas and verification events in
  sync with their handlers. Update Bus bindings and screens together.
  Test the TUI with both first-contact comparison and paired reconnects.
  Distinguish continuation from a new session in client events and history.

## 9. Test Plan Across RFCs

Apply [section 10.1](#101-review-gates) to the checks below and in each
owning RFC. Complete component checks before integration and the full
suite before release. Keep independent review separate from tests.

**Test vectors.** Use the production Go code in package tests to generate
and verify [frozen examples](testdata/v3/). Generate them only on explicit
request. Normal tests read the files without updating expected values.
Review changes against the owning RFC. Resolve any disagreement before
release without making decoder exceptions for fixtures.

Check encoding and decoding separately for fixed bytes. Derive intermediate
values from the inputs and compare each checkpoint before proceeding.
Include rejection cases that check the first failure, permitted reply
and which state changes or stays intact. Keep regression cases for fixes.
Use synthetic keys and tokens only. Keep test credentials, random source
overrides and secret inspection out of deployments and public APIs.

Exercise both roles in live exchanges with fresh randomness. For timing
and race cases use controlled clocks and delivery order. Check both
orderings and the instants before, at and after each deadline.

| Area | Required evidence |
| ---- | ----------------- |
| Peer handshake | Check the four flights and encryption boundaries in section 5.2 on new and continued sessions. Verify the 1,282-byte ClientHello offsets, fresh nonce, random tag, fresh X-Wing key and transcript coverage. Reject version `0x02` despite the shared layout. Keep identities and session IDs out of ClientHello. |
| Handshake framing | Check one wire length per type across transports, minimum and maximum field lengths, continuation requests and Confirm outcomes. Reject truncated and oversized frames, field overruns and nonzero authenticated padding. Accept an exact fit and preserve zero bytes inside fields. |
| Admission | Exercise each stage at capacity and on cancellation. Measure hybrid signing, verification, memory and deadlines over direct and relayed paths. |
| Identity and version | Interoperable vectors for Ed25519, ML-DSA-65 and the hybrid KEM. Reject any other ML-DSA parameter set for peers, relays and brokers. Reject either missing or invalid signature, a substituted key, wrong service role, stale transcript, unsupported protocol version, unknown identity suite and every legacy retry for new and continued sessions. |
| Verification | A pin mismatch stops before the verifier. An unknown or changed service releases no token or registration, including over verified TLS. Check that failure, timeout, cancellation or inability to obtain required approval ends the handshake without creating or replacing trust. |
| Deployment recommendations | Test a verified peer's recommendation, explicit approval by the recipient and a matching service handshake. Reject unverified sources, missing approval and mismatched identities. Check that a recommendation cannot replace a pin, enable another role or authorize future recommendations. Clients without delegation support must still require a supported trust mechanism. |
| Wire versions | Check the four version bytes in section 6.1 independently. Exercise peer `0x03` over path `0x01`. Reject broker `0x01` and reserved `0x02` on the shared socket without passing either to the path layer. |
| Implicit handshake suites | Verify the exact peer, relay and broker layouts without a suite field. Reject an inserted selector, a wrong protocol context or an unsupported version. Require the canonical identity suite byte. Check that no failure starts algorithm negotiation or fallback. |
| Domains | Compare all 66 names and length-prefixed bytes in section 6.2 table order with `core.domains` in [components.json](testdata/v3/components.json). Preserve RFC008 inputs. Check event boundaries, direction bytes, suffixes, version bytes and each Finished checkpoint. |
| Identity format | Derive both public keys from the `core.identity` seeds and compare the complete RFC007 identity and all four section 6.2 digests. Check exact bytes in proofs, pins and fingerprint inputs. Reject unknown headers, malformed keys, missing fields, trailing data and legacy encodings. |
| Fingerprints | Use shared vectors for peers and deployments. Check the complete digest against an expected fingerprint. A change to the handshake version alone must preserve the pin, digest and four sentences. Change each public key separately and require fresh approval. |
| Identity cards | Show only the four sentences and optional name, with no QR code. Changing the name preserves the fingerprint. Sharing a card generates no invitation. Receiving one alone cannot create or replace a pin. |
| Invitation links | Decode the QR and compare it byte for byte with the copied link. Redeeming either consumes the same invitation. Reject a missing, malformed or mismatched fingerprint before dialer identity disclosure. Check that redemption sends no peer fingerprint to the service and a match alone grants no trust. |
| Invitation redemption | Race two redemptions against the same invitation on each service. Allow one match. Silence, disconnects and verification failure after a match must never reopen it. Check that the relay receives only its token and the broker only its derived identifier as rendezvous credentials. |
| Invitation notification | Test commit before expiry with notification before, at and after the local cutoff. Permit a late first peer frame only after timely notification. A missed notification leaves the invitation consumed. |
| Invitation expiry | Test different application defaults, shorter service limits and exactly 24 hours. Reject unlimited and overlong lifetimes. Test matches just before, at and after expiry on both services. Retries and refreshes cannot extend validity. A match reported in time may finish its handshake after expiry. |
| Sentence encoding | Require 1,536 distinct English words across all six dictionaries. Round-trip all 256 values at every position. Preserve equal counts and repeated sentences. Verify identical English output across clients and interface locales. Check reversibility and consistency for each future language and confirm that switching languages preserves the digest and pins. |
| Manual comparison | Test matching pairs and single differences throughout the four sentences. Measure missed differences, false rejections, completion time and abandonment, including with screen readers and narrow displays. |
| Nonce handling | Check a fresh random 24-byte nonce on each encrypted handshake frame. Session frames carry no explicit nonce or clear sequence. Test independent directional counters, concurrent sends, partial writes, exhaustion and a fresh start under new keys on continuation. |
| Session AEAD and ordering | Verify encrypted fields, direction, padding, close and every route. Reject invalid tags even with valid inner signatures. Reject duplicates, gaps and prior-connection records independently of signature validity. Confirm fresh traffic keys on continuation. |
| Record limits | Exercise every padding boundary and each directional key limit. Include control messages, rejected payloads and a fresh handshake after exhaustion. |
| Error handling | Follow a rejected advertisement or extension request with valid chat at the next sequence. Verify that failed outer checks end only the connection. |
| Forward secrecy per connection | Check fresh ephemeral inputs and distinct directional keys on new and continued sessions, including reuse of a session ID. Review disposal on success, failure and close. Check that persistent records contain no traffic keys or ephemeral private keys. |
| Signed frames | Use valid AEAD envelopes containing missing, malformed, wrong-key or wrong-context signatures and changed data or metadata. Reject each before delivery, control actions or sequence advancement. Check the exact RFC002 coverage on every route. |
| Signed message history | Run identical receive cases with and without envelope access. Reverify the original bytes from an accepted message using only public verification information. Expose no rejected frame or session secret. Confirm that the default history omits signed envelopes and that verification works with history disabled. |
| Application version | Test both peers omitting it, either side alone sending it and two different releases. Verify identical acceptance and continuation decisions with unchanged wire compatibility and trust. Incompatible wire versions still fail. |
| Capability advertisement | Exercise omission by either or both peers, delayed advertisements, disjoint feature sets, unknown entries and identical names in different namespaces. Verify uninterrupted core messaging, independent consent and removal of stale feature state on reconnect. |
| Capability lifecycle | Allow a first advertisement after prolonged core messaging. Reject identical and changed second advertisements. Disable and re-enable an advertised feature without changing the selected version. Allow a different list on a new connection with the same session ID. |
| Feature identifiers | Check the same bytes on both routes, the 64-byte limit, reserved prefix and exact matching across namespaces. Reject malformed names without rewriting them. |
| Feature versions | Test overlapping, disjoint and sparse lists in both peer roles. Check independent selections per feature, no selection until both advertise and rejection of messages using an unselected version. Reset selections on reconnect. |
| Extension routing | Interleave one advertisement with core messages and extension traffic on each directional sequence. Verify that only `RouteCapabilities` establishes advertised support. Dispatch standardized and application-specific messages separately and reject route and payload mismatches. |
| Metadata confidentiality | Check section 12 on new, continued and recovery sessions over every transport. Trace deployment and access mode visibility, registration class, leases, invitation instance and broker channel linkage. Compare the clear handshake fields and service records with the matrix. Check that a rejected responder receives no initiator identity and an unapproved dialer receives no listener name or application version. |
| Trust changes | Neither an Ed25519 frame signature nor a single handshake signature can authorize a new long-term credential. Check both component changes and invalidate dependent state on replacement. |
| Security review | Document the section 5.0 outcome for each required guarantee and supplementary benefit. Record remaining assumptions and justify any degraded outcome. |
| Storage | Start with an old file and old keychain entry present. Check that the old file remains byte-identical, the old entry is unused, and no old state appears in a fresh store. Test every client, explicit paths, `KAMUNE_DB_PATH`, daemon reopen and injected engines. Assert unchanged file mode, no writable open and no legacy keychain lookup. |
| Local identity | Race first creation and reopen the winning store. Interrupt initialization and test each missing or mismatched signing key separately. Require the original complete identity or an explicit failure with no replacement or dependent state in use. |
| Approval scope | Delay a response past cancellation, then request approval again for the same peer. Repeat across store reopen, identity change and a different operation. An old or duplicate response cannot approve the new request. Fail the commit and verify that the client reports no saved state. |
| Incognito | Pair, drop and continue across a listener and dialer in one context. Toggle while a listener is active. Reject stale completions, exit and restart. Verify isolation from all persistent identity, trust, session and history data. |
| Pin commits | Fail a peer pin write on either role. Race conflicting approvals. Preserve a committed pin after refusal or lost Confirm. Verify a winning service channel survives pin replacement for its role alone. |
| Recovery after a crash | Fail a suspension write and restart before cleanup. Block automatic use. Repeat after a long live chat with a recent checkpoint, a stale checkpoint and clock rollback. Distinguish unknown end time from proven expiry. |
| Live revocation | Revoke with two chats, queued work and a reconnect. Stop all affected traffic at commit and retain the pin. Contrast suspension, expiry and explicit identity replacement. Keep unrelated traffic live. |
| Reconnect progress | Reverse roles, lose Confirm and restart a listener. Test complementary discovery roles and both time bounds, including first hello validation at expiry and a verifier that finishes later. Compare retry actions and terminal outcomes across Bus and daemon with the same event sequence. |
| Service handoff | Race broker rematching with delayed first and repeated INITs. Drop all ACCEPTs and require a fresh match before a new CID. Require the original constraints through KCP and fail ambiguous admission. Delay relay Accept after Matched. Keep the original ClientHello deadline. |
| Pairing lifetime | Reconnect after long inactivity, session expiry, restart, outages and a verified service change. Revoke locally and check that prior session IDs and old credentials cannot restore the pairing. Require fresh pairing after either peer changes identity. |
| Pair state agreement | Cross old and new pairing generations, including a missing session record. Stop automatic retries. Exercise restricted recovery, first reconnect root creation and both pre-pair chats. |
| Lost fallback outcome | Retry the original ID before and after replacement detachment and restart. Never create another replacement or open unaccepted history. |
| Logical session continuity | Drop the transport repeatedly. Verify one ID and chat history, fresh keys, fresh exporter output and independent sequence counters each time. No peer PSK, binder or proof of a previous secret is required. Test an interrupted Confirm, conflicting reconnects, stale closes, expiry, explicit closure and wrong pair or generation. |
| Reconnect decisions | Test missing and expired sessions with either endpoint forbidding fallback. Race crossed dials and verify that busy never replaces an active connection or creates a new history. |
| Automatic rendezvous | Confirm a pair directly with no service traffic. Enable rendezvous for one contact on one service and check that only the selected registration starts. Disable and re-enable it without pairing again. Verify that direct connections and fresh invitations still work while disabled. |
| Interrupted pairing | Test cancellation, expired invitations, failed verification, lost final confirmation, a crash during persistence and loss of state on one side. Completing the four flights alone cannot save a pairing. No pending attempt survives restart or authorizes reconnection. Require a fresh attempt and reject consumed invitations. Preserve verified pins and unrelated confirmed state. |
| Datagrams | Record actual packet sizes, retries, loss, reordering, timeouts and resource bounds for both path and broker setup. Verify that no UDP datagram needs IP fragmentation. |
| Transport independence | Exercise the same peer verification, AEAD, sequence and continuation checks over TCP, UDP and relay. Confirm that path failure cannot approve a key, deliver unverified data, report a graceful peer close or weaken a retry. Check that broker signaling uses its own hybrid channel. |
| Deployment | Exercise TCP, UDP, both P2P paths and relay carriers across clients. Test public and generated access-key relay modes, a reconnect with a new ID and refusal of legacy clients and services. |

Each RFC owns its unit, negative and fuzz tests. Use real implementations.
Exercise direct UDP and broker-assisted KCP with a transport drop and
continuation on a new path. Include a change of carrier. Cover relay
carriers with and without access control, one-time invitations, paired
tokens and reconnect routes.

**Cross-RFC run.** Extend `TestE2E_RelayBlindHandshake` after integration
(section 10.3). RFC007 owns this run.

- Pin a relay with access control on both clients. Connect one over `wss`
  with an additional certificate pin and one over `ws`. Pair through an
  invitation, verify both identities and confirm shared pair state. Reject
  invite reuse. After a dropped connection, reconnect with the first
  reconnect token and continue the same session. Check that both verifiers
  ran without a new prompt. After expiry, start a new session with the same
  confirmed pair and a different ID. A changed identity must stop the
  reconnect.
- With RFC011's test broker and a verified pair, run RFC008 on the shared
  socket. Simulate a match to a different identity. Check that
  `DialWithPeerKey` or `ExpectPeer` returns `ErrPeerKeyMismatch` before
  the dialer sends its identity or calls the verifier.

Negative tests that check one RFC's assumption about another:

| Assumption | Test | Owner |
| ---------- | ---- | ----- |
| One identity per deployment | Enable both services and verify a single stable fingerprint across restarts and role changes. Verify independent pins for separate installations. Replacing one deployment's identity invalidates only its dependent state. | RFC009, RFC011 |
| Relay and broker roles stay separate | With one shared pin, reject a relay proof in a broker handshake and vice versa. Verify distinct service IDs, traffic keys and rendezvous tokens. Selecting one role never enables the other. | RFC009, RFC010, RFC011 |
| RFC007 runs `AllowPeer` before the verifier on both sides | RFC010's root test: `ExpectPeer` with an accept-all verifier; the verifier counter stays 0 | RFC010 |
| RFC008's reader and RFC011's `Endpoint` survive floods of read errors | RFC008's read-error test; RFC011's `PacketConn` test with 100 transient errors in a row | RFC008, RFC011 |
| The relay logs no token-derived string | RFC010's handlers log test; RFC009's `authFailLog` test | RFC010, RFC009 |
| RFC010 reconnect checks pins without prompting on an unchanged, verified pair | the cross-RFC run | RFC007 |

## 10. Implementation Plan

### 10.1 Review gates

Apply these gates across RFC006–RFC011. Reuse existing tests wherever
they exercise a retained guarantee.

1. **Before implementation** settle the architecture, section 7.1
   contracts, encodings, domain assignments and lifecycle transitions.
   Define acceptance cases and provisional limits. Complete independent
   design review against section 5.0 and resolve blocking findings.
2. **Before integration** implement each component with its tests.
   Publish and verify production Go vectors under section 9. Run
   rejection, failure and interoperability cases and measure resource
   limits before switching dependent callers to that component. Test
   builds can connect both roles to collect this evidence.
3. **Before release** complete application integration, performance
   validation, independent implementation review and all section 9
   checks. Record results, remaining limitations and their disposition.

### 10.2 Dependencies

- RFC007 through RFC011 own their local encodings and packet layouts.
  Check them against sections 5, 9 and 12. RFC008 and RFC011 define
  broker listener filters. RFC011 owns socket buffers and read errors.
  Source filtering cannot replace peer verification.
- Land the storage guard with all entry points before enabling new
  persistent state. Implement combined peer constraints in the core
  before client switches. Complete typed broker admission through KCP
  before switching either broker client. Gate direct paired UDP on live
  admission changes and the pending-only capacity rule in RFC008.
- Use RFC007's shared encoding for pins and proofs in RFC009 and RFC011.
  Check the assigned digests and signing contexts against section 6.2.
  Implement the storage layout alongside the section 6.4 checks.
- Verify [English rendering][english] against the shared peer and
  deployment vectors before integrating the clients.
- Validate the RFC010 invitation bytes and deadline enforcement
  across client and service clocks. Use shared
  vectors for copied links, QR codes and the fingerprint check in RFC007.
- Implement RFC007's handshake, record layer and exporter before RFC010
  pairing confirmation. Verify the deployment identity and requested
  role before using its service ID for rendezvous.
- Authenticate the deployment and verify the requested role before
  exposing relay or broker registration. Complete the shared-socket
  contract between RFC008 and RFC011 before integrating broker P2P.
- Update all callers and schemas before deleting old packages. No shipping
  configuration may retain classical-only peer or service authentication.

### 10.3 Phases

| Phase | Work | Exit condition |
| ----- | ---- | -------------- |
| 1. Specify | Revise RFC007–RFC011, including authentication, trust, AEAD, invitation lifecycle and packet layouts | Section 10.1 design review, agreed contracts and acceptance cases with initial measurement budgets |
| 2. Identity and session | New store, hybrid credentials, peer handshake, signed AEAD frames, client verification and direct pairing | New and continued direct sessions meet section 9, including durable suspension, peer pin commits, revocation, incognito and crash eligibility |
| 3. Shared services | Invitations and rendezvous tokens, hybrid relay and broker signaling, RFC008 integration for broker P2P | Each channel passes verification, limits, handoff and retry tests including a lost Confirm after roles reverse |
| 4. Integration | Switch callers after each component passes the section 10.1 integration checks | Bus, daemon, TUI, relay and broker work with a new database and reject legacy state |
| 5. Release checks | Remove legacy paths, run section 9, update specifications and release notes | All five modules pass race tests and vet. Complete section 10.1 performance validation and independent implementation review. Record results and limitations. |

### 10.4 Merge units that must not be split

Keep protocol changes with their test vectors and negative cases. Coordinate
root API switches with all module callers, daemon schema changes with command
handlers, and Bus binding changes with the frontend. Merge the new database
guard with every client entry point. Enable a service only with its complete
hybrid handshake and end-to-end tests.

## 11. Documentation Plan

Keep implementation status separate from proposed behavior. Update
[SPEC](../SPEC.md) with the wire layouts, key schedule, session lifecycle,
limits and vectors once implemented. Document relay and broker trust,
deployment roles and metadata exposure in [RELAY.md](../RELAY.md).

Update daemon schemas, client guides and diagrams alongside the affected
interfaces. Explain the fresh database, identity verification, one-time
links, automatic reconnects and the limits of Ed25519 message signatures.
Show how to retain the previous installation without writing its database.

## 12. Metadata Confidentiality

These requirements apply to new and continued sessions over every
transport. They must hold under section 5.0. Each column
describes information available through that role alone. A deployment
running both services can combine their observations.

### 12.1 Peer information

An unverified dialer here is a connecting party the listener has not
approved. The last column describes what a verified recipient learns
and when. An approved listener is one the dialer has verified, even if
the listener later rejects the dialer. Keys belong to the peer protocol.

| Information | Passive observer | Forwarding relay | Matching broker | Unverified dialer | Verified peer |
| --- | --- | --- | --- | --- | --- |
| Message contents, filenames and file contents | Hidden | Hidden | Hidden | Hidden | Visible |
| Message ID, timestamp, sequence, route and frame signature | Hidden | Hidden | Hidden | Hidden | Visible |
| Advertised feature identifiers and explicit version lists | Hidden | Hidden | Hidden | Hidden | Visible only if sent after mutual authentication |
| Namespaced extension identifier, selected version, message type and payload | Hidden | Hidden | Hidden | Hidden | Visible when the extension is used |
| Listener display name and optional application version | Hidden | Hidden | Hidden | Hidden | Visible on acceptance if sent |
| Initiator display name and optional application version | Hidden | Hidden | Hidden | Own details | Visible to approved listener in InitiatorAuth if sent |
| Initiator identity | Hidden | Hidden | Hidden | Own identity | Visible to approved listener in InitiatorAuth |
| Listener identity and handshake proof | Hidden | Hidden | Hidden | Visible | Visible |
| Confirmed generation identifier | Hidden | Hidden | Hidden | No listener generation before approval | A verified listener sees the dialer's field in InitiatorAuth. An approved dialer receives the listener's field in Confirm. |
| Peer session ID | Hidden | Hidden | Hidden | No new ID | Requested ID visible to approved listener in InitiatorAuth. Current ID shared on success. |
| Session request and outcome | Hidden | Hidden | Hidden | Own request and any generic rejection | Approved listener sees the mode, including a request for fallback. Only an approved dialer learns whether the requested session is busy. |
| Pairing secret | Hidden | Hidden | Hidden | Hidden | Shared on confirmed pairing |
| Application traffic keys | Hidden | Hidden | Hidden | Hidden | Shared within the connection |

**Disclosure order.** The dialer starts key establishment without a
long-term identity in ClientHello. The listener sends its identity and
proof in encrypted ResponderAuth. A dialer can read that reply before the
listener knows who is calling. This includes a service operator acting as
a dialer. A relay that only forwards frames cannot read the reply.

The dialer checks the listener's proofs, expected identity and verifier
decision before sending encrypted InitiatorAuth. At that point the
listener can read the dialer's identity, name, optional application
version, request mode, pairing generation and any prior session ID,
even if it later declines the connection.
The listener releases its name and any application version only on
acceptance. Omission by either peer leaves the frame length unchanged.
The wire protocol version and ephemeral exchange keys can be public.

Fixed peer handshake lengths conceal the size of variable fields and
whether a session ID was requested. A Confirm frame has the same length
for all outcomes. Observers may still infer an outcome from timing,
subsequent traffic or connection closure.

### 12.2 Routing and traffic observations

| Information | Passive observer | Forwarding relay | Matching broker |
| --- | --- | --- | --- |
| Network addresses | Endpoints on the observed path | Connected addresses and matches | Registered addresses and matches |
| Timing, duration, sizes and volume | Traffic on the observed path | Relayed traffic | Registration and signaling traffic only |
| Relay rendezvous token | Hidden | Visible | Hidden |
| Broker registration identifier | Hidden | Hidden | Visible |
| Deployment identity and service role | Potentially visible | Own deployment and role | Own deployment and role |
| Relay access mode | Potentially visible | Visible | Hidden |
| Registration role and use | Potentially inferred from sizes | Own registrations | Own registrations |
| Lease and invitation deadline | Hidden | Own registrations | Own registrations |
| Invitation instance | Hidden on service channel | Own invitations | Own invitations |
| Registrations sharing a broker channel | Potentially inferred | Hidden | Linked within the channel |
| Repeated rendezvous | Potentially inferred | Linkable by reused token | Linkable by reused identifier |
| Protocol identification | Potentially inferred or visible | Visible | Visible |

Service records encrypt registration role and use. Their lengths can
still reveal whether a registration is one-time or reusable and which
party listens or dials. In particular, the two one-time Register
requests have distinct sizes in [RFC011 §3.2][broker-metadata].
The broker channel still encrypts the registration identifier. The
underlying broker token never crosses that channel.

[broker-metadata]: RFC011_broker-v2.md#32-public-access-and-privacy

Services must receive only the routing information for their role. A
broker receives a derived registration identifier. The underlying broker
token stays with the peers. An invitation recipient separately learns the
inviter's fingerprint from the link. Section 5.5 covers that disclosure
and the scope of stable identifiers. A link holder can also read the
invitation instance and deadline. Each service column describes its own
role. A single operator running both services may combine observations.

Encryption protects the message timestamp and type carried in a frame.
Observers may still infer activity from packet timing and sizes. Kamune
does not promise anonymity or resistance to traffic analysis.

## 13. Deferred Across the RFCs

Every enabled peer and service protocol must meet the hybrid requirements
from its first release. The following features can wait.

| Item | RFC | Reason |
| ---- | --- | ------ |
| Ratcheting and post-compromise recovery | RFC004 | Section 5.2 requires forward secrecy per connection. RFC004 must revise its handshake inputs and X25519-only updates before integration. |
| Additional fingerprint languages | RFC007 | Ship English first. Future languages must satisfy the encoding and comparison rules in section 5.2. |
| Optional post-quantum transport protection | Future work | Stronger packet protection may improve resilience. It is outside this redesign and must never become a prerequisite for peer security. |
| Contact-only listeners | future RFC | Public listeners still expose their identity to a connecting party. |
| PAKE for human passwords | RFC009 | Access keys are generated secrets. |
| Overlapping deployment key rotation | RFC009, RFC011 | Require a newly verified deployment pin on replacement meanwhile. |
| Channel binding between path and peer handshake | RFC007, RFC008 | The peer handshake authenticates independently of the path. |
| Stateless reset on the UDP path | RFC008 | Keep authenticated close, deadlines and session continuity. |
| Periodic pair-token rotation | RFC010 | Requires a synchronized lifecycle beyond initial pairing and revocation. |
| IPv6 broker | RFC011 | Needs per-family address validation and limits. |
