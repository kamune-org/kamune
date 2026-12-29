# RFC007 — Peer handshake and logical session continuity

**Status** Draft for peer protocol version `0x03`. Bus, the terminal
and the daemon use this protocol by default. See the
[v3 specification](../SPEC.md) and the [archived v2 API](../SPEC-v2.md).

This RFC specifies the [identity format](#canonical-public-identity),
[English fingerprints](#english-fingerprints),
[handshake framing](#fixed-handshake-frames),
[optional capability advertisement](#optional-capability-advertisement),
[extension routing](#session-routes-and-extension-envelope),
[permanent pairing](#permanent-pairing),
[session frame nonces](#session-frame-nonces),
[error handling](#error-handling) and
[session continuity](#logical-session-continuity) required by
[RFC006](RFC006_protocol-rework.md#5-decisions). See
[remaining decisions](#remaining-decisions) for validation and follow-up work.

## Canonical public identity

**Decision.** Use one fixed binary encoding for peer and deployment
public identities. RFC009 and RFC011 use the same encoding for the relay
and broker. Each deployment has one identity across its enabled roles.

| Offset | Bytes | Field | Meaning |
| ------ | ----- | ----- | ------- |
| 0 | 1 | Identity format version | `0x01` for this fixed layout |
| 1 | 1 | Identity suite ID | `0x01` for Ed25519 followed by ML-DSA-65 |
| 2 | 32 | Ed25519 public key | Raw public key bytes |
| 34 | 1,952 | ML-DSA-65 public key | Raw public key bytes |

Offsets start at zero. The identity occupies exactly 1,986 bytes. The
suite fixes both algorithms, key lengths and order. Include no per-key
identifiers, length prefixes, PKIX wrappers, padding or extensions inside
this block. Signatures and any enclosing frame fields are separate.

Reserve `0x00` as invalid in each header field. Accept only the two-byte
header `01 01` (hex) in this revision. Validate both public keys using
the required algorithms. Reject wrong lengths, missing or malformed keys,
trailing bytes inside the identity field and alternate encodings.
Never accept a single key or retry with another suite.

### Identity and handshake versions

The identity format version changes when the identity layout changes.
The identity suite identifies the signing algorithms. Keep both fields
independent of the handshake version and the handshake cipher suite.
Parse and authenticate each in its own context. A supported identity
format never authorizes an unsupported handshake version or vice versa.

Use peer version `0x03` for new and continued sessions. Each peer
version fixes one mandatory cipher suite under
[RFC006 §6.1](RFC006_protocol-rework.md#61-wire-assignments). Carry no
handshake suite identifier. Keep the identity suite byte at offset 1
of the identity block. Neither hello contains an algorithm offer or
selection. The ClientHello tag remains fresh random data.

Use the exact identity bytes in three places.

1. **Authentication.** Include the full signer identity in each
   role-specific transcript commitment. Bind the peer protocol and
   version to identify the suite. In the peer handshake the identity
   travels in ResponderAuth or InitiatorAuth. ClientHello stays unchanged.
2. **Pinning.** Commit the verified block under the
   [peer pin rules](#peer-pin-commit). Compare all bytes on later handshakes.
   A change to either header byte or either key cannot silently replace a pin.
3. **Fingerprinting.** Apply the peer or deployment fingerprint rule in
   [RFC006 §6.2](RFC006_protocol-rework.md#62-domain-assignments) to the
   entire block, including both header bytes.
   Exclude handshake parameters, application versions, display names and
   service roles. Relay and broker roles at one deployment therefore
   share a fingerprint. Role-specific service IDs and proofs stay separate.

A future handshake-only upgrade with the same encoded identity preserves
the pin, digest and four sentences. Users need no new verification solely
for that upgrade. The fresh start from v2 still applies under RFC006 §5.1.

### English fingerprints

**Decision.** Use the same English rendering, `en-v1`, for the peer
and deployment fingerprints from [RFC006 §6.2][digests]. Render the
32 raw digest bytes directly. Do not hash them again. Never render a
service ID, a single public key or a session ID as a fingerprint.
The rendering version is local to the display. It contributes no bytes
to the hash, handshake, invitation, pin or service address.

[digests]: RFC006_protocol-rework.md#62-domain-assignments

#### English dictionaries

The [English v1 table](../../pkg/fingerprint/english_v1.txt) is normative.
It contains six dictionaries in columns. Each of the 256 rows contains
six lowercase ASCII words separated by single spaces. There is no
header. Index rows from 0 to 255 in file order. Require 1,536 distinct
words across the whole table. Reject an exact spelling repeated anywhere,
including in another column or on the same row. Sentence position
selects the column and the corresponding digest byte selects the row.

Freeze the row order and spelling at publication. Subsequent sorting,
word replacement or template changes require a new rendering version.
To check a copy of the table, use LF after every row, including the last,
with no byte order mark. The SHA-512/256 checksum of those file bytes is
`bf934d0b1ceeb71a803274864520901ceca31e10278d8e6946d525d069ed810d`.
This checksum is for the dictionary file only.

#### Rendering

Read the digest from beginning to end as four consecutive groups of
eight unsigned bytes. Render each group as one sentence. For each word
look up the row indexed by that position's byte. The six words may
come from six different rows.

| Byte in group | Token | Source | Byte 0 | Byte 255 |
| ---: | --- | --- | --- | --- |
| 0 | Subject count | Byte + 2 | 2 | 257 |
| 1 | Subject adjective | Column 1 | curious | wise |
| 2 | Plural subject | Column 2 | foxes | wizards |
| 3 | Adverb | Column 3 | quietly | wisely |
| 4 | Past-tense verb | Column 4 | carried | wrapped |
| 5 | Object count | Byte + 2 | 2 | 257 |
| 6 | Object adjective | Column 5 | golden | yellow |
| 7 | Plural object | Column 6 | lanterns | zippers |

1. Add two using arithmetic wide enough to represent 257. Write the
   result in ASCII decimal without a sign, leading zeros or separators.
2. Join the eight tokens with one ASCII space. Append one ASCII period.
   Join the four sentences with one LF byte between sentences. Include
   no leading or trailing whitespace, final newline, labels or quotes.
3. Each sentence has six distinct words. The two counts can match.
   Preserve repeated words across sentences, repeated sentences and
   unusual combinations.
   Never redraw, reorder, inflect, translate or correct individual words.
   Copy and share the exact four lines regardless of interface locale.

For example, the eight bytes `0a 00 00 00 00 05 00 00` produce
`12 curious foxes quietly carried 7 golden lanterns.` See the
[five complete vectors](testdata/v3/english.json) for the original
example, boundary values, distinct word positions and both fingerprint
domains.

#### Comparison and verification

Keep all four sentences in order. Use left-to-right English reading
order even in a right-to-left interface. Allow soft wrapping between
tokens. Keep sentence boundaries clear and retain every token for
copying and screen readers. Keep names, roles and other labels outside
the text. Do not truncate a sentence or replace words with icons.

Compare the complete fingerprint using the same rendering version.
One differing number or word is a mismatch. For a manual comparison,
use an independently authenticated source. A received card alone
cannot authorize a pin. Apply the [peer pin rules](#peer-pin-commit)
or RFC009 §4.2 for a deployment.

For conformance, reverse the lookup by position and subtract two from
each number. Require the original 32 bytes and exact canonical text on
re-rendering. Compare the peer and deployment examples with the digests
from `core.identity`. Check all 256 values in every position and global
word uniqueness with `go test ./pkg/fingerprint`. This check requires no
text import feature. Test human comparison separately under RFC006 §9.

#### Client integration and accessibility

Accept the two completed English comparison runs for Phase 4 under
[RFC006 §10](RFC006_protocol-rework.md#10-implementation-plan).
Across 16 decisions, all eight matches were accepted and all eight
single differences were rejected. No comparison was abandoned. The
mean decision times were 39.047 and 41.525 seconds. These results
allow clients to enable verification with the comparison rules above.

Both runs used a flexible-width, left-to-right layout. Screen reader
use was unreported. Before release, complete the screen reader and
narrow-display checks in [RFC006 §9](RFC006_protocol-rework.md#9-test-plan-across-rfcs).
Record the tested layouts and assistive technology, missed differences,
false rejections, completion time and abandonment. Resolve any barriers
to comparing all four sentences in both directions.

### Peer pin commit

The local verification decision is independent of session acceptance.
After verifying both proofs, Finished and all applicable expectations,
obtain verifier approval. Commit the exact 1,986-byte peer identity
against the expected local contact and pin revision, including absence
on first enrollment. Do so before sending InitiatorAuth on the dialer
or accepting the request on the listener. An already verified matching
pin requires a current revision check, without another write.

Serialize concurrent decisions. A changed revision requires a fresh
trust check. A conflicting approval or failed store operation stops
setup. Never overwrite a winning pin or proceed with an in-memory
substitute. Incognito uses the same transaction in its isolated context.
Recheck the pin and revision before attachment. Cancellation before
commit saves nothing. Once committed, preserve the pin across a remote
refusal, lost Confirm or local session failure. Pinning grants no pairing,
continuation or history rights.

Replacement requires separate explicit verification of the full new
identity. Invalidate the old relationship at the same local commit under
[the revocation rules](#revocation-and-live-connections). Never turn an
ordinary mismatch into replacement. Apply the new pin on a fresh attempt.
Deployment pin commits follow RFC009 and RFC011 separately.

### Identity acceptance tests

Publish common byte vectors for peer and deployment identities. Check
field offsets and exact length, round trips through storage and the wire,
and equality of the bytes used for proofs, pins and fingerprints. Include
negative cases for malformed fields and alternate encodings. Check
`00 01`, `01 00`, `00 00` and unsupported nonzero values in each header
field. Verify the four digest outputs in RFC006 §6.2.

Hold the identity fixed across two handshake version contexts. Verify
that the transcript binds the changed version while the pin and displayed
fingerprint remain identical. Test rejection of unsupported versions
separately. Change each key independently and require re-verification.
Reject an extra suite selector in either hello and a missing or unknown
identity suite in either proof. Never retry under another suite.

Fail the pin write on each role. Check that the dialer withholds its
identity and the listener never sends success. Race conflicting approvals,
cancel before commit and reopen the store after a refusal or lost Confirm.
Only a committed approval survives. No session or pair follows from it.

## Fixed handshake frames

**Decision.** For a given peer protocol version, each handshake frame
type has exactly one wire length, excluding transport framing. The two
frames in flight 2 each have their own length. Apply the same rules on
all transports, on first contact and on every reconnect.

| Frame | Length rule |
| ----- | ----------- |
| ClientHello | 1,282 clear bytes. Start with version `0x03` and type `0x01`. Accept every 32-byte random tag. |
| ServerHello | Fixed clear layout for the selected protocol version. |
| ResponderAuth | Fixed encrypted identity, signatures and Finished. |
| InitiatorAuth | One encrypted size for all names, with or without an application version or continuation request. |
| Confirm | One encrypted size for all outcomes, including a rejection when sent. |

### Handshake nonces

Use XChaCha20-Poly1305 with handshake keys separate from traffic keys.
Generate a fresh random 24-byte nonce for each encrypted handshake
frame, including a rejection sent in Confirm. Use the cryptographic
random source and abort on failure. Carry the nonce after the frame
header and before the ciphertext and tag. Include it in the fixed
wire length. ResponderAuth and Confirm each get their own nonce.

Generate a fresh random 32-byte nonce in each of ClientHello and
ServerHello and a separate fresh random 32-byte ClientHello tag, all
from the cryptographic random source on every attempt. Abort on failure.
Keep these independent of the AEAD nonces. Accept any tag value and
include it verbatim in the transcript. No handshake frame consumes a
session sequence.

### Canonical zero padding

1. Encode the fields in order. Use the field layout and encoded lengths
   to locate the end of the last field. Reject a field or combination
   that exceeds its limit. Never truncate it to fit.
2. Fill every unused byte of each slot with `0x00`. An exact fit needs
   no padding. Encrypt and authenticate the complete
   padded plaintext with the handshake AEAD.
3. On receipt, check the expected type and exact frame length. Reject a
   short or oversized frame. Authenticate the encrypted frame before
   parsing its plaintext. Check field boundaries and require every unused
   byte to be zero. Never strip trailing zeros from a field to find
   padding. Abort on any failure before accepting the frame or acting
   on its contents.

The wire length of a given type cannot distinguish name length, version
length, a continuation request or a Confirm outcome. Timing, connection
closure and subsequent traffic can still reveal information. This rule
covers peer handshake frames only. Session records and service exchanges
have separate framing rules.

### Wire layout

Apply [RFC006 §6.1](RFC006_protocol-rework.md#61-wire-assignments).
Each header contains the version byte `03` then the type byte below
(hex). Accept only the indicated type and length at each step.

| Type | Frame | Wire offsets | Bytes |
| --- | --- | --- | ---: |
| `01` | ClientHello | 0 version, 1 type, 2 nonce[32], 34 random tag[32], 66 X-Wing public key[1216] | 1,282 |
| `02` | ServerHello | 0 version, 1 type, 2 nonce[32], 34 X-Wing response[1120] | 1,154 |
| `03` | ResponderAuth | 0 version, 1 type, 2 nonce[24], 26 ciphertext[5423], 5449 tag[16] | 5,465 |
| `04` | InitiatorAuth | 0 version, 1 type, 2 nonce[24], 26 ciphertext[5578], 5604 tag[16] | 5,620 |
| `05` | Confirm | 0 version, 1 type, 2 nonce[24], 26 ciphertext[196], 222 tag[16] | 238 |

Each encrypted frame has a fresh random nonce. All plaintext offsets
below start at zero **after opening**. The two frames in flight 2 total
6,619 bytes. All four flights total 13,759 bytes before carrier framing.

| Plaintext | Offsets and fields |
| --- | --- |
| ResponderAuth | 0 identity[1986], 1986 Ed25519[64], 2050 ML-DSA-65[3309], 5359 Finished[64] |
| InitiatorAuth | 0 identity[1986], 1986 name slot(64), 2051 app version slot(32), 2084 request u8, 2085 ID[24], 2109 generation[32], 2141 Ed25519[64], 2205 ML-DSA-65[3309], 5514 Finished[64] |
| Confirm | 0 outcome u8, 1 reason u8, 2 name slot(64), 67 app version slot(32), 100 generation[32], 132 Finished[64] |

Use fixed UTF-8 slots for display name (64 bytes maximum) and application
version (32 bytes maximum). Limits count encoded bytes. The slots
occupy 65 and 33 bytes including their lengths. Represent omission by
an all-zero slot. For example, `1.2` encodes as `03 31 2e 32` followed by
29 zero bytes. Reject invalid text and nonzero slack in either slot.
No additional bytes follow Finished. Include the complete slots in the
transcript. See [session decisions](#session-decisions) for codes.

### Transcript checkpoints

Use the [shared schedule][schedule] in the `peer/3` family.

[schedule]: RFC006_protocol-rework.md#shared-transcript-and-key-schedule

Start with the complete ClientHello and ServerHello as two events.
For each encrypted frame the next event is the two-byte header and
24-byte nonce followed by its fixed plaintext,
including padding. The ciphertext and tag are not separate events.

Let `prior` be the ordered complete events before the current frame.
For each row use the listed key purpose with
`K(hs,purpose,T(prior),32)`. Associated data is
`D(handshake-ad) || T(prior) || header[2] || nonce[24]`. Use the
transmitted nonce. The numbers below count plaintext bytes only.

| Frame | Key purpose | Signature purpose and prefix length | Finished purpose and prefix length |
| ----- | ----------- | ----------------------------------- | ---------------------------------- |
| ResponderAuth | `responder-auth-key` | `responder-sign`, 1,986 | `responder-finished`, 5,359 |
| InitiatorAuth | `initiator-auth-key` | `initiator-sign`, 2,141 | `initiator-finished`, 5,514 |
| Confirm | `confirm-key` | None | `confirm-finished`, 132 |

For each prefix length n compute
`t = T(prior, header || nonce || plaintext[0:n])`, excluding byte n.
Both signatures use `SignInput(purpose,t)` at the signature checkpoint.
Compute `Finish(purpose,t)` at the Finished checkpoint, including both
signatures when present. Verify Finished even on Busy and Stop.
The final transcript `Tfinal` covers all five completed events including
Confirm. Only success can yield a session ID, exporter or traffic keys.

### Handshake admission

Keep the three stages in [v2 SPEC §10.1](../SPEC-v2.md#101-responder-role).
Reserve a slot in the next stage before starting its work. Release the
previous slot on transition and clean up on cancellation, timeout,
failure or shutdown.

| Stage | Entry and policy | Starting budget for measurement |
| ----- | ---------------- | ------------------------------- |
| Waiting | Accept a connection and read a bounded ClientHello. | 256 connections, 10 s to a valid hello |
| Hello | Validate ClientHello before encapsulation or signing. Keep the dialer here through verification of both InitiatorAuth signatures and Finished. | Separate pool of 256 connections, 180 s |
| Authenticated | Enforce expected identity and verifier checks before acceptance. Earlier stages cannot evict these attempts. | 16 per attributable source, 150 s for verification and 30 s to finish |

Retain per-stage eviction from the most represented networks in the
first two pools. Apply source quotas only when the source is reliable.
Bound total pending work even for relayed connections without a source
address. A valid hello or path cookie grants no identity privileges.

On a one-time relay leg, RFC009 hands off the connection on acceptance
of authenticated Matched. Start the waiting clock then, including any
queue delay before Accept. Refuse if admission is full. Only a valid
ClientHello completes this stage. Keepalives never extend the budget.

For automatic reconnects apply [RFC010 §9.3][handoff] through validation
of the first inbound hello. The listener checks ClientHello and the dialer
checks ServerHello. Include waiting for Accept. Carry the original start
times into the remaining stages. A timely hello hands off this connection
only. On a shared listener the handoff is provisional under RFC010 §9.3.
It grants no trust or session ownership.

[handoff]: RFC010_rendezvous-tokens.md#93-bounded-rediscovery

These are v2 baselines. Measure peak memory, signing and verification
cost, queueing and completion times with hybrid proofs on direct and
relayed paths. Set aggregate limits and revisit deadlines using those
results. Application prompt policy remains outside the protocol.

## Optional application version

**Decision.** Each peer may independently include its software release
on any connection. The value is informational. The protocol requires a
supported handshake version and mandatory suite regardless of the
application versions. Remove the major and pre-1.0 minor release checks
from the peer handshake.

- The dialer may send its version in encrypted InitiatorAuth after
  verifying the listener. The listener may send its version only in an
  encrypted Confirm accepting a new or continued session. Omit it on
  rejection. Never put a software release in either clear hello.
- Encode omission as a zero-length field. Apply the same field bounds,
  authenticated transcript coverage and canonical zero padding whether
  the value is present or absent. Reject malformed framing. Omission
  leaves the fixed wire size unchanged.
- Report an omitted value as absent. Never substitute a default or a
  value from an earlier connection. Authentication binds what the peer
  reported to this connection. It cannot verify which build is running.
- The protocol never compares releases to accept a connection, continue
  a session, establish trust or enable an extension. A change or omission
  leaves pins, fingerprints and pairing intact. Applications may use
  the information for diagnostics and apply their own local policies.

## Optional capability advertisement

**Decision.** After the four-flight handshake succeeds and both peers
have accepted each other, each peer may send at most one bounded
advertisement on `RouteCapabilities` per connection. There is no deadline.
Neither peer needs to send first, respond or acknowledge receipt. Core
messaging can begin immediately.

Keep capability data out of the handshake, identity, fingerprint and
invitation. A capability message uses the same directional session AEAD,
encrypted Ed25519 signature, sequence counter and route checks as other
session frames. Apply all receive checks before processing any entries.
All implementations recognize this route without prior advertisement.
Retain the validated remote list through disconnect even if the local
application has yet to advertise. Expose both installed lists and the
selected versions to the application. Preserve the spent opportunity
after an invalid first list without storing invalid entries.

### Capability lifecycle

Track the local and remote advertisements independently. Each peer
chooses which supported feature protocols and versions to disclose.

| State | Rule |
| ----- | ---- |
| Neither peer has advertised | Either may advertise later, even after ordinary messages. Silence never becomes an empty list through a timeout. |
| One peer has advertised | That list is final. The other peer may send its first advertisement at any time. No extension version is selected yet. |
| Both peers have advertised | Select the highest common version wherever one exists. Both lists and all selections are fixed for the rest of this connection. |
| Either first advertisement is invalid | No extensions can be selected on this connection. Core messaging remains available. |
| Connection ends | Discard both lists and all selections. A new connection starts fresh even if it continues the same logical session. |

Never send a second advertisement on the same connection. Reject any
second advertisement, including an identical copy, without replacing,
merging or clearing the first list. A feature or version omitted from a
peer's advertisement can first be added on a subsequent connection.

| Concept | What it means | Who controls it |
| ------- | ------------- | --------------- |
| Capability | Which feature protocols and versions a peer understands and offers | Each peer, once per connection |
| Availability | Whether an advertised feature can currently serve a request | The application, at any time |
| Authorization | Whether a specific operation is permitted | The application and user under the feature's rules |

An availability change never sends a new capability advertisement or
changes the selected version. An extension may signal availability in
its own messages. It defines whether operations already underway finish,
pause or stop. When availability returns, new requests can use the same
selected version without reconnecting. Consent still applies.

### Advertisement bounds

Validate the whole advertisement before installing any entry. Bound
the encoded payload, number of distinct features and versions per
feature independently. Count unknown entries too. Check lengths and
counts against the remaining bytes and limits before allocating lists.
Reject repeated identifiers, even if the version lists agree. Never
merge duplicates, truncate a list or retain a valid prefix.

Encode the entire advertisement in one session payload. Use the binary
rules in RFC006 §6.1. The count and all lengths are unsigned.

```text
advertisement = count:u8 || entry[count]
entry         = idBytes:u8 || id:B[idBytes] || n:u8 || version:u16[n]
```

Require strictly ascending identifier bytes and 1–16 strictly increasing
versions per entry. Allow at most 64 entries and 8,192 bytes before
session framing and padding. The maximum legal encoding is
`1 + 64 * (1 + 64 + 1 + 16 * 2) = 6,273` bytes. Require exact consumption.
An explicit empty list is one byte `00`. Silence has no encoding.

One entry for `kamune.file-transfer` offering versions 1 and 3 occupies
27 bytes before signing and encryption.

```text
01 14 6b 61 6d 75 6e 65 2e 66 69 6c 65 2d 74 72
61 6e 73 66 65 72 02 00 01 00 03
```

The first authenticated, in-sequence frame on this route consumes the
sender's opportunity even if the payload fails validation. Install no
list in that case. Reject every later advertisement on this connection
under the [error rules](#error-handling).

### Feature identifiers and versions

**Decision.** Carry one namespaced textual identifier in every
`RouteCapabilities` entry and every `RouteSessionData` envelope. Use
identical bytes on both routes. Do not allocate numeric aliases or
connection-local references. Advertisements carry a list of supported
versions. Extension messages carry the selected version. These numbers
are independent of the software release, identity format and handshake.

| Kind | Naming authority | Example identifier |
| ---- | ---------------- | ------------------ |
| Standardized | Kamune specifications define names under the reserved `kamune.` prefix. | `kamune.file-transfer` |
| Application-specific | Publishers use their reverse-domain namespace without central Kamune registration. | `com.example.whiteboard` |

The identifier includes the namespace, a dot and the feature name.
The final label names the feature. All preceding labels form its
namespace. The complete identifier, including every dot, is at most
64 ASCII bytes. Each label starts and ends with a lowercase letter
(`a`–`z`) or digit (`0`–`9`). Interior characters may also be hyphens.
Labels cannot be empty. A publisher reversing `example.com` uses
`com.example` as its namespace.

Validate the original bytes. Reject malformed identifiers without
trimming, truncation, case folding or normalization. Compare the complete
identifier byte for byte. For example, `org.example.whiteboard` and
`com.example.whiteboard` select different features. Never match just
the last label or treat an unknown `kamune.` name as an application
extension. The namespace conveys no proof of publisher identity and
requires no DNS lookup.

### Feature version selection

**Decision.** Each `RouteCapabilities` entry pairs the full identifier
with a nonempty list of supported versions the sender offers on this
connection. Omit a feature if the sender offers no versions.

Use unsigned 16-bit integers from 1 through 65,535. Require strictly
increasing numeric order. Reject empty lists, zero, out-of-range values,
duplicates and descending entries. Do not sort or repair malformed lists.
Gaps are valid. A higher number implies no support for earlier versions.

For each exact identifier, both peers independently apply the same rule.

1. Use the list actually sent on this connection and the list received
   in the peer's verified advertisement. Locally implemented but unlisted
   versions do not participate.
2. Select the largest number in both lists. Use that version in both
   directions without a separate negotiation or acknowledgment.
3. If either list is absent or there is no common value, leave the
   feature unselected. Continue core messaging and evaluate other
   features independently.

| Local advertisement | Peer advertisement | Selected version |
| ------------------- | ------------------ | ---------------- |
| `[1, 2, 3]` | `[1, 2]` | 2 |
| `[1, 3]` | `[1, 2]` | 1 |
| `[1, 3]` | `[2]` | None |
| `[1]` | Omitted | None |

Send the local advertisement before the first message for that feature
and wait for the peer's advertisement before using it. Ordered delivery
puts each sender's advertisement ahead of its extension messages. Core
messages may precede either advertisement.

### Using advertised features

- Never infer support from an application version or a saved contact.
- Ignore well-formed unknown identifiers. Versions absent from the local
  offer do not invalidate other versions in the peer's list.
- Advertising a capability grants no authorization. Mandatory algorithms,
  authentication, trust, pairing and frame checks remain unchanged.
  A feature may still require user consent or reject a particular request.

For example, [RFC005](RFC005_message-fragmentation.md) must replace its
minor-version requirement with a standardized file-transfer capability.
A sender needs a selected version before sending a file offer. A receiver
with insufficient disk space can decline an offer and accept a later one
after freeing space. Only explicit acceptance of that particular offer
permits sending file chunks.

## Session routes and extension envelope

**Decision.** Give discovery and pairing separate core routes. Keep
optional feature traffic on `RouteSessionData`. The authenticated route
selects the payload format. Never guess a format by trying multiple
decoders against the same bytes.

| Route | Payload and responsibility |
| ----- | -------------------------- |
| `RouteExchangeMessages` | Ordinary application messages |
| `RoutePing`, `RoutePong` | Exactly eight random bytes for Ping and an exact eight-byte echo for Pong. |
| `RouteCloseTransport` | Empty payload, with the protobuf Data field omitted. |
| `RouteCapabilities` | Core advertisement of feature identifiers and explicit supported version lists |
| `RoutePairing` | Permanent pairing requests, proposals, hybrid authorizations, confirmations and outcomes under RFC010 |
| `RouteSessionData` | One extension envelope for a standardized Kamune or application-specific feature |

Use the [box schema](../../internal/box/box.proto) with these decimal
route values. Keep 7 for chat, 8 for close, 9 for ping, 10 for pong
and 13 for session data. Assign 14 to `RouteCapabilities` and 15 to
`RoutePairing`. Keep 0 invalid and 1–6 and 11–12 reserved.
Update the schema and generated bindings with the route implementation.

Answer each valid Ping with a Pong carrying the same bytes. Correlate
Pongs by those bytes. A late or unmatched eight-byte Pong cannot satisfy
a different Ping. Ignore it after normal record processing. Expire
unanswered requests locally. Neither event closes the connection.
A wrong payload length on Ping, Pong or Close is a malformed core frame
under [error handling](#error-handling). Only a valid authenticated
Close signals graceful peer closure. These are peer controls, separate
from RFC009's empty relay Ping and Pong.

Only a valid first `RouteCapabilities` establishes the peer's list.
The advertisement has its own core message format and needs no extension
envelope. Extensions cannot redefine a core route or send an advertisement
through `RouteSessionData`. They cannot establish a pairing.

### Permanent pairing

**Decision.** Every peer implements `RoutePairing`. Either peer can
request pairing after a successful four-flight handshake. Pairing is
optional and requires no capability advertisement. Confirm establishes
the connection only. An ordinary reconnect exchanges no pairing frames
and leaves the confirmed generation intact.
Use [RFC010's intent table](RFC010_rendezvous-tokens.md#pairing-payloads).
Only a successful restricted Recovery permits re-pairing. Matching
confirmed generations stay paired without replacement.

Compare the [canonical public identities](#canonical-public-identity)
bytewise. The peer with the lower identity coordinates pairing across
all connections between these peers. Only the coordinator proposes a
generation. This role is independent of who dialed or asked to pair.
It grants no authority to approve for the other peer. Follow
[RFC010's rules](RFC010_rendezvous-tokens.md#simultaneous-pairing-attempts)
when requests cross or arrive after a prior attempt ends.

Apply the normal sequence, Ed25519 frame signature and session AEAD
checks to every pairing frame. Each peer must also authorize the new
permanent pairing with **both Ed25519 and ML-DSA-65** under the identity
verified on this connection. Use a dedicated authorization context.
Neither a handshake proof nor a frame signature counts as authorization.
Require both authorizations and mutual confirmation of one generation
before enabling paired operations.

[RFC010 §§7.1–7.2](RFC010_rendezvous-tokens.md#71-permanent-pairing)
defines the authorization inputs, exporter use and state transitions.
Dispatch pairing messages only to that core handler. A refusal or busy
response ends only the affected pairing request. Ordinary messages can
continue. A pairing result cannot change the handshake outcome or
logical session ownership.

### Envelope fields

Use the same [identifier rules](#feature-identifiers-and-versions) on
both routes. The namespace is part of the identifier. Encode it only
once. The envelope has four logical fields.

| Field | Meaning |
| ----- | ------- |
| Feature identifier | Full namespaced ASCII identifier, at most 64 bytes |
| Feature version | Single selected unsigned 16-bit version for this feature on this connection |
| Message type | Operation defined by that feature version |
| Payload | Bytes interpreted according to that operation |

Encode `u8(idBytes) || id || u16(version) || u16(messageType) || payload`.
Consume exactly idBytes bytes for the identifier. Require a nonzero
message type defined by that feature version (1–65,535). The remainder
of the signed Data field is the payload. Bound it by the remaining space
in one peer record and any smaller extension limit. No inner length,
numeric alias or second identifier is permitted.

Protect the entire envelope as session data. The signed metadata covers
the route and sequence. The signature covers the envelope bytes. Session
AEAD protects both, including the signature. All routes share the same
directional sequence and nonce rules. No extension field appears in a
clear header.

### Dispatch

1. Apply the ordinary frame checks before processing any route.
   Reject a payload that violates its route's format. Never reinterpret
   it as chat, a core command or another extension.
2. For `RouteSessionData`, validate the envelope bounds and look up the
   selection for the complete textual identifier on this connection.
   Dispatch only if the envelope version equals that selection. Reject
   any other version before dispatch, including a lower common version.
   A message cannot change the selection or trigger a fallback. Never
   dispatch an unknown or unselected feature to another handler.
3. Let the feature interpret the message type and payload and enforce its
   own consent and state rules. Receipt of a message cannot enable the
   feature or authorize the operation.

For example, RFC005 should advertise file transfer on `RouteCapabilities`
and send offers, decisions and chunks as file-transfer envelopes on
`RouteSessionData`. A file offer reaches only the file-transfer handler.
RFC005 must revise its direct `TransferEnvelope` layout to fit this
contract before integration.

## Logical session continuity

**Decision.** After a network interruption, keep the logical session ID
when both peers agree to continue the same session. Every continuation
requires fresh hybrid authentication of the same confirmed pair. No
additional proof of a previous connection secret or pairing secret is
required. Knowing the session ID grants no authority.

| State | Lifetime | What survives a drop |
| ----- | -------- | -------------------- |
| Verified identity | Until explicit replacement or removal | Both pinned public keys and their canonical identity context |
| Confirmed pairing | Until revocation, loss of state or identity change | Pairing generation and private rendezvous state |
| Logical session | Until closure or the continuation limits below | Session ID, ownership, eligibility and any retained history |
| Connection | One successful handshake and its transport | No traffic keys, exporter state or frame counters |

For example, a chat that reconnects five times can keep one history under
one ID across six independently keyed connections. The application can
report each interruption and recovery without opening six chats. Each
side retains only the history it chose to store. A shared ID says nothing
about which messages arrived, in what order across connections or whether
a transfer can continue. Acknowledgments, retries and duplicate handling
across connections require separate application or protocol rules.

### Session identifier

Keep the 120-bit identifier. Encode 15 bytes as exactly 24 uppercase
[Base32](https://www.rfc-editor.org/rfc/rfc4648.html#section-6)
characters from `A-Z2-7` without padding. Reject alternate encodings.
For a new session, including recovery and fallback, derive the new ID
from the first 15 bytes of
`SHA-512(D(session-id) || Tfinal)` in `peer/3`. Both sides compute it
before local attachment. The listener can compute it from the prepared
Confirm before sending it. Continuation
retains the original ID. Reject a new ID equal to the requested ID
or colliding with any retained session. Never overwrite a record.

The ID is a lookup value. Each endpoint checks ownership separately.
Increasing the length would change the wire and storage formats without
changing the identity proofs required for continuation.

### Connection establishment

Keep [RFC006 §5.2](RFC006_protocol-rework.md#52-peer-and-deployment-identity)
on all transports. Require version `0x03` and its fixed suite. Reject
any other version or missing component. A request to continue adds no
round trip.

| Flight | Sender | Required behavior |
| ------ | ------ | ----------------- |
| 1. ClientHello | Dialer | Use the same clear 1,282-byte layout for every connection, with a fresh nonce, random tag and ephemeral X-Wing key. No identity, session ID or contact hint. |
| 2. ServerHello and ResponderAuth | Listener | Send the clear exchange response, then encrypted hybrid identity, both signatures and Finished. The dialer verifies the listener, its expected identity and the verifier's decision before flight 3. |
| 3. InitiatorAuth | Dialer | Encrypt the hybrid identity, name, optional application version, request mode, any requested ID, dialer's pairing generation, both signatures and Finished. Sign the mode, ID, generation and application version, including absent fields, as part of the transcript. |
| 4. Confirm | Listener | Return the encrypted decision and listener's pairing generation bound to the request by the transcript and final key confirmation. Include the listener's name and any optional application version only on acceptance. |

Use the complete 1,986-byte identity block on both sides. Both
signatures cover the same role-specific commitment, including the peer
protocol, version, signer identity, fresh exchange and preceding flights.
Retain SHA-512, HKDF-SHA512 and the Finished checks. Run the verifier
on each side on every successful path. A matching ID never skips a check.

Apply the [combined expectations][expectations]
before each verifier. Preserve all independent constraints across
transport wrappers, including any captured broker match.

[expectations]: RFC010_rendezvous-tokens.md#6-expected-peer-and-client-policy

The listener evaluates a request only after authenticating the dialer,
checking any expected identity and obtaining verifier approval. Before
approval, send at most a generic rejection. Never disclose ownership,
eligibility, generation or contention to an unapproved dialer.
A dialer must verify Confirm and the outcome before using the connection.
Never send early application data. Follow the
[metadata matrix](RFC006_protocol-rework.md#12-metadata-confidentiality).
The approved listener can read the requested ID even if it later declines.
Keep the ID and decision hidden from passive observers and forwarding
services. Do not encode the choice in the clear frame length.

### Pairing generation agreement

Include a fixed 32-byte generation field in encrypted InitiatorAuth
and Confirm. Use the confirmed generation for these verified identities,
including a suspended generation on an explicit check or recovery.
All zeros means no confirmed pairing. Never send a pending generation
or treat unreadable state as absence. Before verifier approval a generic
rejection always uses zeros and reveals no pairing status.
Bind both fields and the result to the completed transcript. Never put
them in either hello or a service registration.

Compare the request with the listener's current state after verification.
The dialer checks the returned generation and outcome against its request
and its current local state before attachment. The generation is a
non-secret identifier scoped to the verified relationship. It cannot
prove possession of a root or grant trust. No additional round trip or
secret proof applies.

| Local and remote generations | Permitted action |
| ---------------------------- | ---------------- |
| Both absent | Ordinary first contact may start a new session. No continuation, fallback or paired route. |
| Same nonzero value | Check suspension, ownership and eligibility for the requested operation. |
| Different values or only one present | Stop ordinary setup with pairing mismatch. Preserve pins and suspend the affected local generation. Only explicitly approved recovery can proceed while disagreement persists. |

Apply [RFC010 §7.3][suspension] after proof, expected-peer checks
and verifier approval. Check the handshake's start order against local
pair changes before acting. If stale, stop without reporting a current
mismatch or changing pair state. The listener compares authenticated
InitiatorAuth. On the dialer compare the generation in every verified,
current, non-generic Confirm, including Busy and Stop. A generic
rejection carries a placeholder zero and proves nothing about pairing.
For every other result use the listener's actual generation, including
zero for absence. A verified difference suspends any local confirmed
generation even when recovery is declined. Resolve the durable check
before reporting refusal or proceeding with recovery. Only approved
Recovery can succeed with unequal generations. A refusal alone, a stale
exchange or a timeout provides no evidence of disagreement.

For a persisted pair, arm [RFC010's durable check][suspension] before
the dialer sends its generation or the listener evaluates the authenticated
request. Resolve that check under the same pair revision. Treat an
unresolved check after restart like suspension for automatic use. Keep
the stored generation for explicit resolution. Never substitute zeros.

While suspended, never use paired routes or any request with a prior ID.
To check for restored agreement, use the existing New mode on an explicit
direct TCP connection or fresh invitation. Require local approval at
each suspended endpoint before accepting. Only equal nonzero generations
and successful local attachment may clear the suspension in this mode.
A genuine mismatch still requires a separate recovery request.
No extra mode, field or round trip is needed.

[suspension]: RFC010_rendezvous-tokens.md#73-lost-state-and-re-pairing

**Restricted recovery.** Either user may start a separate recovery
connection under
[RFC010 §7.3](RFC010_rendezvous-tokens.md#73-lost-state-and-re-pairing).
A dialer must explicitly request recovery before flight 3. Both users
must independently approve recovery for the verified identities.
Require differing values, including one absent generation. Reject
recovery on automatic or paired routes.
The listener records acceptance in Confirm. Never convert an ordinary
request, timeout, mismatch or automatic retry into recovery. A recovery
request carries no prior ID and creates a distinct conversation without
prior history, paired routes or continuation rights. Keep these limits
until successful fresh pairing. Reject recovery on any failed identity
or trust check. A recovery handshake alone cannot replace a pairing.

### Session decisions

InitiatorAuth carries one of five modes. The mode determines whether
the fixed ID field contains an ID or only zero padding. Confirm binds
the outcome to that request. Reject unknown modes, inconsistent fields
and outcomes the dialer did not permit.

| Request | ID | Permitted successful outcome |
| ------- | -- | ---------------------------- |
| New | Absent | New session with generation agreement, including both absent |
| Explicit recovery | Absent | Restricted new conversation with mutual approval |
| Continue or start new | Required | Continue if eligible, otherwise start new only under the fallback rules below |
| Continue only | Required | Continue that ID |
| Request fallback | Required | New session only, when the dialer's own record is missing or expired and the listener permits fallback |

**Wire codes (hex).** Use one byte per code. In table order the requests
are `01` New, `02` Explicit recovery, `03` Continue or start new,
`04` Continue only and `05` Request fallback. Encode an absent ID as
24 zero bytes and a present ID as the exact ASCII form above.

Outcomes are `01` New session, `02` Continue, `03` Recovery, `04` Busy
and `05` Stop. Require reason `00` except on Stop. Stop requires
`01` generic rejection, `02` pairing mismatch, `03` continuation
unavailable, `04` recovery declined or `05` policy refusal. Reject every
other combination. On Busy or Stop zero both text slots. On generic
rejection zero the generation too. Before verifier approval only generic
rejection is allowed, subject to [error handling](#error-handling).
A malformed handshake gets no reply. Apply the generation agreement
rules before accepting success or recording a mismatch.

Default to **continue or start new** on reconnect. Either endpoint may
forbid fallback. Ordinary first contact requests a new session.
All three modes with a prior ID require equal nonzero generations
and an unsuspended pair at both ends, even with missing session data.

| Outcome | Preconditions | Effect |
| ------- | ------------- | ------ |
| Continue | The dialer requested the ID. Each endpoint has an eligible record for that ID and the same confirmed pair. All checks passed. | Retain the requested ID and history. Attach the new connection and report reconnection. |
| New session | The dialer requested a new session or both peers permit fallback. All authentication and trust checks passed. | Establish a fresh ID. Keep histories separate and report the new session. |
| Recovery | Explicit recovery accepted by both peers. | Attach only the restricted new conversation. |
| Busy | Another connection owns the session or a reconnect is pending. | Leave the owner intact. The caller may retry later. |
| Stop | A mandatory check fails or the requested result is unavailable and no alternative is permitted. | Do not attach the connection, disclose history or silently create a replacement session. |

For continuation, check both full identities, the peer protocol version
and the confirmed pairing generation against the session's ownership
record on each side. Reject an unsolicited continuation. Never use a
requested ID to create a missing record. A session established during
first contact becomes eligible only once pairing is confirmed separately
under [RFC006 §5.5](RFC006_protocol-rework.md#55-pairing-and-reconnects).
A successful Confirm alone cannot create or restore that pairing.
Of the pre-pair chats, only the selected live session becomes eligible
when pairing commits under
[RFC010 §9](RFC010_rendezvous-tokens.md#92-synchronization-and-recovery).
Other pre-pair conversations retain their original boundaries.

Allow fallback only for a missing or expired session with the same
verified, confirmed pair. If the listener finds a missing or expired
record, it can accept fallback in Confirm on the same handshake.
If the dialer finds this locally, use **request fallback** with the
prior ID so the listener can still enforce its own policy, closure and
ownership checks. Never turn a reconnect into an unconditional **new**
request. If the prior ID is unavailable, stop automatic reconnection.
A continuation-only caller gets a refusal whenever continuation fails
permanently.

Never fall back on an ownership conflict, explicit close, changed
identity, lost or revoked pairing, failed verification or unreadable
state. Keep closure distinguishable from a missing record while a retry
is possible. Re-pairing cannot revive an old session. Explicit close
stops automatic retries. Starting another session is a separate action.

### Concurrent reconnects

Allow one active connection per logical session at each endpoint. An
active connection keeps ownership until detached. Reserve the requested
ID atomically before an outgoing reconnect or after verifying an incoming
peer and checking ownership. Include missing IDs during fallback without
creating a session record for them. Never reserve from ClientHello.
On a shared listener bind a provisional handoff to the requested ID
only after authenticating InitiatorAuth, checking expectations and
obtaining verifier approval. Follow [RFC010 §9.3][handoff] for expiry.
Keep the reservation through the decision and local attachment.

- A second attempt gets busy. For a verified incoming request, send
  busy in encrypted Confirm. Never turn contention into a new session.
  Crossed dials may both get busy. Release failed reservations and use
  randomized backoff before retrying if no connection has succeeded.
- Recheck ownership, pairing generation, closure and deadlines before
  accepting continuation. If the confirmed outcome is no longer valid
  locally, abort without substituting another outcome. Attach only if
  the same reservation still holds. Invalidate pending attempts on
  cancellation or revocation.
- Give each attachment a local generation. Accept detach, refresh and
  close events only from the current owner. A stale callback cannot
  change a successor's record or history.

### Local attachment

Keep reservations through the following steps. Apply the same rules in
memory for incognito sessions. The peer pin has its own earlier commit.

1. On the listener validate the request under its reservation. Prepare
   Confirm, reserve any newly derived ID and stage the resulting state
   without publishing it. For fallback persist the replacement as below.
2. Write the entire successful Confirm. On a failed, partial or uncertain
   write close the transport and discard staged state. On the dialer
   require a complete, verified success for the requested operation.
3. On each side recheck ownership, pin and pair revisions, eligibility
   and cancellation. On failure discard staged state and close. Serialize
   the following commit with revocation and closure. In one local
   transaction install the session and owner, active flag and initial
   checkpoint, any eligible RFC010 routing root, and any approved
   suspension clearance. Include the dialer's fallback replacement
   when applicable. This commit is the local attachment point.
4. Only after commit expose the transport or history and process session
   frames. On a failed commit close the connection and report a storage
   error. The remote peer may have attached and see an interruption.
   If the commit is uncertain, block automatic reuse until resolved
   from storage under the crash and pending-check rules.

A failed attempt cannot refresh eligibility, replace a routing root or
clear suspension. Preserve independent pin, mismatch and pre-send
fallback decisions. A crash after commit follows the active-session
rules even if the application never received the transport.

Sending Confirm cannot establish that it arrived. If it is lost, the
dialer attaches nothing. The listener releases its attachment when the
transport fails or times out. Until then a retry may receive busy.
Start any retry with a full handshake. Never infer delivery of earlier
messages from the outcome.

The peers' last locally attached roles may disagree. After detachment
apply [bounded rediscovery](RFC010_rendezvous-tokens.md#93-bounded-rediscovery)
even on a waiting listener. Do not displace an owner or carry an old
reservation into another attempt.

### Fallback and a lost Confirm

Keep a bounded ownership record separate from optional chat history.
Bind the old ID to both identities, peer version, generation, closure,
fallback policy and replacement status. Missing session data may permit
fallback only while that record still establishes the required facts.
If it is absent, contradictory or unreadable, stop automatic recovery.
Never reconstruct it from a request. Expiry alone need not remove it.

When replacing A with B, reserve A and the fresh B. Before sending a
successful fallback Confirm, the listener durably marks A as replaced
by B in the same local transaction as reserving B's outcome. The dialer
records the replacement only with verified acceptance and attachment.
Use the same atomic transition in memory for incognito operation.
Do not expose B or its history through a retry of A.

- While B is pending or attached, a request for A returns busy. Once B
  detaches or the outcome becomes uncertain, reject retries of A and
  require explicit user action. Never use A to create C or silently
  attach the dialer to B. Only a peer that accepted B may request
  continuation of B under its own eligibility rules.
- If recording the decision fails, never send success. After commitment,
  a lost reply, uncertain write or restart cannot reopen A. Release
  transient reservations on failure without erasing the replacement.
  Discard A's routing roots. Never revive A on cancellation or closure.
- Retain closure and replacement records while retries are permitted.
  When a record is pruned, its absence prevents automatic fallback.
  Ordinary same-ID retries after a lost Confirm still follow the
  [concurrent reconnect rules](#concurrent-reconnects).

### Keys and records

Use fresh ephemeral X-Wing on every connection. Derive fresh directional
traffic keys and a fresh exporter from this handshake. Authenticate the
continuation decision as part of the final transcript. Start each
direction's sequence at one under the new keys. Discard connection secrets
when their use ends. A retained ID never restores a counter, an exporter
or an encryption key.

Remove the v2 peer PSK input, binder and its transcript entry, binder key,
next resumption secret, and associated derivation labels and vectors.
Use the same key schedule for new and continued sessions. The session ID
is authenticated context. It supplies no secret key material. RFC010
uses distinct exporter purposes for pairing and reconnect routing.
Rendezvous credentials and optional relay access keys remain separate
from the peer handshake.

Apply RFC006 §5.3 to every route. Verify session AEAD, the enclosed
Ed25519 signature, sequence and route before acting or advancing receive
state. Reject frames from a prior connection even when the same ID and
sequence recur.

Forward secrecy applies per connection. Continuation authenticates the
currently presented identities against the full pins. It does not prove
possession of a previous connection secret. Under RFC006 §5.0 the required
guarantees must hold even if Ed25519 and X25519 provide no protection.

**Record encoding.** Apply the RFC006 §6.1 protobuf checks to
`SignedTransport`, its nested `Metadata` and timestamp. Use the v3
[metadata rules](#session-metadata) on every route. Sign exactly
`D(frame-sign) || varint(len(metadata)) || metadata || data` with
Ed25519. Use the shortest unsigned protobuf varint and original field
values, without their enclosing tags. Require metadata and exactly
64 signature bytes. The protocol does not sign the padding field.

Under `peer/3`, use `K(traffic,exporter,Tfinal,64)` as the connection
exporter for RFC010. For each session record authenticate
`D(record-ad) || 03 || ID[24] || direction:u8 || u64(sequence)`
as associated data, where `03` is one version byte and ID is the
attached session's ASCII ID. Transmit just ciphertext and tag inside
the carrier. Continue to verify the encrypted signed sequence.

### Session metadata

Require all four fields of [Metadata](../../internal/box/box.proto)
exactly once, including on control and pairing frames.

| Field | Required value |
| ----- | -------------- |
| 1. ID | Generate 16 fresh random bytes per record. Encode as 26 uppercase unpadded Base32 characters using `A-Z2-7`. Decode to exactly 16 bytes and require an identical re-encoding, including zero unused bits. |
| 2. Timestamp | A present protobuf Timestamp. Require seconds in −62,135,596,800 through 253,402,300,799 and nanos in 0 through 999,999,999 inclusive. Omit zero members. The Unix epoch is an empty nested message (`12 00` in hex). |
| 3. Sequence | The next positive counter for this direction on this connection under [session frame nonces](#session-frame-nonces). |
| 4. Route | A permitted [session route](#session-routes-and-extension-envelope). |

The ID identifies a message independently of the logical session ID.
Do not use it for sequencing or replay decisions. Check timestamp syntax
only. Never compare it with the receiver's clock for acceptance or use
it to order stored history, expire a session or grant rights. Use local
time for those decisions. Invalid metadata ends the connection before
dispatch, even when a malformed route payload alone would be recoverable.

### Session frame padding

Pad every session route to a bucket before encryption. Measure the
complete encoded envelope, including metadata, signature and padding
field overhead. Start with the smallest bucket that can be filled
exactly. The sender may select a larger bucket. Skip unrepresentable
sizes and reject an envelope that cannot fit before sealing it.
Use one final field 4 of random bytes when padding is needed. Count
its tag and minimal length varint. Omit it for an exact fit.
Authenticate the padding with the rest of the envelope. Require an
allowed size and valid padding encoding on receipt. The receiver
never tests the sender's random choice.

Retain the [v2](../SPEC-v2.md) plaintext sizes of 512, 1,024, 4,096,
16,384, 32,768 and 65,431 bytes for v3. For the baseline sender policy,
stay in the smallest fitting bucket with probability 80%, or
advance one, two or three buckets with probabilities 15%, 4% and 1%.
Choose among representable sizes only. Cap at the largest such bucket. With the
[16-byte tag](https://pkg.go.dev/golang.org/x/crypto/chacha20poly1305)
and no transmitted session nonce, the largest record is 65,447
bytes before carrier framing.

For a frame that can use the first four buckets, this policy produces
an average of 890.88 padded bytes before the tag. One in a hundred such
frames reaches 16 KiB on average. These are calculated expectations.
Observers still see bucket sizes and timing.

Compare this distribution with always using the smallest fitting bucket
for short messages, keepalives and file chunks. Measure bytes, latency
and visible sizes across carriers before release. Sender policy does
not change the six permitted sizes.
Keep the [handshake padding](#canonical-zero-padding) rules separate.

### Session frame nonces

**Decision.** Use XChaCha20-Poly1305 with a separate fresh traffic key
for each direction of each connection. Both ends deterministically derive
the 24-byte nonce from the frame sequence. Distinct sequence numbers
under one key must yield distinct nonces. Use `zero[16] || u64(sequence)`.
Omit the nonce from the wire.
Keep the signed sequence encrypted. There is no clear counter field.

Each direction starts at one and advances by one across all routes,
including advertisements and extension messages. The first frame in
each direction can use the same sequence because the keys differ.
Continuing a logical session resets counters only after the new handshake
establishes fresh keys. Never restore counters from the session ID or
history. Bind the protocol, session, direction and sequence to each
authenticated record under RFC006 §5.3.

**Sending.** Serialize concurrent sends in wire order. Construct and sign
the envelope with the next sequence. A failure before encryption consumes
no sequence. Once encryption starts, that sequence is spent even if no
bytes reach the peer. On failure to seal or write the complete frame,
retire the connection before another sender can use it. This includes a
partial or uncertain write. Never reseal, retry or send a close frame
under those keys after such a failure.

**Receiving.** Process one frame at a time in wire order. Derive the
nonce from the next expected sequence before opening the frame. Require
successful AEAD authentication, valid outer encoding and padding, the
expected signed sequence, a valid signature and an allowed route before
advancing the receive counter or acting on the frame. A timeout before
any bytes arrive leaves the counter unchanged. A truncated frame or a
failed outer check ends the connection. Never try adjacent counters to
recover alignment.

### Traffic key limits

Count records and padded plaintext bytes independently for each
directional traffic key. Include every route, even when the recipient
later rejects its payload. Exclude carrier framing and the AEAD tag.
Before sealing or opening, check the next sequence and compare the
record size with the remaining budget using overflow-safe arithmetic.
On receive, derive that size from the bounded ciphertext length.

An exact fit is allowed. Stop before either limit would be exceeded
or the sequence would wrap. Retire the connection and both traffic keys.
Further traffic requires a fresh handshake, even when continuing an ID.
Never send a logical close merely to refresh keys.

**Proposed for evaluation.** Limit each direction to `2^30` records
or `2^40` padded bytes (1 TiB), whichever comes first. These are draft
operating limits. Require independent review for this suite and framing
before adoption.
[RFC 8446 §5.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.5)
describes the corresponding TLS policy for its own record formats.

### Error handling

Separate failures of the connection from failures of a single operation.
Before processing a payload, verify the entire outer record under the
[session frame rules](#session-frame-nonces). Once those checks pass,
consume the sequence and charge the record exactly once, even if the
payload is ignored or rejected.

| Failure | Required action |
| ------- | --------------- |
| Invalid handshake framing, proof, Finished or transcript | Abort the attempt without replying. Never retry with weaker checks or disclose a session decision. |
| Truncated or oversized record, failed AEAD or signature, invalid outer encoding or padding, unexpected sequence or uncertain write | End the connection immediately. Discard its keys. Send no error or close frame. |
| Unknown core route or malformed ping, pong or close | End the connection. Never interpret an invalid close as a logical session close. |
| Invalid pairing payload, missing or invalid hybrid authorization, or mismatched confirmation inside a valid record | Reject the operation. Discard affected pending state under RFC010. Preserve confirmed pairings and unrelated traffic. |
| Invalid, oversized or repeated advertisement inside a valid record | Reject the entire advertisement. Preserve any installed list and continue core messaging. |
| Malformed extension envelope, unknown or unselected feature, wrong version or unsupported message type | Reject the operation. Keep the connection and existing selections. |
| Malformed request, temporary unavailability or denied consent | Let the feature decline the operation. Keep unrelated traffic running. |

A well-formed unknown advertisement entry is ignored individually.
An invalid file offer, for example, cannot terminate chat or authorize
chunks. Send an operation error only when the selected feature defines
a response and the request can be identified safely. Never echo invalid
bytes or reply to an error with another error.

Connection failure alone neither revokes pairing nor closes the logical
session. A valid authenticated refusal or busy decision in Confirm
follows the [session decision rules](#session-decisions).

### Lifecycle and storage

For each session keep its ID, ownership, pairing association, creation time,
idle reference time, live owner, last active checkpoint and closure
state. Use the new storage namespace.
Do not migrate v2 sessions or store peer resumption secrets. Remove the
v2 current and previous secret slots, per-role secret rotation and
binder recovery logic. Keep concurrency controls for session ownership.
An incognito client shares one memory-only state context for the
lifetime defined in [RFC006 §6.4](RFC006_protocol-rework.md#64-storage-keys).
Keep suspension separate from closure and session expiry.

- Require less than 24 hours idle and less than 7 days since creation
  at each endpoint. Equality expires eligibility. Measure idle time
  from the later of the last successful attachment and its transport
  end. Failed attempts never refresh either clock. These limits govern
  reconnects. They do not interrupt a live connection or expire a pairing.
- A drop or failed same-ID reconnect alone leaves the old session
  eligible within those limits. Retain committed fallback decisions
  under the replacement rule above. Never recover a rotated secret.
  A subsequent attempt runs another full handshake.
- A local explicit close or a verified, in-sequence peer close ends
  continuation. Expiry and closure need not erase chat history. A network
  error or UDP path close alone cannot assert an authenticated peer close.
- Apply the rules below on a crash, revocation or identity replacement.

#### Eligibility after a crash

Record creation once. Atomically mark each successful attachment active
with its local owner generation and initial checkpoint. While attached,
refresh the last known active time periodically, even in a quiet chat.
Start with a five-minute interval for measurement. Only the current
owner can advance it. On clean detach record the actual end and clear
the active flag atomically. A failed checkpoint cannot advance time.
Never refresh a detached session from a late callback or failed retry.

Use monotonic elapsed time within a run. Persist UTC times and a clock
high-water mark across runs. Never use startup time as a transport end.
If the clock moved backwards, timestamps conflict or elapsed time cannot
be established, report indeterminate eligibility. Require reliable time
and readable state before trying again. Never extend either limit.

On restart treat a formerly active attachment as detached. Preserve
the uncertainty of its end across further restarts. Apply closure,
revocation, replacement and suspension first. With reliable times use
these rules in order.

| Evidence | Decision |
| -------- | -------- |
| Seven days or more since creation | Known expiry, even after a crash |
| Recorded clean detach | Apply the normal 24-hour idle limit |
| Unclean end and less than 24 hours since the last valid checkpoint | The maximum possible idle time is within the limit. Continue only if all other conditions hold. |
| Unclean end with an older or missing checkpoint | The actual end is unknown. Stop automatic continuation and fallback. Offer an explicit new conversation. |

Known expiry permits only the usual mutually allowed fallback with
retained ownership evidence. An uncertain end time on a retained record
cannot be treated as missing session data. Never use an expired routing
pool for rediscovery. After a successful continuation start a new active
checkpoint without changing the original creation time.

#### Revocation and live connections

At local commit of explicit revocation or approved peer identity
replacement, invalidate every affected attachment, reservation and pending
operation. Stop accepting sends and delivering received messages, including
queued work. Reject callbacks from the previous revision, then release
the affected transports. Never wait for remote acknowledgment. Bytes
already handed to the transport cannot be recalled. Keep unrelated peers
and shared listeners running. An incoming mismatch cannot trigger this
transition. See [RFC010 §7.2][revocation] for pin retention and fresh
pairing.

Temporary suspension and eligibility expiry leave attached conversations
running. They grant no new rights. Changing a deployment pin preserves
independent peer connections. Loss of a dependent relay leg is a transport
interruption, never an authenticated peer close.

[revocation]: RFC010_rendezvous-tokens.md#72-pair-secret-and-lifetime

### Signed message access

On request, expose the exact original signed metadata and payload bytes,
signature, signing context and public verification key for an accepted
application message. Never reconstruct signed bytes by re-encoding.
Apply RFC006 §5.3 before exposing anything.
Exclude rejected messages, traffic secrets
and private keys. Applications choose retention and export independently
of verification. The default history remains unchanged.

### Implementation and release checks

Replace the v2 resume offer and PSK status with a continuation request
and authenticated result. Expose the accepted session ID and distinguish
a continued session from a new one to every caller. Bus and the daemon
should replace the transport in place on continuation. Keep the verifier,
expected-peer checks, cancellation and explicit disconnect semantics.
RFC010 owns how a new path is found. A successful match alone cannot
attach a connection to a session.

Extend [RFC006 §9](RFC006_protocol-rework.md#9-test-plan-across-rfcs)
with the following checks before release.

1. Reconnect repeatedly over direct and relayed paths. Check one ID, one
   history and fresh proofs, keys, exporter output and sequence counters.
   Exercise a transport switch and reject frames from the prior connection.
2. Verify both sides on every attempt. Reject the wrong owner, stale
   pairing generation, missing proof, lost pairing and unsolicited
   continuation. Check that a guessed ID cannot select another history.
3. Cover both time limits, restart, lost Confirm, concurrent attempts,
   stale closure, explicit disconnect and revocation during reconnect.
   Check new-session and continuation-only behavior separately.
4. Publish vectors for all outcomes and verify absence of peer PSK
   inputs, binders and persisted resumption secrets. Check that the ID
   and decision stay inside the encrypted flights.
5. Check one wire length per handshake type for minimum and maximum
   fields, new and continued sessions, and each Confirm outcome. Include
   an exact fit, a field ending in zero and validly sealed plaintext
   with nonzero padding. Reject truncation, extra bytes, invalid field
   lengths and any nonzero padding before acting on a frame.
6. Check random nonce generation and placement on all three encrypted
   handshake frame types, including failure of the random source. Verify
   that the first session frame in each direction still uses sequence one.
7. Publish session nonce and ciphertext vectors in both directions. Check
   wire lengths with no transmitted nonce. Interleave data and control
   routes, concurrent sends and close. Test pre-encryption failure, failed
   and partial writes, timeouts, invalid tags, unexpected inner sequences
   and exhaustion. Verify that no two seals reuse a key and nonce pair.
8. Test all four combinations of version disclosure on new and continued
   sessions. Accept differing major and pre-1.0 minor releases. Confirm
   that omission after a reconnect clears the reported value, rejection
   reveals no listener release and frame lengths stay fixed. Reject
   unsupported wire versions even with identical application releases.
9. Exchange core messages before any advertisement, with only one peer
   advertising and with no compatible features. Verify that no capability
   data appears in the handshake or reaches an unapproved dialer.
10. Mix known and unknown entries, unsupported versions and matching local
    names in different namespaces. Check message bounds, frame verification
    and independent consent. Continue the session over a new connection
    and verify that previously advertised support is no longer assumed.
11. Interleave both routes with chat, ping and close. Check the shared
    sequence even when a valid advertisement is ignored. Test wrong-route
    payloads, unavailable features and names shared by two publishers.
    Check that an extension message cannot update advertised support or
    reach a different handler. Verify that file chunks require consent.
12. Use identical identifier vectors on both routes. Accept a valid
    64-byte identifier and reject 65 bytes. Reject empty labels, leading
    or trailing hyphens, uppercase, whitespace and non-ASCII bytes.
    Verify that an unknown reserved name never reaches a publisher's
    handler and that changing the numeric version preserves the name.
13. Run the feature version examples in both directions and both
    advertisement orders. Check 1 and 65,535, invalid lists, deliberately
    omitted local versions and independent selections for two features.
    Reject a lower common version without changing the selection.
    Continue the session with different lists and verify that only the
    new selections apply.
14. Delay the first advertisement until after sustained core traffic.
    Check that silence triggers no advertisement timeout. Reject an
    identical or changed second advertisement, including when the
    receiver rejected the first list. Test both peer roles.
15. Disable and restore a selected feature without sending another
    advertisement. Verify that the version stays fixed, the application
    can decline requests and later operations still require consent.
16. Test each advertisement bound at the limit and one over. Mix valid,
    duplicate and unknown entries. Follow a malformed first list with a
    valid second one. Neither may enable a feature. Chat must still work.
17. Follow each recoverable error with chat at the next sequence. For
    fatal errors verify that nothing further is delivered or sealed and
    the session remains eligible absent an independent reason to close.
18. Test each padding boundary, gaps the encoding cannot fill and the
    largest record on each carrier. Use reduced budgets to reach both
    traffic limits independently. Check exact fits, one over, rejected
    payloads, concurrent writes and both directions.
19. Exercise all request modes with expiry on either side and exactly
    at each deadline. Forbid fallback at each endpoint in turn. Test
    noncanonical IDs, collisions, crossed dials, busy, cancellation and
    a late callback after a successor attaches. No contender may evict
    an active owner or bypass a closed record.
20. Fill each admission pool, cancel during transitions and shut down
    while verification is pending. Check slot release, eviction scope
    and aggregate bounds, including paths with no attributable source.
21. Pair in either direction without advertising capabilities. Check that
    Confirm alone, an extension and a valid frame with either credential
    signature missing cannot establish pairing. Distinguish a rejected
    pairing operation from a fatal outer record failure. Continue chat
    after refusal and reconnect without repeating pairing.
22. Reverse dialer and listener roles and use two concurrent connections
    with different logical session IDs. Both peers must select the same
    coordinator. Check that a pairing busy result leaves both sessions
    and the selected pairing attempt intact.
23. Test zero, equal, one-sided and different generations in each mode,
    including split pairing commits, expired sessions and missing ownership
    records. Verify fixed lengths, generic pre-approval refusals and no
    automatic recovery. Require two approvals for a restricted chat.
24. Lose fallback Confirm in both fallback-capable modes. Retry A during
    attachment of B, after detach, after closure and after restart. Check
    that no third session appears. Repeat after pruning the marker.
25. Receive an advertisement first, exchange chat for an extended period,
    then advertise locally. Check both lists and the selected version.
    Recover the original signed bytes with history disabled and verify
    them independently. Check that rejected messages remain inaccessible.
26. Delay InitiatorAuth across a pairing commit. Reject the stale
    exchange without suspending the new generation. Repeat with a
    generic rejection, then a verified mismatch. Exercise failed recovery,
    restart and a fresh approved New check with equal generations.
27. Commit only the pair on one side and the pair plus session on the
    other. Reject continuation and fallback for that ID. Permit an
    explicit new session without another pairing.
28. Nest conflicting and overlapping expected-peer sets on both roles.
    Check that conflicts cause zero verifier calls, every applicable
    constraint survives wrapping and source attribution is unchanged.
29. Crash during a 30-hour chat. Restart immediately, a day later and
    at the seven-day limit. Repeat with clean detach, a stale checkpoint,
    a failed write and a clock rollback. A second restart cannot convert
    uncertainty into known expiry or refresh the session.
30. Revoke or replace during two live chats with queued sends, deliveries
    and a reconnect. No affected work may pass after commit. Repeat
    offline and after restart. Keep an unrelated peer on the same socket
    active. Verify that expiry and suspension alone allow live chat.
31. Run the [control cases](testdata/v3/components.json) after normal
    authentication and sequence checks. Test Ping and Pong with 7, 8 and
    9 bytes, late and unmatched echoes, timeout and Close with and without
    data. Check exact echo, omission of empty Data, and the distinction
    between a malformed control and graceful closure.
32. Replay the [metadata cases](testdata/v3/components.json) (`metadata.*`)
    on a first chat record. Encode the raw `id_hex` bytes as Base32 and
    check exact `metadata_hex` output for positive cases. For all cases
    sign and seal the supplied Metadata bytes as written. Check the
    first failing field and require rejection before delivery for
    invalid inputs. Also omit each field, repeat it, test noncanonical
    IDs, both timestamp limits and adjacent values, wrong sequences and
    reserved routes. Repeat on control, pairing and extension frames.
33. Interrupt Confirm before, during and after the write. Fail the local
    transaction on each role. Check New, Continue, explicit recheck and
    fallback on restart. Only a committed attachment advances the clock
    or installs a root. A failed recheck leaves suspension intact and a
    committed fallback never reopens the old ID.
34. Decline recovery with unequal, one-sided and equal generations.
    Check the durable marker and suspension on each role after restart.
    A generic rejection with a zero placeholder never proves absence.

### Recorded handshake

Replay [peer.new](testdata/v3/peer-new.json) over TCP, KCP and relay.
Both identities are approved and unpaired. Sam sends version `1.2`.
Robin omits it. Expect New with no requested ID or generation and
reason zero. Exclude carrier framing from the five frames.

- Import the recorded X-Wing private key. Match its public key against
  ClientHello and process the captured ServerHello encapsulation as the
  HPKE recipient. Check the export, handshake secret and two-hello hash.
- Derive each frame key and associated data from the preceding events.
  Open each frame, check slots and padding, reconstruct both identities
  from their seeds and verify the recorded hybrid proofs and Finished
  values at the [transcript checkpoints](#transcript-checkpoints).
  Each `event_hash_hex` covers all events through that frame.
- Use the completed Confirm transcript to check the session ID, traffic
  secret, both directional keys and exporter. In a separate exchange
  use an all-zero ClientHello tag and recompute the entire transcript.
  Accept both tags and preserve their exact bytes. Test fresh randomness
  separately, comparing the live endpoints within that exchange.

## Remaining decisions

- Verify the [recorded handshake](#recorded-handshake) and complete
  the remaining session record and outcome vectors.
- Complete [accessibility validation](#client-integration-and-accessibility)
  before release.
- Review the proposed traffic limits and measure bucket costs. Check
  representative advertisements and extension payloads against the
  envelope size. Exercise the pairing wire vectors with RFC010.
- Specify the storage layout, checkpoint cost and clock validation,
  ownership and replacement record retention bounds and caller API errors.
- Apply the [RFC006 gates](RFC006_protocol-rework.md#101-review-gates).
  Independently review the design under RFC006 §5.0 before implementation.
  Benchmark admission pools and deadlines with hybrid authentication and
  publish interoperability vectors before integrating callers.
