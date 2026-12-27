# RFC010 — Pairing and rendezvous tokens

**Status** Draft for the next incompatible protocol. The current
implementation still uses the formats in [RELAY](../RELAY.md).
This draft supersedes the old static-key derivation and raw token APIs.
It requires the new identities and fresh database in
[RFC006](RFC006_protocol-rework.md#51-hybrid-protection-and-a-fresh-start).

## 1. Summary

Rendezvous lets two peers find a connection. A match grants no trust,
pairing, access to history or permission to continue a session. Every
connection runs [RFC007](RFC007_handshake-v2.md#connection-establishment).

| Route | Credential source | Lifetime | Who can share it |
| ----- | ----------------- | -------- | ---------------- |
| First contact through a service | Inviting client's fresh random token | One successful match, at most 24 hours from creation | Inviter shares the complete invitation |
| Paired rendezvous | Confirmed pairing root | Current pairing generation | Neither peer exports the token |
| Relay reconnect | Current connection exporter | Eligible logical session, replaced on successful attachment | Neither peer exports the pool |

All tokens are exactly 32 bytes. Reject empty, all-zero, truncated and
legacy values. Never generate a token from user text or public identity
keys. A relay receives its token inside a verified channel. A broker
receives only a locally derived 32-byte rendezvous identifier (`RID`)
as the routing credential. The peers keep the broker token private.

## 2. Implementation transition

The existing `relayconn.TokenFromKeys` uses public keys, the relay can
assign 16-byte tokens, the broker truncates tokens and clients exchange
`ecdh_pubkey` in session data for reconnects. Retire these paths together
with `ValidateUserToken`, `TokenMatches` and stored `relay_tokens`.
Keep `RouteSessionData` for RFC007's negotiated extensions. A previous
contact, token, pin or conversation cannot bootstrap a new pairing.

The following sections describe the target protocol. Section 13 lists
outstanding validation and implementation work.

## 3. Service selection and privacy

Verify the selected deployment, requested service role, hybrid proofs,
key confirmation and all pin constraints before releasing a routing
credential or invoking a derivation callback. Apply this on every retry.
Never include a token or RID in a hello, cookie request or discovery
exchange. Unknown trust requires separate verification and a fresh
service handshake. Stop on conflicts and storage failures.

One verified deployment can run both services. Keep role selection,
service IDs, credentials and channels independent. A changed deployment
requires explicit verification and invalidates dependent registrations.
It leaves peer pairings intact. Never switch services implicitly.

A service sees addresses, timing, matches and reuse of its own stable
identifiers. It can interrupt routing. Neither service receives the
invitation link, peer fingerprint, pairing root, session ID or peer
private keys. A recipient can correlate invitations by their public
inviter fingerprint. See the
[RFC006 metadata matrix](RFC006_protocol-rework.md#12-metadata-confidentiality).

## 4. Invitations

### 4.1 Issuance and sharing

First contact through a relay or broker requires a one-time invitation.
Direct connections can establish pairing without a service. Confirmed
contacts can still choose to use an invitation.

1. Select and verify the service. The inviting client generates a fresh
   nonzero 32-byte token with a cryptographic random source. Scope it
   to this invitation and service. Never ask a service to mint a token
   or reuse one across services, purposes or attempts.
2. Record creation time and a finite application-selected expiry. Submit
   a one-time listener registration under section 5. Share only after
   validating the authenticated acceptance and effective deadline.
3. Share one canonical link. Its QR code encodes exactly the same bytes.
   Include the peer protocol version (`0x03`), transport, canonical service
   endpoint with versioned deployment fingerprint, invitation token,
   inviter's full 32-byte peer fingerprint and effective lifetime information.
   Bind the link to the accepted registration as described in section 5.
   Keep the token outside the nested service address. Never include a
   relay access key, pair root or reusable route.
4. Parse locally. Reject missing, malformed, duplicated, conflicting or
   unsupported fields before dialing. Check the peer version independently
   of the relay, broker and UDP path versions. Enforce the deployment
   constraint separately from the inviter fingerprint. Apply section 6 before
   disclosing the dialer's identity. Possession of the link cannot
   independently approve either identity.

An identity card remains the four sentences and optional display name.
It carries no invitation or QR code. Show the effective invitation expiry
and support cancellation. Copies and scans share one redemption.

#### Wire assignments

Use [RFC006 binary encoding](RFC006_protocol-rework.md#61-wire-assignments).
The following one-byte codes are independent. The role fields belong to
their respective exchanges. Never insert a service or registration role
in the link itself.

| Registry | Values in hex |
| --- | --- |
| Transport | `01` TCP relay, `02` TLS relay, `03` WS relay, `04` WSS relay, `05` UDP broker |
| Service role | `01` relay, `02` broker |
| Registration role | `01` listen/create, `02` dial/join |
| Registration use | `01` one-time, `02` reusable |
| Pair ordering | `01` lower identity, `02` higher identity |
| Routing direction | `00` symmetric, `01` lower listens, `02` higher listens |
| Pool index | `00`, `01`, `02` for reconnect. For a non-pool operation use exactly `00`. The purpose selects the interpretation. |
| Pairing message | `01` request, `02` proposal, `03` authorization, `04` confirmation, `05` outcome, `06` cancellation |

**Link bytes.** Concatenate the following fields. Use format `01` and
peer version `03` (hex). The transport selects the endpoint scheme.

```text
format:u8 | peerVersion:u8 | transport:u8 | N:u16 | endpoint:B[N]
instance:B[16] | token:B[32] | inviterDigest:B[32]
created:u64 | effectiveExpiry:u64
```

Require 1–512 ASCII bytes for the nested endpoint, including its
deployment fingerprint. Use the lowercase scheme, `://`, canonical
host and explicit decimal port (1–65535 without leading zeros). Apply
[RFC009 §4.1](RFC009_relay-leg-v2.md#41-address-format). For WS and WSS
omit the default `/ws` path. Otherwise include a slash-led path using
unreserved ASCII characters and slashes, with uppercase percent escapes
for other bytes. Reject dot segments, escaped separators and redundant
escapes. TCP, TLS and UDP have no path. Require exactly one query
parameter `dp=d1-<digest>`. Local TLS and relay credentials are separate.

The instance is the service's nonzero 16-byte listener identifier.
The inviter digest is the raw peer fingerprint from RFC006 §6.2.
The payload is `101 + N` bytes, at most 613. Prefix its unpadded
base64url encoding with `kamune://invite/` (at most 834 ASCII bytes
in total). No query or fragment follows that encoding. Require exact
round-trip serialization including the nested endpoint, scheme and
digest. Reject invalid lengths before allocation. Share exactly this
text in copies and QR codes. Check scanning at the upper bound on each
target client. Shorten the configured endpoint or fail before issuing
a link that cannot be represented. Never truncate it.

### 4.2 Time limits

Applications choose the default. Require an expiry strictly after
creation and at most 24 hours later. Reject unlimited, missing or longer
lifetimes. A service can shorten the deadline. Preserve the earliest
accepted deadline across all operations, including retries, refreshes,
copies and scans. A renewable broker lease can end earlier. A relay
must cap the shared deadline at its nonrenewable offer cutoff under
[RFC009 §7](RFC009_relay-leg-v2.md#7-registration-and-forwarding)
or refuse issuance. Display only the accepted effective deadline.

**Time encoding.** Carry creation and absolute expiry as UTC
Unix seconds only for one-time registrations. Reject invalid ranges,
overflow and creation in the future.
The service also caps validity by its own receipt time and policy. Return
the effective expiry in the authenticated acceptance. The inviter checks
it before sharing. Reject a changed deadline on redemption. Use elapsed
time locally as an additional limit so clock rollback cannot extend a
live timer. Fail closed if validity cannot be established. Test clock
skew and expiry at the exact second boundary.

The inviting client and service independently enforce expiry. The
dialer refuses to begin redemption at or after the deadline. The service
must commit the match strictly before expiry. The inviter must also
authenticate and accept the first match notification strictly before
its own effective deadline. On a broker route both roles must also
accept Matched before invitation expiry and within
[RFC011's delivery window](RFC011_broker-v2.md#match-delivery-deadlines).
Verify the accepted listener instance,
original effective expiry and unique match ID. The service's view of
time cannot extend the local deadline.

Serialize that local transition with cancellation and expiry. If the
notification wins, stop the invitation timer. Path setup and the peer
handshake may finish after expiry under their own timeouts. If local
cancellation or expiry wins, refuse the connection, even if the service
committed earlier. Report uncertainty if the remote outcome is unknown.
A committed invitation remains spent. On the ordered relay stream close
on a second Matched. A broker can retransmit the same result under
RFC011 §8.3. Neither case restarts a timer or reopens the listener.

## 5. Registration and atomic redemption

Carry role (listen or dial), use (one-time or reusable), routing
credential and applicable lifetime and registration fields inside the
authenticated service channel. Reject ambiguous modes, class changes,
missing required fields and mismatched credentials. A dial request
cannot create or restore a one-time listener. The service never needs
to distinguish a paired route from a reconnect route to enforce reuse.

| Operation | State transition |
| --------- | ---------------- |
| Accept one-time listener | Install one live registration with immutable bounds and a single owner. |
| Refresh before expiry | Renew only the same live owner's lease within the original deadline. |
| Match | Atomically check live ownership, use, credential and deadline, select one dialer and consume the invitation. |
| Cancel, expire or lose owner before match | Retire the registration. No future match. |
| Retry after match | At most repeat the same authenticated outcome for the same operation. Never allocate another match. |

Serialize cancellation, expiry, refresh, withdrawal and competing
redemptions with the match decision. Mark the invitation spent before
sending success to either side. The first committed transition wins.
A link holder may consume a match even if they never complete peer
verification. Silence, disconnect, failed verification, loss of either
reply or failure to save a pin never restore the invitation.

If a request might have committed, a client may retrieve an authenticated
result for that same operation where supported. Otherwise stop and use a
fresh invitation. Never treat silence as proof of non-consumption. A
definitive refusal before a match permits retry only while the original
listener is known to be live and the refusal is retryable. Stop using a
locally cancelled invitation immediately. Report an unconfirmed remote
cancellation as uncertain.

**Restart rule.** Keep invitations tied to a live service
registration. Return a fresh, opaque registration identifier on creation
and carry it in the link and redemption alongside the credential. Bind
it to the service instance and never reuse it. Only creation assigns
the identifier. Never let a caller choose an old one. A restart that
loses the live registration invalidates the link. A new registration
requires a fresh token and link. Persistent pairings survive. This lets
services retain bounded in-memory state without rebuilding spent
invitations from client input. The identifier is public routing metadata
and cannot authorize a match alone.

## 6. Expected peer and client policy

A routing credential and an expected peer may be supplied together.
The credential selects the route. The expected identity adds a constraint.
Reject conflicting route selectors, such as an explicit invitation and
a request to derive a paired token. A bare token cannot replace a link.

1. Collect the applicable invitation fingerprint, explicit expectation,
   verified pins, pairing and logical session ownership. Reject known
   conflicts before dialing. Never let one input override another.
2. Verify both RFC007 identity proofs and Finished. Compare every
   applicable fingerprint to the proven identity and every complete
   expected identity byte for byte. Reject self-connections. Check both
   roles before their verifier runs. The dialer checks before sending
   InitiatorAuth and the listener before Confirm.
3. Require normal verifier approval even on a match. Fail a mismatch
   without changing pins, revoking pairing or retrying with fewer checks.

Combine constraints in the core. Alternatives within a single allowed
set are a union. Independent sets must all accept the same identity.
Adding a wrapper must preserve earlier checks, the original broker
association and the underlying connection's return-routability status.
A missing required association fails before the verifier.

Enforce this in the core on direct, relay, broker and reconnect paths.
Remove a duplicate post-verifier identity gate in Bus or daemon only
after tests establish equivalent earlier enforcement on every affected
path. Preserve separate application consent, listener authorization
and session ownership checks.

## 7. Pairing and derivation

### 7.1 Permanent pairing

**Decision.** Use [`RoutePairing`](RFC007_handshake-v2.md#permanent-pairing)
on an established, mutually verified connection. Either peer may ask to
pair. Both implement this core route even when they send no capability
advertisement. A successful handshake, a pin, an invitation match and
ordinary chat cannot establish pairing. Section 7.3 governs suspension.

1. **Request and propose.** Either peer can initiate. The coordinator
   proposes a fresh generation on one verified connection under the
   [concurrency rules](#simultaneous-pairing-attempts). Keep the attempt
   in memory. Neither a request nor a proposal counts as approval.
2. **Authorize.** Each peer must approve this specific permanent pairing
   locally. Each signs the same canonical pairing commitment and its
   own signer role with both Ed25519 and ML-DSA-65. Verify both
   signatures from the other peer against the full identity authenticated
   on this connection. Require both peers' authorizations. Never accept
   a single signature, a handshake proof or a frame signature in place
   of the dedicated credential authorization.
3. **Confirm.** After validating both authorizations, each peer sends
   confirmation bound to this attempt and both authorizations. Require
   local confirmation sent and matching peer confirmation received on
   this connection before committing. Reject out-of-order confirmations.
   Handshake Confirm cannot serve as a pairing confirmation.
4. **Commit locally.** Recheck that the attempt is still current, that
   both verified identities are unchanged and that no intervening
   revocation or replacement invalidated the attempt. Atomically install
   the complete record in section 7.2. Only then enable paired routes.
   Pairing never starts a listener or registers a token by itself.

Use a distinct, versioned authorization context. Bind the operation
(establish permanent pairing), peer protocol and version, both complete
canonical identities in bytewise order, generation and this connection's
completed handshake transcript to the commitment. Bind each signature
to its signer's position in that order. A logical session ID can span
connections and cannot identify the attempt. Do not transfer approvals
or confirmations between attempts, even for the same two identities.

The authenticated peer protocol and version fix the suite under
[RFC006 §6.1](RFC006_protocol-rework.md#61-wire-assignments). Use this
context for pairing and reconnect operations. Never send or select a
separate handshake suite in a pairing payload, invitation or registration.
Keep the identity suite byte inside each full identity.

Apply all ordinary RFC007 frame checks. Once a record passes those
checks, refusal or an invalid pairing message fails only the affected
operation. Discard incomplete state and secrets on failure, timeout,
cancellation or disconnect. Preserve verified pins and any previously
confirmed pairing. A fresh attempt after interruption requires a new
handshake and generation, with a new invitation if using a service.

A local commit cannot guarantee that the other peer persisted its
record. If only one side saved the generation, follow
[RFC006 §5.5](RFC006_protocol-rework.md#55-pairing-and-reconnects).
Never resume pending state or silently reconstruct a missing pairing.

#### Pairing payloads

Use decimal route 15. The first byte is the pairing message code in
section 4.1. The remaining fields are fixed. Scope all messages to the
authenticated connection. Numbers in the following table are hex codes,
and sizes include the first byte.

| Code | Remaining payload | Bytes |
| ---- | ----------------- | ----- |
| `01` Request | intent u8 | 2 |
| `02` Proposal | intent u8, generation[32] | 34 |
| `03` Authorization | generation[32], signer u8, hybrid proof[3373] | 3,407 |
| `04` Confirmation | generation[32], signer u8, MAC[64] | 98 |
| `05` Outcome | generation[32], result u8 | 34 |
| `06` Cancellation | generation[32] | 33 |

Intent `01` asks to establish and `02` explicitly asks to re-pair.
Apply this table to requests and proposals using the verified handshake
outcome and the current local pair revision. Both sides use the same
intent even when just one retains a record. Stale work is rejected
before applying the table.

| Verified state on this connection | Intent `01` | Intent `02` |
| --- | --- | --- |
| New, both generations absent | Allow first pairing | Decline |
| Matching confirmed generations, including an approved recheck | Already paired | Already paired |
| Different generations or one absent, successful restricted Recovery | Decline | Allow replacement with fresh mutual pairing approval |
| Disagreement without approved Recovery | No pairing route | No pairing route |

An already-paired result leaves the generation, routing roots and
session ownership unchanged. Never replace a matching pair through
a normal chat. A successful Recovery permits asking for replacement
only while that connection remains restricted and current. Neither
handshake approval nor prior consent counts as pairing approval.

Never merge unequal intents or infer consent. Check the sender's position
against the pair ordering. Results are `01` declined, `02` busy, `03`
already paired and `04` stale. No result can signal successful pairing.
Only a response or cancellation before a proposal can carry 32 zero
bytes, scoped to the sole outstanding request on this connection.
It cannot cancel a selected generation. A requester cancelling across
a crossed proposal must decline that proposal by its generation.
Never reuse an outstanding request slot for an unrelated attempt.

Use the [shared functions][schedule] with `pair/1`. For the selected
proposal encode the following byte strings. The leading `03` in `P`
is the peer version. Both identities are the full 1,986 bytes.
`E` is the 64-byte RFC007 exporter. `Tfinal` is its final transcript
digest. Use both from the selected connection only.

[schedule]: RFC006_protocol-rework.md#shared-transcript-and-key-schedule

```text
P = 03 || lo || hi || generation
C = H(D(commitment) || intent || P || Tfinal)
proof input = SignInput(<position>-sign,C)
A = H(C || loAuthorization || hiAuthorization)
PRK_pair = K(E,root,P || A,64)
confirmation = MAC(K(PRK_pair,<position>-confirm,C,64), A)
```

Substitute `lo` or `hi` for position. Each authorization in A is the
complete 3,407-byte inner payload including its type. Both sides use
the exact bytes sent, including their own signatures. Never regenerate
proofs when assembling A. Use the RFC006 proof order. Compute the
candidate root only after both approvals and proofs. Never send it.
Until commit use it only for confirmation. Erase it on abort and
enable routing only after the local transaction succeeds.

#### Simultaneous pairing attempts

**Decision.** Compare both complete, validated RFC007 public identities
lexicographically as unsigned bytes. The lower identity (`lo`) coordinates
pairing. Reject equality as self-pairing. Both peers compute this locally,
independent of dialer role, transport, session ID and who asked first.
The coordinator selects the attempt. Each peer still decides whether to
authorize that exact attempt.

The other peer sends a request on its chosen verified connection. The
coordinator can propose directly when initiating locally. Serialize both
events against the same in-memory state for the ordered identity pair
across all connections. Reserve the connection and fresh generation
atomically before sending a proposal. Only one proposal may be pending.

**Attempt eligibility.** Track a local revision per identity pair.
Capture the handshake start order before the remote identity is known.
After verification, reject pairing work on a connection whose handshake
began before the pair's latest invalidating event. One implementation
uses a local monotonic event counter and a per-pair last-change value.
Never send these values to the peer. Retain them while older work exists.

Advance the revision on abort of the selected attempt, commit, suspension,
clearance of suspension, revocation or replacement. Check the revision
at request, proposal and commit, including a delayed first request
on another chat. A busy reply or a rejected contender cannot advance
it. Older chats may still carry ordinary messages. After interruption,
only a fresh handshake can start pairing.
A recovery connection that itself records suspension uses the resulting
revision after the atomic check in section 7.3.

For every new pairing attempt the coordinator draws a fresh, nonzero
32-byte generation from a cryptographic random source. Both peers reject
all zeros and collisions with generations already available for these
identities in the verified exchange, current state or retained records.
Never deliberately reuse or restore a previous generation. Once state
has been discarded, historical uniqueness is probabilistic. Keep no
generation history or digests for this purpose. Never persist an aborted
attempt. Follow [RFC006 §6.4](RFC006_protocol-rework.md#64-storage-keys).

The identifier is unordered. It grants no authority and conveys no claim
of freshness by itself. Include it in both credential authorizations,
both confirmations, the pair exporter context and the confirmed record.
Compare it on later handshakes under
[RFC007](RFC007_handshake-v2.md#pairing-generation-agreement).
Keep it out of clear frames, addresses, service operations and logs.

| Event | Action |
| ----- | ------ |
| First eligible request or local initiation | The coordinator reserves this connection and proposes a fresh generation here. |
| Requests cross or repeat on the selected connection | Join the existing attempt. Keep its generation, approvals and original deadline. Do not prompt or sign twice. |
| Another connection requests pairing while a proposal is pending | Return pairing busy on that connection only. Do not queue, preempt or move the attempt. |
| A proposal arrives while the other peer is waiting for a reply on another connection | A request alone reserves nothing. Handle the coordinator's proposal on its own connection and require approval there. Never carry consent over from the waiting request. |
| The wrong peer proposes, or a different proposal competes with an active one | Reject the competing proposal. Preserve the active attempt. |
| Either intent arrives on a chat with matching confirmed generations | Return already paired. Do not propose a replacement or disclose the root. |

Match each approval, confirmation, cancellation, timeout and write
completion to the selected connection and generation. A busy response
applies only to its originating request. Ignore stale events after the
normal frame checks. A rejected contender cannot clear the reservation,
refresh its deadline or change session ownership.

Hold the reservation through the local commit or abort. Release it only
if the same attempt still owns it. A failed write or interruption follows
the fresh-handshake rule above. Never promote a waiting request or copy
pending state onto a replacement connection. A successful commit cannot
be overwritten by a late completion from a different attempt.

**Cancellation and commit.** Serialize cancellation and timeout with
the local commit. Before mutual confirmation, disconnect aborts. After
mutual confirmation, disconnect alone permits a pair-only commit under
section 9.2. If cancellation wins, abort without publishing any record.
If commit wins, report the committed result even if cancellation arrives
before the callback. Undo requires explicit revocation. On an uncertain
write, keep automatic use blocked until the store establishes the result.
Never replay a pending approval or let a late callback publish it.

### 7.2 Pair secret and lifetime

Derive `PRK_pair` locally from the RFC007 exporter of the connection
carrying the approved attempt. Use a dedicated pairing purpose, bound
to the peer protocol and version, both full identities (`lo`, `hi`, sorted
bytewise) and the fresh generation. Reject self-pairing. Never convert
identity signing keys into agreement keys. Never transmit the root or
use it as proof of identity or as a traffic key.

Store the root, peer version, both full identities and confirmed generation
together. An incognito client keeps this record only in memory. A
confirmed pairing survives session expiry, reconnection and service
changes. Revocation or a change to either identity invalidates the
pairing and dependent routes and session eligibility. A mismatched
incoming identity cannot trigger revocation or replacement. Require
explicit re-verification of a changed identity and fresh pairing.

**Explicit revocation.** Commit locally even if the peer is offline.
Advance the pair revision, erase its root, invalidate all derived
credentials and handles, cancel pending work and terminate the affected
live connections under [RFC007][end-live]. Stop delivery at commit.
Withdraw registrations where possible without waiting for remote success.
Keep the independently verified peer pin unless the user also removes it.
Only fresh mutual pairing can restore paired use. Approved peer identity
replacement ends the old relationship in the same way and installs the
new verified pin. Neither event transfers an old session to a new pair.

[end-live]: RFC007_handshake-v2.md#revocation-and-live-connections

### 7.3 Lost state and re-pairing

When either peer lacks the matching confirmed generation, stop automatic
rendezvous and continuation for that pair. A routing miss alone cannot
establish that state is lost. Keep independent verified pins. Never
recover a pairing from a contact card, a peer's assertion or an old ID.

**Durable generation checks.** Before evaluating an exchange that can
suspend a persisted generation, commit a local pending-check marker.
On the dialer do this before sending InitiatorAuth. On the listener do
it after verification and before comparing the request. Bind each marker
to the pair, generation, local revision and a unique local attempt.
Store no pending approvals or connection secrets. Bound outstanding
checks and fail setup before comparison if the marker cannot be saved.
Never silently use a memory-only substitute.

Serialize resolution with the revision check. Remove only this attempt's
marker. Commit a mismatch and its suspension atomically with removal,
before publishing the result. On agreement or on refusal, timeout or
cancellation without a verified mismatch, clear the marker without
suspending. Resolve a recheck that lifts suspension at attachment.
Once disagreement is established, cancellation cannot discard it.
A stale completion cannot clear a newer marker or modify a successor.
A live check alone need not block unrelated sessions. Do not attach
until the local outcome is durable. An explicit recheck that clears a
block commits that change only with successful local attachment.

If completion cannot be recorded, block automatic use immediately.
On startup inspect unresolved markers before restoring registrations,
knock keys, reconnects or continuation. A marker for the current
generation with no live owner requires explicit resolution under the
same restrictions as suspension, even if the pair record still reads
as active. Keep that state across another restart. An approved matching
New check may clear orphaned markers for that revision at attachment.
Replacement or revocation retires the old revision and its markers.
A failed recheck never clears earlier uncertainty. Incognito performs
the transitions in its own memory-only context.

**Suspension.** Apply [RFC007's comparison][agreement] only on a
verified, current exchange. Serialize it with the pair revision check.
A stale exchange fails locally without modifying a newer record.
For a confirmed mismatch suspend the local confirmed generation even
if recovery is declined. Resolve the marker and record suspension before
reporting the refusal. A peer without a record stays unpaired. Preserve
the complete record and pins. A timeout, routing failure or refusal
without verified disagreement cannot suspend.

Persist suspension with the generation across restart and failed recovery.
Block automatic use immediately, including continuation, fallback,
dedicated knocks, new admissions, cached handles and queued retries.
Cancel pending paired work and withdraw registrations where possible.
Ignore stale completions. Existing live chats continue without new rights.
If the update fails, keep use blocked and report the storage error.
On uncertain storage state require explicit resolution before reuse.

A fresh user-initiated New request over direct TCP or a new invitation
may explicitly recheck the pair. Require local user approval to clear
suspension, full verification, the same nonzero generation on both sides
and successful local attachment under the unchanged revision. Clear it
atomically with the new session, without restoring expired or revoked
rights. This handles a delayed mismatch after the peers already agree.
Never clear suspension on a retry, a restricted chat alone or a timeout.
Revocation removes the record. Successful replacement supersedes it.

[agreement]: RFC007_handshake-v2.md#pairing-generation-agreement

For continuing disagreement or one-sided loss require a user-initiated
RFC007 recovery request on a fresh verified connection. Use a new
invitation through a selected service or an explicitly arranged direct
TCP connection. Keep both users' recovery approvals separate from
pairing consent. Never try an unkeyed dedicated UDP path to recover
from a missing or stale knock key. A changed identity requires separate
explicit re-verification before recovery.

Allow a new restricted chat without prior history. Block paired routes
and automatic continuation on that connection until the new generation
commits. Apply the same coordinator and hybrid authorizations as on
first pairing. Preserve prior confirmed state on failure. At successful
local replacement, atomically invalidate the old generation's handles,
knock keys, reconnect roots and eligibility. Withdraw obsolete service
registrations where possible. A stale callback cannot reinstall them.
Only the selected live conversation can gain the new association.

### 7.4 Service and role binding

Use the 32-byte service ID from
[RFC006 §6.2](RFC006_protocol-rework.md#62-domain-assignments). Select
the label for the authenticated role and hash its length-prefixed bytes
with the complete 1,986-byte deployment identity. Use the raw digest
for all service ID inputs below. Never substitute an endpoint, address
fingerprint, transport key or the other role's service ID.

Use HKDF-SHA512 with separate, unambiguous versioned contexts for each
purpose. Include the service ID and direction for paired tokens and
the service ID and pool index for reconnect tokens. Bind the pairing
generation through its root. Reject an invalid output without falling
back to a random or legacy token. Apply RFC006 §6.

| Purpose | Source | Scope | Output |
| ------- | ------ | ----- | ------ |
| Relay paired | Pair root | Relay service ID and listener direction | 32-byte token |
| Broker paired | Pair root | Broker service ID and listener direction | 32-byte token, local input to RID |
| Relay reconnect | Connection reconnect root | Relay service ID and index 0, 1 or 2 | 32-byte token |
| Direct P2P knock | Pair root | No service, same on both ends | 32-byte key |

Use `routing/1` with RFC006 §6.2 functions. Here `S` is the verified
service ID, `d` and `i` are the one-byte direction and pool index,
and `P` has the encoding from section 7.1 with the confirmed generation.
Use the current successful connection's exporter and 24-byte ASCII
session ID for the reconnect root, subject to section 9.2.

```text
R = K(E,reconnect-root,P || ID,64)
relay paired    = K(PRK_pair,relay-static,S || d || 00,32)
broker paired   = K(PRK_pair,broker-static,S || d || 00,32)
relay reconnect = K(R,relay-reconnect,S || 00 || i,32)
direct knock    = K(PRK_pair,p2p-punch,00 || 00,32)
RID             = MAC(token,D(broker-rid) || S)[0:32]
```

Each `00` denotes one zero byte. Paired d is `01` or `02`. Reconnect
and direct knock use symmetric direction. Use the entire broker token
as the MAC key, including for a one-time invitation. Send only the first
32 MAC bytes as RID. Service identities and fingerprints never supply
secret input. Reject all-zero credentials.

### 7.5 Direction and registration

Order the full identities as in section 7.1. Use one direction when
`lo` listens and the other when `hi` listens. The listener derives for
itself and the dialer derives for its peer. Both compute the same token
for that direction. Two peers listening for each other use distinct
registrations. Keep the token stable within its generation and service.
Periodic rotation remains deferred.

Automatic rendezvous requires a current, unsuspended pair. Applications
choose whether, when and where to register. Disabling registration or
changing services leaves pairing intact. Recheck generation, trust,
selection and suspension before using cached handles or retrying. Keep
an opaque local registration ID independent of the token. A late close
or refresh must never affect a replacement owner.

## 8. Service contracts

### 8.1 Relay

Follow [RFC009](RFC009_relay-leg-v2.md#7-registration-and-forwarding).
Preserve the protobuf envelope. Reserve field 6 and the name `auth`.
Use field 7 for `Refused` and field 8 for `Matched`.
Send one encrypted `Register` as client
record zero. Require `MODE_CREATE` or `MODE_JOIN` and a client-supplied
32-byte token for both. Add the use and invitation fields of section 5.
A successful `Registered` must echo the exact token and agree with the
registration and lifetime constraints. Reject duplicate, malformed or
out-of-order replies. Never treat an unauthenticated error as a refusal.

**Atomic match.** Under one ownership check, a successful `MODE_JOIN`
binds the waiting listener to one dialer and consumes a one-time
registration before acknowledging the join. Listener creation alone
does not consume it. Send the listener an authenticated `Matched` before
forwarding any peer frame on a one-time route. Enforce section 4.2 at
receipt. On acceptance hand the connection to RFC007 immediately.
Start its ClientHello deadline at Matched acceptance, including queue
time. Neither a delayed Accept nor Ping or Pong can extend that deadline.
Close an abandoned one-time match without making the listener available
again. If the listener cannot tell whether a join occurred, retire the
link. Closing a waiting listener cancels that registration.

**Reusable registrations only.** Keep one waiting registration per
token. Until the first dialer Message is committed to forwarding,
release a departed dialer or allow replacement after 10 seconds of
silence. Serialize that first forward with departure and replacement.
At that instant bind both legs to an independent forwarding session
and remove the waiting registration atomically. Never replace either
leg in that stream. An old timeout or close can affect only its owner.

On receiving the first forwarded Message, hand off the connection and
immediately start a fresh RFC009 leg for the same token if a standing
listener or another eligible discovery still needs it. Recheck section
7.5 and coalesce concurrent requests for one waiting slot. Do not wait
for the peer handshake or stream closure. Keep each chat's original
deadline. A pool token follows section 9.3 without automatic renewal.

For transient registration failures on a persistent paired listener,
start with delays of 2, 4, 8, 16 and then 30 seconds. Never retry a
trust or protocol failure on this timer. These delays do not apply to
invitations.

**Authenticated refusal.** Return `Refused` in place of `Registered`
as relay record zero, then close. Use these reason codes.
An unknown or unspecified code is a terminal refusal.

| Code | Reason | Client action |
| ---- | ------ | ------------- |
| 1 | `TOKEN_NOT_FOUND` | Stop for an unavailable invitation. A reconnect may try the next index. |
| 2 | `TOKEN_IN_USE` | Never displace an invitation match. For reusable routes follow contention policy. |
| 3 | `TOKEN_INVALID` | Stop. No alternate credential. |
| 4 | `SESSION_FULL` | Back off only if the operation remains eligible and no match committed. |
| 5 | `SESSION_EXPIRED` | Retire the registration. Never extend an invitation. |
| 6 | `BAD_REGISTER` | Stop and report a protocol error. |

### 8.2 Broker

[RFC011](RFC011_broker-v2.md) owns the broker wire. Its revised design
must authenticate the broker role and establish fresh hybrid traffic
keys independently of the relay. Protect registration, notification,
refresh, replacement and withdrawal. Derive `RID` locally from the entire
token and verified broker service ID under a separate broker purpose.
Send only `RID` as the routing credential. No token, peer identity or
peer fingerprint belongs in a registration or match.

**Atomic match.** Pair exactly one live `LISTEN` with one `DIAL` for
the same RID and use. For an invitation require the exact accepted
listener instance and deadline. Commit both addresses and registrations,
consume the invitation and remove both from matching before notifying
either client. Never let a same-role registration replace the invitation
owner. Apply the same local notification cutoff in section 4.2.
A repeated notification can report the original match only.
Deduplicate by authenticated operation and match identity. Never deliver
twice or refresh path admission from a duplicate.

A reusable listener may register again after a match. An eligible dialer
may start a new registration only as a bounded retry under section 9.3
and RFC011 §8.3. Serialize successors for the same local route under
RFC011 §11.2. A one-time listener must stop refreshing.
Lost packets cannot turn retransmission into a second redemption.
Apply [RFC011 delivery deadlines](RFC011_broker-v2.md#match-delivery-deadlines)
to both roles. Lease expiry stops matching and renewal. A committed
result can still arrive within the delivery window, subject to
cancellation, channel retirement, invitation and discovery cutoffs.
Keep path admission and peer handshake timers separate.
Withdrawal ends only the caller's registration. A client must ignore
stale replies from a previous owner, channel or registration.

### 8.3 UDP paths

Use [RFC008 admission](RFC008_udp-path-layer.md#124-broker-p2p-admission)
on the shared broker socket. Install only fresh authenticated matches.
Retain each registration's expected identity and expiry separately.
A shared source IP never merges approvals. Capture a unique immutable
match association at INIT under [RFC011 §11.2][association]. Carry it
through Accept and verification. Reject ambiguity. Never look up a
replacement by IP or port at Accept. Removing an entry does not close
established paths. RFC011 owns the match table and sole socket reader.

One broker match permits a single path attempt. Apply RFC008's broker
retry rules with the same CID and INIT. Exhaustion requires a fresh
match on an eligible reusable route or a new invitation if spent.
Neither a path failure nor another match changes peer authorization.

[association]: RFC011_broker-v2.md#112-listener-admission-and-shared-addresses

For confirmed direct P2P use the pair's knock key on every dedicated
path, including retries. No unkeyed fallback. Explicit direct first
contact, public UDP and the shared broker listener have no pair knock
key. Apply the full peer handshake in all cases.

## 9. Reconnection

### 9.1 Three-token pool

Retain three indexed tokens per eligible session for relay routing.
Derive a separate reconnect root from the current connection exporter.
Use only after confirmed pairing, including a newly confirmed first
pairing. Bind the local record to the logical ID, peer version, full peer
identities, current pairing generation and connection owner. Never send
the ID or root to the service. Never use either to authenticate a peer.

Use the last local roles for the fast path only. The previous responder
listens and the previous initiator dials. Bound both under §9.3. Begin
at index 0. Indices 1 and 2 cover registrations still occupied after
successive drops. A listener advances on a stale occupied slot. A
dialer advances on missing or occupied tokens or a first-frame timeout.
Use the first-frame deadline in section 9.3. Each relay attempt uses
a fresh RFC009 leg.

### 9.2 Synchronization and recovery

**Already paired.** Commit the new root in the
[RFC007 attachment transaction](RFC007_handshake-v2.md#local-attachment)
after generation agreement. Replace the previous pool even when the
session ID stays the same. Recheck ownership on replacement and deletion.
Persist only the current eligible root alongside protected session state.
Incognito clients use memory.
A failed attempt cannot refresh the session or overwrite the last
committed pool. A committed fallback still retires the old pool even
if Confirm is lost. Never require proof of a previous connection secret.

**First pairing or explicit recovery.** Pairing commit is a second
opportunity to install a root. Use only the selected connection's
exporter while that connection owns the live session. Atomically save
the confirmed pairing, associate this session with its generation and
install its first routing root. Check closure, eligibility, reservation
and ownership again at commit. Never reset session creation or idle
times. Other pre-pair chats can continue but gain no pairing association,
reconnect root or continuation rights.

If the selected session is already closed, detached, expired or replaced
after mutual confirmation, save only the confirmed pairing. A failure
of the local transaction leaves prior state intact and no partial
association. If only one side committed, section 7.3 applies. Never
recover this root from another session or from the pairing secret.

### 9.3 Bounded rediscovery

A lost Confirm can leave different roots and even two local listeners
after a role reversal. Bound both sides independently of index progress.
Start a single fast-path deadline when eligible reconnect begins, including
listener wait, setup, backoff and retries. Start with 30 seconds for
measurement. Neither a new index nor a transient failure extends it.

On pool exhaustion, missing routing root or timeout, stop starting
pool attempts. Cancel the attempt's unclaimed registrations and pending
setup. Let an attempt already handed to RFC007 finish under its deadlines.
Honor terminal outcomes and ownership. If still eligible and unattached,
switch once to stable paired rendezvous.
If the previous local role is disabled when reconnection begins,
skip the pool even if its root is present. Use only the same relay's
already enabled stable direction under the ordering below. If that
direction is unavailable, report interruption. Disabling the active
route during a search stops it. Never switch roles to bypass a
cancellation.

After restart skip the fast path if its remaining budget is unknown.
Do not replenish an interrupted discovery budget on restart. If its
remaining time is uncertain, report interruption.

Use section 7.5 ordering regardless of earlier roles. The lower identity
listens and the higher dials. Reuse an existing selected listener where
possible. Use only an already enabled service and direction. Never turn
on a service, reverse a disabled preference or issue an invitation.
If unavailable, report interruption. Bound discovery from entry,
including retries and backoff, initially at 120 seconds. Keep the listener
reachable during this window. Apply the same in-progress handshake rule
at expiry. Stop and report interruption on failure. Do not cycle back
to the pool automatically. Keep pairing and history intact.

**Deadline ownership.** The budgets limit discovery. Verification can
extend the total wait. Use one monotonic deadline per phase. Until
handoff the earliest applicable deadline wins, including service setup,
match, path, first-frame and phase limits. At equality the deadline wins.
Registration, match or path setup alone cannot extend a phase. Never
start a peer exchange on a result arriving at or after expiry.

- On a relay dial start the proposed 10-second first-frame watchdog
  when the join's Registered is validated, including time to send
  ClientHello. On a reusable relay listener the phase clock runs while
  waiting for a dialer. Start the first-frame wait on local receipt of
  the first forwarded peer Message, including queue time. The service's
  silent-dialer grace remains independent. One-time invitations use
  section 8.1 instead.
- For broker rediscovery include channel setup, matching and UDP setup
  in the phase. Start the first-frame wait on peer transport handoff.
  Respect the earlier RFC007 waiting deadline where applicable.
- Hand off exactly once when the first complete inbound peer hello
  passes RFC007 framing and hello validation strictly before expiry.
  For listeners this is ClientHello. For dialers it is ServerHello.
  Partial input, service traffic and keepalives cannot trigger handoff.
  Cancel that connection's watchdog. RFC007 owns the remaining
  handshake and verification time. For an attempt already tied to
  one ID, the phase timer cannot cancel a timely handoff or launch
  another attempt for that ID while it runs.

**Shared listener handoff.** A stable route can serve several chats for
one pair. Keep the following state locally without changing either hello.

1. At valid ClientHello record the monotonic handoff time on the
   provisional connection and its listener revision. Keep discovery
   clocks running independently. Reserve no ID. No other chat loses
   its timer, registration or right to accept a different connection.
2. At phase expiry stop initiating work for that attempt. Retain its
   original start and deadline while eligible handshakes already in
   progress at expiry remain unresolved. Bound these by RFC007 admission
   and handshake limits. Do not reset clocks or start duplicate work.
3. Only after verified InitiatorAuth, expectations and verifier approval
   may the listener correlate the requested ID. Require the same pair,
   route and revision, and a handoff at or after the attempt started
   but strictly before its deadline. Apply RFC007 ownership and
   session eligibility at decision time. Later phase expiry alone
   cannot undo a timely handoff. An unrelated New request consumes no
   reconnect attempt. Never reclassify a late reconnect as New.
4. Resolve only the matching attempt. When no timely candidate remains
   for an expired attempt, report interruption. A stale completion,
   final refusal, cancellation or revocation cannot revive it. Retire
   provisional state on resolution or handshake timeout.

Serialize timer callbacks, handoff and outcome against the attempt owner.
Ignore callbacks from earlier attempts, including a previous use of the
same index. Never undo a terminal decision or a successful attachment.
Cancellation, revocation, trust failure, verification or protocol failure
and final refusal always stop the loop, including at expiry.

**Pool retries.** Apply section 9.1 within the original pool deadline.

- The dialer advances to the next index on a missing or occupied token
  or a first-frame timeout waiting for a valid ServerHello.
- The listener advances only on a stale occupied slot. A ClientHello
  timeout after the first forwarded Message is a transient transport
  failure. Close the failed connection, back off and restart at index 0.
  The relay's silent-dialer grace cannot trigger this watchdog.

Neither role may extend the pool deadline. Recheck it after backoff.
If the pool deadline is reached, even at the same instant as the
watchdog, or the indices run out, switch once to bounded stable
rediscovery if still eligible. On transient failure after a timely
handoff consult the original phase deadline. If expired, leave the
pool for discovery or end discovery. Expiry never cancels a shared
listener's unrelated work.

**Eligibility.** Apply [RFC007 crash rules][crash] before using a pool
or requesting fallback. Indeterminate eligibility stops both. For known
expiry or a missing session with retained ownership, skip the pool.
If fallback is permitted, stable discovery may carry a request for
replacement under the prior ID. Never revive an expired routing root.

[crash]: RFC007_handshake-v2.md#eligibility-after-a-crash

Rediscovery changes only how the connection is found. Run a fresh hybrid
handshake with all identity constraints and request the prior ID under
[RFC007's session rules](RFC007_handshake-v2.md#session-decisions).
Retain a continuation-only preference. If the ID is unavailable, stop
automatic reconnection. Only RFC007 may permit a new ID after a missing
or expired session with the same confirmed pair and mutual permission.
Require the retained ownership evidence and current generation even if
session data is missing. On fallback retire the old pool and follow
[RFC007's replacement rule](RFC007_handshake-v2.md#fallback-and-a-lost-confirm).
An uncertain replacement cannot create a second replacement. Report a
new session separately. Never let a routing failure authorize fallback.

| Result | Action |
| ------ | ------ |
| Active or pending session owner | Keep the owner. Retry with randomized backoff only if still needed. |
| Other transient transport failure | Back off within the current deadline. Restart at index 0 only in the pool phase. |
| Failed verification, trust, access, protocol or mandatory identity check | Stop the entire loop. Preserve pins. |
| Explicit closure, revocation, identity change, cancellation or final refusal | Stop. Apply the corresponding RFC007 eligibility rules. |
| Missing, suspended, unresolved or unreadable pairing state | Stop. Never infer approval from the remaining routing records. |

Erase expired or superseded routing roots. Apply the 24-hour idle and
seven-day absolute eligibility limits in RFC007 without interrupting a
live connection. Expiry and closure leave confirmed pairing intact.
Keep closure records separate from missing state. A new pairing cannot
revive an old session.

Return a distinct action to callers for stop, owner busy, next index,
restart from zero or stable rediscovery. Respect the phase deadline
before retrying. In stable discovery retry transient misses on the
selected route only. Never treat a final failure as pool exhaustion.

## 10. Application and storage boundaries

- Keep raw tokens, roots, RIDs and knock keys internal. Expose invitation
  creation, intentional link sharing, redemption, cancellation, status
  and selected-contact operations. Remove bare hexadecimal token inputs,
  generic reveal commands and token-bearing events. Use unrelated local
  IDs for management and removal. A copied invitation contains a secret.
- Redact links, tokens, token prefixes, deterministic token handles,
  RIDs and private material in formatting, logs, diagnostics, errors,
  default serialization and history exports. Only explicit sharing
  releases the complete invitation. Apply this to the service too.
- Store full verified pins separately from endpoint preferences, current
  confirmed pair records and expiring session routes. Protect long-term
  secrets and serialize state changes. Never persist pending approvals.
  A fresh database must leave legacy files untouched.
- Apply the same constraints to Bus, daemon and TUI. Update daemon
  schemas and events together, regenerate Bus bindings and replace raw
  token prompts with invitation import and sharing. Keep application
  policy independent of the protocol's mandatory checks.

## 11. Release checks

### 11.1 Permanent pairing

- Test both intents against every row of the [intent table](#pairing-payloads).
  Include one-sided loss in both directions. Require approved Recovery
  before replacement and preserve the roots when generations match.
- Pair from either role without capability advertisements. Verify the
  same generation and root at both endpoints. Check that a handshake,
  pin, valid request or one approval alone enables no paired operation.
- Reject either missing or invalid authorization signature from either
  peer inside a valid frame. Reject a changed signer, operation, version,
  identity, generation or connection and early or mismatched confirmation.
- Interrupt each step, including the final confirmation and local write.
  Check that no partial record survives, prior confirmed state remains
  intact and one-sided persistence requires fresh pairing.
- Confirm that reconnect leaves the generation unchanged. Check restart,
  incognito exit, revocation, changed identities and stale callbacks.
- Require a fresh random generation for each new attempt. Reject wrong
  lengths, all zeros and collisions with current or retained generations,
  including either generation in Recovery. Check that an abort or restart
  cannot restore an attempt and that no generation history or digest is
  kept for collision detection. Do not require evidence of uniqueness
  against discarded state.
- With two live chats install the reconnect root only for the pairing
  winner. Repeat with a stale owner, a closed session and a failed local
  write. Test restricted recovery over direct TCP and a fresh invitation,
  including refusal.
- Cross requests on one connection in both delivery orders. Check one
  generation, one approval per side and one local commit per side.
- Race a direct and a relayed connection with reversed dialer roles.
  Exercise each winner and deliver busy before and after the proposal.
  Verify that only the selected connection supplies the exporter and
  authorizations. Both connections must still carry chat.
- Reject a proposal from the higher identity. Cancel the selected
  attempt during approval and during persistence. Start a fresh attempt
  and deliver stale timeouts and completions. Verify that no pending
  request is promoted and no confirmed record is silently replaced.
- Delay the first request on chat Y until the selected attempt on X
  aborts. Require a fresh handshake. Repeat across replacement. Race
  cancellation before and after durable commit and verify the reported
  result matches the store. Drop after mutual confirmation on one side
  and allow pair-only storage without granting that chat eligibility.
- Decline recovery with different verified generations. Check suspension
  on both sides across restart. Repeat with only one record, then with
  a generic rejection. Only verified disagreement changes existing state.
- Record a verified disagreement with live registrations. Fail recovery,
  restart and release delayed callbacks. Keep automatic routes disabled.
  Resolve a stale disagreement only by an approved fresh New check with
  equal generations. Also test replacement, revocation and storage errors.
- Fail marker creation and verify no comparison proceeds. Fail the
  suspension write, terminate and reopen with the old active record.
  Block automatic use and a delayed registration callback. Test a
  second restart, failed recheck and two concurrent markers. Contrast a
  clean timeout with a crash before cleanup. Neither proves disagreement.
- Revoke offline during multiple conversations. Preserve the independent
  pin and unrelated routes. Reopen, verify the pin and require a fresh
  pairing before using automatic routes.

### 11.2 Invitation and service lifecycle

- Check `relay.cutoff` in [components.json](testdata/v3/components.json).
  A ten-minute relay offer caps a 24-hour WSS request. Check the displayed
  expiry, binary payload and exact link after decoding and re-encoding.
  Refuse issuance with no positive interval. A short renewable broker
  lease alone must leave the invitation deadline unchanged.
- Run `routing.invitation` and `routing.paired` through the routing code
  and broker client. Compare the full paired token and both 32-byte RIDs
  under section 7.4. Only the RID goes to the broker as a credential.
- Use one copied link and its byte-identical QR code. Race two dialers
  on each service. Observe exactly one commit, including when one reply
  is lost. Exercise a silent dialer, failed verification, cancellation,
  restart, stale refresh and withdrawal. A consumed link stays unusable.
- Test zero, 24 hours, over 24 hours, shorter service policy, clock
  changes, retries and equality at expiry. Finish the handshake after
  expiry following timely notification. Reject invalid token lengths,
  empty creation, zero tokens and inconsistent modes or deadlines.
- Commit before the deadline and deliver the notification before, at
  and after it. Race local cancellation. Permit delayed peer frames
  after timely notification. Never accept a second match.
- Verify no registration before role verification and key confirmation.
  With one deployment pin, check distinct relay and broker service IDs,
  directional tokens and locally derived RIDs. Reject role substitution.
  Inspect service inputs and redacted diagnostics on success and failure.
- Check exact relay echo, each refusal, unknown reasons and duplicate
  records. Race the first forward with dialer replacement. Test both
  use classes with an injected clock.
- Check broker refresh without extending an invitation. Repeat a match
  notification and preserve original admission expiry. Exercise two
  contacts and an invitation sharing one IP. Retain each constraint.
- Combine credentials with matching and conflicting expectations on
  every path. Verify both roles reject an unexpected identity before
  invoking the verifier. Ensure independent consent checks still run.

### 11.3 Continuity and integration

- Exercise all pool indices, displaced registrations and a late close.
  Lose Confirm, leave the roots out of sync and recover through an
  enabled paired route. Repeat with the route disabled. Check prior ID,
  history, fresh keys and no implicit service activation.
- Cover busy, missing, expired, closed, continuation-only, unreadable and
  revoked state. Distinguish relay contention from session ownership.
  Lose pairing on one side and explicitly re-pair. Old routes and
  histories cannot silently reattach.
- Run the [cross-RFC suite](RFC006_protocol-rework.md#9-test-plan-across-rfcs)
  on real relay and broker paths, including RFC008 direct knock keys,
  shared-socket admission and all client entry points.
- Reverse roles, lose Confirm and leave both ends listening. Check expiry
  of the fast path, including backoff and restart. Verify complementary
  roles and bounded discovery on an enabled route. Repeat with a disabled
  direction, an unavailable listener, an active owner and a final refusal.
  Never enable a service, change history or restart the pool on expiry.
  Start with the previous pool role disabled. Require an explicitly
  enabled stable direction on that same relay or report interruption.
  Disable the active role during a retry and require the search to stop.
- Complete registration, matching and first hello validation just before,
  exactly at and after each phase deadline. Delay verification beyond
  discovery expiry, then return success, transient failure or refusal.
  Check that only one timer owner acts and no stale retry starts.
- On the relay keep the first stream open while the same stable token
  serves a second chat. Race old cleanup with a third waiting registration.
  Neither chat may lose its owner or deadline. Repeat with an invitation
  and require a single consumption without re-registration.
- Reconnect two conversations for one pair on one listener. Reverse
  flight 3 arrival order and interleave an unrelated New request. Expire
  one phase after ClientHello but before InitiatorAuth. Only a verified
  matching request can complete that handoff. Repeat at exact expiry.
- Check known expiry with ownership and an enabled route. Skip the pool
  and enforce both fallback preferences. Repeat with an uncertain clock
  or missing ownership and stop before automatic discovery.

## 12. Implementation order

Follow [RFC006 §10.1](RFC006_protocol-rework.md#101-review-gates).
Publish vectors with each implementation before integrating its callers.

1. Implement the RFC007 pairing route, exporter, ownership checks and atomic
   storage. Include pre-verifier expected-peer checks in both roles.
2. Add internal rendezvous derivations and invitation parsing. Integrate
   the direct knock key with RFC008. Update the relay protobuf and both
   ends of RFC009 registration together. Coordinate authenticated broker
   matching, expiry and path association with RFC011.
3. Switch client sharing, admission and reconnect loops together. Remove
   the legacy derivations, storage and raw token APIs. Update SPEC,
   RELAY and application documentation with the tested wire contracts.
   Verify the release checks before claiming implementation.

## 13. Implementation and validation work

- Validate the link and QR limits, clock handling, instance binding,
  registration and refusal codes across both services.
- Publish pairing, exporter, token, knock and RID vectors using the
  shared registry. Test the two identity orders and crossed attempts.
- Measure duplicate retention, resource bounds, restart behavior, crash
  recovery and both rediscovery budgets under load.
- Keep exact Go APIs, application interface details and storage layout
  with their owners. No migration or classical fallback is planned.
