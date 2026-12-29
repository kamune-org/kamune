# RFC: Session Resumption

> **Superseded by RFC007.** The session mechanism in this document is
> historical. See [v2 resumption](../SPEC-v2.md#68-session-resumption)
> and [v3 continuity](RFC007_handshake-v2.md#logical-session-continuity).

**Status:** Superseded by RFC007

**Target:** Kamune Protocol Specification v0.6.0

**Relates to:** §6 (Protocol Flow), §7 (Encryption and Key Derivation),
§11 (Storage and Persistence)

---

## 1. Abstract

This RFC proposes a session resumption mechanism that allows two peers to
re-establish a previously authenticated session without re-running the
Introduction phase, while still performing a full, fresh cryptographic
handshake.

Resumption is **not** a lightweight reconnect of a live session. The `Transport`
object and all its in-memory state (ciphers, sequence counters) are destroyed
whenever the underlying connection drops, for any reason. Resumption is a
**new session** — new MLKEM exchange, new symmetric keys, new sequence numbers
from 1 — distinguished from a cold Introduction only by:

1. Skipping the remote-verifier callback (the peer is already known), and
2. Reusing the original session ID, so the message log continues in the same
   storage bucket instead of starting a new one.

Resumption tokens are derived from the MLKEM shared secret established during
the session's handshake (§4).

## 2. Motivation

Today, any dropped connection — Wi-Fi blip, app backgrounding, server restart —
forces the full Introduction → Handshake → Challenge flow, including the
interactive peer-verification prompt (§6.2, step 2 of the spec). For two peers
who have already verified each other, this is unnecessary friction on every
reconnect.

## 3. Terminology

| Term                  | Definition                                                                                                          |
| --------------------- | ------------------------------------------------------------------------------------------------------------------- |
| **Resumption Root**   | A per-session secret derived once at handshake completion, used solely to derive resumption tokens.                 |
| **Resumption Token**  | A single-use 32-byte value derived from the Resumption Root; presented to authorize resumption.                     |
| **Resumption Window** | The time period after a session's cold handshake during which its tokens remain valid. Resuming does not extend it. |

## 4. Token Derivation

At the end of every successful Challenge Exchange (§6.4) — i.e. when a session
enters `Established` — the Transport derives a resumption root from the
MLKEM768 shared secret during creation:

```
resumptionRoot = HKDF-SHA512(sharedSecret, sessionID, "kamune/resumption-root/v1")
```

The root is stored internally by the Transport and is never exposed to the
application. After Challenge Exchange succeeds, the implementation derives
the token set and persists it in session metadata. Applications do not call
a public derive API.

Each element is a 32-byte HKDF-SHA512 output:

```
token_n = HKDF-SHA512(resumptionRoot, nil, "kamune/resumption/token/v1/" || uint32_be(n))
```

Where `N` is the token count (default: 20). Both sides compute the same `N`
tokens without any additional message exchange — this mirrors the existing
pattern where challenge tokens (§7.3) are derived independently rather than
transmitted.

## 5. Token Lifecycle

- **Single-use, any-order.** Each token may be consumed exactly once. There is
  no requirement to consume `token_0` before `token_1`. This avoids a
  synchronization hazard: if a resumption completes on one side before the
  other side's "advance to next token" state update is durable, a
  sequence-enforced scheme could desync. An any-order, mark-on-use scheme has no
  such dependency.
- **Regeneration on success.** When a resumption completes (i.e. the resumed
  session reaches `Established`), both peers discard the entire previous token
  set and derive a fresh set of `N` tokens from the new session's shared secret,
  per §4. This gives the token mechanism forward secrecy: a token stolen from
  session _k_ is worthless after session _k+1_'s handshake completes, since it
  isn't derivable from the new shared secret. The fresh set keeps the
  session's original Resumption Window. A peer that keeps session state out
  of storage (SPEC §11.6) stores no fresh set; the tokens left of the old set
  are invalidated when the resumed session ends.
- **Expiration.** A session's tokens become invalid after the Resumption
  Window elapses from the session's cold handshake (`establishedAt`),
  regardless of how many tokens remain unused. A resumption does not restart
  the window, so a session needs a cold Introduction, with the remote
  verifier, at least once per window. A session with no unused tokens, or past
  its window, is **unresumeable** — the peer must fall back to a full
  Introduction.

## 6. New Routes

Two routes are added, continuing the existing enum (§5):

```
ROUTE_RESUME_REQUEST = 11;  // Initiator -> Responder
ROUTE_RESUME_ACCEPT  = 12;  // Responder -> Initiator
```

Both are sent inside the HPKE-encrypted tunnel established during the
Exchange phase (§6.1) — the same tunnel that already protects Introduction
and Handshake messages. The raw token value is therefore never sent in the
clear.

```
ResumeRequest {
  string SessionID = 1;   // the original session ID being resumed
  bytes  Token      = 2;  // one unused resumption token for that session
}

ResumeAccept {
  bool   Accepted = 1;
  string Reason   = 2;    // populated only when Accepted == false
}
```

### 6.1 Responder Validation (Application)

On receiving `ResumeRequest`, the responder application:

1. Looks up `SessionID` in persistent storage. If not found, reject. The
   lookup also yields the initiator's public key from the original session.
2. Deserializes the message as a `SignedTransport` and verifies the signature
   against the stored public key. If invalid, reject.
3. Checks the resumption window hasn't elapsed. Tokens are valid for 24 hours
   from the session's `establishedAt` timestamp, which records its cold
   handshake; a resumption does not change it. If expired, reject.
4. Checks `Token` is present in the unused token set for that session. If not
   found (already used, or never valid), reject.
5. On success: marks the token used, sends `ResumeAccept{Accepted: true}`,
   and proceeds directly into the Handshake phase (§6.3) — **skipping the
   Introduction phase and the remote-verifier callback entirely.**
6. On any rejection: sends `ResumeAccept{Accepted: false, Reason: ...}`,
   closes the connection and returns an error. The reason text is the same
   for every rejection, so the initiator cannot tell which check failed. The
   caller may retry with a cold Introduction (§6.2) on a new connection, per
   its own retry policy.

## 7. Protocol Flow

```
Initiator                                   Responder
    |                                            |
    |  ------- Exchange (HPKE tunnel) -------->  |   (§6.1, unchanged)
    |                                            |
    |  ---- SignedTransport[RESUME_REQUEST] -->  |
    |        ResumeRequest {                     |
    |          SessionID: <original ID>          |
    |          Token: token_n                    |
    |        }                                   |
    |                                            |
    |  <--- SignedTransport[RESUME_ACCEPT] ----  |
    |        ResumeAccept { Accepted: true }     |
    |                                            |
    |  ---- SignedTransport[REQUEST_HS] ------>  |   (§6.3, the prefix+
    |        Handshake {                         |    suffix concatenation
    |          SessionKey: <full sessionID>      |    step is skipped; both
    |        }                                   |    sides send the full
    |                                            |    sessionID instead of
    |  <--- SignedTransport[ACCEPT_HS] --------  |    generating fresh random
    |        Handshake {                         |    halves)
    |          SessionKey: <full sessionID>      |
    |        }                                   |
    |                                            |
    |  ============ Challenge Exchange =======>  |   (§6.4, unchanged)
    |                                            |
    |       [Both: Established]                  |
    |       [Both: regenerate token set]         |
```

Everything from the Handshake phase onward is **identical** to a cold session:
fresh MLKEM ephemeral keys, fresh symmetric ciphers, sequence numbers from 1.
The only structural difference from §6.3 is that `SessionKey` carries the full
predetermined session ID on both sides instead of each side generating a random
half, so the `sessionID` matches the one being resumed. The initiator solves
for `sessionID = opts.sessionID` directly and skips the `prefix + suffix`
concatenation step.

### 7.1 Resumption Initiator Constraint

Resumption is always initiated by the dialer. The server never dials — it
accepts incoming `ResumeRequest` messages but never sends one. This means:

- If the **dialer** disconnects, it re-dials with `DialWithResume` and
  resumption proceeds normally.
- If the **server** disconnects, it simply waits for the dialer to reconnect
  and attempt resumption. The server does not initiate a new connection.
- **Role reversal** (the original server dialing the original client) does not
  occur in practice — dialer and server roles are fixed for the lifetime of
  the application and do not swap between sessions.

This asymmetry matches the existing protocol architecture: the `Dialer` holds
`DialWithResume(sessionID)` and the `Server` holds `handleResume`, with no
`ServerWithResume` equivalent because the server never needs to initiate. Server
can disable session resumption via the `ServeWithResumeEnabled(false)` option.

## 8. Session ID Semantics

The session ID continues to mean exactly what it means today: the cryptographic
handle for one Transport's lifetime, assembled from prefix + suffix (§6.3).
Resumption does not change this — it just lets both sides agree on its value in
advance instead of generating it randomly.

The practical effect of the shared session ID is purely at the storage layer:
the application's session message log (§11.3) keys on session ID, so messages
from the resumed session append to the same log entry rather than opening a new
one.

## 9. Storage and Persistence (Application)

New per-session stored state, encrypted under the DEK like all other sensitive
entities (§11.2). After Challenge Exchange, core writes unused tokens and
`establishedAt` with `PutSessionResumption`. The initiator consumes a token
with `PopList`; the responder consumes a presented token with
`RemoveListItem`.

| Field           | Type         | Notes                                                                                  |
| --------------- | ------------ | -------------------------------------------------------------------------------------- |
| `sessionID`     | string       | Key for this record.                                                                   |
| `unusedTokens`  | set of bytes | Remaining single-use resumption tokens.                                                |
| `establishedAt` | timestamp    | Time of the cold handshake, which starts the resumption window. A resumption keeps it. |

The `resumptionRoot` itself does not need to be stored — only the derived token
set, since tokens are derived once at `Established` and never re-derived from
the root later. This limits exposure: a stored-data compromise reveals only the
remaining unused tokens for sessions within their window, not a generator
capable of producing tokens for future sessions.

The resumption window is 24 hours from `establishedAt`, however often the
session is resumed. After that, the session is unresumeable and the peer must
fall back to a full Introduction.

## 10. Security Considerations

**Token confidentiality.** Tokens are 32-byte HKDF-SHA512 outputs, transmitted
only inside the HPKE-encrypted Exchange tunnel. Brute-forcing a valid token is
computationally infeasible.

**What a stolen token does _not_ grant.** A token and session ID alone do not
authorize a resumption. The responder also verifies the `ResumeRequest`
signature against the identity key stored for the session's peer (§6.1, step
2), and every later message is signed with the sender's long-term Ed25519
identity key (§6.5, §8.1). A stolen token is therefore useful only together
with the initiator's identity private key. A copy of the responder's database
holds the tokens but not that key, so it does not allow a resumption as the
initiator.

**What a stolen token _does_ grant.** An attacker who holds the initiator's
identity private key, the session ID and an unused token can complete a
resumption as the initiator. The initiator's own database holds all three, so
its compromise together with its passphrase is enough. The responder then runs
a full session with the attacker as with its known peer, without running its
verifier: the attacker reads what the responder sends and can send messages in
the peer's name until the session ends. The identity key alone already allows
a cold Introduction as the peer, which the responder's verifier sees; the
token lets the attacker skip that verifier until the session's window closes.

This scenario requires the compromise of the initiator's database and its
passphrase, which already exposes its identity key and its full plaintext
message history via the DEK (§11.2). Resumption tokens add a narrow,
forward-looking exposure window on top of an already-total compromise; they do
not introduce a new compromise category. The existing DB encryption hierarchy
remains the actual security boundary — this RFC doesn't change that, and no
further mitigation is proposed here beyond what §11.2 already provides.

**Skipped verification.** A resumption runs no remote verifier on either
side. A peer that the verifier accepted once can therefore reconnect without
being verified again until its session's window closes (§5). An application
that promises to verify every connection, for example by asking its user each
time, should disable resumption with `ServeWithResumeEnabled(false)`.

**Forward secrecy of tokens.** Regenerating the entire token set on every
successful resumption (§7) means a token compromised from session _k_ cannot be
used once session _k+1_ exists, since it isn't derivable from the new shared
secret.

## 11. Error Conditions (Application)

These error conditions apply at the application level. To be added to §14:

| Condition                                                     | Action                                                      |
| ------------------------------------------------------------- | ----------------------------------------------------------- |
| `ResumeRequest.SessionID` does not match any stored session.  | `ResumeAccept{Accepted: false}`; fall back to Introduction. |
| The resumption window has elapsed for the referenced session. | `ResumeAccept{Accepted: false}`; fall back to Introduction. |
| The presented token is not in the session's unused token set. | `ResumeAccept{Accepted: false}`; fall back to Introduction. |
| A session has no unused tokens remaining.                     | Surfaced as unresumable; caller must use Introduction.      |

## 12. Core vs Application Responsibilities

Session resumption is split between Kamune core (the library) and the
application layer (cmd/bus, cmd/tui, cmd/daemon).

### Kamune core provides

- **Resumption root derivation.** `Transport.setResumptionRoot` derives the
  resumption root from the MLKEM768 shared secret and session ID. The root is
  stored internally and never exposed.
- **Token derivation.** `Transport.deriveResumptionTokens()` returns all N
  resumption tokens (each a 32-byte HKDF-SHA512 output).
- **Routes and wire format.** `ROUTE_RESUME_REQUEST` (11) and
  `ROUTE_RESUME_ACCEPT` (12) in the protobuf Route enum, with corresponding
  `ResumeRequest` and `ResumeAccept` messages in `model.proto`.
- **Token persistence.** After Challenge Exchange, core writes the token
  set through `PutSessionResumption`. Tokens are consumed with `PopList`
  (initiator) and `RemoveListItem` (responder).
- **Responder validation.** `Server.handleResume` performs the full §6.1
  validation: session lookup, signature verification, window check, and token
  consumption/rejection.
- **Initiator flow.** `Dialer.attemptResume` sends `ResumeRequest`, receives
  `ResumeAccept`, and proceeds directly to the resumed handshake — no
  application intervention required.
- **Session ID reuse.** `handshakeOpts.sessionID` and `DialWithResume()` allow
  the dialer to reuse a prior session ID transparently. The handshake skips
  the prefix+suffix concatenation and uses the full predetermined ID.
- **Resumption control.** `ServeWithResumeEnabled(false)` disables resumption
  on the server — incoming `ResumeRequest` messages are treated as an
  unexpected route, forcing a full Introduction from the dialer. Enabled by
  default.

### Application layer handles

- **Resumption decision.** The application chooses whether to call
  `DialWithResume` (if a session record exists for the target peer) or dial
  fresh with a cold Introduction.
- **Handler.** The application's `HandlerFunc` receives resumed transports the
  same as cold ones; no distinction is needed at the handler level.
- **Error handling.** The application interprets `ErrResumptionRejected` and
  decides whether to retry with a cold Introduction.
