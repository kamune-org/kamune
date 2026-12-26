# V3 component review log

Scope follows [RFC006 §10](RFC006_protocol-rework.md#10-implementation-plan).
The design baseline is `d8c7011`. The maintainer reported that earlier
independent reviews had been addressed. Independent high-effort reviewers
checked the designs against RFC006 §5.0 before implementation. These
decisions cover isolated work only. Integration and the independent
pre-release implementation review remain open.

## Shared public identity and domains

**Design review passed.** No blocking findings for the RFC007 codec, the
four identity digests or the 66 RFC006 §6.2 assignments. The reviewer
also cleared a test-only comparison with the recorded peer proofs.

- **Unaffected under §5.0** for fingerprint coverage and role separation.
  Each digest covers the complete 1,986 bytes under its own prefix.
  Losing Ed25519 protection leaves the ML-DSA key covered. This assumes
  independent verification of the full fingerprint. The shared deployment
  pin grants no role, and a service ID alone grants no trust.
- **Degraded** for RFC008 path protection as in §5.0. Its five literal
  inputs remain separate and path binding stays reserved. The path
  cannot authenticate a peer.
- The codec checks raw Ed25519 points with the existing canonical,
  on-curve and small-order checks. It accepts only the ML-DSA-65 public
  encoding through Go's parser. RFC007 reserves no all-zero ML-DSA
  sentinel. Go accepts that full-length byte string structurally.
  Authentication still requires both signatures, Finished, applicable
  expectations and verification. No pin or session is created here.

The tests read the frozen [components](testdata/v3/components.json) and
[English](testdata/v3/english.json) cases. They compare domain order and
prefixes, derive both keys from the specified seeds, decode the fixed
bytes separately, compare all four digests and render both fingerprints.
Negative cases include truncation, alternate headers, legacy wrappers,
malformed points, wrong parameter sizes and independent key changes.

The [peer recording](testdata/v3/peer-new.json) check opens both auth
frames and verifies the embedded identities and both signatures. Changing
the signing role or either signature fails the respective checks.
This uses supplied keys, associated data and signature hashes. Deriving
those checkpoints, verifying Finished, exercising live rejection and
running across transports remain RFC007 work.

## Fresh client storage

**Design review passed for exclusive creation and read-only validation.**
The reviewer required a precise layout and bounded KDF before coding.
A follow-up review cleared the following prototype. Its functions are
private to the engine and called only by tests. No client can select it.

**Unaffected under §5.0** for local identity consistency, assuming
independent randomness, symmetric protection and a protected endpoint.
One transaction commits the key wrapping, marker, public identity and
both independent signing seeds. Validation rederives both keys and
compares the complete identity before returning it. Either missing or
mismatched key stops the open. No repair or replacement runs. A weak
passphrase still permits guessing. This provides no rollback protection.

### Prototype layout

The sole Bolt bucket is `kamune/store/3`. Require exactly these seven
leaf values before running the KDF. The first three fields are public
and bound into every sealed value. Sizes include nonce and tag.

| Key | Bytes | Contents |
| --- | ---: | --- |
| `format` | 3 | Schema and identity header, hex `03 01 01` |
| `id` | 32 | Random store identifier |
| `salt` | 32 | Independent Argon2id salt |
| `wrapped` | 72 | Wrapped fresh 32-byte data secret |
| `identity` | 2,026 | Sealed RFC007 public identity |
| `ed25519` | 72 | Sealed 32-byte Ed25519 seed |
| `mldsa65` | 72 | Sealed 32-byte ML-DSA-65 seed |

The prototype takes a nonempty passphrase. Argon2id uses three passes,
64 MiB, four lanes and 32 output bytes. The existing HKDF-SHA512 helper
uses `id` as salt, with local ASCII info `kamune/store/3/wrap` for the
Argon2id output and `kamune/store/3/data` for the data secret. These
storage labels do not enter the protocol registry. Each XChaCha20-Poly1305
value has a fresh 24-byte nonce, ciphertext and 16-byte tag. Associated
data concatenates the engine's v1 `valueAD` for the bucket and key,
`format`, `id` and `salt`. Both seed records also append the complete
public identity. A salt change requires atomic resealing.

Create exclusively with mode 0600. Use a five-second Bolt lock timeout.
Check the commit and close results and sync the parent directory on Unix.
Retain an interrupted file. Read existing stores through the original
read-only handle, rejecting empty and nonregular files before Bolt.
Tests cover concurrent creation, rollback, legacy and mixed stores,
missing and malformed records, invalid tags, correctly sealed mismatched
seeds and a pathname change after open on Unix.

### Writable reopening

**Independent design review passed for the isolated prototype.** A separate
high-effort reviewer checked the handoff against §§5.0, 6.4, 9 and 10.
The initial finding stands for any design that opens the caller's path
for writing and checks file identity afterwards. Such an open could
already have targeted a legacy file. The prototype has no such fallback.

**Unaffected under §5.0** for local identity consistency on a protected
endpoint with a trusted local filesystem and cooperating writers. This
assumes the OS, privileged processes and processes running under the
same user account are trusted. The handoff adds no rollback protection.
A missing primitive or failed check makes writable access unavailable.

1. Open the existing file read-only. Under Bolt's shared lock, validate
   the schema, passphrase and both keys. Retain the store ID, public
   identity and SHA-512/256 of all file bytes. The prototype bounds the
   seven-field store at 1 MiB. This is not a limit for future history.
2. While the shared lock and original handle are live, acquire a second
   handle by the platform mechanism below. Never request creation,
   truncation or mode changes. Refuse existing extra hard links.
3. Close the reader. On Unix take an exclusive lock on the new handle.
   [Lock conversion][flock] can allow a competing writer between locks.
   Windows excludes conflicting writers at handle acquisition. Compare
   file identity, size, bytes and current path before calling writable
   Bolt. Each lock wait has a five-second budget.
4. Pass only that descriptor through `bolt.Options.OpenFile`. The order
   matters because [Bolt open][bolt] can initialize a file or sync a
   freelist and [Windows mapping][mapping] can resize it. Recheck the
   full identity and store ID under Bolt's lock, then check the path
   again. A path check detects a stale name at that point. It cannot
   prevent a later rename. The open database remains descriptor-bound.

**Linux.** Pin `/proc/thread-self/fd`, require procfs and use `openat`
on the live descriptor number. The [kernel descriptor link][proc]
refers to the open object. The code never reads a pathname from that
link. A missing or untrusted procfs cannot authorize writable reopening.

**Windows.** Use [ReOpenFile][windows] on the original handle with read
sharing only. Incompatible prior access prevents acquisition. The new
handle denies write and delete sharing through the handoff and remains
open until Bolt closes it.

### macOS directory and crash recovery

**Independent design review passed for this isolated revision.** Before
implementation a separate high-effort reviewer checked the directory
layout, locking, failure cases and native CI plan against §5.0 and §6.4.
The verdict depends on exclusive control of the private namespace.
The §5.0 classification above is unchanged. This replaces the temporary
hard link design, which could change a replacement's link count and
status timestamp and leave an extra name after process exit.

[Darwin descriptor duplication][fd] cannot add write access.
[Opening by ID][xnu] requires a private entitlement or platform binary.
[Volume paths][vol] translate back to ordinary paths. On macOS the
prototype store path names a 0700 directory containing a 0600
`store.bolt`. Linux and Windows still use a file. This physical layout
is internal to the prototype under §6.4.

- For creation pin a trusted, owner-controlled parent directory. Require
  a local volume with ownership enforcement, no extended ACL and no
  group or other write permission. Create the directory exclusively,
  open the leaf exclusively and sync both directories after commit and
  close. Retain an interrupted directory or incomplete file. Refuse
  reinitialization and never invent a replacement identity.
- Pin and lock the directory before reading the leaf. Require local
  ownership enforcement, the expected owner and permissions and no
  extended ACL on the directory. Check the private file's owner,
  permissions, ACL and single link before promotion and again under
  exclusion. Verify the fixed leaf's device and inode relative to the
  locked directory before opening it writable with `openat`. Refuse
  symlinks at either final component. Recheck the directory and file
  identities and hold the directory lock through final Bolt checks.
- Public path changes cannot redirect the descriptor-relative open.
  [Directory locking][xnu-lock] is advisory. All writers that change
  this private namespace must take the same lock. A process with the
  same account ignoring the lock could replace the private leaf between
  `fstatat` and `openat`. The design assumes a trusted local account.
  Future rewrite and replacement support must also coordinate with
  open Bolt writers for their full lifetime.
- Reopening adds no link, temporary directory or lock file. After a
  process exit the OS releases the handles and locks. Retry normal
  validation without cleanup. Refuse pre-existing extra links, including
  leftovers from the superseded prototype. Never unlink them by guess.

[flock]: https://man7.org/linux/man-pages/man2/flock.2.html
[bolt]: https://github.com/etcd-io/bbolt/blob/v1.5.0/db.go
[mapping]: https://github.com/etcd-io/bbolt/blob/v1.5.0/bolt_windows.go
[proc]: https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html
[windows]:
  https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-reopenfile
[fd]: https://man.freebsd.org/cgi/man.cgi?query=fd&manpath=macOS+26.7&sektion=4
[xnu]:
 https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c
[xnu-lock]:
https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_descrip.c
[vol]:
 https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_lookup.c

### Evidence and integration gate

The darwin/arm64 tests cover writes, refusal before promotion, stale
links, replacement by a clone, a foreign file, a symlink or a missing
path, and replacement of the public directory. They cover truncation,
growth and same-size changes between locks, unsafe modes, contention
and lock reacquisition after failure.

Subprocess tests exit after validation, after promotion with both handles
live and with the Bolt writer open. On darwin/arm64 each retry preserved
the directory entries, bytes, inode, mode, link count and local identity.
The tests also check change time through promotion and on rejected legacy
files. Reads can update access time. On this Mac, unmapping a shared
mapping on a validated writable descriptor can update change time even
without a transaction. This was reproducible outside Bolt. The tests
allow that change only once a writer has opened. Process exit tests do
not simulate power loss.

The engine tests cross-compile without cgo for amd64 and arm64 on
Darwin, Linux and Windows. The [native workflow][ci] runs the engine
storage tests with the race detector on Ubuntu, Windows and macOS.
Linux must promote the original descriptor even after a rename and
then reject the stale path. Windows must deny competing writes and
renames during the handoff and while Bolt owns the handle. Native
Linux and Windows results and filesystem coverage remain pending.

[ci]: ../../.github/workflows/v3-storage.yml

Keep the production guard in one merge unit under §10.4. Include the
root default, explicit paths, `KAMUNE_DB_PATH`, injected backends,
rewrites, Bus startup and unlock, TUI prompts, daemon replacement,
rollback and reopen. Test the new path and keychain namespace, all
supported protection modes, no legacy lookup or writable open, and no
inherited client state. Keep incognito isolated. The existing v2 callers
still use their original storage behavior. This prototype must not be
merged as a standalone production guard.

## Initial measurements

On Go 1.27.5, darwin/arm64, Apple M4 Pro, a local sample measured
11.9 µs and 8,596 allocated bytes per parse plus peer fingerprint.
Across three runs with the private directory layout, read-only validation
took 25.9–26.0 ms with about 64 MiB allocated per operation. Writable
reopen took 52.0–52.6 ms with about 129 MiB allocated per operation.
Both validations run Argon2id on writable reopen. Peak memory and
admission limits still need measurement. Run from the repository root.

```sh
go test -bench BenchmarkPublicIdentity -benchmem -run '^$' ./pkg/attest
go test -count=3 -bench '^BenchmarkV3' -benchmem -run '^$' ./internal/engine
```

## Peer signing and storage lifetime

**Independent design review passed** before implementation for the
isolated RFC007 peer credential and its engine lifetime. The reviewer
required a shared lifetime for all copies, no key in the read candidate,
and release of a signing handle only after all writer checks succeed.

**Unaffected under §5.0** for consistency of both stored keys and proof
of possession given an independently verified complete pin, a fresh
and correctly constructed checkpoint, and a protected endpoint.
ML-DSA-65 must verify even if Ed25519 provides no protection. Both
signatures cover the same role prefix and 64-byte checkpoint, once,
with empty algorithm contexts. A digest on its own cannot establish
what it covers. The handshake must bind the actual events and signer,
check Finished and enforce every expectation and verifier decision.

The private engine owner keeps only the credential from the final Bolt
validation. Closing the store first waits for signing and disables all
copies. Clearing owned buffers cannot guarantee erasure of copies in
the Go runtime and cryptographic libraries. The credential exposes no
private key export, arbitrary signing, service or pairing operation.

Tests use the frozen peer proofs and independently verify fresh output.
They cover both roles, either changed key, altered or truncated proofs,
wrong transcripts, concurrent close, final validation failure and
stale handles across restart. On the same Mac one sample of
`BenchmarkPeerProof` took 322 µs to sign and 112 µs to verify. These
measurements omit transcript construction, approval and admission.

## Peer hello and key schedule design

**Independent design review passed** before implementation for isolated
RFC007 framing, X-Wing and the peer transcript schedule. The reviewer
required one-use ephemeral state, owned event bytes, exact checkpoints,
both Finished checks on the auth frames and a Finished check on every
Confirm. Keep a prepared ID tentative pending the attachment rules.
Busy, Stop and an uncertain Confirm write cannot grant application keys.

**Unaffected under §5.0** for recorded confidentiality, separation of
connection keys and forward secrecy assuming fresh X-Wing, ML-KEM,
secure randomness and symmetric primitives, timely disposal and a
protected endpoint. Active authentication and metadata release still
require both proofs, Finished and independent trust checks. Parsing
a hello or completing HPKE grants no authority. The RFC008 path retains
its degraded classification. Admission, live application integration
and the independent pre-release review remain separate gates.

### Peer fields and framing

**Independent design review passed** before implementation of the fixed
plaintext and authenticated frame handling. The §5.0 classification
above assumes the transcript covers every field and both identities,
and all version, role, signature and Finished checks are mandatory.

The review read RFC007 Recovery as a restricted new conversation.
Successful Recovery can carry the same optional text as other successes.
A prior-ID request cannot originate or succeed with an absent generation.
Preserve a received zero as evidence of absence for the later authorized
comparison. Keep non-generic Busy and Stop generations for that comparison
too. A generic rejection discloses no generation. A refusal reason alone
cannot establish disagreement. Malformed frames require silence.

The recorded X-Wing private key, public bytes, HPKE export, handshake
secret and hello transcript matched in tests. Live hellos exercised a
zero tag, freshness, single-use consumption and invalid inputs. Field
tests cover all requests and outcomes, UTF-8 byte bounds, canonical IDs,
zero padding, refusal metadata and generation agreement. A 15-second
local parser fuzz run completed over two million executions. These
checks establish no pin, suspension, recovery approval or ownership.

### Authenticated events and connection material

The tests now derive all checkpoints in [peer.new](testdata/v3/peer-new.json)
from the recorded frames and test-only keys. They compare each frame's
key, AD, signature hash where present, Finished hash and value, and
complete event hash. The final ID, traffic secret, two directional keys
and exporter match. Expected outputs never feed the next step. Fresh
exchanges cover both roles, random and zero tags, all outcomes and fresh
keys with repeated IDs. These are frame tests. They do not simulate the
persistent history and ownership decisions needed for continuation.

A listener can compute a tentative ID for reservation after preparing
Confirm. It cannot derive application keys before a successful complete
write. Reservation failure, a partial or uncertain write, a refusal and
a success incompatible with the request produce no usable keys. The
tests also cover invalid AEAD, either signature, changed signed fields,
authenticated nonzero padding and failed Finished on refusals. The
existing frozen files remain unchanged.

### Combined expectations and approval

**Independent design review passed** before implementation of the isolated
core gate. **Unaffected under §5.0** for verification assuming both
proofs, Finished, independent verification of the complete identity
and protected current local state. The connection route, a broker
snapshot, an invitation or a peer digest alone confers no trust.

Intersect independent constraints before dialing where possible.
Keep alternatives within one set, explicit fingerprint presence, the
captured source, return-routability and original local registration
association. Both roles consume the candidate directly from the verified
frame. After checking constraints and self, require an explicit verifier,
including for a matching pin. Bind the decision to the original contact
scope, unchanged pin revision and context. Commit or recheck before
the dialer's disclosure or the listener's session decision.

Tests use a transactionally serialized, test-only pin owner. They cover
three overlapping sets with an empty intersection, either changed key,
missing associations, matching pins without a rewrite, concurrent
decisions, cancellation during commit, timeout, stale decisions after
reopen or deletion, storage failure and retained pins on lost Confirm.
The synchronous verifier must honor its context. Enforcing admission
limits and prompt lifetimes, preserving the association through KCP,
and atomically rechecking current trust at attachment are still required.

### Outcome vectors

The [twelve recordings](testdata/v3/peer-outcomes.json) cover all five
requests, all outcomes and all five Stop reasons. One case has an
all-zero ClientHello tag. All use synthetic keys and fresh production
frame construction. The additional expected fields are the exact 155
bytes after the initiator identity and the first 132 bytes of Confirm.
Busy and Stop include the final event hash and omit application secrets
and the session ID. These cases test wire decisions, without claiming
that a pairing or ownership record exists for a synthetic request.

The test-only generator requires an explicit request and exclusive file
creation. A normal run only reads the frozen files. A separate calculation
from the recorded HPKE exports and event hashes checked the hello hash,
frame keys, AD, traffic schedule and session IDs for all twelve cases.

### Pin storage design

**Independent design review passed after a lifetime correction.** Checking
the public identity alone would allow a signer and pin owner from two
copies of the same store. Bind revisions to the same active credential,
a new scope per open and a nonzero local contact reference. A general
inbound listener still needs a contact selection contract after proof.
ClientHello cannot select a contact.

**Unaffected under §5.0** for pin contents and integrity under the same
protected endpoint and symmetric storage assumptions as above. The
reviewed prototype permits enrollment and matching only. Its bounded
sealed table discloses the count through length. It adds no rollback
protection. No client or storage migration is approved.

## Peer record design

**Independent design review passed** before isolated implementation.
The six padding sizes and directional limits remain provisional.
Charge each authenticated outer record once. Retire both keys on
exhaustion, uncertain writes or outer failure. Operations rejected
inside valid extension, capability and pairing frames are separate.

**Unaffected under §5.0** for live confidentiality, integrity, ordering
and replay checks given fresh authenticated connection keys, an exact
sequence, correct AEAD context, independent trust and key disposal.
Sizes and timing remain visible. **Degraded** for separate Ed25519
authorship evidence. The signature remains mandatory. It grants no
durable authority. Key installation requires the same verified exchange
and successful attachment. Carrier and lifetime checks remain open.
