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
A follow-up review cleared the following prototype. Its storage functions
are private to the engine. Only tests can select the prototype.

**Unaffected under §5.0** for local identity consistency, assuming
independent randomness, symmetric protection and a protected endpoint.
One transaction commits the key wrapping, marker, public identity and
both independent signing seeds. Validation rederives both keys and
compares the complete identity before returning it. Either missing or
mismatched key stops the open. No repair or replacement runs. A weak
passphrase still permits guessing. This provides no rollback protection.

### Prototype layout

The sole Bolt bucket is `kamune/store/3`. Require exactly these eight
leaf values before running the KDF. The first three fields are public
and bound into every sealed value. Sizes include nonce and tag.

| Key | Bytes | Contents |
| --- | ---: | --- |
| `format` | 4 | Schema, identity header and layout revision, hex `03 01 01 02` |
| `id` | 32 | Random store identifier |
| `salt` | 32 | Independent Argon2id salt |
| `wrapped` | 72 | Wrapped fresh 32-byte data secret |
| `identity` | 2,026 | Sealed RFC007 public identity |
| `ed25519` | 72 | Sealed 32-byte Ed25519 seed |
| `mldsa65` | 72 | Sealed 32-byte ML-DSA-65 seed |
| `pins` | 41–64,361 | Sealed table of up to 32 contact pins |

The pin revision supersedes the private seven-field prototype. Reject
its marker `03 01 01` before the KDF and writable promotion, even if
someone added a table. Never create missing fields on reopen.

The prototype takes a nonempty passphrase. Argon2id uses three passes,
64 MiB, four lanes and 32 output bytes. The existing HKDF-SHA512 helper
uses `id` as salt, with local ASCII info `kamune/store/3/wrap` for the
Argon2id output and `kamune/store/3/data` for the data secret. These
storage labels do not enter the protocol registry. Each XChaCha20-Poly1305
value has a fresh 24-byte nonce, ciphertext and 16-byte tag. Associated
data concatenates the engine's v1 `valueAD` for the bucket and key,
`format`, `id` and `salt`. Both seed records also append the complete
public identity. The pin table appends that identity and the byte `01`.
A salt change requires atomic resealing.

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
   identity and SHA-512/256 of all file bytes. The identity and pin
   prototype used a 1 MiB bound. The peer layout below uses 4 MiB.
   Future history needs a separate bound.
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
renames during the handoff and while Bolt owns the handle. All three
[native jobs][native-results] passed at `8e70816` with the pin layout.
Other filesystems and subsequent revisions need separate validation.

[ci]: ../../.github/workflows/v3-storage.yml
[native-results]: https://github.com/kamune-org/kamune/actions/runs/51939852113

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

The private engine owner retains the credential and pin cipher from final
Bolt validation. Closing the store waits for signing and disables all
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

The plaintext starts with a one-byte count and contains exactly that
many 2,010-byte entries. Each entry holds a nonzero 16-byte local contact
reference, an eight-byte big-endian revision of one and the full remote
identity. Require strictly increasing contacts, a valid identity other
than the local one and no extra bytes. Absence is revision zero and has
no entry. Check the sealed size and stride before Argon2id. Validate the
whole table during both opens and inside each pin transaction.

The owner serializes enrollment, comparison and close. A match uses a
read transaction. Enrollment rereads the table, requires absence, stages
a new seal and checks cancellation immediately before allowing commit.
Cancellation after this decision can leave a committed pin even when
the handshake fails. An uncertain commit disables all owner and signer
handles until a fresh validated reopen. Incognito uses the same revision
and scope checks in an isolated memory context with a new key.

**Test bridge review passed.** Only the `kamune_v3_integration` build
tag exposes the narrow engine helpers. They require a Go test binary
before accessing files or generating keys. They return a signing handle,
a single contact owner and a closer. The [native workflow][ci] runs both
the engine tests and the tagged peer tests.

On darwin/arm64 the 32-contact store reopened at 524,288 bytes. Tests
checked unique nonces, absence of plaintext contacts and keys, unchanged
transaction IDs for matches and rejected writes, and correctly sealed
inconsistent tables. Both possible outcomes of an uncertain commit
required reopen. Process exit before and after the Bolt commit preserved
absence and enrollment respectively across two restarts.

Both handshake roles used the actual owners in tests. Changed keys failed
before prompting. Concurrent approvals, loss of Confirm, refusal, stale
callbacks, close and reopens with identical keys exercised the revision
boundary. Selecting a local contact on an unrestricted listener remains
open. No selection may depend on the clear hello or a claimed name.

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
and successful attachment.

### Frame and carrier evidence

**Independent carrier design review passed for isolated tests.** The §5.0
assessment above applies. Only test code supplies an attachment owner.
The shared claim consumes one verified exchange. A successful attachment
binds the side, exact request and decision codes, pin, ID and final hash.
The owner keeps the exporter privately. Cancellation after local commit
detaches the connection. It cannot roll back the committed attachment.

Independent read and write queues span carrier I/O. Retirement disables
both keys before the next queued operation. Only a timeout with no bytes
consumed can retry. Tests cover truncation, uncertain writes even after
all bytes, blocked I/O in both directions, exhaustion, prior ciphertext
after role reversal and concurrent use of copies. A bounded Pong queue
lets simultaneous Pings complete on an unbuffered stream. Authenticated
Close, interruption and malformed controls have distinct outcomes.

The [record vectors](testdata/v3/peer-records.json) follow `peer.new`
with two chats, Ping, Pong and Close. They include the signing inputs,
padding, plaintext, associated data, derived nonces and wire bytes. The
tests regenerate both directions from the recorded handshake and open
the frozen wire bytes separately. A Python calculation and OpenSSL
signing independently reproduced the keys, IDs, metadata, nonces, AD,
signatures and padded plaintext. The Go tests check the ciphertext.
The five handshake frames and records also crossed loopback TCP, KCP
over the existing UDP path and an in-memory relay Message codec. Service
authentication, relay transport overhead and live routing remain open.

### Padding measurements

One 1,000-iteration sample per case on the same Mac measured signing,
padding, sealing, transfer, opening and signature verification. Sizes
include the tag and exclude carrier overhead. Times are per operation.
The smallest-bucket comparison is available only in the benchmark.

| Carrier and input | Baseline bytes | Smallest bytes | Baseline µs | Smallest µs |
| --- | ---: | ---: | ---: | ---: |
| TCP, 80-byte chat | 823.4 | 528 | 67.3 | 57.7 |
| TCP, Ping | 890.5 | 528 | 57.8 | 57.4 |
| TCP, 32 KiB payload | 65,447 | 65,447 | 261.8 | 264.4 |
| KCP, 80-byte chat | 928.9 | 528 | 75.2 | 70.4 |
| KCP, Ping | 872.1 | 528 | 74.2 | 69.5 |
| KCP, 32 KiB payload | 65,447 | 65,447 | 1,001.9 | 875.6 |
| Message codec, 80-byte chat | 850.0 | 528 | 45.5 | 44.2 |
| Message codec, Ping | 919.7 | 528 | 46.0 | 44.3 |
| Message codec, 32 KiB payload | 65,447 | 65,447 | 253.5 | 252.4 |

All short baseline samples reached a maximum of 16,400 wire bytes.
Random selection affects the averages. A 32 KiB payload plus the signed
envelope requires the largest bucket under either policy. These samples
do not settle the proposed limits or establish production latency.

```sh
go test -race -count=1 -tags kamune_v3_integration ./internal/peer
go test -run '^$' -bench '^BenchmarkRecordPadding$' -benchtime=1000x \
  ./internal/peer
```

## Listener admission design

**Independent design review passed for isolated implementation.**
**Unaffected under §5.0** for identity, connection keys and accepted
records under the same verification assumptions. **Degraded** for UDP
path protection and availability. Routing, a source or a cookie grants
no trust. No service or client switch is approved.

Apply RFC008 rate limits before reserving work. Count reliable sources
at accept and forgeable sources only after the complete proof and
Finished. Use the shared addressless network bucket for rate checks on
forgeable and relayed paths. Include relay connections in the aggregate
limit. Only waiting and hello stages can evict their own members. Keep
canceled work charged while it drains, including nonpreemptible signing.

Use the RFC007 measurement budgets. The aggregate authenticated pool
has no settled size. Start with 256 for testing. Include one-time relay
queue delay from authenticated Matched and refuse when full. The earliest
applicable discovery or waiting deadline wins through validation of the
first inbound hello, including at equality. Keep a timely handoff and its
original timing independently of the discovery timer. Serialize release
and transfer with cancellation and shutdown.

The tests need fixed contacts, a cancellable Message carrier, controlled
deadline cases, per-stage capacity checks and measured hybrid workloads.
Production sizing, unrestricted contact selection, RFC010 shared-route
ownership and the durable attachment transaction remain open.

### Admission measurements

On the same Mac, 100 iterations with warmed streams completed all 100
single and 800 concurrent exchanges per carrier. Each exchange used
fresh keys. Tests bypassed rate limiting for this load and used immediate
in-memory verification. These times include neither a user decision nor
disk I/O. The Message path covers the relay codec only.

| Carrier | Concurrent | Mean hello µs | Mean complete ms | Max ms |
| --- | ---: | ---: | ---: | ---: |
| TCP | 1 | 146 | 1.40 | 2.93 |
| TCP | 8 | 260 | 1.87 | 4.81 |
| KCP | 1 | 122 | 1.37 | 3.66 |
| KCP | 8 | 1,099 | 5.41 | 35.09 |
| Message | 1 | 84 | 1.19 | 2.23 |
| Message | 8 | 272 | 2.28 | 4.54 |

Hybrid signing averaged 395 µs and verification 167 µs in separate
100-operation samples. With 256 connections held in each of the three
stages, the next admission failed and all stages drained on cancellation.
After GC, heap use increased by 4,472,440 bytes and stack use by
8,060,928 bytes. Peak process RSS in bytes from `/usr/bin/time -l` was
12,746,752 for an empty run, 36,929,536 with all stages held, 42,434,560
for TCP, 53,133,312 for KCP and 49,479,680 for Message. These samples
include the test peers and runtime. They do not set production limits.

## RFC007 capability discovery

**Independent design review passed for isolated implementation.**
**Unaffected under §5.0** for confidentiality, authenticated routing,
ordering and version selection with the verified identity, fresh hybrid
exchange and full record checks above. **Degraded** for separate
Ed25519 authorship evidence. Missing or incompatible advertisements
can disable optional functionality. No permission, trust, recovery or
pairing decision follows from negotiated support.

Tests distinguish omission, an empty list and a rejected first attempt.
They exercise exact namespaces, the 64 × 16 limit, sparse intersections,
unknown features, per-type bounds, the published encoding and reset on
continuation. Only a complete local write establishes support. An early
eligible reply can wait on that write. An uncertain write or retirement
wakes the reader without delivering the operation. Rejected inner
messages consume the record and preserve the next chat. Application
consent and individual feature handlers remain separate.

## RFC010 selected pairing exchange

**Independent design review passed for one isolated exchange.**
**Unaffected under §5.0** for mutual approval and root secrecy in live
and recorded traffic given independently verified complete identities,
fresh hybrid handshakes, ML-DSA-65, ordered protected records, fresh
randomness, current ownership and timely disposal. **Degraded** for
separate Ed25519 evidence. Both signatures remain mandatory.

Order the complete identities independently of dialer role. Require the
selected live attachment, pin scope, active signer, revision, intent,
generation and original deadline. Neither a request nor verification
counts as pairing consent. Bind the exact two authorizations to the
exporter and transcript of this connection. Require a fully written
local confirmation and a verified remote one, in either order. An
interruption before that point aborts. After it, only a pair-only save
can survive loss of the session. No routing rights precede commit.

Check both intents in both roles, including one-sided loss, stale work,
wrong signer, invalid or incomplete proofs, early confirmation and
interrupted writes. Isolate malformed inner messages from ordinary chat.
The owner supplies a finite deadline. RFC010 does not specify its value.
The maintainer clarified §7.1 to check collisions against available
state only. Uniqueness across discarded state depends on fresh random
draws. No digest history or aborted attempt belongs in the store.
Durable publication, integration and release review remain separate.

**Independent recheck passed for the generation clarification.**
The §5.0 assessment above stands. Both endpoints reject collisions with
generations available for these identities in the handshake, live
connections, confirmed pair, retained ownership records and required
check markers. The owner check is read-only. A new selection draws
fresh random bytes. A duplicate request joins the existing selection.
Local revision checks reject delayed work independently of randomness.

### Pairing vector evidence

The [four vectors](testdata/v3/peer-pairing.json) cover both initiator
positions for each intent. Each includes a synthetic handshake with its
own seeds, a nonzero generation and both exact randomized authorizations.
The outcome and cancellation bytes describe alternative paths. Go tests
replay each handshake and check all six inner codes and the intermediate
values. The generator refuses to overwrite files. Ordinary tests read
only. The five earlier fixtures are unchanged.

Starting from the recorded shared secret and final transcript, an
independent Python calculation reproduced the exporter, ordering, P,
C, A, pair root, both confirmation keys and MACs, and every payload.
OpenSSL 4.1.1 derived both component public keys from each seed pair
and verified all 16 component signatures against the signing inputs.
The Go tests also check that a different valid randomized authorization
changes A and the root. The decoder passed 1,431,882 fuzz executions
in a 20-second sample with four workers.

### In-memory coordination

**Independent design review passed for isolated coordination.**
**Unaffected under §5.0** for peer authentication, record ordering,
mutual approval, connection binding and candidate secrecy under the
assumptions above. **Degraded** for separate Ed25519 authorship evidence.
The review required these transitions before implementation.

- Capture local order before the handshake, including listener waiting.
  Reap canceled, expired or detached attempts before taking a new start
  or evaluating a contender. Older work cannot pair on a later revision.
- Serialize by local identity lifetime and complete remote identity.
  Check the exact pin, attachment and active signer on each transition.
  Allow one selected generation per pair and one request per connection.
  Bound responses. Keep wire I/O outside the owner and record locks.
- Ignore repeats and stale contenders without changing the reservation,
  prompting or signing again. A pre-proposal cancellation crossing a
  proposal requires a decline for its generation. A busy response
  belongs only to the originating request.
- A confirmation can wait for the exact authorization write in progress.
  Wake on completion, cancellation, retirement or expiry. Recheck
  ownership at completion. Reap on retirement before a blocking close.
  Preserve a mutually confirmed pair-only candidate independently of the
  lost transport until a commit decision, cancellation or expiry.

This gate excludes durable publication, restart, production limits,
client integration and pre-release implementation review.

### Coordination evidence

The test owner runs a complete handshake, admission and pairing over one
connection. Tests cover both orders, both initiators, one-sided loss,
duplicate approvals, failure of either signature, uncertain writes,
stale starts, crossed proposals, the original deadline at equality,
blocked carrier closure and cancellation during a transaction. The
same peers race direct TCP and a Message codec with role reversal.
Each carrier can win. The other chat continues without new rights.
A loopback KCP exchange also completed. This is a simulated local
publication boundary. No production store or service is enabled.

Five tagged race runs passed. On the same Mac, 100 iterations of
`BenchmarkPairSchedule` averaged 1.104 ms and 107,612 allocated bytes
per two-party schedule, including verification of the exact local and
remote proofs on both sides. This excludes handshake, record protection,
transport, prompts and storage. A request-led exchange used six records,
7,046 inner bytes and 29,792 bytes in one random padding sample including
tags, excluding carrier framing.

## RFC010 reconnect root

**Independent design review passed for the isolated root derivation.**
**Unaffected under §5.0** for secrecy in live and recorded traffic,
connection binding, approval and continuity under the verified identity,
fresh hybrid exchange, exact ownership and disposal assumptions above.
**Degraded** for separate Ed25519 evidence and UDP path protection.

Use the current successful connection's exporter with the sorted
identities, confirmed generation and 24-byte ID. Permit a synchronous
single-use borrow only inside the validated owner transaction. A match
requires the root even on a repeated ID. First contact and restricted
Recovery have no pool until the selected session qualifies at pairing
commit. Detached, replaced or expired sessions get no association.
Invalid state, unreadable storage or cancellation cannot silently become
a pair-only success. No exporter or root belongs in detach metadata.

The durable owner must check suspension, exact pending marker, ownership
and closure before borrowing. Resolve an approved matching New recheck
atomically with attachment. Retire an old pool with the listener's
pre-send fallback decision even if Confirm fails. The dialer retires it
only with attachment. Replacement retires old dependencies even for a
pair-only save. These transaction rules require separate storage review.

### Reconnect evidence

The [eight examples](testdata/v3/peer-reconnect.json) refer to four
complete pairing exchanges and four continuation or fallback outcomes.
Go tests replay the inputs and derive R independently at each endpoint.
A separate Python and OpenSSL calculation checked the identity ordering,
exporter, 4,005-byte prefix, ASCII ID and resulting 64-byte root.
Live cases cover matching New, same-ID role reversal, pair-only commits,
failure before and during staging, and expired or duplicate borrows.

## RFC007 session lifetime and recovery

**Independent design review passed for isolated state transitions.**
**Unaffected under §5.0** for continuity, ownership, closure and
fallback given fresh hybrid authentication, independent full pins,
current pairing, protected serialized state, reliable time and exact
attempt ownership. **Degraded** for UDP path availability and separate
Ed25519 evidence. Neither supplies authority to reconnect.

- Check ownership, closure, replacement and suspension before granting
  rights. Check time uncertainty before allowing fallback for trusted
  body loss. Missing history or a missing pool is independent.
- Compare monotonic elapsed time and reliable UTC against each cutoff.
  A split decision is indeterminate. Keep in-run anchors and persist a
  store-wide high-water mark separately from session activity. Reject
  rollback and contradictory evidence. After a crash never use startup
  as a transport end. A stale checkpoint cannot prove idle expiry.
- Keep a volatile witness only for the original pending replacement
  and its first attachment. On failure, detachment or restart, a retry
  of the replaced ID stops permanently. Check both IDs for collisions.
  A reserved destination alone grants no history or continuation.
- Capture retirement and stop accepting checkpoints before carrier
  close can block. A clock fault cannot prevent termination, closure
  or revocation. Check the owner counter and reject exhaustion.

The later storage owner must bound retained and reserved slots,
persist timing decisions and uncertainty before publishing results,
protect live and retryable ownership evidence and retire pools
atomically. Production retention, clock recovery policy and integration
remain open. No check can detect unobserved clock changes across runs
without an independent reliable time source.

### Session transition evidence

Five race runs exercised the private state transitions with 99.2%
statement coverage. Cases cover both clocks at either side of each
cutoff and at equality, repeated crashes, missing body or checkpoint,
role reversal, stale owners, both fallback policies, and retries after
lost Confirm, detachment or subsequent continuation of the destination.
Three tagged peer race runs, vet and lint passed. A blocked carrier
close does not move the recorded end. These tests exercise the
decisions separately from durable publication.

## RFC010 confirmed relationships and unresolved checks

**Independent design review passed for isolated state transitions
with the following conditions.** **Unaffected under §5.0** for pairing
authority, root confidentiality and continuity given fresh hybrid
authentication, verified full pins, secure randomness, protected
endpoints and serialized transactions. Separate Ed25519 evidence and
UDP path protection remain **degraded**.

- Bind the confirmed generation and root to both identities and version.
  Serialize only confirmed records and unresolved generation checks.
  Reject collisions against available generations. Discarded selections
  leave no history. Keep the pairing coordinator's separate start order
  and advance it even on a selected abort.
- Each pending check has a unique attempt number within a pair revision.
  Require the same volatile owner witness even to cancel a stale check.
  Retire that witness on a failed resolution. On uncertain writes block
  reuse until a validated reopen. Never discard verified disagreement
  because of cancellation, Busy, Stop or a declined Recovery.
- Invalidate pending authorizations on every new blocking event.
  Preserve the independent pin, confirmed record and live chats.
  Only the approved Recovery that recorded suspension can adopt the
  new revision. An approved matching New can clear earlier uncertainty
  only with successful attachment. Refuse clearance during another
  live check. A newer orphan or disagreement invalidates the approval.
- Measure up to 16 unresolved checks per pair. At capacity fail setup
  before comparison. Repeated crashes can leave only offline revocation
  available. Reserve terminal counter capacity for suspension and
  revocation, including when no further setup is possible.

Review storage separately before enabling transactions. The owner and
adapter must check actual consent, handshake start order, route and
attachment invalidation, pin changes, isolation across opens, and
atomic session and root publication. This is a prototype limit and
does not establish production availability policy.

### Relationship transition evidence

Five race runs on the private state package passed with 99.5% statement
coverage. Tests include stale cancellation after a failed suspension
write, an unrelated live check during clearance, a new orphan during
recheck, successive crashes, repeated disagreement, full marker sets,
counter exhaustion and revocation. The comparison receives only a
verified generation. Tests of the adapter must separately establish
which handshake results supply one.

## Protected peer state layout

**Independent design review passed for the private physical store
with the following conditions.** Under §5.0 stored state integrity,
identity binding and root confidentiality are **unaffected** given a
protected endpoint and storage, independently verified identities,
secure randomness, the symmetric protection already reviewed and
same-file exclusion. Path availability and separate message evidence
remain **degraded**. No additional wire fields or service rights.

Use prototype format `03 01 01 03` with a required ninth leaf
`peers`. Bind its ciphertext to the store, purpose, format, complete
local identity, table version 1 and exact sealed pins. Reseal it in
the pin enrollment transaction too. Require every remote identity
to have an independent pin. Multiple contacts can share a peer.
Compare all nine leaf values to the last committed image in this
open context. Validate the original rows before restart conversion.
Never replace live ownership, check witnesses or monotonic anchors
with freshly decoded data during an open lifetime.

The sealed plaintext uses fixed widths, big-endian integers and no
trailing data. Zero denotes absent optional fields. The counts and
rows are bounded before allocation. Length reveals table sizes.

| Part | Bytes | Fields in order |
| --- | ---: | --- |
| Header | 12 | UTC floor (8), time uncertainty (1), relationship count (1), session count (2) |
| Relationship | 2,236 | Remote identity (1,986), peer version (1), revision, authority and last check number (8 each), generation (32), root (64), suspension (1), 16 check numbers (8 each) |
| Session | 188 | ID (24), relationship index (1), generation (32), owner (8), role, state and flags (1 each), creation, attachment, checkpoint and end UTC nanoseconds (8 each), replacement ID (24), routing root (64) |

Sort relationships by full remote encoding and sessions by exact ASCII
ID. Use zero-based indices. Pack strictly increasing marker numbers
before zero padding. Session flags in low-bit order denote known body
loss, fallback refusal and invalidation. Reject unknown bits. Keep
old generation ownership only when invalidated and rootless.
Check replacement chains for repeated destinations, cycles and
inconsistent ownership or time. A missing terminal destination after
lost Confirm still occupies space. Measure at 32 pins and 256 distinct
session IDs including reserved destinations. Fail closed at capacity.
Check terminal updates under load as well as full-table writes.

Never lower the UTC floor or discard uncertainty on ordinary updates.
Clock uncertainty must still permit offline revocation and termination.
Require atomic publication and discard losing staged copies. Fence all
aliases on an uncertain commit. Bolt free pages and runtime copies
preclude guaranteed physical erasure. The layout cannot detect a
previous valid snapshot restored between opens, including an older
peer table with unchanged pins. A rollback observation lost before
durable commit is likewise unavailable on restart.

### Physical store evidence

The decoder passed 2,563,802 fuzz executions in 30 seconds. The root
race suite, vet, changed-code lint and workflow lint passed locally.
Subprocess exits before and after staged pin enrollment and peer
updates preserved both tables or neither change. Across two reopens
with an intervening pin update, every committed marker without a live
witness remained blocking. An interrupted attachment had no end time.
Both outcomes of an uncertain suspension commit fenced the old owner.

With 32 peers, 512 unresolved checks and 256 session rows the plaintext
was 119,692 bytes. On darwin/arm64, 4, 16 and 64 KiB Bolt pages each
reached a 1 MiB file. Reopen and offline revocation succeeded while
full. The prototype now limits creation, snapshots and writable growth
to 4 MiB to leave room for contiguous allocations. Native page tests
inserted each session separately and rewrote the full table 64 times.
Other page sizes used batches of eight sessions and eight rewrites.

On an Apple M4 Pro, 100 alternating arm and cancel updates per case
in `BenchmarkV3PeerUpdate` gave the following costs per update.
These include validation and publication. The full-table cost of
serialized writes needs further measurement before integration.

| Peers | Sessions | Incognito | Sealed | Sealed bytes allocated |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 8 | 3.23 µs | 7.95 ms | 79,488 |
| 32 | 256 | 112.83 µs | 9.80 ms | 1,703,354 |

## Atomic session and pair transitions

**Independent design review passed for isolated ledger transitions
with conditions.** Under §5.0 identity binding, pairing authority,
continuity, closure and root confidentiality are **unaffected** given
complete verified pins, fresh hybrid authentication, both pairing
proofs, reliable time, serialized ownership and protected state.
Independent Ed25519 evidence and UDP path protection remain
**degraded** and cannot authorize an operation.

- Make the final eligibility decision inside the serialized transaction.
  Check a current witness before using a callback. Record time evidence,
  proven expiry and conservative termination even when declining an
  operation. Stage business effects separately. If a late error aborts
  necessary maintenance, record it under the lock or fence the owner.
- Bind the result to the current full revision, exact request, side,
  old owner and reserved IDs. A published listener replacement needs
  the original volatile witness to attach the destination. Release it
  on any failure including a failed outer commit. Do not consume an
  additional slot for a destination already counted at capacity.
- Decide association before requesting a root. At seven days or upon
  loss of the exact selected connection after mutual confirmation,
  save only the pair. Missing key material, wrong handles, uncertainty
  and failed loans cannot justify a partial save. The adapter must
  request the pairing loan lazily and account for retirement before
  the detach callback, replacing the earlier mandatory loan contract.
- Suspended, expired and superseded generations grant no new rights.
  Permit the live owner to checkpoint and detach during suspension
  or re-pairing. Preserve the original generation on those old chats.
  Revocation must end all of them, including unpaired conversations.

The later owner must check actual approvals and path, compare every
verified current generation, adopt only its own Recovery revision,
invalidate on new uncertainty and hold reservations through commit.
Do not publish provisional handles. Review cancellation, locking,
carrier I/O and delivery before connecting the private adapter.

### Atomic transition evidence

Five state race runs passed at 97.1% statement coverage. Exercises
included both sides of one-sided loss, an original chat still active
after re-pairing, live and retired owners at the seven-day limit,
late cleanup, exhausted destination capacity and invalid or repeated
root submissions. Two race runs with actual Bolt transactions verified
a pool failure leaves no partial pair or session association, preserves
clock evidence, and a copied witness cannot recover a lost replacement
after reopen.

## Private owner and direct TCP test adapter

**Independent design review passed with the following conditions.**
Under §5.0, pin binding, active authentication, recorded confidentiality,
forward secrecy, continuity, mutual pairing and pool isolation are
**unaffected** given independent full pins, both proofs, Finished,
fresh hybrid exchange, reliable time, protected serialized state and
secret disposal. Separate Ed25519 authorship and UDP path protection
remain **degraded**. This gate covers a single preselected peer contact
and explicitly arranged direct TCP only. Leave invitations, shared
discovery, production policy and release review separate.

- Bind one owner to one open scope. Only a tagged test binary may
  connect the engine. Capture start order before the dial or listener
  wait, check again at arm, comparison, success and attachment. Use the
  actual TCP source for shared admission. Enforce finite setup, first
  frame and finishing deadlines, including after lock waits. No caller
  callback or carrier I/O while holding the owner or record locks.
- Arm a confirmed generation durably before disclosure or comparison.
  Bind recheck consent to this check's exact prior uncertainty.
  A current verified difference wins over cancellation. Invalidate
  even if a Recovery can no longer adopt its own suspension. Fence
  failed maintenance and uncertain commits before delayed cleanup.
  A failed startup clock check still permits offline revocation.
- Hold both reservations through attachment. Verify the exact accepted
  pin and owner, deadlines and cancellation inside each final decision.
  Recheck the admission slot even if its timer is delayed. A failed
  postcommit transfer must interrupt the attachment. Release failed
  reservations and checks before blocking carrier cleanup.
- Retain the selected handle across detach until mutual confirmation
  is resolved. Scope the lazy loan to that connection and transaction.
  Hold the coordinator lock, then the relevant record locks, then
  storage. Never reacquire the same lock. Revoke all affected work and
  retire transports at local commit. Perform cleanup after unlocking.
  Explicit local close must survive failed or blocked wire delivery.

### Direct TCP evidence

Five focused race runs and two tagged runs passed. Both engine
backends used actual TCP, signed pairing traffic, mutual confirmation,
reversed continuation and authenticated close. Additional cases
covered explicit close during blocked I/O, rejection of late detach,
pair-only publication after retirement, crossed reservations, refused
and successful recovery, revocation across chats, and shutdown during
approval. Shutdown drains drivers and transports before store close.
The accepting socket remains the private test caller's responsibility.

After losing Confirm with roles reversed, the dialer kept its old
state. A retry received Busy until listener detach. Only a same-ID
continuation could retry afterwards. Failing storage before a fallback
write retained the old ID. Failure after the write kept the listener's
replacement without publishing a new attachment. With sealed Bolt
storage a failed suspension left its marker, and a lost acknowledgement
left a suspension. Both blocked automatic use over two reopens.

Three runs of 30 reversed TCP continuations on macOS arm64 measured
1.64–1.71 ms in memory and 103–104 ms on sealed storage. These include
both peers, fresh listener and admission allocation, approval without
user delay, pool replacement and detach for one session. They exclude
first setup and storage opening. Allocation was about 1.64 MB and
2.94 MB per exchange respectively. Do not extrapolate to shared
listeners, relays or loaded stores. Tagged tests cross-compiled for
macOS, Linux and Windows on amd64 and arm64.

## RFC010 routing calculations

**Independent design review passed for private derivations and
vectors.** Under §5.0, live and recorded routing confidentiality
against outsiders, purpose separation and role, direction, generation
and session binding are **unaffected**. This assumes complete
independently trusted identities, both proofs, a fresh hybrid exporter,
eligible committed roots or a fresh secret invitation, protected state,
secure symmetric operations and disposal. Stable routes remain linkable
at their service. No match, RID or knock grants trust or continuity.
Standalone Ed25519 evidence and UDP path protection remain **degraded**.

- Use separate role and purpose inputs, full identity ordering and one
  length-prefixed context of 34 or two bytes. RID uses the whole
  token and the raw service ID without a context length. Reject
  invalid or zero credentials. Avoid implicit serialization and logs.
- Check the two existing routing examples alongside both listener
  directions, both service roles, all three indices, direct knock and
  one-time RID. Change each deployment key independently and test
  peers with matching classical keys. Distinguish paired stability
  from fresh reconnect pools.
- No registration, new storage, service adapter or cache in this step.
  Before live use require role proof and confirmation, current trust,
  service selection, provenance and eligibility checks on every attempt,
  revocation and the applicable RFC008 admission gate.

### Routing evidence

Both existing broker examples passed. The nine additional
[routing cases](testdata/v3/peer-routing.json) use the synthetic
`core.identity` deployment and reference the pairing or handshake
source by ID. Each peer recomputes the roots from the source inputs.
An independent Python and OpenSSL calculation matched 24 reconnect
tokens, eight tokens per service for paired routes, nine RIDs and
four direct knock keys. No earlier fixture changed.

Five focused race runs passed, including every invalid byte index,
role and key separation, default serialization and output after
discard. Reversing a TCP continuation changed all three pool tokens
while preserving the paired credentials. Three macOS arm64 runs
measured 17.2–17.4 µs and 32,722 allocated bytes for a full paired
set with both directions, broker RIDs, knock and all three indices.
The measurement includes service ID hashing and excludes storage,
service authentication and network traffic.

## Invitation encoding and local deadlines

**Independent design review passed for the isolated component.**
Canonical encoding, local time enforcement and fingerprint coverage
are **unaffected** under §5.0. An invitation can be correlated by
fingerprint and exposing it may cost a match. It cannot approve a
peer or service. Require separate trust, full proofs, role and key
confirmation, current authorization, expected-peer enforcement and
authenticated acceptance before live use. Review match, cancellation
and registration ownership separately.

- Bound the exact endpoint, payload and link at 512, 613 and 834
  bytes before allocation. Reject noncanonical encodings, missing
  fields, zero tokens and instances. Keep zero digests as constraints.
  Return no partial credential or input-bearing diagnostic.
- Use RFC009 host rules with validated A-labels. Preserve the existing
  omitted WebSocket default for both slash and `/ws`. Keep other paths
  distinct, retaining canonical uppercase escapes as opaque bytes.
  Reject dot segments, escaped slash and backslash, and unnecessary
  escapes. Verify exact WebSocket transport behavior before live use.
  RFC011 currently limits broker operation to IPv4.
- Check whole UTC seconds and a separate elapsed budget including
  fractional time at issuance. A shorter acceptance must shorten that
  original budget. Reject extensions, changed instances, late approval
  and rollback. Respect the nonrenewable relay offer or broker channel
  cutoff. A renewable lease alone cannot shorten the invitation.
- Check `relay.cutoff`, every carrier, malformed encodings, exact
  boundaries, clock skew and QR byte recovery at the maximum. Leave
  physical scanning on target clients for integration.

### Invitation evidence

An independent Python and OpenSSL calculation matched the original
`relay.cutoff` payload and link and all six approved
[invitation cases](testdata/v3/invitations.json). Three race runs
passed with 100% endpoint and 96.2% invitation statement coverage.
Each of the endpoint, payload and link fuzz targets ran for 45 s.
On macOS arm64 three runs measured 816–826 ns and 1,750 allocated
bytes for a relay link and 1.88–1.94 µs and 5,334 bytes for the longest
link, with 16 allocations each.

Both the Bus frontend test and a separate PNG check recovered all
seven links at all four error correction levels, with four modules
of margin and four or eight pixels per module. **Integration gate:**
at level M with the current two-module margin the simulated Bus
rendering of the 834-byte link failed to decode at 220, 440 and 512
pixels and succeeded at 256 and 320. Use an integer scale and test
physical scanning before enabling these links in clients.

## RFC008 pending path capacity

**Independent design review passed for §§8.2, 14.1 and 14.3.**
Under §5.0 local admission accounting and protection of ACCEPTED paths
from capacity eviction are **unaffected**. UDP delivery, integrity,
replay protection, CLOSE and header privacy remain **degraded**.
Peer guarantees require independent RFC007 hybrid enforcement. This
gate covers no wire change, broker claims or release approval.

- At either cap, count only pending paths plus the incoming network.
  Prefer the oldest HALF_OPEN by creation order in a randomly selected
  largest network of size at least two. Otherwise use its first QUEUED
  entry by first valid DATA, including ties in the clock.
- Select and replace at most one under the same lock as Accept. Refuse
  silently without changing the queue if no path qualifies. Send both
  CLOSE packets after unlocking. Race acceptance with replacement and
  test queue order opposite to creation order.
- Replay the frozen cookie and reserved-field cases. Exercise a live
  chat and a second authenticated handshake blocked in verification.
  Wait for a refusal, cancel and drain the probe, check chat and the
  verifier timeout, then prove that a new dial can use the slot.

### Capacity evidence

Five focused race runs passed for queue ordering, refusal, replacement,
acceptance races and the chat with a blocked verifier. The original
`path.cookie` and `path.reserved` cases passed, including reader-level
rejection. Three full path race runs covered 93.0% of statements. Server
and client fuzz runs passed at 60 s and 45 s respectively.

On macOS arm64, three runs of selection alone with 4,096 paths measured
1.73–1.76 ns with zero allocations when all were accepted. With 256
queued paths in 128 tied networks selection took 21.4–22.2 µs and
17,672 allocated bytes. This excludes handshake, removal and writes.

## RFC008 live dedicated admission

**Independent design review passed with the conditions below.** Under
§5.0 local policy, counters and the symmetric knock are **unaffected**
given a current hybrid-derived pair credential. Packet integrity,
replay protection, authenticated closure, KCP header privacy and
availability remain **degraded**. A correct knock proves neither
identity nor freshness. The scope is private path admission only.

- Require the peer IP on any port and preserve the additional source
  filter. Check MAC before either filter. First contact is explicit.
  A confirmed policy needs a nonzero 32-byte generation and a nonzero
  32-byte derived key per RFC010 §7.4. Reject conflicting static keys.
- Bind each revision to a fresh local handle. Pause before commit.
  Remove pending paths under the table lock. Keep the socket, cookie
  secret, limiter and ACCEPTED paths. Close removed paths outside the
  lock. At default limits this sends at most 512 32-byte CLOSE packets.
- Only an authorized pre-commit abort may restore an unchanged policy.
  Separate suspension from replacement. A matching installation attempt
  disables rollback even on failure. Require a different generation and
  key for replacement. Resume after clearance only for the same pair.
  Reject foreign or stale revisions without side effects.
- Recheck queued work, path insertion, replies, duplicate INITs and
  Accept. A retained path from an earlier revision cannot provide a
  cached ACCEPT. Authorize dispatch under the lock, then write outside
  it. At most one worker reply already authorized can be in flight.
  A delayed packet received anew after same-key resumption still faces
  the normal checks. There is no new wire epoch.
- Before integration serialize peer publication with the owner and
  original admission revision through KCP. Verify durable eligibility,
  pending dial cancellation, revocation of affected live sessions and
  the explicit recovery path. A listener close alone preserves chats.

### Dedicated listener evidence

At one peer IP the defaults allow 32 paths, four pending. Three
macOS arm64 runs of 250 pauses each measured 3.48–4.30 µs and 672
allocated bytes there. With per-source and per-network caps disabled,
4,096 paths and 256 pending took 172–175 µs and up to 43,311 bytes.
This includes both CLOSE writes to the in-memory network per pending
path. It excludes socket backpressure.

The policy tests passed 20 race runs, including delayed source checks,
a policy switch during eviction, competing transitions, stale retries
and handoff, and a loopback chat on a single listener through pairing
and suspension. A further 30 runs rejected a closing path while it
was still indexed. Three path suite race runs and two root UDP runs
passed. The revision state machine ran 6,676,714 fuzz executions in
45 s. No client or peer owner uses the controller yet.

Another 45 s server fuzz run passed with 961,734 executions. The
root and path test binaries cross-compiled for macOS, Linux and Windows
on amd64 and arm64 after isolating the existing Unix-only descriptor
limit helper. The same TCP admission test still runs on Windows.
The native matrix now checks UDP separately from the storage jobs.
Cross-compilation and workflow lint do not certify a native run.

## Shared deployment signing

**Independent design review passed for role-specific signing only.**
Under §5.0 role binding is **unaffected** assuming ML-DSA-65, SHA-512,
independent random keys, protected signing state, a verified full
deployment identity and fresh, correctly constructed checkpoints.
Ed25519 loses independent assurance but both proofs remain mandatory.

- Keep the two roles, deployment owner and peer credential distinct.
  Neither service may request a generic signature, the peer operations,
  the other service's proofs, private keys or the owner's close right.
  One owner closes all aliases and waits for signing to finish.
- Prefix the supplied 64-byte checkpoint once with the role's exact
  domain. Check each half against separate Go verification and frozen
  bytes. Cross roles, keys, halves, peer and pairing contexts, failed
  length checks, closed handles and concurrent use.
- The caller must construct the transcript. For relay require
  `T(C,S[:3144])`, including mode and binder. For broker require
  `T(P,B,C,S[:3155])` over the original challenge and logical hellos.
  Replace the last entry with the 6,517 or 6,528 byte prefix for
  Finished. Cache the original broker response for fragment retries.
- This bounded synchronous operation provides no admission, enrollment,
  trust, service use or registration. Require separate checks of both
  hellos, Finished, atomic deployment enrollment and restart, pin
  association, proof of the selected role and complete caller tests
  before integration.

### Deployment proof evidence

The two approved [proof cases](testdata/v3/deployment-proofs.json)
use `core.identity` and the same artificial checkpoint. OpenSSL
independently derived both public keys and verified all four signatures
against the exact role inputs. Ten focused race runs, five credential
race runs and the tagged peer integration suite passed. The tests
cover method separation, Go conversions, unauthorized combinations
of otherwise valid signature halves and shutdown of concurrent aliases.

Three macOS arm64 runs measured 318–332 µs and 7,120 allocated bytes
to sign, 110–114 µs and 2,176 bytes to verify. The proof operations
exclude transcript assembly and trust decisions.

## RFC009 access and two hellos

**Independent design review passed for the isolated exchange.**
Under §5.0 the role binding, private access check, recorded key
confidentiality and connection forward secrecy are **unaffected**
assuming the post-quantum and symmetric primitives, fresh randomness,
protected endpoints and disposal of temporary state. Classical and
outer TLS assurance are **degraded**. The deployment, role, mode,
sizes and timing remain visible. No client identity, routing token
or registration belongs in either hello.

- Require explicit access. Reject alternate spelling, nonzero unused
  bits and legacy keys. Do not use the permissive legacy key parser.
  Match the binder before public key parsing, encapsulation, signing
  or response. Compute the private mix over the exact sent bytes.
- Consume an attempt before parsing the response, including failures
  across copied handles. Check both proofs and Finished before
  returning any candidate. Retain only the role, candidate, final
  transcript and two directional keys and bases as disposable state.
- Each operation performs one bounded exchange with exactly 1,286 and
  6,581 bytes before carrier framing. Test malformed keys, crossed
  roles, changed checkpoints with otherwise valid authentication,
  repeated requests, redaction and both access modes. Measure both
  paths. Require new independent identity approval for trust.
- Before live use require bounded carrier reads and admission, separate
  trust and endpoint checks and the 30 s setup deadline through
  authenticated registration. Only a validated first client record
  can confirm the client and permit a registration effect. No caller,
  access-key command or service switches in this step.

### Relay hello evidence

Both approved [hello exchanges](testdata/v3/relay-hellos.json) use a
synthetic deployment. A separate Python and OpenSSL calculation matched
all 23 recorded outputs per exchange, starting at the client private
input. It reproduced both key components, decapsulation, the HPKE
export, private binder and mix, transcript checkpoints, both signature
verifications, Finished, traffic secret, keys and nonce bases. Go
replayed each recorded ServerHello and answered each ClientHello
again with fresh randomness.

Five focused race runs and three full relayleg race runs passed.
Three macOS arm64 runs measured 687–706 µs and about 108 KB allocated
per two-sided public exchange, 689–708 µs and about 112 KB private.
These include ephemeral generation, signing, verification and schedule
derivation. Carrier setup, admission, pin checks and registration are
separate. The access parser passed 7,307,338 fuzz executions in 60 s.
The two-role hello fuzzer passed 1,718,115 in another 60 s.

## RFC009 record protection and carrier framing

**Independent design review passed with the following boundaries.**
Under §5.0 record confidentiality, integrity, ordering and replay
checks are **unaffected** with fresh hybrid keys, authenticated
transcript binding and temporary key disposal. Additional TLS assurance
can be **degraded**. Releasing a token based on a self-consistent
candidate alone would **defeat** service authentication.

- Keep the driver from candidate or pending registration to record I/O
  in tests. Claim keys at most once across aliases. A valid tag
  authenticates bytes only. No promotion on an open, sequence number
  or caller-provided check.
- Cap client and service record zero at 96 and 95 encrypted bytes
  respectively, including the tag. These are protobuf encoding bounds,
  independent of invitation time policy. Cap later encrypted records at
  65,535 bytes or the lower carrier bound. Check TCP lengths before
  payload allocation. Require one bounded binary message on WebSockets
  including across fragments.
- Serialize opens and writes in each direction. Reserve before sealing.
  A pre-seal local size error leaves the counter intact. Retire both
  directions on fatal errors, including uncertain writes. Check close
  races without waiting on a lock held over blocking I/O. Measure
  the provisional limits of 2^30 records and 2^40 plaintext bytes per
  direction, counting registration and keepalives.
- Before dispatch require the strict protobuf schema, both ends of
  registration, all applicable trust and pin commits, timing, refusal
  and handoff checks together. The first record must be correct.
  A successful registration continues the same directional counters.

### Relay record evidence

The approved [record fixtures](testdata/v3/relay-records.json) cover
four exchanges and 19 records. Two fresh additional handshakes keep
the refusal and reusable paths separate. A second calculation with
Python, OpenSSL and PyCryptodome reproduced the exchanges, associated
data, nonces, ciphertext and tags. It also matched the five previously
published peer records. All credentials are synthetic.

Both access modes passed loopback TCP, TLS, WS and WSS tests. Tests
cover fragmented WebSocket messages, registration ordering, the full
65,447-byte peer frame, limits, cancellation, close races and ambiguous
writes. Three relayleg race runs passed with 87.2% package coverage.
The record fuzzer ran 3,351,527 executions in 45 seconds. On macOS
arm64 three in-memory seal and open runs measured 757–786 ns for a
ping, 1.88–1.96 µs for a 528-byte payload and 127–163 µs for a
65,447-byte payload with its envelope. The test driver alone supplies
the schema examples and phase transition. Registration is still gated.

## RFC011 packets, cookie and reassembly

**Independent design review passed for one reserved attempt.** Under
§5.0, source validation and the commitment are **unaffected** given
the symmetric assumptions and independent secret generation. Neither
authenticates the deployment. Classical and path assurance may be
**degraded**. Trusting a candidate alone would **defeat** authentication.

- Accept only the assigned exact layouts, IPv4 and a nonzero port
  and ID. Before source validation, at most a 60-byte stateless reply
  to an 87-byte Probe is available. Validate the source, layout and
  cookie on each client fragment before retaining its contents.
- Rotate independent local secrets every 60 seconds. Reject future
  stamps, ages of 60 seconds or more and rollback. Keep at most one
  previous key. Skipped epochs cannot prolong its life.
- Reserve a single slot per direction before work. Use a fixed
  positive monotonic setup budget independent of cookie validity and
  match wait. Start with ten seconds in tests. No retries reset it.
  Ignore foreign sources, wrong attempts, flights and invalid cookies.
  Freeze P and B on selection. Reject conflicting validated pieces.
  Verify the canonical hello and commitment before expensive work.
- One complete exchange takes 13 datagrams and 8,614 UDP payload
  bytes before retries. Bound C and S at 1,265 and 6,592 bytes.
  Bound the cached broker flight at 6,774 bytes and Ready at 86.
  Admission, independent expiry, bounded duplicate retention and
  prevention of repeat work after timeout or eviction remain required
  before multi-attempt handling or a socket switch.

**Metadata clarification needed before integration.** RFC006 §12.2
allows traffic analysis and lists registration use and role as hidden.
RFC011 §8 gives Register distinct UDP sizes of 105, 121 and 137 bytes
for reusable, one-time listener and one-time dialer respectively.
Encryption hides the fields but those lengths can disclose use and
one-time role. Keep the assigned layouts pending clarification.
No padding or new wire assignment is introduced.

### Single-attempt hybrid proofs and Ready

**Independent design review passed within this reservation.** Broker
role authentication, key confirmation, recorded key confidentiality
and the forward secrecy objective are **unaffected** given independent
full deployment trust, working post-quantum and symmetric primitives,
fresh randomness, protected endpoints and prompt disposal. Classical
assurance is **degraded**. Keep both signatures mandatory. An imported
digest, candidate or Ready alone would **defeat** deployment trust.

- Share one serialized lifetime across aliases. Bind the socket
  generation, local and remote addresses, role, ID, original P and B
  and the precise logical events. Reserve one C and one S, at most
  1,521 and 6,774 wire bytes respectively. Allow at most three sends
  of each cached flight. Never reset the ten-second test deadline.
  Bound invalid confirmation work too. Check time again after work
  before releasing any new or cached result.
- Require a single encapsulation and signing operation after commitment
  validation. Replace S prefixes at 3,155 and 6,528. The signer
  prefixes the digest once. Verify both proofs and Finished. A test
  driver can supply a prior full identity on the selected endpoint.
  An unknown candidate stops before F and discards all secrets.
  Do not authorize discovery or application use in this step.
- Keep only provisional material after deriving the expected F, final
  transcript, Ready key and directional keys. Require constant-time
  equality with complete F before issuing Ready under a reserved
  nonzero channel ID. Seal once with a zero nonce and the first 38
  bytes as associated data. Recover only byte-identical cached Ready.
- Start age and idle on first handoff of F and first issuance of
  Ready respectively. Clamp four positive limits before conversion.
  Test caps are one hour, two minutes idle, 2^20 records and 2^30
  plaintext bytes per direction. Stop at equality. Discard on
  failure, expiry, cancellation or close. No RID, service derivation
  callback or installation before a separate manager gate and atomic
  pin recheck after verified Ready.

### Broker setup evidence

The approved [six flights](testdata/v3/broker-setup.json) cover 13
datagrams and 20 rejection cases. Each rejection changes the indicated
byte by XOR at the zero-based offset. No rejected input produces a
reply at the rejecting step. A client relays an opaque cookie MAC to
the broker, which checks it on the first piece. An independent Python,
OpenSSL and PyCryptodome calculation matched all 37 outputs starting
with the test seeds and ephemeral private input. A fresh broker also
answered the recorded client flight. Both roles verified the result.

The Go packet fuzzer ran 9,874,181 executions in 60 s. Three package
race runs and a focused race run with additional credential and
transcript checks passed. These include source and socket changes,
malformed KEM input, wrong signing role, changed constraints, expiry
during work, out-of-order completion, 16 aliased callers, three-send
limits, duplicate confirmation, delayed Ready and disposal.

Three macOS arm64 runs measured 692–728 µs and about 139 KB allocated
per two-sided in-memory setup with a preloaded deployment. ClientHello
assembly including both cookie checks and the commitment took
2.47–2.58 µs and 3,490 allocated bytes. BrokerHello assembly alone
took 584–596 ns and 6,784 allocated bytes. These exclude socket I/O,
retry timing, admission pressure and durable trust checks.

## RFC011 protected records and operation encoding

**Independent design review passed for isolated processing.** Under
§5.0, record confidentiality, integrity, replay and channel checks
and operation correlation are **unaffected** assuming independently
verified deployment trust, both proofs, confirmed fresh hybrid keys,
working post-quantum and symmetric primitives, protected endpoints and
prompt disposal. Classical and path assurance are **degraded**.
Reusing traffic state across recovery, bypassing trust at Ready or
using a match to authorize a peer would **defeat** required guarantees.

- Only the test driver transfers provisional keys once under the setup
  lock. Bind the original clocks, socket generation, endpoint pair,
  channel and final transcript. Serialize each shared channel. Retire
  on close, rollback, equality or exhaustion. Enforce the clamped
  Ready limits in both directions. Count only fresh records for idle.
- Reserve the next send sequence before sealing. Reject empty or
  oversized local input before reservation. Encrypt at most 1,186
  bytes. An otherwise valid send beyond the remaining budget retires
  the channel. Consume the final exact fit once.
- Authenticate before advancing the 64-record receive window. Invalid
  input cannot consume budgets or close a live channel. Test gaps
  at 63 and 64, jumps and reordering at the ceiling. A final sequence
  alone leaves lower admissible gaps. Retire when no sequence remains,
  on exact budget exhaustion or when a fresh authenticated record
  exceeds the remaining bytes. Count an authenticated record even if
  later operation validation rejects its body.
- Check all eight bodies independently with strict direction, tuple,
  role, use, address, credential and suffix rules. Use original
  registration context for replies. Treat Refused 08 as unknown.
  Match delivery and acknowledgment use the creation tuple. Permit
  Matched before Registered without establishing a renewable lease.
  Validate invitation shortening only on creation. Keep policy clocks,
  eligibility, registry transitions and dispatch separate.
- Registered lengths of 97 and 121 bytes and Matched lengths of 116
  and 140 also expose use through size. Keep the §12.2 clarification
  open. An independent expiry owner, atomic trust recheck and complete
  admission remain required before any production transition.

### Broker record evidence

The [protected exchanges](testdata/v3/broker-records.json) use different
sockets, attempts and channels for listener and dialer. Both setups
use the same synthetic deployment and cookie epoch. Independent Python,
OpenSSL and PyCryptodome calculations reproduced 37 setup checkpoints
per channel, all 19 operation bodies, nonces, associated data and
ciphertexts, and checked the 38 negative operation and record examples.
The two existing Matched examples also round-trip unchanged. The four
retry pairs preserve the operation and change the sequence and nonce.

Three package race runs passed with 89.0% statement coverage. Tests
cover concurrent claims and close, replay gaps of 63 and 64, large
jumps, exhaustion, time boundaries, every refusal byte, changed
correlation fields and redaction. In 60 seconds each, the operation
fuzzer ran 8,841,526 executions and the record fuzzer ran 8,353,641.
Three macOS arm64 runs measured 790–851 ns for a 59-byte seal and open,
853–1,022 ns for 94 bytes and 2.94–3.14 µs for 1,186 bytes.

Both service test packages cross-compiled for amd64 and arm64 on
Darwin, Linux and Windows. The native matrix now includes their v3
tests. Local race tests, vet, changed-line lint and workflow checks
passed. Hosted CI results for this change are pending. Six existing
lint findings in the legacy broker client and tests are separate.

### Endpoint socket design only

The independent reviewer cleared the isolated RFC011 §10 reader
design. No implementation or integration is covered. Under §5.0
demultiplexing and deadline isolation are **unaffected**, path
assurance is **degraded** and using a source, arrival or match for
authorization would **defeat** required trust.

- Require one unconnected IPv4 socket, normalize mapped addresses and
  clear inherited deadlines before accepting ownership. Use one
  65,536-byte read buffer and two separate 256-entry nonblocking
  queues. Bound retained payloads at 699,392 bytes. Consume all KBRK
  packets before path dispatch. Preserve other traffic through 1,500
  bytes. Follow RFC008 backoff and discard queues on closure.
- Bound broker writes from before contention by the earliest of the
  caller deadline, context and one second. Serialize write ownership
  and deadline changes. Fence cancellation before handoff. Do not
  hold the state lock over I/O or joins. Wake all waiters on closure.
- Keep authenticated dispatch, fair admission, registration shutdown,
  independent expiry and path ownership gated before integration.
