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

**Metadata clarification resolved by the maintainer.** RFC006 §12.2
and RFC011 §3.2 retain the assigned wire format. Registration role
and use are encrypted, but packet lengths can disclose use and
one-time role. Register has distinct UDP payload sizes of 105, 121
and 137 bytes for reusable, one-time listener and one-time dialer
respectively. No padding or new wire assignment is introduced.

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
  and 140 also expose use through size as documented in §12.2.
  An independent expiry owner, atomic trust recheck and complete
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

### Endpoint socket evidence

The private endpoint owns one reader. Loopback tests ran all six
flights and protected traffic with three sockets and independent
channel state. They interleaved path packets, closed one socket and
retired the remaining broker keys while continuing path traffic.
In-memory tests covered exact source and payload preservation, wrapped
closure, malformed and legacy broker envelopes, 100 consecutive
transient read errors and a backoff reset. Controlled blocking writes
checked cancellation during contention and during socket I/O, deadline
changes, late cancellation, short writes and close. No client switched.

The two full queues retained 699,392 bytes of payload capacity plus
metadata, allocator overhead and the separate 65,536-byte read buffer.
Three macOS arm64 runs measured one allocation per nonempty enqueue
and dequeue pair without waiters, 147–173 ns for 1,232 bytes and
198–703 ns for 1,500. These timings exclude I/O and synchronization.

Five focused race runs and three broker package race runs passed with
90.2% package statement coverage. Test builds passed on amd64 and arm64
for Darwin, Linux and Windows. These builds do not establish native
behavior on the other platforms.

## RFC008 broker dial on the RFC011 socket

**Independent high-effort design review passed for an isolated
broker dial mode.** Under §5.0 local budgets, endpoint isolation and
separate peer checks are **unaffected**. Path integrity, replay,
close and KCP privacy are **degraded**. Treating a match, source or
path as peer authority would **defeat** authentication.

- Borrow the dedicated endpoint queue exclusively. Keep plain UDP and
  direct P2P restart behavior unchanged. No knock in broker mode.
  One CID, up to five HELLOs, then up to three identical INITs.
  Accept a valid reply during the final wait. At its end stop without
  a new HELLO. Send at most 9,600 bytes across those two flights.
- Anchor ten seconds at the first locally accepted authenticated match.
  Include queue time and apply any earlier discovery and context
  deadlines. Check before sends and on all reads, including unrelated
  traffic. Bound writes, fence cancellation, clear both deadlines and
  recheck time before handing off the queue. Equality loses.
- Require the future registration owner to consume the match atomically
  once before dispatch. A fresh attempt needs a new eligible match.
  Keep address policy, typed constraints through KCP, live owner
  rechecks and RFC010's later discovery handoff gated. The test
  driver alone supplies synthetic match timing and endpoint selection.

### Broker dial evidence

Twenty-five focused race runs exercised exhaustion, the final wait on
both sides of 1,750 ms and at equality, delayed dispatch, replacement
cookies, loss, late replies, cancellation, unrelated traffic and socket
deadlines. Five unanswered HELLOs sent 6,000 bytes. INIT retries kept
the original cookie, ephemeral key and CID. Ordinary dialing retained
its restart behavior.

Ten endpoint race runs covered contention and both queues with an
ordinary RFC008 listener as a transport fixture. A loopback path
survived retirement of the signaling keys and listener shutdown. Both
packages passed race tests, changed-line lint and test builds for
amd64 and arm64 on Darwin, Linux and Windows.

## RFC008 broker listener admission

**Independent high-effort design review passed for isolated admission
only.** Under §5.0 local ownership, budgets, symmetric cookie scope and
immutable constraints are **unaffected**. Path integrity, replay,
authenticated closure, KCP privacy and delivery are **degraded**.
Substituting a source, kick, path or match for live authorization, or
losing a constraint, would **defeat** required trust. Peer and service
guarantees depend on their separate hybrid checks.

- Serialize local ownership and admission with path insertion. Copies
  of each handle share state. Require one fresh secret per entry and
  first validated delivery only. Supersede the predecessor on match,
  including across IP changes or refusal at capacity. Spend the single
  kick permission only at dispatch. Keep actual sends gated.
- Start with 64 normalized IPs, four entries per IP and 128 in total.
  Expire independently after at most 60 seconds from local acceptance.
  Earlier cancellation, punch and discovery deadlines win. Refuse at
  separate caps before displacing any unrelated entry. Evict in local
  receipt order only for IP space.
- Filter even retries. Recheck the sole available entry after key
  preparation. Check the original live HALF_OPEN claim on resends.
  Recheck dispatch after any eviction I/O. Retire claims at first DATA
  or removal. Return a frozen typed association together with the path.
- Reserve one of 1,024 source and CID keys through every path state
  and for at least 12 seconds after removal, allowing for clock skew
  and inclusive whole-second cookie validation. Require wall and
  elapsed time progress. This tightens the 4,096-path default on this
  listener. Measure pressure and refuse before eviction.
- Test ambiguity, delayed INIT, replacement during setup, expiry,
  capacity, clock rollback and survival through handoff. Before live
  use require authenticated address validation, stable route ownership
  across channels, deduplication, KCP handoff and live trust checks
  including required generation. Keep release review independent.

### Broker listener admission evidence

The isolated listener serializes match ownership and claim with the
existing path table. A typed snapshot stays on the path after the
claim retires. Only fixtures supply associations so far. No wire change
or caller switch occurred.

Twenty-five focused race runs passed. Tests changed the source port,
shared an IP, replaced a registration during key preparation and retired
a claim during eviction writes. They checked stale cookies, exact INIT
retries, reached caps, invalid keys, clock rollback, independent expiry,
first DATA and missing or foreign associations. Accepted paths kept
working after listener closure. The full path package passed the race
detector with 94.9% statement coverage, vet and lint.

With 128 matches across 64 IPs and 1,024 retired keys, three macOS arm64
runs measured 1.86–3.76 µs and 560 B for selection and cookie creation,
12.4–20.3 µs and zero allocations for a sweep, and 3.45–9.22 µs and
5,208 B for replacement. The sweep had no live paths and no removals.
These bounds exclude endpoint I/O and peer policy. At 1,023 retired
keys and one live path an INIT could neither evict nor consume a match.
The last removal reserved the final slot through the retention interval.

## RFC008 typed broker handoff through KCP

**Independent high-effort design review passed for the isolated listener
handoff.** Under §5.0 the local snapshot and attribution for accounting
are **unaffected**. Path integrity, replay, authenticated closure, KCP
privacy and delivery are **degraded**. Treating transport loss as peer
close, trusting the path or dropping a constraint would **defeat** a
required guarantee.

- Take the private listener association and path together. Freeze the
  complete expectations including optional fingerprint, IDs, role and
  required generation. Use the actual path address. Preserve the
  distinction between no constraint and an empty allowed set.
- One KCP session per path. Require the 1,200-byte MTU before start,
  immediate ACKs, no FEC or block cipher. Close on every failure. Keep
  the stream and captured policy together without a queue or IP lookup.
  This private carrier uses interrupting close only.
- Exercise replacement during setup, both record directions and existing
  handshake vectors. Check rejection before verification or pin changes,
  actual source, frame boundaries, interruption and shutdown ownership.
  Keep the public Conn switch, graceful linger, authenticated address
  validation, live trust and generation, admission, deadline ownership
  and release review separate.

### Broker handoff and socket evidence

The private KCP listener carries a frozen local association with the
RFC007 stream, actual source and return-routability flag. In controlled
loopback tests the registration supplied a different port. The owner
replaced the route after first DATA reached the queue and before Accept.
The original constraints and generation survived, including through
listener shutdown. The test owner alone supplies the validated match.

Twenty-five focused race runs covered the handoff and the existing
peer.new and record vectors in both directions. Fresh hybrid handshakes
over KCP also used the shared peer admission pool with test-only pins
and reservations. Changing either identity key or requiring a zero
fingerprint rejected the candidate before any verifier or pin write.
The successful case compared session IDs and transcript digests.
Packets stayed within 1,232 bytes. Closing the stream interrupted reads
and released the last socket. No transport closure signaled peer close.

Twenty-five endpoint race runs used typed admission on the packet
queue. Two clients at different ports behind one IP retained distinct
associations. Ending one path and stopping the listener preserved the
other path. A loopback path also survived signaling key disposal.
Fifty controlled race runs exercised complete INIT or ACCEPT loss,
the original NAT mapping reused at ten seconds, delayed old packets,
fresh admission and actual socket loss. Losing the socket interrupted
the path and retired both pending and available admissions.

The root race suite, tagged peer integration race suite, vet and
changed-line lint passed locally. The path, peer and broker test
binaries built for amd64 and arm64 on Darwin, Linux and Windows.
The added loss cases also passed a fresh path package race run.
Hosted native results remain pending. No public caller switched.

## RFC011 match address policy

**Independent high-effort design review blocked the complete §11.1
filter pending clarification.** Under §5.0 local restrictions and
correlation are **unaffected** with authenticated signaling and local
policy. Path assurance and availability are **degraded**. Accepting
the match as peer authority would **defeat** authentication.

- The predecessor draft at `d8c7011^`, RFC011 §10.5, grouped the
  three RFC1918 ranges with 100.64.0.0/10 for mapping checks. Current
  §11.1 also requires configured policy. Define the local permission
  and whether it can cross those ranges. No existing client policy
  grants that permission.
- Clarify whether the predecessor exclusions of 0/8, 127/8,
  169.254/16, 224/4 and 240/4 fully specify the reserved and broadcast
  restrictions. Keep loopback confined to controlled tests. Synthetic
  codec fixtures confer no permission to send.
- Preserve the authenticated mapping from setup, independently of
  the local socket. Require the expected broker source and channel,
  role, operation, registration and exact mapped endpoint. Validate
  destinations before any kick, admission or dial. The registration
  owner must still enforce freshness, eligibility and single delivery.
  No address policy was selected by this review.

### Address policy clarification and design clearance

The owner resolved both questions in RFC011 §11.1. **Independent
high-effort design review passed for the isolated filter.** The §5.0
classification above stands. No packet layout or trust rule changes.

- Default to no private peers. Bind the local setting to the selected
  broker endpoint. Group RFC1918 and shared carrier addresses for both
  the authenticated mapping and destination. Allow crossing those
  ranges with opt-in. The broker's IP class supplies no permission.
- Keep the five explicit exclusions. Derive known broadcasts from
  trusted IPv4 broadcast prefixes outside packet handling. Distinguish
  an empty set from a failed snapshot. Do not infer broadcasts for
  /31 or /32 prefixes. No loopback override.
- Preserve only the observed tuple from the authenticated challenge
  before disposing of the assembly. Require verified Ready and trust
  before channel use. Check the socket, broker, channel, role, operation,
  registration and mapping before exposing a match on either role.
  Rejection consumes the authenticated record and returns no operation.
- Test range edges, cross-range policy combinations, non-/24 broadcasts,
  NAT divergence, redaction and rejection before any path effects.
  The future registration owner must recheck current policy, network
  changes, freshness and single delivery before dispatch. Integration
  and independent release review remain separate.

### Match address evidence

The isolated client checks each authenticated Matched record against
the original mapping and the selected broker's local policy. It keeps
the six observed bytes from the setup transcript until retirement.
The final record can still use its mapping. A denied destination spends
the record sequence and yields no operation. Interface discovery runs
outside packet processing. A failed network snapshot returns an error
and no usable policy. A valid empty set still applies the fixed ranges.

The policy matrix exercised 1,024 combinations of mapping, destination,
broker class and opt-in. Tests covered adjacent range boundaries, mapped
IPv4, equal IPs with distinct ports, invalid masks, overlapping prefixes,
a unicast .255 on a /23 and broadcasts on /25 and /30 networks. They
preserved /31 and /32 host addresses. On both roles, the socket and NAT
mapping belonged to different groups. A wrong echo of the socket address
failed even when the supplied registration snapshot made the same error.

Twenty-five focused race runs passed. The in-memory endpoint driver
opened protected matches before admission, kick and dial. One listener
channel served two registrations with separate dial channels. The
unchanged frozen records passed on both roles, including a delivery
retry. Three macOS arm64 runs measured 51–53 ns and zero allocations
for decoding, correlation and policy checks on a reusable match.
This excludes record opening, network discovery and socket I/O.

The relay connection, UDP path and peer packages passed race tests.
Broker coverage was 90.4%. Root vet and changed-line lint passed.
Six pre-existing legacy broker lint findings remain. Broker tests
cross-compiled for amd64 and arm64 on Darwin, Linux and Windows.
Native hosted results remain pending. No client configuration or live
dispatch was switched. The registration owner still needs to refresh
policy snapshots and enforce eligibility, deadlines and single delivery.

## RFC011 client registration timing

**Independent high-effort design review passed for the isolated
timing layer before implementation.** Under RFC006 §5.0 local ordering,
deadlines and single delivery are unaffected with the authenticated
hybrid channel, required proofs, independent trust, a protected clock
and a serialized local owner. Availability and path assurance remain
degraded. Letting a timer, link or match restore an owner, substitute
for trust or authorize a peer defeats the required guarantees.

- Use the original first transmission of each mutation. Sample up to
  10% earlier jitter once per renewal interval. A delayed acknowledgment
  may make renewal due immediately. Allow positive whole seconds after
  service caps. Never refresh a one-time dial.
- Close a late lease reply to subsequent copies, even if they offer
  more time. Preserve the previous delivery window. Only a timely
  listener lease changes its end. A valid Matched can arrive first.
  Hand off its first acceptance time and applicable original discovery
  limit. Do not transfer a lease or invitation cutoff to the path.
- Preserve the original RFC010 clock, including UTC and elapsed time,
  across issuance or import. Bind the exact accepted instance and
  expiry once. Reject issuance beyond the channel's hard lifetime
  from first Confirm. Keep shared listener discovery per attempt.
- The owner must serialize cancellation, record opening, a fresh time
  sample and current channel, idle, policy, trust and ownership checks
  with acceptance. Opening alone cannot publish a result. In particular
  the final valid record may retire a channel before dispatch.
- Test strict boundaries without a sweep, lost and reordered replies,
  rollback, stale renewals and independent registrations. No wire or
  domain changes. Registry, quotas, actual scheduling and sweeps, live
  trust, final-record ordering and dispatch require integration review.
  The independent pre-release implementation review remains separate.

### Registration timing evidence

The private registration uses a single invitation clock from issuance
or import. It checks the channel bound from first Confirm, the original
discovery limit when applicable and the shorter of UTC and elapsed
invitation time. The listener cannot share an accepted deadline beyond
its channel. The scheduler supplies jitter, bounded to 0–10% earlier.

- Both roles and uses passed delivery checks at 21 seconds after a
  20-second lease, including lost renewal. First delivery at the wait
  boundary lost for the dialer, the unconfirmed listener and the
  confirmed listener. Tests included a nanosecond on each side.
- Late initial and renewal replies closed their mutations. A longer
  copy could not restore them. A timely delivery ended the wait,
  preserving only the original discovery limit for path timing.
- Two fresh protected records with one match raced after lease expiry.
  The serialized test owner returned one delivery. Cancellation,
  channel retirement, idle expiry, a policy change or owner loss
  between opening and acceptance prevented dispatch. The unchanged
  frozen records exercised a shorter accepted invitation, Matched
  before Registered on the dialer and a listener delivery retry.

Twenty-five focused race runs passed. Tests exercised all statements
in the registration timing file. On macOS arm64 three runs measured
87–95 ns and zero allocations for a reusable acknowledgment followed
by a match after lease expiry, excluding setup, record opening and
dispatch. Root race tests, vet and changed-line lint passed. Six legacy
broker lint findings remain. The invitation and broker tests built for
amd64 and arm64 on Darwin, Linux and Windows. Hosted runs remain pending.

### Timed endpoint test design

**Independent high-effort design review passed for test-only handoff.**
Under §5.0 local timing, single delivery and preservation of constraints
are unaffected given independent trust, full hybrid setup, protected
local time and serialized ownership. Path integrity, replay protection,
close authentication, KCP privacy and availability remain degraded.
Treating a match or path as authority would defeat peer authentication.

- Use one clock through setup, first acceptance and path processing.
  Exercise protected replies through the shared in-memory endpoint.
  Recheck ownership, eligibility, policy and channel state at delivery.
- Test queued packets at expiry, repeated records and fresh retries,
  cancellation, delayed dispatch and separate routes behind one IP.
  Check both dispatch attempts and network effects. Never reset the
  punch or discovery deadline. Bound the kick by the remaining time.
- Leave live trust, final-record ordering, production dispatch and
  independent pre-release implementation review separate.

### Timed endpoint evidence

The in-memory endpoint test now uses the same deterministic clock
from the first setup flight through acceptance and path creation.
The test owner opens protected replies from the broker queue and
consumes the first delivery once. Two dial channels and one listener
channel preserved independent constraints behind the same IPv4 address.

- Each role queued a valid record before expiry. Processing at W or
  the earlier discovery limit produced no dispatch or outgoing packet.
  Cancellation before consumption and supersession after acceptance
  had the same result. Packet replay and a fresh retry of the same
  match were distinguished before handoff.
- A result queued at second 19 arrived at the owner at 21 after a
  20-second lease. Retrying with 25 ms left did not restart the punch.
  The dialer sent one HELLO and stopped at the original ten seconds.
  The listener rejected installation at equality without a kick.
  Both cases also passed with an earlier discovery cutoff.
- Both parties accepted a one-second invitation before expiry. After
  two seconds they established a path with the original constraints.
  A later delivery could not trigger a second dial.

Twenty-five focused endpoint race runs passed. The full broker package
passed under the race detector with 91.2% statement coverage. Root vet
and changed-line lint passed. Broker tests cross-compiled for Darwin,
Linux and Windows on amd64 and arm64. Native hosted results remain
pending. This test driver supplies synthetic trust and local ownership.
It enables no live registration or client path.

## RFC011 service operation history

**Independent high-effort design review passed for isolated ordering
before implementation.** Under RFC006 §5.0, exact correlation, replay
suppression and single execution are unaffected given trusted hybrid
channels, both proofs, fresh keys, protected clocks and serialized
ownership. Path reliability and availability are degraded. Accepting
a channel ID alone, discarding required history or treating uncertainty
as a refusal would defeat the guarantee.

- Bind history to the channel instance. Check channel lifetime after
  opening, including any retirement on the final record. Keep the
  channel and registry transitions serialized. No packet I/O in a
  transition. Test builds alone connect it to verified setup.
- Admit reordered creates within 256 positions. Keep a rejection
  floor without displacing older active registrations. Require the
  exact owner, reference and next number for mutation. Remember
  committed operation IDs, including definitive refusals, through
  channel retirement. Do not require monotonic operation IDs.
- Check retries before applying resource limits to new work. Accept
  only exact requests. Drop conflicts and unadmitted requests silently.
  Never issue a definitive refusal for a future mutation that might
  later be admitted. Return 08 for an identifiable lost outcome.
  Never revive a lease from a cached result. Terminal match recovery
  requires both the original request and separate delivery state.
- Test the negotiated limit up to 2²⁰ IDs per channel and a shared
  2²²-ID ceiling. Start with 200,000 recent results globally and
  1,024 per channel. Charge 1 KiB per result against independent
  192 MiB and 1 MiB budgets. Measure retained storage and allocations
  including indexes. Expire results 60 seconds from commit without
  extending on a hit. Bound sweep work and fail closed on rollback.
- Exercise ceiling and gap boundaries, missing outcomes, channel
  isolation, competition at capacity and fresh protected retries
  after 64 unrelated records. Live registry, match retention, quota
  fairness, timer scheduling and release review remain separate.

## RFC010 service invitation and RFC011 lease clocks

**Independent high-effort design review passed for isolated issuance
and timing before implementation.** Under §5.0 these local guarantees
are unaffected given protected service time, secure randomness and
authenticated role-bound requests. Availability can degrade. Accepting
an invitation as peer approval or owner authority defeats authentication.

- Validate original UTC bounds before applying service policy at
  receipt and the actual nonrenewable offer or channel cutoff. Keep
  elapsed time too. A broker channel starts at first issuance of Ready.
  Check again at commit after any delay. Never move the invitation end.
- Only the service generates the fresh nonzero instance. Keep its
  clock private and retirement shared by every copy. Check dial input
  without changing the binding. A missing or retired target differs
  from a known elapsed deadline. A clock fault proves neither expiry
  nor a remote outcome. Resolve retries before new issuance.
- A broker lease starts at successful commit. Floor the remaining
  grant to whole seconds. Test the 20-second to one-hour configured
  range, shorter grants, strict equality, independent deadlines and
  failed renewal preserving the last live lease. A relay can have a
  positive fractional remainder. Do not impose a broker lease on it.
- Keep registry ownership, atomic redemption, matching, service
  integration and independent implementation review separate.

### Lease and operation history evidence

Service tests covered 24 hours, truncation to a UTC second, delay from
receipt to commit, a stale instance after simulated restart, clock
rollback and entropy errors. A mismatched dial could not shorten the
listener's offer. Aliases shared retirement. A failed last-fraction
renewal preserved the existing lease until its strict cutoff.

Twenty-five focused race runs exercised lifetime and ordered mutation
tests. Lost Register, Refresh, Withdraw and refusal responses survived
64 intervening protected requests and replies. Both original records
were inadmissible at that point. A fresh retry recovered the exact
outcome once with the original commit time and a new ciphertext.
Competing channels shared one history limit. Expired results, pressure,
rollback, a consumed final record, reordered creates through gaps of
255 and 256 and the maximum counter did not permit repeat execution.

On macOS arm64 three runs measured 236–257 ns and three allocations for
a new refused request and 50–52 ns without allocation for a cache hit.
At 256 journals of 1,024 requests each, the shared byte cap retained
196,608 results. The measured heap after GC was 122.1–122.2 MiB.
Removing those results released 544 bytes per result. One journal of
2²⁰ operations and 1,024 recent results held 80.6 MiB. Retained ID maps
cost about 80–81 bytes per entry in these samples. These measurements
include the indexes and queues, exclude live keys and packet buffers
and do not bound peak RSS. Review aggregate limits with the registry
and setup measurements before integration.

The invitation and broker packages passed race tests, with broker
coverage at 92.0%. Root vet and changed-line lint passed. Test binaries
built for Darwin, Linux and Windows on amd64 and arm64. Native hosted
runs remain pending.

## RFC011 private service registry

**Independent high-effort design review passed before implementation.**
Under RFC006 §5.0 ownership, single execution and signaling protection
are unaffected with trusted hybrid channels, both proofs, fresh keys,
protected clocks, secure randomness, serialization and prompt disposal.
Classical assurance, the UDP path and availability are degraded. Giving
peer authority to a link, match or reference, or restoring ownership by
address alone, would defeat authentication.

- Serialize both sides and check channel bindings and observed tuples.
  Resolve retries, order and quotas before preparing random identifiers.
  Sample time again at commit and recheck both live channels and leases.
  Reject a final record that already retired its channel. No socket I/O
  under the registry lock.
- Accept either reusable role first. A one-time dial cannot wait.
  Check the exact listener instance and both dates. Distinguish a
  missing target from a known expired invitation. Reject self matches
  by full endpoint, class changes and competing same-role owners.
- Convert one waiting slot to two retained outcomes atomically.
  Require room on both sides. Reserve the match ID and invitation
  instance while either result survives. Check the entire original
  Register before recovering a match. An acknowledgment stops that
  participant's notifications. Exact operation retries can recover
  the result strictly before W, including after acknowledgment.
  Leave Matched out of the general reply cache. Never restore a slot.
- Start with 100,000 live plus retained entries, 256 live per IPv4
  address and 2,048 per /24. Bound channels at 4,096, live plus retained
  entries per channel at 256 and concurrent matches at 32,768 for
  testing. Check referenced deadlines without waiting for a sweep.
  Bound independent cleanup and preserve other channels on loss.
- Test competing redemptions, withdrawal and renewal races, outcome
  loss, eviction, expiry, restart and quota isolation. Live setup,
  scheduling, outbound retransmission, client trust and independent
  pre-release review remain separate gates.

### Service registry evidence

The private registry opened authenticated requests on real hybrid
test channels. Two redemption attempts for one link produced one
match. A losing withdrawal could not restore it. Refresh and withdrawal
races, issuer and dialer loss, binding after simulated restart and
expiry during preparation passed. Both reusable role orders preserved
the exact addresses, creation tuples, references and match ID.

A one-entry outcome cache evicted the listener's creation before
matching. Both participants still recovered the same result after
loss, including after one acknowledgment. At W each got 08. A wrong
instance, contradictory dates, an owner reference replaced by the
invitation instance and a second channel with the same observed
endpoint failed without displacing the waiting owner. The tests
exercised all eight refusal reasons, silence, channel exhaustion,
quota refusal, stale cleanup, and independent expiration batches.

Twenty-five focused race runs passed. The broker package passed with
92.3% coverage. Root vet, changed-line lint and broker test builds for
Darwin, Linux and Windows on amd64 and arm64 passed. Native hosted
runs remain pending.

Before outbound scheduling, three macOS arm64 runs held 111.8 MiB for
100,000 waiting registrations and 46.75 MiB for 65,536 recipients of
32,768 matches. Draining expired slots and reply caches took 42–46 ms
and 10–12 ms respectively. These heap samples use prepared channels,
a controlled clock and real protected requests. They exclude channel
setup, outbound queueing and physical I/O.

## RFC011 protected response dispatch and notification scheduling

**Independent high-effort design review passed for isolated delivery
before implementation.** Under RFC006 §5.0 signaling, replay checks,
ownership and single execution remain unaffected with independent
trust, dual proofs, fresh hybrid keys, protected clocks and serialized
disposal. Path assurance and availability remain degraded. A reply
cannot confer peer authority or restore a registration.

- Tie a single-use dispatch to the exact channel, route, operation,
  class and original timing. Recheck grant ownership and supersession
  before sealing and at final handoff. A refusal or withdrawal needs
  no live slot. Suppression cannot refund a sequence. Preserve one
  exact-fit final outbound record and retire its account synchronously.
- Keep at most 8,192 pending handoffs and 64 per channel with a local
  one-second queue limit for testing. Drop backpressure as loss.
  A retry gets fresh protection. Explicit recovery is distinct from
  unsolicited delivery. Only the first accepted match can start a
  path. Acknowledgment stops scheduled and queued notifications to
  that recipient. It cannot revoke the other side's result.
- Index at most one timer per pending recipient, at most 65,536 under
  these limits. After the initial send test seven retries at 250 ms,
  500 ms, 1, 2, 4, 8 and 8 seconds with up to 20% positive jitter.
  Recheck the 30-second limit from match commit. A delay cannot cause
  a burst of missed retries or move W. Remove timers on acknowledgment,
  exhaustion or retirement. Keep recoverable outcomes through W.
- Drive bounded batches with one cancellable timer owner. Check
  backlog, loss, independent quiet expiry, handoff races, delayed
  grants, final-record boundaries and extra queue memory. Leave live
  setup, socket dispatch, service quotas and fairness, configuration
  and independent release review separate.

### Dispatch and delivery evidence

A copied ticket handed off once. Expiry, supersession and withdrawal
invalidated pending grants. Advancing the shared clock during sealing
suppressed a reply without recovering the sequence or resetting idle.
A final exact-fit record retired its account. Loss, delayed processing,
queue pressure and acknowledgment preserved independent recovery.
A blocked output did not delay lease, match or idle expiry. Shutdown
and a failed clock retired both keys and all pending work. The timer
tests use the Go test clock. Assertions about a running registry take
its lock, including between simulated clock advances.

Twenty-five focused race runs passed. The broker race run reported
92.4% statement coverage. Root vet, changed-line lint, the tagged peer
integration race test and cross-builds of invitation and broker tests
for Darwin, Linux and Windows on amd64 and arm64 passed. The six legacy
broker lint findings remain. Hosted native runs are pending.

Three macOS arm64 samples held 50.37 MiB with 65,536 simultaneous
recipient timers for 32,768 matches. Filling 8,192 tickets and the
downstream queue added 5.53 MiB. With zero jitter, scheduling and
discarding all 458,752 retries took 185–192 ms in total. The slowest
round in each run took 27–31 ms. The 100,000 waiting slots held
111.8–111.9 MiB. Expiry sweeps took 38–43 ms for waiting registrations
and 9–11 ms for retained outcomes. These are isolated costs on a
controlled clock. They exclude contention, physical I/O and protection
of the discarded retries. Live dispatch and fairness remain gated.

## RFC011 client mutation ownership and protected replies

**Independent high-effort design review passed with the following
conditions before implementation.** Under RFC006 §5.0 signaling,
ownership, reply association and single delivery are unaffected with
independent hybrid trust, fresh keys, protected clocks, serialized
authorization and disposal. Availability and UDP path assurance remain
degraded. Trusting a match as a peer credential or bypassing enrollment
would defeat the required guarantees.

- Attach once per channel across all copies. Bind the verified service,
  endpoint role, route and socket generation, local address policy and
  a distinct local handle. Serialize revocation, time checks, opening,
  dispatch and cancellation. Use the authenticated prefix for lookup.
  Retire on loss of service authorization. Suppress results after inbound
  retirement. Suppressed sends spend sequences without gaining idle time.
- Test 256 independent live handles for a listener and a single dial on
  a dedicated channel. Keep at most 256 acknowledgment-only associations
  for up to 30 seconds. On overflow drop the oldest such association.
  An unknown or retired creation can never be delivered again. Freeze
  the entire first valid match even for late acknowledgment. Duplicates
  cannot move the cutoff. Drop contradictions after definitive creation
  refusal or confirmed withdrawal.
- Use independent creation and operation counters from one. Never wrap.
  Serialize mutations on each handle. Reuse the exact request only for
  loss. Try at most seven retransmissions with the notification backoff
  and original clocks. Keep match eligibility through the original wait
  on silence. Bound and stagger definitive retries separately. Require
  fresh application eligibility for new attempts. Do not assume a live
  one-time listener from a refusal.
- Keep mutation and delivery outcomes separate. A stale Refresh after
  match commit must allow the original Matched within its deadline,
  even after lease expiry. Stop on 08 with uncertainty. Unsupported
  refusal codes end only the exact pending operation's registration
  after authentication and exact framing. Stop local delivery on cancel
  immediately. Preserve the original withdrawal cutoffs separately.
  Never overlap a withdrawal with an unresolved mutation. A spent
  result ends withdrawal work and may only be acknowledged.
- Test authenticated loss and reordering across the record window,
  all refusal classes, saturation, fair scheduling, independent quiet
  expiry, cancellation, terminal retries and exhaustion. Test fixtures
  supply a verified service and local eligibility. Live trust, socket
  integration and independent release review are separate gates.

### Client mutation and delivery evidence

The private owner attaches once to a fresh client channel. Only the
test driver transfers a verified binding and issues single-use local
permissions for a specific service, registration and original clocks.
A copied permission, channel, acknowledgment or local handle cannot
start another operation. The tests exercise all eight refusal reasons,
counter exhaustion, unsupported codes, initial and renewal deadlines,
cancellation during a pending mutation and a maximum of three fresh
capacity or quota retries on the same live lease. New route selection,
rechecking the relationship and supplying a fresh permission remain
outside this component.

- Lost Registered, Refused, renewal, Withdrawn and Matched replies
  each recovered in a new record after 64 other registrations moved
  the window. Each recovered the original outcome and timing. The
  service history count stayed unchanged on retry.
- A match committed at second 19. The stale renewal refusal arrived
  first. The one-time listener still accepted the match at second 21
  after its 20-second lease. Sixteen concurrent authenticated copies
  produced one delivery. A first delivery after cancellation, timeout,
  unknown outcome or discovery or invitation expiry produced only
  acknowledgment permission. Conflicting repeats did not replace it.
- A full queue did not block cancellation or cleanup. Channel retirement
  during opening prevented dispatch. Expiry during sealing spent the
  sequence without extending idle time. At capacity, every listener
  renewed once. Receipt overflow preserved live work and could only
  lose the oldest opportunity for acknowledgment.

Twenty-five race runs passed for client ownership. The mutation tests
exercised every statement in the mutation file. Broker race coverage
reached 92.8% and root vet passed. Five macOS arm64 runs measured
303–309 KiB for 256 active registrations and 180–181 KiB for 256
terminal associations. Expiring those associations and preparing
256 simultaneous protected renewals took 164–186 µs. These samples
exclude network I/O, the service registry and durable trust.

## RFC011 service setup admission and channel installation

**Independent high-effort design review passed before implementation**
after separating cache charges, setting finite rates and defining
retry and retirement boundaries. Under RFC006 §5.0 role authentication,
confirmation, signaling and the forward secrecy objective are unaffected
given independent full trust, both proofs, fresh hybrid secrets, protected
endpoints and prompt disposal. Classical assurance and path availability
are degraded. Accepting a cookie, source address or Ready as evidence of
trust would defeat authentication.

Use one private owner per deployment and socket generation. Verify
exact layouts and sources. Use aligned one-second service clock windows.
Charge all tiers before work, including invalid requests of the expected
shape and all reply bytes. Reserve fixed counter arrays for sources and
/24 networks. Colliding indices share a budget and cannot reset it.
Two bursts can fall on either side of a window boundary.

| Test budget per window | Global | IPv4 | /24 |
| --- | --- | --- | --- |
| Probe | 4,096 | 32 | 256 |
| Client fragment including both cookie checks | 8,192 | 128 | 1,024 |
| Confirmation | 2,048 | 32 | 256 |
| Signing | 256 | 8 | 64 |
| Reply bytes | 4 MiB | 128 KiB | 1 MiB |

| Concurrent reservations | Global | IPv4 | /24 |
| --- | --- | --- | --- |
| Pending | 1,024 | 32 | 128 |
| Pending plus live channels | 4,096 | 256 | 1,024 |
| All retained attempts | 65,536 | 1,024 | 8,192 |

- Verify each fragment cookie. Only then reserve the attempt, unique
  channel ID, reassembly, work and future channel and history capacity.
  Count exact validated addresses separately from the rate arrays.
  The 8 MiB pending budget covers 1,265 C bytes and 6,774 cached S
  bytes per slot, at most 8,231,936 bytes. Charge 86 bytes each for
  expected F and Ready across 4,096 pending plus live channels,
  at most 704,512 bytes. Measure metadata and transient costs separately.
- Hold the original challenge and exact piece contents through S
  retries. Require matching pieces and complete F for the corresponding
  cached flight. Allow three sends of each flight with minimum waits
  of 250 and 500 ms from the previous handoff. Respect the original
  ten-second deadline, including cached Ready. No repeated signing,
  age reset or second installation. Serialize one transient flight,
  hand off detached bytes and keep no physical output queue here.
- At confirmation transfer traffic keys once under setup, registry
  and channel locks in that order. Recheck time, exact account and
  liveness after work and lock waits. No partial installation. A stale
  or invalid confirmation cannot evict an installed channel. Couple
  shutdown and clock failure to key disposal. Independently sweep
  bounded batches under idle and busy conditions.
- Suppress new challenges for reserved IDs. Retain both identifiers
  through channel ownership and at least 120 monotonic seconds after
  first admission. This covers identical replay across the maximum
  existing cookie key lifetime. After forgetting, a different challenge
  requires a fresh exchange and confirmation. No permanent reuse
  detection is claimed. Clients always choose fresh attempts and keys.
- Exercise boundary bursts, collisions, pressure at every tier, retries,
  conflicting pieces, rotation, restart, concurrent retirement and
  protected handoff. Live enrollment, socket integration, production
  sizing and independent implementation review remain separate.

### Setup admission and installation evidence

Real hybrid exchanges exercised paced retries of both broker flights.
Sixteen competing confirmations installed one account. After loss of
the first Ready the client recovered identical bytes, registered
immediately and recovered that Ready again without changing clocks,
sequences, replay state or ownership. Invalid confirmations, changed
sources and challenges, cache expiry, registry rejection, a failed
clock and cancellation before handoff produced no partial installation.
Restart rejected the old cookie. Reissuing a different challenge for
the same Probe could not authenticate an earlier confirmation.

The tests exercised both sides of window boundaries, counter collisions,
source port changes, signature and reply pressure, retention exhaustion,
late confirmations, independent expiry over multiple batches and
shutdown. A cleanup pass that waited for the registry and channel locks
rechecked time before deciding idle expiry. Twenty-five focused race
runs passed. The broker race run reached 92.3% coverage. Root vet and
cross-builds of broker tests for Darwin, Linux and Windows on amd64 and
arm64 passed. Hosted runs remain pending.

Three macOS arm64 samples used distinct addresses and networks with a
controlled clock. The baseline includes the signer and fixed rate tables.
The timed fills include synthetic client work. Retained heap measures
the service after the clients released their attempts. The three rows
are separate workloads. Cache limits count wire bytes. Heap includes
metadata, allocation rounding and accounting structures as well.

| Workload | Retained heap | Fill | Expiry sweep |
| --- | --- | --- | --- |
| 1,024 pending confirmations | 10.52–10.55 MiB | 493–515 ms | 0.19–0.35 ms |
| 4,096 installed channels | 6.70–6.72 MiB | 2.79–2.82 s | 1.19–1.20 ms |
| 65,536 retired attempt IDs | 39.60 MiB | 3.91–4.07 s | 13.7–17.6 ms |

## RFC011 protected operation admission and response capacity

**Independent high-effort design review passed for isolated work
before implementation.** Under RFC006 §5.0 signaling protection,
authentication, replay checks, ownership and single execution are
unaffected with independent trust, both proofs, fresh hybrid keys,
protected endpoints and clocks and prompt disposal. Classical assurance
and availability remain degraded. Taking a source, ID or allowance as
authentication would defeat the required checks.

- Check the full route and selected channel before opening. Charge
  candidate records at fixed source indices before cryptographic work.
  Forged input cannot spend authenticated allowances. After replay,
  opening, decoding and current ownership checks, charge authenticated
  work before any mutation, history allocation or acknowledgment.
  Check every applicable limit before spending the shared allowance.
- Test aligned one-second budgets independent of setup. For candidate
  records use 65,536 globally, 2,048 per IP and 8,192 per /24. Separate
  Register from Refresh, Withdraw and acknowledgment. Allow each class
  32,768 globally, 1,024 per IP, 4,096 per /24 and 512 per channel.
  Limit each exact creation to 16 per class. Keep at most 1,024
  admitted creation counters per channel per window.
- Reserve half of the 8,192 service and 64 per-channel queue positions
  for renewal and withdrawal responses. Limit each creation to two
  queued tickets per class across window changes. Derive class from
  the authenticated request. Include both recipients, scheduled retries
  and explicit pulls in ordinary work. Release charges with the ticket.
- Before sealing charge actual wire bytes against 16 MiB globally,
  512 KiB per IP, 2 MiB per /24 and 128 KiB per channel per second.
  Reserve half at every scope for renewals and withdrawals. Excess
  admission or backpressure means silence. Preserve committed outcomes.
  Never synthesize a definitive refusal for an uncertain request.
- Test contention, loss and recovery under pressure. Shared pre-open
  limits remain lossy. Post-open isolation applies only while required
  history has room. **Integration sizing remains open.** With 100,000
  initial registrations and 30-second renewals, the 2²²-ID budget can
  fill in about 21 minutes without retirement. Measure sustained load
  before choosing production rates and channel lifetime. Never evict
  required IDs to maintain throughput. Live I/O and release review
  remain separate gates.

### Operation admission evidence

Changed source, unknown channel, malformed operation, bad tag and
replay tests kept authenticated allowances separate from candidate
work. An authenticated request exceeding its quota spent its sequence
without creating history. Its fresh retry could commit later. Saturated
registration queues, per-creation work and a shared IPv4 mapping still
permitted independent renewal and withdrawal. Exceeding the byte limit
lost a handoff with no new seal or second mutation. A rate-window change
could not free a retained ticket. A failed clock closed admission.

Twenty-five focused race runs, broker race tests with 92.4% coverage,
root vet and broker test builds for Darwin, Linux and Windows on amd64
and arm64 passed. The preceding setup service also passed the full
root race suite and changed-line lint.

- At default limits, 400 prepared channels each held 250 registrations.
  Thirty staggered cohorts renewed every 30 seconds. Both endpoints
  protected and opened their traffic. At simulated second 1,258 the
  service rejected new work at 4,194,304 committed operations.
  All 100,000 slots remained, and a retry recovered the latest renewal.
  The additional heap measured 409.1 MiB on macOS arm64. The fill took
  13.36 seconds of real time. This excludes network I/O and the periodic
  timer driver. **Do not enable these provisional limits in production.**
  Size history together with channel age, workload and admission rates.
- Three isolated capacity runs raised the shared input rates to fill
  the registry at one simulated instant. Waiting slots held 115.4–115.5
  MiB. The matched workload held 52.74 MiB. Filling the ordinary half of
  the queue added 2.92 MiB. Scheduling and dropping 458,752 notifications
  took 280–350 ms. The slowest simultaneous round took 54–85 ms.

## RFC011 client setup retries and test endpoint exchange

**Independent high-effort design review passed before implementation.**
Under RFC006 §5.0 service authentication, confirmation, signaling
protection, replay checks, single delivery and the forward secrecy
objective are unaffected given independent full trust, mandatory
proofs, fresh hybrid keys, protected clocks and prompt disposal.
Classical assurance, path assurance and availability are degraded.
Accepting a source, Cookie, Ready or match as trust or restoring old
keys on recovery would defeat the required guarantees.

- Bind one setup to its local socket generation, role, broker and
  prior full approval. Test up to 256 independently cancellable waits
  on one listener setup. Give each outbound dial a dedicated endpoint.
  Reserve the attempt before starting. The last cancellation retires
  incomplete work. Never let a stale completion install a channel.
- Retry the exact whole current Probe, ClientHello or confirmation.
  Allow three sends per flight. Test client waits of 500 ms and one
  second plus 0–20% jitter sampled once. This leaves time for the
  later broker handoff and its 250 and 500 ms minimum intervals.
  Schedule from handoff or later completion. Keep waiting for the
  reply after the third send. No burst or extension of setup, age,
  idle or discovery. Check time during silence and continual input.
- Preserve selected challenges and reassembly state on ignored input.
  Distinguish a terminal discarded attempt from a rejected datagram.
  After Ready recheck the current approved full pin, route, constraints,
  role, attempt and cancellation before test-only key transfer or
  service ID derivation. Dispose of any lost adoption. No live trust
  or service enrollment is covered.
- Serialize datagram writes using the original absolute cutoffs and
  cancellation, including between fragments. Check again after I/O
  and before publication. Do not hold a protocol lock over I/O.
  A packet handed to UDP can have an uncertain outcome. No production
  write scheduling or revocation guarantee is claimed.
- Connect the private components only in tests. Use the existing
  endpoint reader, the setup service and each ticket's own destination.
  Test loss, reordering, wrong sources and attempts, independent dial
  shutdown, service recovery and blocked writes. Reject real loopback
  match destinations. Use controlled public mappings for positive
  cases. Keep live path dispatch and release review separate.

### Client timer and endpoint evidence

The client repeats complete flights within the original ten seconds.
With one datagram lost in every setup direction, the two sides kept
the selected challenge, completed both fragment sets and installed one
channel. Tests covered original Confirm and Ready clocks, delayed and
unrelated input, wrong sources, oversized packets and writer contention.
Canceling a blocked setup left an independent path writer running.

The test adapters used one listener channel for up to 256 simultaneous
waiters and independent channels and sockets for two dials. Pin, role,
endpoint and constraint changes before adoption prevented publication.
The adapters use synthetic prior approvals. They exercise no persistent
enrollment. Loss of a grant and one recipient's ACK required fresh
records without a second registration or delivery. A service restart
at the same address lost the old link. A fresh setup on the existing
reader inherited no rights. Controlled public addresses allowed both
uses. Real UDP loopback exercised registration, withdrawal and rejection
of both loopback matches before admission.

Twenty-five focused race runs passed. The broker package passed the race
detector at 92.4% statement coverage and vet. Its test binaries built
for Darwin, Linux and Windows on amd64 and arm64. Native hosted runs,
live scheduling, trust transactions and application integration remain
open. No public caller changed.

## Shared service endpoint associations

**Independent high-effort design review passed before implementation.**
Under RFC006 §5.0 canonical parsing, role separation and preservation
of each digest constraint are unaffected. Treating a matching address
as trust would defeat enrollment.

- Use a comparable canonical key with scheme, host, explicit port and
  exact routed path. Store no query in this key. Require exact spelling
  when reopening stored keys. A standalone address holds a separate
  optional digest. An all-zero digest still constrains the result.
- Require an explicit role. Allow manual discovery without a digest.
  Require one exact versioned digest on import. Normalize permitted
  aliases only on standalone input. Preserve the existing WebSocket
  defaults, A-label validation and escaped path bytes. Reject legacy
  keys, insecure flags, unknown fields, invalid ports and zones.
- Test a provisional 4,096 ASCII bytes for both raw and normalized
  standalone addresses. Preserve RFC010's separate 512-byte limit
  and exact spelling for invitation endpoints. Test equivalence,
  distinct routes, rejection, size boundaries and frozen invitations.
  Check resource use and round trips.
- Keep carrier behavior and trust separate. Before a live switch verify
  the actual WebSocket request target retains routed bytes and omits
  the digest. Review deployment pin and replacement transactions
  independently.

### Service address evidence

The standalone and invitation parsers share host, path and digest
checks. Standalone normalization retained scheme, port and escaped
routing distinctions. Saved keys rejected aliases and queries. Omitted
and present-zero digests stayed distinct. Every existing invitation
fixture, including `relay.cutoff`, produced the same standalone
constraint and canonical key without a change to its wire bytes.

Twenty-five race runs passed at 100% statement coverage in serviceaddr
and 96.1% in invitation. Both address fuzz targets ran for 45 seconds.
Vet and package lint passed. Three macOS arm64 runs measured 372–385 ns
and 560 B allocated for a normalized routed address with a constraint.
At the 4,096-byte maximum they measured 3.45–3.51 µs and 12,660 B.
The preceding broker step also passed the full root race suite, vet and
changed-line lint. No carrier or client switched.

## Shared deployment pin table

**Independent high-effort design review passed for the isolated model
and plaintext codec.** Under RFC006 §5.0 pin continuity and role
separation are unaffected given independent verification, protected
storage and fresh proof of the requested role. Treating decoded data,
a candidate or an address as authority would defeat trust.

- Use a stable nonzero 16-byte local installation reference independent
  of the endpoint, pin, fingerprint and service IDs. Require a complete
  canonical identity and a nonzero revision. Associate one or more exact
  endpoint keys with each reference. Reject duplicate identities or
  keys, reassignment, dangling references and unassociated pins.
  No deletion, preferences, approvals, credentials or role rights.
- Recheck the exact reference, revision, full pin and endpoint binding
  including absence. Enroll at revision one. Ordinary use must match
  the complete current identity. Attaching a new authenticated endpoint
  preserves that revision. Recheck unchanged bindings without a write.
  Explicit replacement changes the full pin and increments the revision
  without wrap. Preserve independent bindings and installations.
  The maintainer approved replacement through an unbound endpoint
  for an explicitly selected installation. Recheck absence and attach
  the proven endpoint atomically with the replacement pin.
- Private version 1 uses a byte followed by two big-endian 16-bit
  counts. Sort installations by reference. Each contains the reference,
  an eight-byte revision and the RFC007 pin. Sort associations by key
  bytes independently of length. Encode a two-byte length, canonical
  query-free ASCII key and reference. The empty image is five bytes.
  Test up to 16 installations and 32 associations, or 163,813 bytes.
  Test stale revisions even across a return to an earlier identity,
  both roles, malformed state, canonical order and measured bounds.
- A table snapshot is a value precondition only. It cannot establish
  ownership, protect against rollback or authorize a mutation. Review
  sealing, context lifetime, transactional rechecks, cancellation,
  role proofs, replacement and adoption separately before use. Prevent
  stale callbacks, fence uncertain storage and preserve peer state.

### Deployment table evidence

The tests decoded the approved `core.identity` bytes in a table built
independently of the encoder and compared exact output. They covered
both signing keys, concurrent snapshots, return to an earlier identity,
an endpoint assigned to another installation, refused attachment at
capacity, changed bindings before replacement, malformed entries,
redaction and canonical ordering. Twenty-five race runs passed with
97.8% statement coverage. Vet, package lint and 717,526 fuzz executions
passed. At 163,813 plaintext bytes three macOS arm64 runs measured
30.0–31.4 µs and 298,283 B allocated for encoding and 299–303 µs and
519,247–519,251 B for decoding.

## Protected client deployment pins

**Independent high-effort design review passed for the isolated
physical store.** Under RFC006 §5.0 confidentiality, structural
integrity, identity binding and role separation are unaffected given
protected storage and host, independent randomness, symmetric protection
and verification of both public keys. Authorization from an address,
association, action or stored value alone would defeat trust.

- Supersede the private layout with `03 01 01 04`. Require a tenth
  leaf `services` of 45 to 163,853 bytes including nonce and tag.
  Check sizes before the KDF. Authenticate the complete table with
  purpose, layout, store ID, salt, full local identity and table
  version 1. Validate before writable promotion and again under
  exclusion. Reject earlier or partial layouts without a write.
- Keep the verified immutable table in the shared store context.
  Include all ten leaves in the writer's image comparison for every
  operation. Keep the peer ledger and its live witnesses separate.
  A service mutation cannot change sealed peers or contacts. Memory
  mode starts with an independent empty table. No fallback.
- Bind each snapshot to the unique open lifetime. Under serialization
  recheck the active key, scope, exact value, association and deadline
  through the final decision. Commit pin and endpoint together. Never
  publish before success or roll back a winner on late cancellation.
  An ambiguous commit fences all aliases. Test failures, process exit,
  competing writes, revocation and full tables on 4, 16 and 64 KiB pages.
- Length is visible. Physical erasure is not guaranteed. Between opens
  an older authentic service leaf, including one from a divergent copy
  sharing the same keys and header, can be restored independently.
  The writer's image only protects its open lifetime. Revisit this
  isolation before adding dependent persistent service state.
- Keep approval, proof and commit-point enforcement, both roles'
  invalidation and adoption under a future single trust coordinator.
  Test-only mutations confer no live service authority.

### Deployment storage evidence

The sealed and memory stores rejected stale operations across aliases
and open lifetimes. For replacement through a new endpoint, a competing
association either won the whole endpoint or lost. A delayed deadline
and cancellation before the transaction decision left the pin intact.
After a successful decision cancellation exposed no result but retained
the committed change. Both outcomes of an uncertain commit disabled
all owner aliases. Subprocess exits before and after the write showed
the complete old or new state across two reopens.

Tests checked exact associated data, corrupt and malformed seals, older
layouts and a valid stale ciphertext during an open lifetime. Changing
a service pin left peer ciphertext and outstanding check witnesses
intact. Peer transactions left service ciphertext unchanged.

The engine race suite passed at 88.5% statement coverage. One hundred
incognito and five persistent race repetitions, tagged peer integration,
root vet, changed-line lint and workflow lint passed. Test binaries
built for Darwin, Linux and Windows on amd64 and arm64. The native
workflow includes service pins and invitation endpoints. Hosted results
are pending.

At maximum service and peer table sizes, 4 and 16 KiB Bolt pages took
1 MiB and 64 KiB pages took 2 MiB on macOS arm64. Paired rewrites of
both tables, reopen and offline revocation succeeded within 4 MiB.
One hundred replacements with the service table full and no peer rows
averaged 537 ns and 1,520 B allocated in memory and 7.81 ms and
683,796 B sealed. These figures exclude network and approval time.

## Deployment approval and channel ownership

**Independent high-effort design review passed for both isolated
stages.** Under RFC006 §5.0 enrollment, pin continuity, role separation
and single-winner adoption are unaffected given independent approval,
protected state, fresh hybrid exchanges, both proofs, Finished and
prompt disposal. Classical and TLS assurance and availability can
degrade. An address, candidate, PSK, old pin or Ready granting channel
rights alone would defeat service authentication.

- Serialize under the shared open context. Read the pin before setup.
  Bind an opaque local ticket to the exact installation, address,
  service role, dial or listener operation, full identity constraints,
  pin revision, binding and lifetime. Require transport and role to
  agree. Reject background enrollment and replacement. Keep independent
  provisioning separate from every untrusted constraint.
- A verified unknown identity can produce a candidate only. Dispose
  of discovery before asking for approval. Compare the whole identity,
  consume a response once and start a fresh generation on success.
  Require explicit independent approval before replacement setup.
  Keep prompts free of transport state. Test up to 64 pending requests
  including prompts. Use a two-minute test prompt limit. Bound each
  setup separately at 10 seconds for broker and 30 for relay. Earlier
  operation limits win. Ignore delayed timers from former generations.
- Check active credentials, scope, context, clocks, exact snapshot and
  all constraints after waits. Stage a trial table change before relay
  token release or broker confirmation. Reject duplicate identities,
  exhausted revisions and capacity conflicts early. Reserve one of 256
  prospective or active grants before release. Never extend setup.
- Recheck at validated Registered or authenticated Ready. Before this
  decision only the trusted relay can use provisional registration and
  only a fresh, explicitly requested route on replacement. A broker
  gets no service ID for routing or RID before commit. Keep the exact
  winning channel and its original clocks. Detach setup cancellation
  on success. A failed provisional exchange can have an unknown outcome.
- Retire conflicting work inside every successful transaction, even on
  late cancellation. Include both roles at the affected installation,
  other attempts relying on an unbound key and contenders for the same
  candidate identity. Preserve independent grants and peer state.
  Fence all grants and pending tickets at shutdown or uncertain commit.
  Check races, failure injection, lifetime and capacity limits.
- Only test fixtures supply independent trust and protocol events here.
  Real proof adapters, user decisions, delegation, registration, I/O,
  channel closure, dispatch and release review remain separate gates.

### Approval and adoption evidence

Private owner tests used synthetic proof, approval, Registered and
Ready events. Both roles contended for enrollment, replacement and the
last grant slot. A copied question could start only one fresh setup.
Unknown candidates, zero or conflicting constraints, changed targets,
old invitation reuse on replacement, wrong roles and delayed replies
failed closed. A retry did not move the first Confirm. The store checked
the earlier of the setup, idle and age limits or the accepted relay
cutoff, including UTC jumps during a decision.

Real Bolt writes tied a previously unbound broker endpoint to the new
pin in one transaction. The peer pairing and old endpoint associations
survived. Late cancellation suppressed handoff while retiring both old
roles. Both possible uncertain outcomes fenced all aliases, including
uncertainty from a peer write. No attempt or grant survived reopen.

One hundred in-memory race runs and repeated sealed-store races passed.
Test binaries built for Darwin, Linux and Windows on amd64 and arm64.
On macOS arm64, discovery through approval took 4.05–4.45 µs and
7,064 B allocated. With 255 grants held, one known broker setup through
ID lookup and release took 3.96–4.06 µs and 4,233 B allocated. Neither
measurement includes network, actual proofs, user time or disk access.

## Broker proof and pin handoff

**Independent high-effort design review passed for two test stages.**
Under RFC006 §5.0, service authentication, pin continuity, role
separation, signaling, confirmation, forward secrecy and single-winner
adoption are unaffected given independent approval, protected local
state, both proofs, Finished, fresh keys and timely disposal. Classical
and path assurance and availability can degrade. A synthetic fallback
or a candidate, address, Cookie, Ready or stale grant authorizing
another exchange would defeat service authentication.

- Stage A exposes opaque engine handles only under the integration tag
  in a test binary. Use one serialized test owner, literal IPv4 targets
  and synthetic independent decisions. Read trust before Probe. Bind
  setup once to the exact installation, constrained endpoint, dial or
  listener role, both addresses, socket generation and wire attempt.
  Retain the operation context independently of each attempt. Include
  store waits in the original deadline. Never keep a network exchange
  open during a decision.
- Stage B uses the real broker exchange. Pause immediately after both
  proofs and Finished. Clear the prior flight and retry schedule.
  Permit no synthetic transfer or retry while paused. Resume once,
  after owner approval and reservation. Preserve the exact first
  Confirm time through Ready and transfer. Recheck before retries.
  Only a trusted tagged adapter may submit the verified events from
  this same setup. Raw event fields alone establish no wire provenance.
- At authenticated Ready, check the channel and all four clamped
  limits. Transfer keys once and release a broker ID only after the
  commit. Check idle as well as age and bind every check to this exact
  grant, setup and channel. Keep endpoint and setup locks free during
  storage waits. Observe cancellation and route loss through decision
  and publication. Retire stale keys and grants. Preserve peer paths.
- Exercise changed routes, cancellation, stale or copied evidence,
  discovery without Confirm, failed proof, lost Ready, replacement,
  sealed reopen, memory UDP and controlled loopback. Registration,
  live dispatch and revocation after writer waits, application switches
  and independent implementation review remain separate gates.

### Broker proof and pin evidence

The tagged test adapter completed both roles of KBRK over memory UDP
and real loopback. Discovery sent no Confirm. Approval used a fresh
attempt. Both proofs, Finished, Ready and all four negotiated limits
were mandatory. A lost Ready produced the identical Confirm, preserved
its first origin and left both endpoints with matching keys. A stale
Ready could neither win a pin race nor attach to a fresh exchange.
The static fixture could not take these keys. Tests of cancellation,
route changes, replacement through a new endpoint and sealed reopen
preserved peer socket traffic.

Repeated race runs passed, including the frozen vectors with and without
the integration tag. A test initially read keys concurrently with idle
retirement. It now checks them under the channel locks. Root race, vet
and changed-line lint passed through the isolated adoption stage.
Tagged vet and changed-line lint, workflow lint and six platform builds
passed. Native hosted runs remain pending.

Across three samples of 200 known-broker setups on macOS arm64,
both roles together took 0.77–0.83 ms in memory and 0.75–0.81 ms
with the sealed store. Allocations were about 248–250 and 279–282
decimal kB respectively. This includes both proofs, in-memory UDP,
pin checks, key transfer and grant retirement. It excludes initial
enrollment, database open and socket creation.

## Broker channel activation and protected dispatch

**Independent high-effort design review passed for the following
isolated stages.** Under RFC006 §5.0 service authentication, pin
continuity, role isolation, signaling protection, replay checks,
operation correlation and single delivery remain unaffected given
independent full verification, mandatory hybrid proofs, fresh keys,
protected local state and clocks and timely disposal. Classical and
path assurance and availability may degrade. Releasing a RID or
delivering a match under stale authority or letting a match authenticate
a peer would defeat required guarantees.

- Test-only engine activation binds one original grant, exact exchange,
  role, addresses, socket generation, mapping, first Confirm, channel,
  limits and service ID. Keep the initial service ID lookup separate
  from active checks. Use irrevocable signals and a captured signer
  lifetime. Cancel conflicting setups first. Batch old grants behind a
  short shared lock, including shutdown and uncertainty. The store
  takes the write side under its lock. The channel takes the read side
  under its lock. Never take either owner lock from this gate. Perform
  signer checks, hashing, cancellation and I/O outside it.
- Bind the verified channel directly to one client owner with a fixed
  local policy before any record is accessible. Map each role explicitly.
  Check authority synchronously after sealing or authenticated opening,
  before owner mutation and publication including handles, acknowledgments
  and matches. Sample time and loss signals at the decision. Do not
  depend on asynchronous cleanup to prevent stale delivery.
- Reserve the bounded writer before selecting and sealing one operation.
  Keep the one-second cap and earlier cutoffs through contention.
  Recheck pending authority before waiting for Confirm writes and its
  original context and endpoint at handoff. Keep disk, callbacks and
  joins out of the writer. No network waits under the protocol locks.
  Fence cancellation before writer release. A suppressed seal burns
  its sequence without renewing idle. A failed committed write has an
  uncertain outcome. Stop any orphaned registration immediately.
- Retire on hard age or current idle, even in silence. Resample activity
  under the channel lock. Wake on grant, channel and socket loss. Cancel
  and join any old broker reader before releasing the socket reservation.
  Preserve independent paths and deployments.
- Test races, late packets, loss during writer waits, failed writes,
  renewal, exhaustion, independent listener handles, dedicated dial
  sockets, terminal clocks and local policy. Use synthetic registration
  permissions and RIDs only. RFC010 credential issuance, coalescing,
  peer admission through KCP, caller switches and independent release
  review remain separate gates.

### Broker activation and dispatch evidence

The tagged client exercised authenticated registrations, loss and
reordering, renewal across the initial idle cutoff, withdrawal, late
match acknowledgment and separate dial sockets. Replacement interrupted
a queued writer without consuming a record. A cancellation after sealing
spent the sequence without extending idle. A reply delivered before a
failed write returned could not publish or leave a retrying handle.
Controlled physical loopback matches still failed the local address
check. No peer path was started.

Twenty focused race runs, three untagged broker runs, two tagged
engine and broker runs, broker vet, changed-line lint and tagged test
builds on six OS and architecture pairs passed. Hosted native runs
remain pending. Three 500 ms samples on macOS arm64 took 11.27–11.49 µs
and 288 bytes in five allocations to reserve the writer, recheck the
active grant and scan 256 live registrations with no operation due.
The measurement excludes setup and initial registration.

## One-time invitations over the protected broker channel

**Independent high-effort design review passed for tagged tests under
the following conditions.** Under RFC006 §5.0 service authentication,
signaling confidentiality, role separation, replay checks and single
redemption remain unaffected given independent complete pin verification,
both proofs, hybrid confirmation, fresh keys, protected local state and
clocks and timely disposal. Availability and path assurance can degrade.
A leaked link can cost a match. Allowing it to approve an identity,
override a constraint or restore a spent listener would defeat the design.

- Derive only the RFC010 RID using the existing MAC and frozen vectors.
  Keep the token in the invitation owner. Require the verified channel,
  service ID, exact role and deployment before generation or derivation.
  Recheck authority at send and share. Keep the link, inviter digest
  and token out of broker traffic and diagnostics.
- Issue from the same active local identity. Validate the chosen lifetime
  before any shortening. Account for the different Confirm and Ready
  origins. Preserve the original wall and elapsed window. Keep invitation,
  renewable lease, notification and discovery limits distinct.
- Parse before dialing. Bind the exact store, selected installation,
  explicit dial role, endpoint and deployment constraint to one setup.
  Reject self and known conflicts before Probe. Preserve independent
  expectations, including a present all-zero digest. No import can
  enroll a service. Do not enable other route selectors in this step.
- Install the ticket or local expectations on the exact task before a
  reply can arrive. Consume a pending use on failure. Discard the dial
  token after deriving the RID. Erase issuer tickets on cancellation,
  lease loss, finish and retirement. Permit intentional sharing only
  on the live accepted listener, with its bound instance and expiry.
  Keep bounded correlation for a possible earlier match. Carry the
  original expectations only with timely first delivery.
- Test malformed links, delayed Ready, clock rollback, short leases,
  exact cutoffs, competing redemption, copied handles, loss, replacement,
  early replies and redaction. Use the existing handle and link limits.
  Automatic scheduling, paired routes, peer admission through KCP,
  caller switches and independent implementation review remain separate.

### Protected invitation evidence

The tagged adapter issued fresh links after channel activation and
compared the service's decoded Register with the client's request. Only
the RID was sent as a credential. Frozen UDP link and RID vectors passed
without changes. Self, malformed links, a conflicting endpoint or peer,
expiry and an unverified installation failed before Probe. One order
could not move to another setup, store or channel. Two concurrent dials
produced one match and one refusal.

The tests covered different Confirm and Ready origins, a shorter service
cutoff, renewal without changing the link, lost replies, cancellation,
replacement, uncertainty after a failed committed write and delayed
matches. A lease ending preserved bounded delivery only. Cancellation
and invitation expiry allowed acknowledgment only. A first timely match
carried the original inviter digest and any full constraint by value.

Twenty-five invitation race runs and two complete broker race runs in
each build mode passed. Tagged vet, changed-line lint, workflow lint
and tagged test builds on six platform pairs passed. Hosted native
results remain pending. On macOS arm64 three 500 ms samples of explicit
sharing and local import with 256 live listeners took 1.75–1.81 µs
and 3,368 bytes in 32 allocations. This excludes setup and network
work. The manual driver still serializes replies at first publication.
It is unsuitable for continuous registration service.

## Automatic registration scheduling and local results

**Independent high-effort design review passed for tagged tests subject
to the conditions below.** Under RFC006 §5.0 broker trust, protected
signaling, replay checks, operation ownership, single redemption and
delivery and local constraints remain unaffected given independent full
verification, both proofs, hybrid confirmation, fresh keys, protected
state and clocks, timely disposal and live checks at acceptance and use.
Reachability and classical path assurance can degrade. Timing, size and
address observations remain as in §12. A stale lease, ACK, link or spent
result authorizing a peer or reopening an attempt would defeat the design.

- Keep manual and automatic consumers exclusive. A blocked Register
  must not delay a different match across its cutoff. Prepare local
  state before sending. Allow early replies on the original clocks.
  Publish only the exact new handle on send success. On failed handoff
  discard unpublished results, stop orphan work and preserve at most
  bounded acknowledgment eligibility.
- Separate live lease status, definitive or uncertain settlement, first
  match delivery and ACK history. Check live status synchronously.
  Capture reason and operation before wakeup. An unconfirmed withdrawal
  is uncertain. Stale renewal may leave a delivery wait. Cancellation
  must wake immediately.
- Reserve capacity before deriving or retaining a RID. Count live and
  unclaimed results together against 256 slots. Keep one consumable
  result per owner with immutable local constraints. Recheck grant,
  handle, channel, mapping, policy, destination, cancellation and the
  earlier of discovery and ten seconds from original match acceptance.
  Never extend clocks or reapply the invitation cutoff after timely
  acceptance. Clear on take, abandonment, expiry or retirement.
- One bounded writer with the original one-second and earlier cutoffs.
  Select pending ACKs and mutations after reservation. Rotate fairly,
  coalesce duplicates and preserve receipt expiry order. Keep the reader
  free of write waits. Independently sweep silence and expired status,
  including during contention. Use distinct wakes. Join workers and
  in-flight operations before releasing listener ownership.
- Test isolation under loss, saturation, a blocked writer across another
  result's cutoff, early terminal responses, alien handles, all refusal
  classes, exact clocks, grant replacement and competing final actions.
  Actual path dispatch, paired eligibility, public error and API changes,
  budget freeze and release review remain separate gates.

### Automatic registration and local result evidence

The tagged automatic driver uses one reader, one writer scheduler and an
independent expiry sweep. One issuer may wait alongside the scheduler.
A blocked registration did not prevent acceptance of another invitation
at 300 ms, or change its timestamp when taken after invitation expiry.
Early matches and refusals stayed private until successful publication.
Socket error, cancellation and retirement erased unpublished matches.
The manual reader and writer could not compete with automatic processing.

Tests covered all refusal codes, withdrawal uncertainty, stale renewal
and a delayed match at second 21 after a 20-second lease. Silence sent
the initial request and seven retries. Expiry worked without traffic and
during contention. A duplicate replaced the ACK permission during a
writer wait without moving the deadline. Two withdrawals progressed
during continuous duplicates across 256 pending receipts. The ACK cursor
retains only a creation number. Immediate reservation errors consumed no
operation IDs. Replacement disposed of keys and queued results while the
other client's match remained available. Listener retirement joined
active work and left the independent packet queue usable.

Twenty-five scheduler race runs and two complete broker race runs in
each mode passed. Broker vet and changed-line lint passed. On macOS arm64
three 500 ms samples scanned 256 live invitations in 11.59–11.78 µs per
scan with zero allocations, excluding setup and I/O. The separate result
and receipt budgets remain provisional. These checks exercise private
code only. Hosted native tests and release review remain pending.

## Authenticated invitation handoff to RFC008 and KCP

**Independent high-effort design review passed for tagged testing**
after specifying cancellation and the handoff points. Under RFC006
§5.0, protected signaling, single delivery and redemption, local policy,
clocks and captured constraints remain unaffected with independently
verified hybrid identities, both proofs, fresh keys, protected state,
timely disposal and current authorization. UDP path integrity, replay
protection, path closure, KCP privacy and delivery can degrade. Treat
the stream as untrusted. An exposed invitation can cost one match.
Granting peer trust from the path, source, invitation or broker, losing
a constraint or launching from stale authority would defeat the design.

- Consume a published match into bounded local work for this exact
  automatic owner. Before dispatch recheck the current grant, channel,
  driver, role, mapping, peer policy, context and original punch and
  discovery limits after waits. A timely match ends invitation timing.
  Keep cancellation of an attempt separate from registration closure.
- One persistent listener per listener endpoint. One attempt per dial
  endpoint. No additional socket readers. Give each one-time listener
  match its own route and slot. Reserve the shared writer before
  installation. Bound the wait and one-byte kick together by one second
  and any earlier cutoff. Spend the kick only at dispatch. No protocol
  locks over I/O or random generation. Fence cancellation before release.
- At installation and admission, check three close-only signals from
  the caller, channel and grant. Channel retirement can precede grant
  closure. Apply earlier channel hard and conservative idle deadlines.
  Do not attach the temporary dispatch context to admission. Retire
  the exact slot on abandonment. Insertion freezes the association.
  Require the live claim for INIT retries. Never change a path's
  captured constraints or deadlines on admission loss.
- Dial through the dedicated packet queue. Check authority after writer
  waits and at the final handoff after DialBroker. Dispose of a failed
  unpublished path and socket. On success detach all setup references
  and callbacks before KCP. A later signaling loss cannot close it.
- Carry the channel, creation, registration reference, match, invitation
  instance, explicitly mapped peer role and original constraints together.
  Preserve digest presence and any full expectation. Use the validated
  invitation context, never record length or a default use field. Keep
  actual source and return routability separate from the broker mapping.
- Stop setup and new work on shutdown. Attempt bounded authenticated
  withdrawals before revoking the grant. Report uncertainty. Join work
  before listener close. Accepted paths keep the socket until last use.
- Test both directions, invalid inputs and alien handles, ambiguity and
  port changes, cancellation and replacement around waits and handoff,
  kick failures, exact clocks, loss, duplication, bounds, redaction,
  shutdown and socket loss. Full peer verification and live policy,
  reusable routes, public APIs and release review remain separate.

### Invitation path evidence

Two independently pinned clients used protected registration with a
real service over controlled packet connections, production destination
policy and the shared listener. KCP probes worked in both directions.
This tests an untrusted stream. No probe approves a peer.

- Wrong roles, handles, endpoints and owners failed. A port change kept
  the original association. Four simultaneous matches from one IP got
  no COOKIE until unique. A fifth was refused before the kick. Tests
  covered a zero digest with explicit presence and conflicting pins.
- Loss of ACCEPT gave one HELLO and three INITs. Abandonment, caller
  cancellation and grant loss after a kick stopped admission. A short or
  blocked kick failed within the original limits. Writer and KCP handoff
  checks rejected replaced and canceled grants. Duplicate delivery past
  invitation expiry earned an ACK without a second kick.
- Two paths were independent. An established path survived replacement
  and registration shutdown. Losing the socket interrupted traffic.
  Shutdown joined setup work, bounded withdrawals by one second and
  distinguished uncertainty from success under silence or a blocked
  writer. Caller and store cancellation each stopped setup.
- With 255 live handles, one launch in progress filled local capacity.
  Releasing it allowed another request. The service still charged the
  committed match against 256 slots during its 30-second delivery window.
  A new request succeeded after that window with the same limits.

Twenty-five focused race runs passed for both the broker and the
listener and peer checks. Complete broker suites passed twice in each
mode. Tagged peer and UDP path suites, the ordinary root race suite,
vet and changed-line lint passed. Tagged test binaries built for Darwin,
Linux and Windows on amd64 and arm64. Hosted native runs remain pending.

On macOS arm64, three 500 ms samples of the final dispatch checks took
265.9–269 ns with no allocations for listening, and 1.803–1.865 µs with
2,080 bytes in two allocations for dialing with the full expectation
and inviter digest. These measurements exclude connection setup and I/O.

## First peer chat over one-time broker paths

**Independent high-effort design review passed for tagged tests subject
to these conditions.** Under RFC006 §5.0 peer and service authentication,
accepted record protection, required metadata confidentiality, forward
secrecy and local authorization remain unaffected given independent full
identity verification, both proofs, fresh hybrid secrets, timely disposal
and protected current state. UDP protections, delivery and separate
Ed25519 authorship evidence degrade. Losing a constraint, trusting a
bearer or source, admitting stale work or enabling other operations
would defeat the design.

- Before matching, bind the attempt to the concrete open engine store,
  its key, fixed contact and ledger, role and original pin revision,
  including absence. Carry an opaque unique order reference and the
  full association through KCP. Preserve independent listener, dialer
  and local constraints. Test mixed owners, concurrent first enrollment
  and reopening. This fixture cannot test live contact replacement.
- Use one bounded listener dispatcher, at most 256 waiting orders and
  the shared admission budgets. Match the exact reference and captured
  association. Cancel one wait without disrupting another or closing an
  established path. Reject stale stream handles. Count time from KCP
  handoff and make ClientHello the first dialer DATA.
- Recheck policy before verification, pin commit, identity disclosure,
  Confirm and attachment. Do no network I/O or verifier work under owner
  locks. An independent pin commit survives subsequent setup failure.
- Allow only New with two absent generations and no confirmed or blocked
  relationship. Preserve authenticated generation comparison and stale
  work rules. Disable pairing on these test records.
- After a timely match keep setup timing independent of link expiry.
  Distinguish signaling loss from socket loss. Treat transport closure
  as interruption. Join canceled work and detach on failed transfer.
  Test wrong identities, refusal, races, deadlines, cancellation and
  protected traffic. Public integration, reusable routes, pairing and
  the independent pre-release review remain separate gates.

### Local peer order evidence and pending path refinement

The tagged fixture rejected mixed stores, keys, ledgers, contact adapters
and registration authorities before use. Two imports of the frozen UDP
link kept distinct opaque references. Copies kept the same reference
through bearer erasure. Concurrent approvals of the same new identity
gave one commit and one stale revision. The first-contact read checks
absence without allowing an empty revision on ordinary reads or edits.
After sealed reopen the same public identity could not revive the prior
contact snapshot, key, issuance authority or order. Three focused race
runs, full tagged engine, invitation and broker race suites, vet and
changed-line lint for these changes passed.

**Independent high-effort design follow-up passed for tagged testing.**
The listener must distinguish losing an unclaimed match from losing a
pending path. Transfer responsibility for one close-only loss signal
from the match to the pending path at serialized insertion. Wake that
exact waiter on removal before Accept. A failed insertion leaves the
original match available. On successful Accept the dispatcher must
supply that stream or report failure for its original order.

Retire admission at the original punch cutoff or earlier loss of
authority. An inserted path survives that retirement without further
INIT retries. Keep the existing five-second HALF_OPEN and ten-second
QUEUED limits, bounded waiters and a finite caller deadline. Test loss
and cancellation on either side of insertion and acceptance. Under
§5.0 association and authorization remain unaffected. UDP protection
and delivery degrade. Rebinding a waiter or deriving approval from
insertion would defeat these guarantees.

### Listener and first-chat evidence

Insertion moved the loss signal to the pending path. Failed insertion
kept the match. Early loss woke the original waiter. Successful Accept
ended that responsibility. Tests covered replacement, expiry, duplicate
signals and cancellation before and after insertion. Twenty-five focused
race runs passed. With 128 entries and 1,024 retained slots, replacing
one admission took 4.46–4.60 µs and allocated 5,344 bytes in seven
allocations on macOS arm64 over three 500 ms samples.

The peer tests exercised up to 256 pending orders per store, bounded
dispatch per listener, stale contact revisions, wrong owners, roles,
constraints and references, path failure, concurrent enrollment and
deadline or transfer failure on either side. The caller deadline and
owner shutdown stopped pending work. A failed deadline reset detached
the session without undoing a completed pin. The isolated fixture
rejected pairing, Recovery, non-New sessions and present generations.
Twenty-five focused race runs passed, followed by ten with the shared
setup cancellation context.

The tagged broker tests joined protected issuance and redemption,
matching, UDP admission, KCP, both peer verifiers and protected chat.
They used real protocol code over controlled packet connections with
production destination policy and a fixed local contact.

- Self and pin conflicts failed before Probe. A stale match failed before
  the kick or dial. Manual probes could not consume a peer order.
  Refusal, cancellation and competing enrollment preserved independent
  commits. A second redemption returned the broker refusal. An unused
  match expired at ten seconds without changing its settlement.
- A canceled order left its neighbor shareable. A second chat on the
  same listener completed while the first verifier waited. A timely
  match completed verification after link expiry and signaling shutdown.
  Established traffic survived grant replacement. Actual socket loss
  interrupted records and detached the session.
- After listener refusal and sealed reopen the dialer retained its pin
  with no session. A fresh invitation used that pin. A second reopen
  found the detached chat with no pair generation or reconnect pool.

Ten focused live race runs passed before the reporting refinement.
Fifteen focused timing and refusal runs passed afterward. Three samples
of three first chats each took 503–505 ms per chat on an Apple M4 Pro
with about 2.8 MB allocated. This includes issuance, dialer service
setup, both registrations, matching and attachment on both sides.
It excludes listener setup, store creation, chat traffic and teardown.
Memory stores and immediate verifier answers limit this measurement.

The full tagged root race suite passed. A repeat broker run exposed
a race between a fast Ready and the I/O cancellation callback. The
driver now checks the original ticket before adoption. One hundred
focused race runs covered cancellation during Confirm and after Ready.
Both full broker suites then passed twice. Vet and changed-line lint
passed. Tagged tests built for Darwin, Linux and Windows on amd64 and
arm64. Hosted native results remain pending.

## Pairing over a verified first broker chat

**Independent high-effort design review passed for tagged tests with
the following conditions.** Under RFC006 §5.0 peer and service
authentication, required metadata confidentiality, recorded traffic
confidentiality, forward secrecy, record integrity and ordering, consent
and session isolation remain unaffected given both proofs and Finished,
fresh hybrid secrets, complete independent verification, both dedicated
authorizations, mutual confirmation, protected serialized ownership and
timely disposal. UDP protection, delivery and separate Ed25519 authorship
evidence degrade. Substituting an invitation, source, chat, frame
signature, old approval or stale owner would defeat required guarantees.

- Keep the first-chat eligibility checks on both roles. An immutable
  local opt-in permits the existing pairing route on this fixture.
  Release no authority before attachment and successful handoff.
  Preserve the chat-only fixture as a negative control. Every deployed
  peer must implement the core route without feature negotiation.
- Share the same open owner, book, pin, ledger and original setup order
  across conversations. Bind each opaque action to the exact connection
  and attempt. A request superseded by a proposal stays spent. Never
  forward a decision to a new attempt. Expose no proof, generation,
  root or private identifier.
- Use a single serialized reader for chat and pairing. Keep immediate
  replies with no attempt. Ignore no-action duplicates. A rejected inner
  operation preserves chat. Outer failure and uncertain sealed writes
  retire the connection. Interrupt and join blocked I/O at teardown.
- Keep the existing one-minute prototype budget, one selection per pair,
  one request per link and bounded pending writes and replies. Check
  cancellation, timeout, revocation and shutdown against local commit.
  After mutual confirmation, transport loss alone permits a pair-only
  commit. Require validated reopen after an uncertain write.
- Test both identity and requester orders, mixed local settings, refusal,
  crossed requests, busy and cancellation, stale decisions, deadlines,
  disposal, independent commits, failed writes, restart, incognito and
  live versus detached publication. Only the winning live session gets
  an initial pool. Pairing cannot start a registration. Signaling loss
  cannot terminate an accepted conversation. Defer reusable registration,
  Recovery, caller switches and independent pre-release review.

### Broker pairing evidence

Both first-chat fixtures rejected present generations, continuation,
fallback and Recovery. One fixture enabled the core pairing route after
verified attachment. The other rejected pairing messages and kept
chat usable. Every copy of a connection shared one event reader. Tests
rejected duplicate and wrong-connection decisions, preserved immediate
replies, kept the original deadline through a crossed proposal and
joined blocked reads and writes on teardown.

- Across actual protected signaling and KCP on controlled packet
  connections, either identity in either transport role could initiate.
  Both saved the same generation and pair root. Only the selected
  session got the matching initial pool. No registration followed.
- Requests crossed on one chat in both orders. With two chats, busy
  arrived before and after the proposal. Either chat could win.
  A pending or written pre-proposal cancellation could not withdraw
  a selected generation. Old prompts stayed spent. A new invitation
  recovered after an abort. Both chats kept their ordinary traffic.
- Signaling loss after selection did not interrupt pairing. Refusal,
  partial confirmation and early disconnect kept the independent pins.
  After mutual confirmation a detached side could save only the pair.
  Sealed reopen covered two-sided, one-sided, detached and uncommitted
  state. Incognito closure left no rights in the next context.
- Owner tests covered revocation, shutdown and cancellation on either
  side of commit. Both a failed stage and a lost acknowledgement fenced
  the owner. Validated reopen distinguished the two outcomes.

Thirty focused peer race runs passed. The full peer suite passed twice
in ordinary mode and once tagged. Three race runs of the tagged broker
pairing tests, vet, changed-line lint and tagged builds for Darwin,
Linux and Windows on amd64 and arm64 passed. The earlier untagged root
race run passed. Native hosted results remain pending.

On macOS arm64 three samples of four pairings each took 1.57–2.37 ms
per pairing with 404–612 kB allocated, including both endpoints,
the higher identity's request, both authorizations and confirmations,
and both in-memory publications. Setup, human delay and teardown were
excluded. These measurements include the test driver and concurrent
packet processing.

## Reusable broker route eligibility and derivation

**Independent high-effort design review passed for tagged derivation
only with the following conditions.** Under RFC006 §5.0 service
authentication, pairing authority, purpose separation and routing
confidentiality remain unaffected given complete independently verified
identities, the existing hybrid gates, fresh channel keys, protected
serialized state and timely disposal. UDP protection and separate
Ed25519 evidence degrade. The broker can correlate repeated RIDs.
Treating an address, RID, match, stale choice or old generation as
authority would defeat required guarantees.

- Require explicit selection of the fixed contact, broker installation,
  endpoint and direction on the same open owner. Check every supplied
  constraint against the verified deployment and the precise activated
  channel. Map roles explicitly. Automatic setup policy gives no consent.
  Require the original pin, pair revision including authority, and a
  current automatic relationship. No session pool is needed for this
  stable route. Session discovery has separate eligibility and clocks.
- Under the store lock capture one lazy close-only witness for the fixed
  contact. Compare the staged contact, full revision, automatic status
  and unchanged root immediately after an edit, including a failed edit,
  before validation, storage or publication. A newly orphaned marker
  can block use without changing the revision. Close on indeterminate
  storage failures and scope exit. Preserve eligibility through ordinary
  checkpoints, independent enrollment and clean live checks.
- Observe irreversible loss of the owner on fault or start of shutdown
  and of each local selection on cancellation. Keep these signals
  separate from service revocation. Capture cancellation and finite
  deadlines outside protocol locks. Spend each local order once across
  copies, even on failure. Retain no root or token. Expose just the
  internal RID for its operation and opaque validity references.
- Reserve preparation capacity before deriving. Keep one preparation per
  endpoint, 256 local handles and a dedicated dial channel. Recheck the
  original deadlines and remaining record and byte budgets after waits.
  At release sample the active grant and poll all loss signals at that
  decision. No store or application callback under the broker lock.
  Route loss cannot retire unrelated registrations or prevent bounded
  withdrawal under an otherwise trusted channel.
- Test both directions against frozen vectors and actual pairings,
  including pair-only publication. Cover mixed owners, deployments,
  roles, copied orders, stale pins, suspension and clearance, revocation,
  orphaned checks, faults, restart, cancellation, deadline equality,
  capacity, redaction and disposal. Require zero wire activity and no
  session rights from derivation alone. Gate registration, successor
  admission, retry, continuation and caller integration separately.
  Independent pre-release implementation review remains outstanding.

### Reusable broker route evidence

The store captured a shared close-only witness for the current confirmed
contact. Tests observed loss before attempted publication, including a
failed stage, an uncertain write, a changed root at the same revision,
orphaned checks, suspension, clearance, revocation and a fresh generation.
A normal checkpoint preserved the witness. An incompatible owner,
installation, endpoint, direction or independent deployment constraint
failed. Fault and shutdown stopped use before the peer driver drained.
The separate service grant remained usable on loss of a local choice.

- Both local roles matched both listener directions in the existing
  routing corpus. On real authenticated channels after an invitation
  and mutual pairing, each direction agreed across the two peers and
  differed from the reverse. Live and detached publication worked.
  Sealed reopen preserved a pair-only RID under fresh selection and
  rejected a prior order. No pool appeared. An active chat kept working.
- Preparation spent one order across copies. A pending RID was cleared
  on discard, stale release or transfer. Checks covered cancellation
  during a lock wait, the last nanosecond, expiry at equality, swapped
  activations, replacement at a new endpoint and redacted diagnostics.
- A shared preparation slot excluded concurrent invitation issuance.
  The automatic driver rejected a used dial, a full 256-slot owner and
  exhausted creation and operation numbers. It checked capacity for a
  reusable Register and an immediate Matched, including last-record
  retirement, exact byte limits and the receive sequence ceiling.
  Checks repeated at release. Derivation alone spent no wire number,
  refreshed no timer and sent no registration.

Fifteen focused engine and twenty focused peer race runs passed, plus
the tagged engine suite, both peer modes, the untagged root suite and
five repetitions of the tagged broker route tests. Vet, changed-line
lint and tagged test builds for Darwin, Linux and Windows on amd64 and
arm64 passed for the affected packages. Native hosted checks remain
pending. On macOS arm64, three 800 ms samples measured 5.25–5.40 µs
and 10,290 bytes in 41 allocations per in-memory order, preparation,
RID transfer and disposal. Setup, pairing and selection were excluded.

## Paired reusable registration on an authenticated broker channel

**Independent high-effort design review passed for tagged registration
only, subject to these conditions.** Under RFC006 §5.0 service trust,
purpose separation, registration and result protection, replay checks,
ownership and single delivery remain unaffected with independently
verified complete pins, mandatory dual proofs, fresh hybrid channel
keys, protected local authority and timely disposal. UDP assurance
and separate Ed25519 evidence degrade. Availability can fail. Timing,
size and broker correlation remain observable. Accepting stale authority
or treating a match as peer authentication would defeat required checks.

- Require a fresh explicit order on the original selected channel and
  contact for each listener or dial. Reserve preparation through first
  handoff. Use the automatic driver and a dedicated fresh dial socket.
  Bind an opaque authority to the exact intent, handle and result before
  any reply. Reject mixed invitation, discovery and synthetic authority.
  Clear the RID after retries cease and release owner references when
  settlement and result handling no longer require them.
- Check the service separately. At that same decision instant check the
  original activation, pair, owner, selection, caller and finite deadline
  without store access or caller callbacks. Reapply channel and operation
  cutoffs after waits, including both traffic budgets. Suppression after
  sealing spends the sequence and buys no idle time.
- On loss stop delivery, retries and renewal immediately. Bound cleanup
  and wake waiters even during writer contention. Keep the operation
  deadline separate from discovery. Withdraw only an acknowledged,
  idle live owner on its trusted channel, in order. Preserve uncertainty
  on silence, unknown outcome or unconfirmed withdrawal. Avoid duplicate
  settlement if eligibility changes during sealing. Preserve exact
  bounded acknowledgment of late validated results.
- Recheck early provisional replies, publication, status and every use.
  Keep paired matches out of manual events and raw or invitation take,
  launch, kick and dial APIs. Reject before consuming a result, claiming
  capacity or closing a socket. Retain periodic renewal and bounded
  retries of the original mutation only. No fresh operation after a
  refusal. Preserve the delivery window after a stale renewal.
- Test both directions and arrival orders, pair-only publication, the
  59-byte Register and 105-byte packet, lost and reordered replies,
  duplicate ACKs, uncertainty, cancellation, authority changes, deadline
  equality, renewal, blocked writers, shared capacity, isolation,
  redaction and zero peer traffic. Defer paired path and peer verification,
  successor ordering, retry across registrations, discovery, caller
  integration and independent pre-release implementation review.

### Local route loss evidence

The tagged peer driver exposes a read-only observation of the original
deadline and four close-only signals. It retains no context, keys,
store or peer owner. The broker must still check the exact service
activation separately. The observation grants no registration rights.

Fifteen focused race runs covered cancellation, local disablement,
pair loss, fault, shutdown and expiry. A blocked waiter woke without
traffic. Stopping the waiter left the route intact. The synchronous
check accepted the last nanosecond and rejected deadline equality.
The complete tagged root race suite and vet passed. The tagged peer
tests also passed changed-line lint and compiled for Darwin, Linux
and Windows on amd64 and arm64.

The next step is to bind the observation to the protected reusable
Register, its ordered mutations and its result under the conditions
above. The paired driver still stops before sending any registration.
