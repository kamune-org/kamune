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

**macOS.** [Darwin descriptor duplication][fd] cannot add write access.
[Opening by ID][xnu] requires a private entitlement or platform binary.
[Volume paths][vol] translate back to ordinary paths. Use a fresh 0700
directory under the trusted root-owned sticky `/private/tmp`. Check
local ownership support, device, ownership, permissions and absence of
ACLs. Pin both directories by descriptor. Link the validated source into
the private directory and check the alias without following symlinks.
Require the same live device and inode and two links before opening
that alias. Remove the alias immediately. Require one link again and
fail on cleanup errors. Other volumes are unavailable in this prototype.

**Open macOS question.** A replacement in the interval between the last
source check and `linkat` can acquire a temporary extra link and a changed
inode status timestamp. The alias check prevents a writable open of that
replacement. Its contents and mode stay unchanged. A crash can leave a
private hard link behind. Reopening then fails until explicit recovery.
No stale alias is automatically removed. Resolve whether §5.1 permits
this metadata effect and establish recovery before client integration.

[flock]: https://man7.org/linux/man-pages/man2/flock.2.html
[bolt]: https://github.com/etcd-io/bbolt/blob/v1.5.0/db.go
[mapping]: https://github.com/etcd-io/bbolt/blob/v1.5.0/bolt_windows.go
[proc]: https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html
[windows]:
  https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-reopenfile
[fd]: https://man.freebsd.org/cgi/man.cgi?query=fd&manpath=macOS+26.7&sektion=4
[xnu]:
 https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c
[vol]:
 https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_lookup.c

### Evidence and integration gate

The darwin/arm64 tests cover a real write and reopen, refusal before
promotion, a stale extra alias, swapping in a byte-identical copy, a
different file, a symlink or a missing path, and replacement after
linking. They also cover same-inode truncation, growth and same-size
changes between locks, lock contention and reacquisition after failure.
The engine test binary cross-compiles without cgo for amd64 and arm64
on Darwin, Linux and Windows. Native Linux and Windows tests, macOS
crash recovery and filesystem-specific limits remain open. Run
`go test -race -count=1 -run '^TestV3' ./internal/engine` on each target.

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
Across three consecutive engine benchmark runs, read-only validation
took 27.7–32.0 ms with about 64 MiB allocated per operation. Writable
reopen took 82.8–129.0 ms with about 129 MiB allocated per operation.
Both validations run Argon2id on writable reopen. Peak memory and
admission limits still need measurement. Run from the repository root.

```sh
go test -bench BenchmarkPublicIdentity -benchmem -run '^$' ./pkg/attest
go test -count=3 -bench '^BenchmarkV3' -benchmem -run '^$' ./internal/engine
```
