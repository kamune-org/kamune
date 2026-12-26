# V3 component review log

Scope follows [RFC006 §10](RFC006_protocol-rework.md#10-implementation-plan).
The design baseline is `d8c7011`. The maintainer reported that earlier
independent reviews had been addressed. Two independent high-effort
reviewer agents checked the following designs against RFC006 §5.0 before
implementation. These decisions cover isolated work only. Integration and
the independent pre-release implementation review remain open.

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

### Before integrating storage

**Writable reopen remains blocked.** The review found that opening by
name for writing and then calling `os.SameFile` fails §6.4. The wrong
file would already have been opened for writing. Read-only validation
confers no authority to reopen a pathname. Demonstrate a same-file
handoff on each supported platform, including macOS, with locking and
replacement tests. Fail closed wherever this cannot be established.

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
Read-only store validation measured 46.9 ms and 67,349,431 allocated
bytes per operation, including Argon2id. Peak memory and admission limits
still need measurement. Reproduce the benchmarks from the root.

```sh
go test -bench BenchmarkPublicIdentity -benchmem -run '^$' ./pkg/attest
go test -bench BenchmarkV3ReadStore -benchmem -run '^$' ./internal/engine
```
