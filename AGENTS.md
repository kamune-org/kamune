# Kamune — AGENTS.md

## Project structure

Monorepo with 5 Go 1.27 modules:

| Directory     | Module                                    | Purpose                                           |
| ------------- | ----------------------------------------- | ------------------------------------------------- |
| `.` (root)    | `github.com/kamune-org/kamune`            | Core library (protocol, transport, crypto)        |
| `cmd/relay/`  | `github.com/kamune-org/kamune/cmd/relay`  | TCP, TLS, WS and WSS relay with optional UDP broker |
| `cmd/tui/`    | `github.com/kamune-org/kamune/cmd/tui`    | TUI example client (Bubble Tea)                   |
| `cmd/bus/`    | `github.com/kamune-org/kamune/cmd/bus`    | GUI client (Wails)                                |
| `cmd/daemon/` | `github.com/kamune-org/kamune/cmd/daemon` | JSON-over-stdio daemon for external apps          |

All sub-modules use `replace github.com/kamune-org/kamune => ../../` in their `go.mod`.

## Commands

Each module builds and tests from its own directory. There is no `go.work`,
so a root command such as `go build ./cmd/daemon` fails.

- **Focused tests** — Select a package and test name. For example, run
  `go test -run '^TestProductionBoundary$' ./pkg/client` in the root.
  Add `-tags kamune_v3_integration` for the integration harness and
  `-race` where supported. The offline build uses `kamune_v3_profile`.
- **Module tests** — `go test -race ./...` covers one module. Root
  `make test` runs it with `-v` in the root module only. See the
  [release workflow](.github/workflows/v3-storage.yml) for the native
  integration matrix, build tags and frontend prerequisites.
- **Test bus**: `go test -race ./...` in `cmd/bus/` where the native Wails
  build works. On Linux without the GTK 4 and WebKitGTK 6.0 development
  packages, run `CGO_ENABLED=0 go test -tags server ./...` there instead
  (see the bus notes below)
- **Benchmarks**: `go test ./... -bench .`
- **Fuzz** (root only) — `make fuzz` runs the listed targets for `FUZZ_TIME`
  (default `10s`)
- **Vet**: `go vet ./...` in any module
- **Format**: in root, `gofmt -s -w .` and
  `goimports -w $(git ls-files '*.go' | grep -v '\.pb\.go$')`. Both also
  format the `cmd/` modules. goimports would regroup the imports of the
  generated `*.pb.go` files, so the second command leaves them out, along
  with files git does not track yet
- **Lint**: `make lint` in root checks all five modules with
  golangci-lint v2.15.0 and writes nothing. The tree is not clean yet.
  `.golangci.yaml` turns on every `govet` analyzer except shadow, plus
  the bug linters named there. Field alignment does not report on
  `*_test.go`. `make fmt` runs `golangci-lint fmt` in each module.
  That applies `gofmt -s` and `goimports` with local prefix
  `github.com/kamune-org/kamune`, and it skips `*.pb.go`.
  `make align-structs` is an alias of `make lint` and does not reorder
  fields.
- **Regenerate protobuf** (root only): `make gen-proto` regenerates
  `internal/box/pb` and `internal/relaywire/pb` using `protoc` and
  `protoc-gen-go`
- **Build relay**: `make relay` from root or `bash scripts/build.sh` in `cmd/relay/`
- **Run relay** — Follow the [operator guide](cmd/relay/README.md).
  From `cmd/relay/`, run `go run . -c <path> -init` once for a new
  deployment. Start it with `go run . -c <path>`. The local `make run`
  target uses `assets/config.toml`.
- **Build daemon**: `go build -o daemon .` in `cmd/daemon/`, or `make daemon`
  from root for cross-platform release builds
- **Build chat TUI**: `go build -o tui .` in `cmd/tui/`
- **Build bus GUI**: `wails3 build` in `cmd/bus/` (requires Wails v3 CLI and
  npm)

Bus notes: `cmd/bus/frontend/bindings` and `cmd/bus/frontend/dist` are
generated and gitignored, and `wails3 build` makes both. Before `npm run check`
or `npm run build` in `cmd/bus/frontend/`, run `npm install` there and
`wails3 generate bindings -clean=true -time-type=Date` in `cmd/bus/`, as
`build/Taskfile.yml` does; the CLI default, `-time-type=string`, would type
`time.Time` fields as `string` instead of `Date`.
`wails3 task common:build:frontend` in `cmd/bus/` makes both without building
the app. `go test` and `go vet` in `cmd/bus/` need `frontend/dist`, which the
app embeds, and on Linux the GTK 4 and WebKitGTK 6.0 development packages that
Wails v3.0.0-beta.23 builds against. Without those packages,
`CGO_ENABLED=0 go vet -tags server ./...` and
`CGO_ENABLED=0 go test -tags server ./...` build the bus against the Wails
server mode, which needs no cgo or GTK; a placeholder
`frontend/dist/index.html` is enough for them. `-race` needs cgo, so these
runs have no race detector.

## Commits

- Format: `<module>: <lowercase description>` — e.g. `bus: fix duplicate Wails events`, `kamune: add ErrReceiveTimeout sentinel`
- Root module changes use `kamune:`; multi-module should be used sparsely. These
  changes use comma-separated names like `bus,tui,daemon:`
- Existing modules are: `kamune`, `bus`, `relay`, `tui` and `daemon`.
- Use `docs` exclusively for changes to markdown files. Stand-alone files, like
  readme or Makefile, may get their own prefix if the commit change include only
  that file.
- `relayconn` package is an outlier. Its changes should be committed separately,
  with the package name as prefix.
- Commits must be small and focused — one logical change per commit.
- Subject line must be 72 characters or fewer.
- **Important**: Never commit or push without prompting the user first.

## Architecture notes

Use the [protocol specification](docs/SPEC.md) and RFCs 006–011. Follow
[RFC006 §10](docs/rfc/RFC006_protocol-rework.md#10-implementation-plan)
for review and integration gates. Generate frozen vectors only on explicit
request. See the [release checks](docs/rfc/release-validation.md).

- Start with `pkg/client.New`, an explicit relay access policy and an
  unlocked profile. The other public packages are `pkg/attest`,
  `pkg/fingerprint` and `pkg/relayconn` including `broker` and `relayleg`.
- `internal/peer` runs the peer handshake (0x03) on every connection.
  ClientHello, ServerHello plus ResponderAuth, InitiatorAuth and Confirm
  form four flights. Use fresh X-Wing, HKDF-SHA512 and both Ed25519
  and ML-DSA-65 proofs. Session records use XChaCha20-Poly1305 and
  carry an Ed25519 signature inside the encrypted envelope.
- Verify the complete identity. Compare all four `fingerprint.EnglishV1`
  sentences in both directions over an independently authenticated
  channel. The daemon sends `own_fingerprint` and `peer_fingerprint` in
  `verify_peer`. Deployment trust, peer trust and pairing are separate.
- `internal/peerstate` tracks logical sessions. Continuation requires an
  eligible pair and fresh verification. Both peers must be below the
  24-hour idle and seven-day age limits. A continued ID restores no
  traffic keys, counters or capability selections.
- The [relay and broker](docs/RELAY.md) use separate authenticated
  channels. Relay access may be public or private. The public UDP
  broker coordinates direct paths. `internal/udppath` uses version 0x01
  below KCP. Bus and the daemon support UDP. The TUI uses TCP and relay.

## Storage

- `internal/engine` owns encrypted bbolt profiles. Require a nonempty
  passphrase, optionally saved in an OS keychain. Validate the selected
  file read-only before writable reopen. Create exclusively. Leave
  incompatible files untouched. Incognito uses a separate memory-only
  identity.
- A full identity belongs to one contact. Replacement keeps old history
  in a separate read-only archive. History grants no session rights.
- The relay and broker share a persistent deployment identity under
  `server.data_dir`. Generated TLS material also lives there. Live relay
  registrations and broker matches stay in memory.

## Conventions

- Lines should be 80 characters wide or less. Excluding already committed lines,
  generated files, markdown tables, and test files.
- CHANGELOG.md is immutable, and entries should only be added or updated when
  **explicitly** stated.
- Go 1.27 style (no `//go:build` tags needed for tool directives)
- Error sentinels use the `Err` prefix in the owning package, such as
  `client.ErrChat` and `client.ErrSelection`. Distinguish authenticated
  close from transport loss when handling chat events.
- Logging uses `log/slog` with structured attributes (`slog.String`, `slog.Any`)
- No mock framework — tests use real implementations, interfaces, and standard
  `testing.T`. Use `require` from `testify` with the instance pattern:
  `a := require.New(t)`, then `a.Equal(...)`, `a.NoError(...)`, etc.
  Do not use `assert` or direct `require.Fn(t, ...)` calls.
- Table-driven tests preferred for multiple cases
- `internal/` packages are private to root module; sub-modules (relay, tui, bus, daemon) may have their own `internal/`
