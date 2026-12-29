<img align="right" src="assets/logo.png" width="112" alt="">

# Kamune

![Go version](https://img.shields.io/badge/Go-1.27-00ADD8)
[![GitHub release][release-badge]][releases]
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**End-to-end encrypted chat over untrusted networks.**

Kamune is a peer-to-peer messaging protocol implemented in Go. Two people
can chat in real time without creating accounts. Each keeps their keys
and any saved history on their own device.

Connect directly with an IP address and port, or share a one-time
invitation through a relay or UDP broker. The [Bus desktop app](cmd/bus/)
can share and scan invitations as QR codes.

[Try it locally](#try-it-in-two-terminals) · [Terminal client](cmd/tui/) ·
[Go library](pkg/client/) · [Protocol specification](docs/SPEC.md)

> [!NOTE]
> Kamune is experimental. The independent implementation review and
> other [release checks](docs/rfc/release-validation.md) are still open.

## Try it in two terminals

With Go 1.27 installed, open two terminals at the root of this repository.
Run these commands in **each** terminal using a POSIX shell.

```sh
cd cmd/tui
KAMUNE_V3_RELAY_ACCESS=public go run . -mode incognito
```

Each client creates a temporary identity. The [relay access setting][access]
is required at startup. This chat stays on your computer and contacts
no relay.

1. In both terminals, enter `/identity`. Keep a copy of each terminal's
   four sentences for the comparison, then enter `/new` in both.
2. In **A**, enter `/listen 127.0.0.1:0`. The operating system picks a
   free port. Look for the address after **Listening on**.
3. In **B**, enter `/dial` followed by that address. For example, if A
   shows `127.0.0.1:51432`, enter `/dial 127.0.0.1:51432`.
4. **B asks first.** Compare its **Peer fingerprint** with A's four
   sentences. If every word and number matches, type the full `verify`
   command shown in B. Now compare A's **Peer fingerprint** with B's
   sentences and approve in A. Press Esc on any mismatch.
5. When both show **New conversation**, type a message and press Enter.
   Use `/quit` to close the client and discard its temporary profile.

To keep your identity and contacts, [create an encrypted profile][profile]
with a passphrase. You can save the passphrase in a supported OS keychain
and choose whether to keep message history.

## How peers connect

Both peers need to be online. The route determines which other systems
take part in the conversation.

- **Direct.** Connect over TCP when one peer can reach the other's
  listening address. Paired peers can also connect directly over UDP.
- **Relay.** When a direct connection is impractical, a relay forwards
  encrypted messages. It can observe addresses, timing and message sizes.
- **UDP broker.** A broker introduces the peers and helps them reach each
  other behind NAT. Once connected, they exchange messages directly.

![Direct, relayed and broker-assisted connections][paths]

Bus and the [daemon](cmd/daemon/) support all three paths. The terminal
client supports TCP and relay chat. You can [host both services][operator]
and review [what each service can observe][visibility].

## How a conversation works

**Verify the person.** Each peer proves control of two signing keys,
Ed25519 and ML-DSA-65. To check who owns them, compare all four
[fingerprint sentences][fingerprints] in person or over a call you
already trust. Your fingerprint should match the peer fingerprint on
the other device, and vice versa. Do this even when using an invitation.

**Exchange messages.** Each connection starts with a fresh [four-flight
handshake][handshake]. X-Wing combines X25519 and ML-KEM-768 for key
exchange. HKDF-SHA512 derives separate keys for each direction. Each
sender signs the message and its metadata with Ed25519, then pads and
encrypts the record with XChaCha20-Poly1305.

**Pair to reconnect.** Both people must approve pairing separately.
If the network drops, paired peers can [continue the conversation][continuity]
with fresh keys while it is less than seven days old and has been idle
for less than 24 hours. These limits never interrupt a live chat. An
explicit close ends the conversation.

## Build with Kamune

| Goal | Start here |
| --- | --- |
| Build a Go client | [`client.New`](pkg/client/client.go) and [signed messages and capabilities](docs/SPEC.md#inspecting-a-chat-in-go) |
| Integrate another language | [Daemon](cmd/daemon/), [JSON over stdio](docs/DAEMON.md) and [schemas](cmd/daemon/schema/) |
| Deploy a service | [Operator guide][operator] and [relay and broker protocol](docs/RELAY.md) |
| Implement the protocol | [Specification](docs/SPEC.md), [RFCs](docs/SPEC.md#15-rfcs) and [interoperability vectors](docs/rfc/testdata/v3/) |

## Roadmap

- [ ] Chunked reads and writes for large messages
- [ ] Key rotation
- [ ] Custom encoding to replace Protobuf
- [ ] Additional transports such as QUIC or WebRTC
- [ ] Group chat using Messaging Layer Security (MLS)
- [ ] Native Android and iOS clients

[release-badge]: https://img.shields.io/github/v/release/kamune-org/kamune
[releases]: https://github.com/kamune-org/kamune/releases
[access]: cmd/relay/README.md#access-settings-for-clients
[profile]: cmd/tui/README.md#start-the-client
[paths]: assets/diagrams/protocol-overview.svg
[operator]: cmd/relay/README.md#start-a-deployment
[visibility]: docs/RELAY.md#observable-information-and-limits
[fingerprints]: docs/SPEC.md#621-fingerprints
[handshake]: docs/SPEC.md#6-protocol-flow
[continuity]: docs/SPEC.md#68-session-continuity
