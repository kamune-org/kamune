# Kamune

![Go version](https://img.shields.io/badge/Go-1.27-00ADD8)
[![GitHub release](https://img.shields.io/github/v/release/kamune-org/kamune)](https://github.com/kamune-org/kamune/releases)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Communication over untrusted networks.

The default Bus, terminal and daemon builds use the experimental v3
protocol. Use them with the v3 relay and broker. See
[RFC006](docs/rfc/RFC006_protocol-rework.md) for the protocol plan and
remaining release checks. The root library still contains v2 APIs.
[The previous specification](docs/SPEC.md) describes those APIs.

## Start a v3 client

Choose a [local relay access policy](cmd/relay/README.md#access-settings-for-v3-clients)
before starting any network client. For public access set
`KAMUNE_V3_RELAY_ACCESS=public` and leave the endpoint and key file
settings empty. Use `private` only with a separately provisioned key
file and its authorized endpoint.

Create a fresh encrypted database and keep the previous installation
and database separate. Older profiles cannot be imported. Incognito
mode keeps a temporary identity in memory.

## Modules

| Directory                    | Purpose                | Description                                                                                                                      |
| ---------------------------- | ---------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `.` (root)                   | Core library           | Protocol, transport, cipher suite, session management, and storage abstraction                                                   |
| [`cmd/bus/`](cmd/bus/)       | Desktop GUI client     | Wails + Svelte desktop app with relay transport UI, session management, and encrypted history                                    |
| [`cmd/relay/`](cmd/relay/)   | Relay server           | Blind relay for TCP, TLS, WebSocket and WSS, plus a UDP rendezvous broker |
| [`cmd/daemon/`](cmd/daemon/) | JSON-over-stdio daemon | Headless IPC wrapper for integrating kamune into external applications                                                           |
| [`cmd/tui/`](cmd/tui/)       | Terminal chat client   | Interactive Bubble Tea TUI with direct TCP, relay, English fingerprint verification, and chat history browsing            |

## Verifying a peer

Compare the complete [English fingerprints](docs/rfc/RFC007_handshake-v2.md#english-fingerprints)
over an independently authenticated channel. Compare your four
sentences with the peer fingerprint on the other device, then check the
other direction. Decline if a word or number differs. Verifying the
deployment, verifying the peer and agreeing to permanent pairing are
separate decisions.

## Roadmap

- [x] Application-level ping/pong keep-alive
- [x] Client-side minor version warning — surface the core warning to users in clients
- [x] Generate connection QR code in clients
- [x] NAT traversal / hole punching
- [x] Session continuity with fresh peer authentication
- [ ] Chunked reads/writes for large messages
- [ ] Key rotation
- [ ] Custom encoding protocol (replace Protobuf)
- [ ] QUIC, WebRTC, or other transport protocols
- [ ] Messaging Layer Security (MLS) / group chats
- [ ] Android/iOS native applications
