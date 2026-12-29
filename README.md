# Kamune

![Go version](https://img.shields.io/badge/Go-1.27-00ADD8)
[![GitHub release](https://img.shields.io/github/v/release/kamune-org/kamune)](https://github.com/kamune-org/kamune/releases)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Communication over untrusted networks.

The default Bus, terminal and daemon builds use the experimental v3
protocol. Use them with the v3 relay and broker. See
the [protocol specification](docs/SPEC.md), the
[relay and broker guide](docs/RELAY.md) and the
[remaining release checks](docs/rfc/RFC006_protocol-rework.md#101-review-gates).

## Moving from v2

- Keep the old installation and database separate. Create a new encrypted
  profile or use incognito. Verify contacts and deployments again.
- Initialize a [new deployment](cmd/relay/README.md#start-a-deployment).
  Old passwords, pins, invitations and reconnect tokens cannot be reused.
- Go integrations use [pkg/client](pkg/client/). The root `Server`,
  `Dialer` and `Transport` APIs and the v2 storage writer are retired.
- External apps should use the [v3 daemon protocol](docs/DAEMON.md)
  and [current schemas](cmd/daemon/schema/README.md).

## Start a v3 client

Choose a [local relay access policy](cmd/relay/README.md#access-settings-for-v3-clients)
before starting any network client. For public access set
`KAMUNE_V3_RELAY_ACCESS=public` and leave the endpoint and key file
settings empty. Use `private` only with a separately provisioned key
file and its authorized endpoint.

Use a nonempty passphrase for a persistent profile. A supported OS
keychain can remember it. Incognito keeps a temporary identity in memory.

## Modules

| Directory | Purpose | Description |
| --- | --- | --- |
| [`pkg/client/`](pkg/client/) | Go client API | Verified profiles, sessions, pairing and encrypted storage |
| [`cmd/bus/`](cmd/bus/) | Desktop client | Wails app with direct, relay and broker connections |
| [`cmd/relay/`](cmd/relay/) | Relay server | TCP, TLS, WebSocket and WSS relay with an optional UDP broker |
| [`cmd/daemon/`](cmd/daemon/) | JSON over stdio | Headless client for external applications |
| [`cmd/tui/`](cmd/tui/) | Terminal client | Direct TCP and relay chat with English fingerprint verification |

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
