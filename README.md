# Kamune

![Go version](https://img.shields.io/badge/Go-1.27-00ADD8)
[![GitHub release](https://img.shields.io/github/v/release/kamune-org/kamune)](https://github.com/kamune-org/kamune/releases)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Kamune is an experimental messaging protocol for two peers on untrusted
networks. [Bus](cmd/bus/), the [terminal client](cmd/tui/) and the
[daemon](cmd/daemon/) share the same [protocol](docs/SPEC.md).
See the [relay and broker guide](docs/RELAY.md) for connection paths
and the [release checklist](docs/rfc/release-validation.md) for open
validation work.

## Start a client

Choose a [local relay access policy][access] before starting any network
client. For public access set
`KAMUNE_V3_RELAY_ACCESS=public` and leave the endpoint and key file
settings empty. Use `private` only with a separately provisioned key
file and its authorized endpoint.

Use a nonempty passphrase for a persistent profile. A supported OS
keychain can remember it. Incognito keeps a temporary identity in memory.

Create a fresh profile or reopen one explicitly. Incompatible databases
stay untouched. There is no in-place migration. Verify contacts and
deployments again and issue new invitations when starting over.

For Go integrations, start with [pkg/client](pkg/client/). External apps
can use the [daemon protocol](docs/DAEMON.md) and its
[JSON schemas](cmd/daemon/schema/README.md). To run a service,
[initialize a deployment](cmd/relay/README.md#start-a-deployment).

[access]: cmd/relay/README.md#access-settings-for-clients

## Modules

| Directory | Purpose | Description |
| --- | --- | --- |
| [`pkg/client/`](pkg/client/) | Go client API | Verified profiles, sessions, pairing and encrypted storage |
| [`cmd/bus/`](cmd/bus/) | Desktop client | Wails app with direct, relay and broker connections |
| [`cmd/relay/`](cmd/relay/) | Relay server | TCP, TLS, WebSocket and WSS relay with an optional UDP broker |
| [`cmd/daemon/`](cmd/daemon/) | JSON over stdio | Headless client for external applications |
| [`cmd/tui/`](cmd/tui/) | Terminal client | Direct TCP and relay chat with English fingerprint verification |

## Verifying a peer

Compare the complete [English fingerprints](docs/SPEC.md#621-fingerprints)
over an independently authenticated channel. Compare your four
sentences with the peer fingerprint on the other device, then check the
other direction. Decline if a word or number differs. Verifying the
deployment, verifying the peer and agreeing to permanent pairing are
separate decisions.

## Roadmap

- [x] Authenticated peer ping and pong records
- [x] Inspect negotiated feature versions through the Go client
- [x] Share and scan invitation QR codes in Bus
- [x] NAT traversal / hole punching
- [x] Session continuity with fresh peer authentication
- [ ] Chunked reads/writes for large messages
- [ ] Key rotation
- [ ] Custom encoding protocol (replace Protobuf)
- [ ] QUIC, WebRTC, or other transport protocols
- [ ] Messaging Layer Security (MLS) / group chats
- [ ] Android/iOS native applications
