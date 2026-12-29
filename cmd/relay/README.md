# Kamune relay and UDP broker

This executable serves [RFC009](../../docs/rfc/RFC009_relay-leg-v2.md)
and [RFC011](../../docs/rfc/RFC011_broker-v2.md). It accepts the new
hybrid protocol on every listener. The existing v2 clients cannot use
this server. Keep their installation separate while client integration
is in progress.

## Start a deployment

From `cmd/relay`, copy [the sample](assets/config.toml) and set
`server.endpoints` to the public routes your peers can reach. The
sample advertises localhost for testing. Set `server.data_dir` to a
**new directory** under a trusted parent or keep the default in your
user configuration directory.

```sh
go build -o relay .
cp assets/config.toml relay.toml
chmod 600 relay.toml
# Edit relay.toml before initialization.
./relay -c relay.toml -init
./relay -c relay.toml -identity
./relay -c relay.toml
```

Run `-init` once. It creates an owner-only directory and stores the
Ed25519 and ML-DSA-65 signing seeds with their complete public identity.
One installation has one identity across all relay transports and the
broker. Enabling another role preserves the fingerprint.

`-identity` reads the installation without creating files or opening
listeners. It prints four English sentences followed by the canonical
routes with their `dp=d1-` fingerprint. Compare **all four sentences**
over an independently authenticated channel. A copied address constrains
the expected deployment. The client still needs to verify the service
role and approve the identity.

For clients enrolling or replacing a deployment, run
`./relay -c relay.toml -public-identity`. This reads the same installation
and prints one Base64 line containing the complete public identity.
Supply that line and a route to the client. Verify the four sentences
independently before approval. Keep the deployment directory private
and distribute any relay access key separately.

Restart with `./relay -c relay.toml`. Missing, partial, insecure or mismatched
state stops startup. Keep the private directory on a persistent local
filesystem. By default it is `kamune-relay-v3` under the account's
configuration directory, such as `~/.config/kamune-relay-v3` on Linux.
Protect backups like the original keys. If the original files cannot be
recovered, create a fresh installation in another directory and verify
its complete replacement identity with every client.

## Access and endpoints

Supply a file with `-c`, or supply the TOML text in
`KAMUNE_RELAY_CONFIG`. Set `server.version = 3` and choose an access
mode explicitly. Legacy `password` fields, unknown options, disabled
admission and invalid access keys prevent startup.

* Use `access = "public"` without an `access_key` field for a public
  relay or a broker-only installation.
* For a private relay, run `./relay -generate-access-key` in a private
  terminal. Put the entire `psk2-` string in `server.access_key` and
  set `access = "private"`. All relay carriers require this same key.
  Distribute it separately from invitations and addresses.
* The optional UDP broker is **always public**. Enabling a private relay
  does not restrict use of the broker.

Enable at least one relay transport or the broker. Omit
`server.endpoints` only when each bind address is also the advertised
address. For wildcard binds, NAT or a reverse proxy, give the external
routes explicitly. Include a UDP route when enabling the broker.

| Listener | Sample bind | Behavior |
| --- | --- | --- |
| TCP | `127.0.0.1:8889` | Raw relay connection |
| TLS | `0.0.0.0:8890` | TLS 1.3 |
| WS | `127.0.0.1:8888` | WebSocket at `/ws`, disabled by default |
| WSS | `0.0.0.0:8891` | WebSocket over TLS 1.3 at `/ws` |
| Broker | `127.0.0.1:4788` | IPv4 UDP, disabled by default |
| Diagnose | `127.0.0.1:9090` | HTTP `/health`, disabled by default |

All four relay carriers share one switch. For example, a listener on WS
can receive traffic from a TLS dialer. Registration and forwarding use
the authenticated inner channel on each leg. Peer authentication and
message protection run end to end. Sessions, waiting tokens, broker
channels and registrations live only in memory.

### TLS and reverse proxies

Set both `cert_file` and `key_file` for a listener to use a PEM
certificate and private key. If both are omitted, TLS and WSS share a
self-signed certificate created in the deployment directory on first
use. Keep `relay-cert.pem` and `relay-key.pem` together. The logged
SHA-256 certificate fingerprint is for local certificate configuration.
It is distinct from the four-sentence deployment fingerprint. Never put
a TLS pin or an access key in a shared address.

WebSocket clients use HTTP/1.1 without an Origin header. A proxy can
terminate TLS and forward to the local WS listener. Add the immediate
proxy CIDRs to `server.trusted_proxies`. Otherwise every client shares
the proxy's source quota. The default `X-Forwarded-For` is read from
right to left, skipping trusted hops. If you set `server.client_ip_header`
to another header, configure the proxy to overwrite it with a single IP.

### Capacity and shutdown

* Setup through registration has a 30-second budget. The server allows
  128 pending relay setups and separately bounds pre-upgrade HTTP work.
  The default relay quota is 20 attempts per minute per source, shared
  across carriers. WS and WSS also check direct connections before TLS.
* The default session limit is 1,024. Waiting tokens last ten minutes
  and joined sessions one hour by default. Configure whole seconds with
  `session.token_ttl` and `session.session_ttl`. A zero session TTL
  disables the joined session timer. Each direction queues 16 frames.
* The broker needs a concrete local IPv4 address. Its registration lease
  defaults to 60 seconds, configurable from 20 seconds to one hour and
  capped by the channel and invitation deadlines. Channels last up to
  six minutes, with a two-minute idle timeout, 8,192 records and 16 MiB
  per direction. The service allows 512 channels, 128 registrations per
  channel and 65,536 registry entries. Source limits are 256 slots per
  IP and 2,048 per /24. Excess work may be dropped. Live owners keep
  their slots until expiry or retirement.
* The optional health endpoint returns status, uptime and the count of
  waiting and joined relay sessions. Keep it on an administrative network.
  SIGINT or SIGTERM stops all listeners and closes active sessions.

## Docker

Build from the repository root. Mount the same named volume and the
edited configuration for initialization, identity display and startup.
Use a file readable by the container's relay user (UID 10001).

```sh
docker build -f cmd/relay/Dockerfile -t kamune-relay .
docker run --rm -v kamune-relay:/var/lib/kamune-relay \
  -v "$PWD/cmd/relay/relay.toml:/etc/relay.toml:ro" kamune-relay -init
docker run --rm -v kamune-relay:/var/lib/kamune-relay \
  -v "$PWD/cmd/relay/relay.toml:/etc/relay.toml:ro" kamune-relay -identity
docker run --read-only --cap-drop=ALL \
  --log-opt max-size=10m --log-opt max-file=3 \
  -p 8890:8890 -p 8891:8891 \
  -v kamune-relay:/var/lib/kamune-relay \
  -v "$PWD/cmd/relay/relay.toml:/etc/relay.toml:ro" kamune-relay
```

## Build

```bash
make run                              # go run . -c assets/config.toml
make test                             # go test -race -v ./...
bash scripts/build.sh                 # cross-platform release binaries
```

`scripts/build.sh` builds the relay for each platform in `RELAY_PLATFORMS`
(by default darwin, linux and windows, each on amd64 and arm64) and writes one
zip per platform, holding the binary, `config.toml`, `README.md` and `LICENSE`,
to `dist/relay/` under the repository root. `RELAY_DIST_DIR` changes that
directory and `RELAY_VERSION` overrides the version in `VERSION`. Without
`zip` the script warns and leaves bare binaries. It removes a platform's old
binary and zip before building it, and exits with status 1, naming the failed
platforms, when any build fails.

## Testing

```sh
go test -race ./...
go test -race -tags kamune_v3_integration ./...
go vet ./...
```

The tagged tests connect the current client adapters to the application
over real sockets, exercise mixed transports, restart with open sessions
and redeem a single-use invitation.

### Access settings for guarded v3 clients

The local process owner selects `KAMUNE_V3_RELAY_ACCESS=public` or
`private`. In public mode leave both other settings empty. In private
mode supply both of the following.

- `KAMUNE_V3_RELAY_ENDPOINT` is one complete canonical relay route from
  `-identity`, including its verified `dp` constraint.
- `KAMUNE_V3_RELAY_KEY_FILE` is the path of a separate private file with
  just the generated `psk2-` key and an optional final line ending.
  Distribute it confidentially. Keep the key out of environment values,
  arguments, messages and invitations.

Use a trusted parent directory on a trusted local filesystem. The key
file must be a regular file owned by the user with no other links.
Use mode 0400 or 0600 on Linux and macOS, without an extended ACL on
macOS. On Windows use a local fixed drive and a protected DACL granting
access only to the owner.

The process reads the file once. Access only applies to the configured
endpoint and deployment. Changing deployment requires independent
configuration for the new identity and a client restart. An access key
never approves a deployment. The broker does not use this credential.
