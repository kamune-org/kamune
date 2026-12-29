# Kamune v3 relay and UDP broker

A relay forwards opaque peer frames. A broker helps two peers establish
a UDP path. Both services authenticate their deployment to clients.
Neither service can approve a peer or continue a conversation on behalf
of a client. Every resulting peer connection runs the
[full peer handshake](SPEC.md#peer-handshake).

Use the [operator guide](../cmd/relay/README.md) to initialize the
deployment, configure listeners, verify routes and provision private
access. The [previous protocol](RELAY-v2.md) requires separate binaries,
configuration and storage. The v3 service rejects the old password
setting and incompatible wire versions.

## Deployment trust

A deployment has one Ed25519 and ML-DSA-65 identity across all its
endpoints. Relay and broker have different service IDs, signed
transcripts and traffic keys. A valid proof for one role cannot
authorize the other.

1. Select the endpoint and role. Check the shared route's deployment
   fingerprint against the candidate. Verify the role-specific proof,
   both signatures and key confirmation before releasing credentials.
2. For initial enrollment compare all four deployment sentences over an
   independently authenticated channel. Commit the complete identity
   and endpoint association. Open a fresh channel after approval.
3. Stop on ordinary pin conflicts. For [explicit replacement][replace]
   select the installation and verify the full new identity. The
   replacement and endpoint association commit together. An endpoint
   assigned to another installation cannot be claimed this way.

A public relay and a private relay both require the inner handshake,
including on TLS and WSS. Private access additionally requires a
locally provisioned 32-byte access key scoped to its endpoint. Keep
it out of links and logs. The UDP broker remains public.

[replace]: rfc/RFC009_relay-leg-v2.md#replacement-across-roles

## Invitations and pairing

First contact through either service uses a [one-time invitation][link].
The inviting client generates a fresh nonzero 32-byte token. After
authenticated registration, it shares the accepted instance and expiry
in a canonical `kamune://invite/` link. A QR code contains the same text.
The endpoint includes the deployment fingerprint. The inviter's peer
fingerprint is a separate constraint. The link is at most 834 ASCII
bytes and the original lifetime is at most 24 hours.

The relay receives the token over the authenticated channel. The broker
receives a derived 32-byte RID. A service consumes the invitation when
it commits a match, before either peer sees success. Copies share that
redemption. A failed peer handshake cannot restore a spent invitation.

Permanent pairing requires separate approval by both peers. A paired
route requires local permission for the selected service and direction.
Do not derive routing secrets from public identity keys or transfer a
route to another deployment on failure.

[link]: rfc/RFC010_rendezvous-tokens.md#4-invitations

## Relay connection

The [RFC009 handshake](rfc/RFC009_relay-leg-v2.md#6-two-message-handshake)
has a 1,286-byte ClientHello and a 6,581-byte ServerHello. Each new
connection uses a fresh exchange. The first encrypted client record is
Register. TCP and TLS prefix a record with its two-byte big-endian
length. WS and WSS send one binary message per record.

Each direction starts its own relay counter at zero. Protect a single
[relay frame](../internal/relaywire/pb/relay_v3.proto) with the
directional key and nonce base. A Message carries one whole peer frame.
The largest peer record, 65,447 bytes, fits under the 65,535-byte relay
limit including protobuf wrapping and the relay tag. A failed write
after sealing retires the leg. Never reuse the sequence.

### Reconnect

A confirmed pair can use a [three-token pool][pool] for an eligible
session. Within one 30-second fast-path budget, start at index zero.

- A dialer advances on a missing token, occupied token or first-frame
  timeout. A listener advances only on a stale occupied slot.
- A listener timeout validating ClientHello after the first forwarded
  Message closes that attempt. Back off and restart at zero within the
  original deadline.
- Skip an unavailable previous role at startup. On exhaustion or expiry,
  an eligible client can use the same relay's enabled stable direction
  once, with a separate 120-second discovery budget. The lower identity
  listens and the higher dials. These are provisional budgets.
- A disabled active route, cancellation or terminal protocol or
  verification failure stops the search.

[pool]: rfc/RFC010_rendezvous-tokens.md#9-reconnection

## Broker and UDP path

Bus and the daemon support broker-backed UDP. The terminal client uses
relay invitations only. The [RFC011 channel][setup] uses the `KBRK`
discriminator, a return-routability cookie, a fragmented hybrid setup
and protected operations. The [socket reader][socket] consumes broker
traffic before passing path datagrams to RFC008. Each match permits
one path attempt. A new attempt requires a new match.

Check the authenticated self and peer IPv4 endpoints, nonzero ports and
inequality before admission, a NAT kick or dialing. Enforce the full
[local destination policy][policy]. In particular, RFC1918 and
`100.64.0.0/10` form one group. A destination in that group requires
both local opt-in for the broker and a self mapping in the same group.
A public self mapping always prohibits it. Reject reserved ranges and
known subnet broadcasts. A final octet of 255 alone is insufficient.

RFC008 establishes the path before KCP. A source match or path cookie
cannot replace the peer identity check. Paired direct UDP uses the
[knock policy](rfc/RFC008_udp-path-layer.md#74-direct-p2p-knock-policy).

[setup]: rfc/RFC011_broker-v2.md#5-setup-over-udp
[socket]: rfc/RFC011_broker-v2.md#10-endpoint-and-socket-contract
[policy]: rfc/RFC011_broker-v2.md#111-match-validation

## Observable information and limits

A relay sees addresses, timing, record sizes, registration tokens and
matches. A broker sees observed endpoints, RIDs, matches and channel
associations. Observers can infer some registration roles and uses from
packet lengths. An active caller can learn a listener's identity before
acceptance. A service can delay or drop traffic. See
[RFC006 §12](rfc/RFC006_protocol-rework.md#12-metadata-confidentiality)
for disclosure order and the limits of these guarantees.

The [service vectors](rfc/testdata/v3/) cover deployment proofs, relay
hellos, broker setup, protected records, invitations and routing. See
[RFC009 §13](rfc/RFC009_relay-leg-v2.md#13-acceptance-tests)
and [RFC011 §14](rfc/RFC011_broker-v2.md#14-release-checks) for the
remaining release gates.
