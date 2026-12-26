package peer

import (
	"crypto/hmac"
	"crypto/sha512"
	"errors"
	"fmt"
	"log/slog"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

var ErrRouting = errors.New("invalid rendezvous input or credential")

// RFC010 §7.4 calculations only. No registration or client call path.
// A service adapter must first verify the full pin, requested role and
// Finished, and recheck selection on every attempt. Computing a digest
// cannot establish these preconditions. Never take an ID from the wire.
type relayService struct{ deployment attest.PublicIdentity }
type brokerService struct{ deployment attest.PublicIdentity }

// Keep routing material out of ordinary diagnostics and serialization.
// Only the corresponding private operation may consume the raw bytes.
type routingSecret struct{}

func (routingSecret) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[redacted]"))
}

func (routingSecret) MarshalText() ([]byte, error) {
	return []byte("[redacted]"), nil
}

func (routingSecret) LogValue() slog.Value {
	return slog.StringValue("[redacted]")
}

const tokenSize = 32

type credential struct {
	routingSecret
	value [tokenSize]byte
}

type relayToken struct{ credential }
type knockKey struct{ credential }
type brokerRID struct{ credential }

// Neither a reusable nor a one-time broker token leaves the client.
// Keep the service binding for the second step of this calculation.
type brokerToken struct {
	credential
	service [32]byte
}

func (c *credential) discard() { clear(c.value[:]) }

func checkedCredential(raw []byte) (credential, error) {
	if len(raw) != tokenSize || [tokenSize]byte(raw) == ([tokenSize]byte{}) {
		return credential{}, ErrRouting
	}
	return credential{value: [tokenSize]byte(raw)}, nil
}

// Separate sources with no generic service or purpose selector. These
// are short-lived copies of already eligible roots, never route handles.
// The eventual owner must bind them to the exact current generation and
// session owner under serialization, then discard them after use.
type pairRoutes struct {
	routingSecret
	root  peerstate.Root
	local pairPosition
}

type relayPool struct {
	routingSecret
	root peerstate.Root
}

func newPairRoutes(
	local, remote attest.PublicIdentity, raw []byte,
) (pairRoutes, error) {
	pos, err := pairOrder(local, remote)
	if err != nil {
		return pairRoutes{}, err
	}
	root, err := peerstate.ParseRoot(raw)
	if err != nil {
		return pairRoutes{}, err
	}
	return pairRoutes{root: root, local: pos}, nil
}

func newRelayPool(raw []byte) (relayPool, error) {
	root, err := peerstate.ParseRoot(raw)
	if err != nil {
		return relayPool{}, err
	}
	return relayPool{root: root}, nil
}

func (r *pairRoutes) discard() { *r = pairRoutes{} }
func (p *relayPool) discard()  { *p = relayPool{} }

// Use the listener's position in canonical identity order. The route
// may reverse the roles of the original peer handshake.
func (r *pairRoutes) direction(side role) (byte, error) {
	if r.local.valid() {
		switch side {
		case listener:
			return byte(r.local), nil
		case dialer:
			return byte(r.local.other()), nil
		}
	}
	return 0, ErrRouting
}

func deriveCredential(
	root *peerstate.Root, label, context []byte,
) (credential, error) {
	if *root == (peerstate.Root{}) {
		return credential{}, ErrRouting
	}
	raw, err := expand(root[:], label, context, tokenSize)
	if err != nil {
		return credential{}, err
	}
	defer clear(raw)
	return checkedCredential(raw)
}

func (r *pairRoutes) relay(s relayService, side role) (relayToken, error) {
	id, err := s.deployment.RelayServiceID()
	if err != nil {
		return relayToken{}, err
	}
	d, err := r.direction(side)
	if err != nil {
		return relayToken{}, err
	}
	c, err := deriveCredential(&r.root, domain.RelayStatic.Prefix(),
		append(id[:], d, 0))
	return relayToken{c}, err
}

func (r *pairRoutes) broker(s brokerService, side role) (brokerToken, error) {
	id, err := s.deployment.BrokerServiceID()
	if err != nil {
		return brokerToken{}, err
	}
	d, err := r.direction(side)
	if err != nil {
		return brokerToken{}, err
	}
	c, err := deriveCredential(&r.root, domain.BrokerStatic.Prefix(),
		append(id[:], d, 0))
	if err != nil {
		return brokerToken{}, err
	}
	return brokerToken{c, id}, nil
}

func (r *pairRoutes) knock() (knockKey, error) {
	if !r.local.valid() {
		return knockKey{}, ErrRouting
	}
	c, err := deriveCredential(&r.root, domain.P2PPunch.Prefix(), []byte{0, 0})
	return knockKey{c}, err
}

func (p *relayPool) token(s relayService, index byte) (relayToken, error) {
	if index > 2 {
		return relayToken{}, ErrRouting
	}
	id, err := s.deployment.RelayServiceID()
	if err != nil {
		return relayToken{}, err
	}
	c, err := deriveCredential(&p.root, domain.RelayReconnect.Prefix(),
		append(id[:], 0, index))
	return relayToken{c}, err
}

func (s brokerService) oneTime(raw []byte) (brokerToken, error) {
	id, err := s.deployment.BrokerServiceID()
	if err != nil {
		return brokerToken{}, err
	}
	c, err := checkedCredential(raw)
	if err != nil {
		return brokerToken{}, err
	}
	return brokerToken{c, id}, nil
}

// Unlike K, the MAC input is D(broker-rid) followed by the raw service
// digest, without an entry length. Use the entire token as the MAC key.
func (t *brokerToken) rid() (brokerRID, error) {
	if t.value == ([tokenSize]byte{}) {
		return brokerRID{}, ErrRouting
	}
	m := hmac.New(sha512.New, t.value[:])
	m.Write(domain.BrokerRID.Prefix())
	m.Write(t.service[:])
	sum := m.Sum(nil)
	defer clear(sum)
	c, err := checkedCredential(sum[:tokenSize])
	return brokerRID{c}, err
}
