package peer

import (
	"errors"
	"net/netip"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

var (
	ErrPeerKeyMismatch = errors.New("peer does not meet all expectations")
	ErrSelfConnection  = errors.New("peer is the local identity")
	ErrAssociation     = errors.New("missing or inconsistent broker match")
)

// A nil set is unconstrained. A present, empty set admits nobody. The
// optional fingerprint is an independent constraint, including all zero.
// Sets are private and never mutated after construction.
type expectations struct {
	allowed     map[attest.PublicIdentity]struct{}
	fingerprint [32]byte
	hasDigest   bool
}

// Alternatives form a union within one call. Intersect the complete
// accumulated set on each additional call. A failed combination stays
// unusable even if a caller accidentally keeps the returned value.
func (e expectations) withPeers(ids ...attest.PublicIdentity) expectations {
	allowed := make(map[attest.PublicIdentity]struct{}, len(ids))
	for _, id := range ids {
		if id == (attest.PublicIdentity{}) {
			clear(allowed)
			break
		}
		if e.accepts(id) {
			allowed[id] = struct{}{}
		}
	}
	e.allowed = allowed
	return e
}

func (e expectations) withDigest(digest [32]byte) expectations {
	if e.hasDigest && e.fingerprint != digest {
		return e.withPeers()
	}
	e.fingerprint, e.hasDigest = digest, true
	if e.allowed != nil {
		next := make(map[attest.PublicIdentity]struct{})
		for id := range e.allowed {
			if e.accepts(id) {
				next[id] = struct{}{}
			}
		}
		e.allowed = next
	}
	return e
}

func (e expectations) accepts(id attest.PublicIdentity) bool {
	if id == (attest.PublicIdentity{}) {
		return false
	}
	if e.allowed != nil {
		if _, ok := e.allowed[id]; !ok {
			return false
		}
	}
	if e.hasDigest {
		digest, err := id.PeerFingerprint()
		return err == nil && digest == e.fingerprint
	}
	return true
}

// Check locally knowable conflicts before starting a dial. The candidate
// still has to pass the same constraints after authentication.
func (e expectations) preflight(local attest.PublicIdentity) error {
	if local == (attest.PublicIdentity{}) {
		return attest.ErrInvalidIdentity
	}
	if e.allowed != nil {
		if len(e.allowed) == 0 {
			return ErrPeerKeyMismatch
		}
		if len(e.allowed) == 1 && e.accepts(local) {
			return ErrSelfConnection
		}
	} else if e.hasDigest && e.accepts(local) {
		return ErrSelfConnection
	}
	return nil
}

// A path carries source attribution and the original local registration
// snapshot. Neither an IP address nor a match grants trust. Adapters must
// preserve this value through every wrapper and never look it up by IP.
type path struct {
	remote         netip.AddrPort
	match          *association
	expected       expectations
	returnRoutable bool
	broker         bool
}

// A channel-local creation is distinct from both the registration
// reference and the invitation's public instance. No live owner,
// endpoint, credentials or capability survives in this value.
type brokerOrigin struct {
	pair              brokerPairOrigin
	owner             *byte
	attempt           invitation.Attempt
	create            uint64
	channel, instance [16]byte
}

// Only immutable public constraints and opaque local marks cross to
// the path. A peerpin.Revision would carry a signing key via Scope.
type brokerPairOrigin struct {
	routingSecret
	order   *byte
	before  peerstate.PairRevision
	pin     uint64
	contact peerpin.Contact
	service [32]byte
}

// Use the local peer role, not the broker's wire role code. Pair state
// must still be checked against the live revision before acceptance.
type association struct {
	expected     expectations
	origin       brokerOrigin
	required     generation
	registration [16]byte
	match        [16]byte
	side         role
}

// Every broker handoff carries a channel-local creation and an
// owner-bound reference. One-time matches additionally require the
// invitation instance. A reusable route requires a pair generation.
func (a association) bound(side role) bool {
	o := a.origin
	if a.side != side || side != listener && side != dialer ||
		a.registration == [16]byte{} || a.match == [16]byte{} ||
		o.channel == [16]byte{} || o.create == 0 {
		return false
	}
	if o.instance != [16]byte{} {
		return a.required == (generation{}) && o.pair == (brokerPairOrigin{}) &&
			(o.owner == nil || o.attempt != (invitation.Attempt{}))
	}
	p := o.pair
	_, expected := a.expected.allowed[p.before.Remote]
	return o.owner != nil && o.attempt == (invitation.Attempt{}) &&
		p.order != nil && p.pin != 0 && p.contact != (peerpin.Contact{}) &&
		p.before.Valid() && p.before.Number != 0 &&
		a.required != (generation{}) &&
		a.required == generation(p.before.Generation) &&
		expected && len(a.expected.allowed) == 1 && !a.expected.hasDigest &&
		a.expected.fingerprint == [32]byte{}
}

func brokerPath(addr netip.AddrPort, routable bool, a association) path {
	return path{
		remote: addr, returnRoutable: routable, broker: true,
		match: &a, expected: a.expected,
	}
}

func (p path) withPeers(ids ...attest.PublicIdentity) path {
	p.expected = p.expected.withPeers(ids...)
	return p
}

func (p path) withDigest(digest [32]byte) path {
	p.expected = p.expected.withDigest(digest)
	return p
}

func (p path) preflight(side role, local attest.PublicIdentity) error {
	if side != dialer && side != listener {
		return ErrState
	}
	if p.broker != (p.match != nil) {
		return ErrAssociation
	}
	if m := p.match; m != nil {
		if !m.bound(side) ||
			m.origin.pair.order != nil && m.origin.pair.before.Local != local {
			return ErrAssociation
		}
	}
	return p.expected.preflight(local)
}

func (p path) check(side role, local, candidate attest.PublicIdentity) error {
	if err := p.preflight(side, local); err != nil {
		return err
	}
	if candidate == local {
		return ErrSelfConnection
	}
	if !p.expected.accepts(candidate) ||
		(p.match != nil && !p.match.expected.accepts(candidate)) {
		return ErrPeerKeyMismatch
	}
	return nil
}
