package peer

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

func TestExpectationsIntersection(t *testing.T) {
	a := require.New(t)
	local := freshKey(t).Identity()
	x, y, z := freshKey(t).Identity(), freshKey(t).Identity(), freshKey(t).Identity()
	dx, err := x.PeerFingerprint()
	a.NoError(err)
	dy, err := y.PeerFingerprint()
	a.NoError(err)
	base := path{}
	ids := []attest.PublicIdentity{x, y}
	xy := base.withPeers(ids...)
	ids[0] = z
	both := xy.withPeers(y, z)
	a.NoError(both.preflight(dialer, local))
	a.NoError(both.check(dialer, local, y))
	a.ErrorIs(both.check(dialer, local, x), ErrPeerKeyMismatch)
	a.ErrorIs(both.check(listener, local, z), ErrPeerKeyMismatch)
	a.NoError(xy.check(listener, local, x))
	a.NoError(base.check(dialer, local, z))
	a.NoError(base.withPeers(local, y).check(listener, local, y))

	// All pairs of sets overlap, but the three-way intersection is empty.
	conflict := both.withPeers(x, z)
	for _, p := range []path{
		conflict, conflict.withPeers(x), base.withPeers(),
		base.withPeers(x, attest.PublicIdentity{}), base.withPeers(x).withPeers(y),
		both.withDigest(dx), base.withDigest(dx).withPeers(y),
		base.withDigest(dx).withDigest(dy), base.withDigest(dy).withDigest(dx),
	} {
		a.ErrorIs(p.preflight(dialer, local), ErrPeerKeyMismatch)
		a.ErrorIs(p.check(listener, local, y), ErrPeerKeyMismatch)
	}
	for _, p := range []path{base.withDigest(dx).withPeers(x, y), xy.withDigest(dx).withDigest(dx)} {
		a.NoError(p.check(dialer, local, x))
		a.ErrorIs(p.check(dialer, local, y), ErrPeerKeyMismatch)
	}
	a.ErrorIs(base.withDigest([32]byte{}).check(listener, local, y), ErrPeerKeyMismatch)
	a.ErrorIs(base.check(listener, local, local), ErrSelfConnection)
	a.ErrorIs(base.withPeers(local).preflight(dialer, local), ErrSelfConnection)
	a.ErrorIs(base.withDigest(dx).preflight(dialer, x), ErrSelfConnection)
	a.ErrorIs(base.check(dialer, local, attest.PublicIdentity{}), ErrPeerKeyMismatch)
}

func TestExpectEitherKeyChanged(t *testing.T) {
	a := require.New(t)
	local := freshKey(t).Identity()
	peer := freshKey(t).Identity()
	fp, err := peer.PeerFingerprint()
	a.NoError(err)
	b, err := peer.MarshalBinary()
	a.NoError(err)
	other, err := freshKey(t).Identity().MarshalBinary()
	a.NoError(err)
	classical, err := attest.NewPublicIdentity(other[2:34], b[34:])
	a.NoError(err)
	pq, err := attest.NewPublicIdentity(b[2:34], other[34:])
	a.NoError(err)
	for _, changed := range []attest.PublicIdentity{classical, pq} {
		a.ErrorIs(path{}.withPeers(peer).check(listener, local, changed), ErrPeerKeyMismatch)
		a.ErrorIs(path{}.withDigest(fp).check(dialer, local, changed), ErrPeerKeyMismatch)
	}
}

func pairedSnapshot(local, remote attest.PublicIdentity) association {
	a := listenerMatch(expectations{}.withPeers(remote))
	a.origin.owner, a.origin.instance = new(byte), [16]byte{}
	a.required = generation{3}
	a.origin.pair = brokerPairOrigin{
		order: new(byte), pin: 1, contact: peerpin.Contact{1}, service: [32]byte{8},
		before: peerstate.PairRevision{
			PairID: peerstate.PairID{Local: local, Remote: remote, Version: peerstate.Version},
			Number: 1, Generation: peerstate.Generation(a.required),
		},
	}
	return a
}

func TestCapturedBrokerExpectations(t *testing.T) {
	a := require.New(t)
	local, x, y := freshKey(t).Identity(), freshKey(t).Identity(), freshKey(t).Identity()
	fp, err := x.PeerFingerprint()
	a.NoError(err)
	original := pairedSnapshot(local, x)
	addr := netip.MustParseAddrPort("192.0.2.20:3333")
	for _, routable := range []bool{false, true} {
		live := original
		p := brokerPath(addr, routable, live)
		next := p.withPeers(x, y).withDigest(fp)
		live = association{side: dialer, expected: expectations{}.withPeers(y)}
		a.NotEqual(live, *next.match)
		a.Same(p.match, next.match)
		a.Equal(original, *next.match)
		a.Equal(addr, next.remote)
		a.Equal(routable, next.returnRoutable)
		a.NoError(next.check(listener, local, x))
		a.ErrorIs(next.check(listener, local, y), ErrPeerKeyMismatch)
		a.ErrorIs(next.check(dialer, local, x), ErrAssociation)
		a.ErrorIs(next.withPeers(y).preflight(listener, local), ErrPeerKeyMismatch)
		lost := next
		lost.match = nil
		a.ErrorIs(lost.check(listener, local, x), ErrAssociation)
		lost = next
		lost.broker = false
		a.ErrorIs(lost.check(listener, local, x), ErrAssociation)
	}
	for _, bad := range []association{
		{}, {side: listener, registration: [16]byte{1}}, {side: listener, match: [16]byte{2}},
	} {
		a.ErrorIs(brokerPath(addr, true, bad).preflight(listener, local), ErrAssociation)
	}
}
