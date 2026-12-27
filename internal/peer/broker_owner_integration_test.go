//go:build kamune_v3_integration

package peer

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

type brokerPeerFixture struct {
	V3TestBrokerPeers
	store engine.V3TestOwner
	id    attest.PublicIdentity
}

func openBrokerFixture(t testing.TB) brokerPeerFixture {
	t.Helper()
	return brokerPeerWithPairing(t, false)
}

func brokerPeerWithPairing(t testing.TB, pairing bool) brokerPeerFixture {
	t.Helper()
	return brokerPeerExpecting(t, pairing, nil)
}

func brokerPeerExpecting(t testing.TB, pairing bool, fault error) brokerPeerFixture {
	t.Helper()
	a := require.New(t)
	s, err := engine.V3TestMemory()
	a.NoError(err)
	t.Cleanup(func() { a.NoError(s.Close()) })
	return storedBrokerPeer(t, s, pairing, fault)
}

func storedBrokerPeer(t testing.TB, s engine.V3TestOwner, pairing bool, fault error) brokerPeerFixture {
	t.Helper()
	a := require.New(t)
	open := V3TestOpenBrokerPeers
	if pairing {
		open = V3TestOpenPairingBrokerPeers
	}
	owner, err := open(t.Context(), s)
	a.NoError(err)
	t.Cleanup(func() {
		err := owner.Close()
		if fault == nil {
			a.NoError(err)
		} else {
			a.ErrorIs(err, ErrOwnerUnavailable)
			a.ErrorIs(err, fault)
		}
	})
	return brokerPeerFixture{owner, s, s.Key.Identity()}
}

func (p brokerPeerFixture) pin(t testing.TB) peerpin.Revision {
	t.Helper()
	r, err := p.store.Pins.Snapshot(t.Context())
	require.New(t).NoError(err)
	return r
}

func brokerPeerCtx(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// Synthesize only the registration input for these peer tests. The
// tagged broker suite exercises the protected channel and real order.
func brokerWitness(t testing.TB) invitation.Attempt {
	t.Helper()
	a := require.New(t)
	addr, err := serviceaddr.Parse("udp://192.0.2.1:9000", serviceaddr.Broker, serviceaddr.Manual)
	a.NoError(err)
	endpoint, err := addr.Shared([32]byte{1})
	a.NoError(err)
	now := time.Now()
	link, err := invitation.V3TestIssueBroker(now, now.Add(time.Minute), uint64(now.Unix()+30), endpoint, [32]byte{})
	a.NoError(err)
	defer link.Discard()
	return link.Attempt()
}

func (p brokerPeerFixture) ticket(
	t testing.TB, ctx context.Context, side role, want attest.PublicIdentity,
	verifier V3TestBrokerVerifier,
) (V3TestPeerOrder, V3TestBrokerMatch) {
	t.Helper()
	a := require.New(t)
	q, err := p.begin(ctx, side, want, verifier)
	a.NoError(err)
	o := V3TestPeerOrder{q: q}
	t.Cleanup(o.Cancel)
	q.attempt = brokerWitness(t)
	m := brokerMatchExample(V3TestBrokerRole(side))
	m.Attempt = q.attempt
	if side == dialer {
		q.inviter, err = q.expected.PeerFingerprint()
		a.NoError(err)
		m.Expected, m.Inviter = q.expected, q.inviter
	}
	q.drainOnCancel()
	return o, m
}

func refuseBrokerPeer(context.Context, V3TestBrokerComparison) error {
	return ErrVerification
}

func TestBrokerPeerOrderBinding(t *testing.T) {
	a := require.New(t)
	p := openBrokerFixture(t)
	_, err := V3TestOpenBrokerPeers(t.Context(), p.store)
	a.ErrorIs(err, ErrPinChanged)
	ctx := brokerPeerCtx(t)
	other := freshKey(t).Identity()
	_, err = p.begin(ctx, listener, p.id, refuseBrokerPeer)
	a.ErrorIs(err, ErrSelfConnection)
	_, err = p.begin(ctx, listener, other, nil)
	a.ErrorIs(err, ErrState)
	_, err = p.begin(t.Context(), listener, other, refuseBrokerPeer)
	a.ErrorIs(err, ErrState)
	for _, side := range []role{listener, dialer} {
		o, m := p.ticket(t, ctx, side, other, refuseBrokerPeer)
		alias, wrong := p.ticket(t, ctx, side, other, refuseBrokerPeer)
		pending, err := o.PendingContext()
		a.NoError(err)
		a.NoError(pending.Err())
		a.ErrorIs(o.Check(wrong.Attempt, m.Role), ErrAssociation)
		a.ErrorIs(alias.Check(m.Attempt, m.Role), ErrAssociation)
		for _, edit := range []func(*V3TestBrokerMatch){
			func(v *V3TestBrokerMatch) { v.HasInviter = !v.HasInviter },
			func(v *V3TestBrokerMatch) { v.Inviter[0]++ },
			func(v *V3TestBrokerMatch) { v.Role = 0 },
			func(v *V3TestBrokerMatch) { v.Expected = p.id },
			func(v *V3TestBrokerMatch) { v.Attempt = wrong.Attempt },
			func(v *V3TestBrokerMatch) { v.owner = p.peers.mark },
		} {
			bad := m
			edit(&bad)
			_, err = o.bind(bad, side)
			a.ErrorIs(err, ErrAssociation)
		}
		var winners atomic.Int32
		var wg sync.WaitGroup
		for range 12 {
			wg.Go(func() {
				if got, err := o.bind(m, side); err == nil && got.owner == p.peers.mark && got.Expected == other {
					winners.Add(1)
				}
			})
		}
		wg.Wait()
		a.Equal(int32(1), winners.Load())
		a.ErrorIs(o.Check(m.Attempt, m.Role), ErrAssociation)
		o.q.finish()
		a.ErrorIs(pending.Err(), context.Canceled)
		_, err = o.PendingContext()
		a.ErrorIs(err, ErrAssociation)
		alias.Cancel()
		for _, v := range []any{p.V3TestBrokerPeers, o, o.q, m, V3TestBrokerComparison{Candidate: other}, V3TestBrokerChat{}} {
			a.Equal("[redacted]", fmt.Sprintf("%#v", v))
			a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
			raw, err := json.Marshal(v)
			a.NoError(err)
			a.Equal(`"[redacted]"`, string(raw))
		}
	}
	a.NoError(p.Close())
	a.Empty(p.peers.pending)
	a.Empty(p.peers.owner.pending)
}

func TestBrokerPeerUnchangedContact(t *testing.T) {
	a := require.New(t)
	p := openBrokerFixture(t)
	ctx := brokerPeerCtx(t)
	other := freshKey(t).Identity()
	old, m := p.ticket(t, ctx, listener, other, refuseBrokerPeer)
	before := p.pin(t)
	after, err := p.store.Pins.Commit(ctx, before, other)
	a.NoError(err)
	a.ErrorIs(old.Check(m.Attempt, m.Role), ErrPinChanged)
	_, err = old.q.Snapshot(ctx)
	a.ErrorIs(err, ErrPinChanged)
	_, err = old.q.Commit(ctx, before, other)
	a.ErrorIs(err, ErrPinChanged)
	old.Cancel()
	_, err = p.begin(ctx, dialer, freshKey(t).Identity(), refuseBrokerPeer)
	a.ErrorIs(err, ErrPeerKeyMismatch)
	newer, _ := p.ticket(t, ctx, dialer, attest.PublicIdentity{}, refuseBrokerPeer)
	a.Equal(other, newer.q.expected)
	got, err := newer.q.Snapshot(ctx)
	a.NoError(err)
	a.Equal(after, got)
	b := p.peers.owner.book
	b.mu.Lock()
	err = b.invalidate(other, nil)
	b.mu.Unlock()
	a.NoError(err)
	_, err = newer.q.Snapshot(ctx)
	a.ErrorIs(err, ErrPairStale)
	a.NoError(p.Close())
}

func TestBrokerPeerCapacityAndShutdown(t *testing.T) {
	a := require.New(t)
	ctx := brokerPeerCtx(t)
	p := openBrokerFixture(t)
	var zero attest.PublicIdentity
	var first V3TestPeerOrder
	for i := range maxBrokerSetups {
		q, err := p.begin(ctx, listener, zero, refuseBrokerPeer)
		a.NoError(err)
		q.drainOnCancel()
		if i == 0 {
			first = V3TestPeerOrder{q: q}
		}
	}
	_, err := p.begin(ctx, listener, zero, refuseBrokerPeer)
	a.ErrorIs(err, ErrAdmission)
	first.Cancel()
	a.Eventually(func() bool { return len(p.peers.pending) < maxBrokerSetups }, time.Second, time.Millisecond)
	q, err := p.begin(ctx, listener, zero, refuseBrokerPeer)
	a.NoError(err)
	q.drainOnCancel()
	a.NoError(p.Close())
	a.Empty(p.peers.pending)
	a.Empty(p.peers.owner.pending)
	_, err = p.begin(ctx, dialer, zero, refuseBrokerPeer)
	a.ErrorIs(err, ErrShutdown)
}

func TestBrokerPeerRejectsPaired(t *testing.T) {
	a := require.New(t)
	x, y := openBrokerFixture(t), openBrokerFixture(t)
	c, s := directChat(t, x.peers.owner, y.peers.owner, "")
	pairDirect(t, c, s, establishPair)
	c.interrupt()
	s.interrupt()
	ctx := brokerPeerCtx(t)
	for _, blocked := range []bool{false, true} {
		if blocked {
			pin := x.pin(t)
			a.NoError(x.store.Ledger.Apply(&pin, func(l *peerstate.Ledger) error {
				r := l.Peers[y.id]
				check, err := r.Arm(r.PairRevision)
				if err != nil {
					return err
				}
				_, _, err = r.Compare(check, peerstate.Generation{}, false)
				return err
			}))
		}
		for _, side := range []role{dialer, listener} {
			_, err := x.begin(ctx, side, y.id, refuseBrokerPeer)
			a.ErrorIs(err, ErrOutcome)
		}
	}
	a.Empty(x.peers.pending)
	a.Equal(y.id, x.pin(t).Identity)
}
