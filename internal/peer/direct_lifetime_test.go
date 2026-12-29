package peer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestDirectDetachedPairOnly(t *testing.T) {
	for _, graceful := range []bool{false, true} {
		a := require.New(t)
		one, two := testLocalOwner(t), testLocalOwner(t)
		x, y := directChat(t, one, two, "")
		left, right := mutual(t, x, y, establishPair)
		id, pin := x.attached.id, x.attached.pin
		if graceful {
			a.NoError(x.send(closeChat, nil))
		} else {
			x.interrupt()
		}
		a.NoError(left.commit())
		a.NotContains(one.links, id)
		a.NoError(right.commit())
		l, r := localState(t, one), localState(t, two)
		s, other := l.Sessions[peerstate.ID(id)], r.Sessions[peerstate.ID(id)]
		a.NotZero(l.Peers[pin.Identity].Generation)
		a.True(l.Peers[pin.Identity].Root == r.Peers[one.book.key.Identity()].Root)
		a.Zero(s.Generation)
		a.True(s.Pool == (peerstate.Root{}))
		a.NotZero(other.Generation)
		a.True(other.Pool != (peerstate.Root{}))
		_, err := one.begin(t.Context(), dialer, id, false)
		a.Error(err)
	}
}

func TestDirectCheckpointAndLateDetach(t *testing.T) {
	a := require.New(t)
	one, two := testLocalOwner(t), testLocalOwner(t)
	x, y := directChat(t, one, two, "")
	pairDirect(t, x, y, establishPair)
	original := x.attached
	id := peerstate.ID(original.id)
	link := one.links[original.id]
	stamp := localState(t, one).Sessions[id].Checkpoint
	a.NoError(one.refresh(link))
	a.GreaterOrEqual(localState(t, one).Sessions[id].Checkpoint.UTC(), stamp.UTC())
	x.interrupt()
	y.interrupt()
	u, v := directChat(t, one, two, original.id)
	before := localState(t, one)
	a.ErrorIs(one.refresh(link), peerstate.ErrOwner)
	one.detach(original, localClose, time.Now())
	latest := localState(t, one)
	a.Equal(before.Floor, latest.Floor)
	a.True(*before.Sessions[id] == *latest.Sessions[id])
	a.NoError(u.send(chat, []byte("still active")))
	_, err := v.read(false)
	a.NoError(err)
}

func TestDirectExplicitCloseDespiteWireFailure(t *testing.T) {
	for _, stalled := range []bool{false, true} {
		a := require.New(t)
		one, two := testLocalOwner(t), testLocalOwner(t)
		x, y := directChat(t, one, two, "")
		pairDirect(t, x, y, establishPair)
		id := x.attached.id
		a.NoError(x.wire.Close())
		if stalled {
			left, _ := pipe(t)
			w := blockedStream{left, make(chan struct{}), make(chan struct{})}
			x.wire = stream{w}
			sending := asyncSend(func() error { return x.send(chat, []byte("blocked")) })
			<-w.writing
			reading := asyncSend(func() error { _, err := x.read(false); return err })
			<-w.reading
			a.NoError(x.send(closeChat, nil))
			a.Error(<-sending)
			a.ErrorIs(<-reading, ErrRetired)
		} else {
			a.Error(x.send(closeChat, nil))
		}
		a.ErrorIs(x.send(chat, []byte("late")), ErrRetired)
		entry := localState(t, one).Sessions[peerstate.ID(id)]
		a.Equal(peerstate.Closed, entry.State)
		a.True(entry.Pool == (peerstate.Root{}))
		_, err := one.begin(t.Context(), dialer, id, false)
		a.ErrorIs(err, peerstate.ErrEligibility)
		_, err = y.read(false)
		a.Error(err)
		a.False(errors.Is(err, ErrPeerClose))
		a.Equal(peerstate.Detached, localState(t, two).Sessions[peerstate.ID(id)].State)
	}
}

func TestDirectShutdownDrainsScope(t *testing.T) {
	a := require.New(t)
	one, two := testLocalOwner(t), testLocalOwner(t)
	x, y := directChat(t, one, two, "")
	left, _ := mutual(t, x, y, establishPair)
	id := peerstate.ID(x.attached.id)
	pool := newAdmission(initialBudgets())
	defer pool.shutdown()
	idle, err := one.waitDirect(t.Context(), pool, directPolicy(two))
	a.NoError(err)
	result := asyncSend(one.shutdown)
	a.NoError(one.shutdown())
	a.NoError(<-result)
	a.ErrorIs(idle.setup.ctx.Err(), context.Canceled)
	a.NoError(idle.cancel())
	a.Empty(one.pending)
	a.Empty(one.links)
	a.Empty(one.held)
	a.Error(left.commit())
	a.Nil(left.candidate.root)
	a.ErrorIs(x.send(chat, nil), ErrRetired)
	_, err = y.read(false)
	a.Error(err)
	_, err = one.begin(t.Context(), dialer, "", false)
	a.ErrorIs(err, ErrShutdown)
	s := localState(t, one)
	a.Zero(s.Peers[two.book.key.Identity()].Generation)
	a.Equal(peerstate.Detached, s.Sessions[id].State)
}

func TestDirectShutdownDuringApproval(t *testing.T) {
	a := require.New(t)
	dial, listen := testLocalOwner(t), testLocalOwner(t)
	x, y := directChat(t, dial, listen, "")
	left, right := mutual(t, x, y, establishPair)
	_, err := left.cancel()
	a.NoError(err)
	a.NoError(right.commit())
	started := make(chan struct{})
	q := recoveryOptions(dial, true)
	q.approve = func(ctx context.Context, _ comparison, _ approvalKind) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}
	done := asyncSend(func() error {
		select {
		case <-started:
			return listen.shutdown()
		case <-t.Context().Done():
			return t.Context().Err()
		}
	})
	l, r := directExchange(t, dial, listen, recoveryOptions(listen, true), q)
	a.Error(l.err)
	a.Error(r.err)
	a.NoError(<-done)
	rel := localState(t, listen).Peers[dial.book.key.Identity()]
	a.True(rel.Suspended)
	a.Zero(rel.Markers)
	a.Empty(listen.held)
	a.Empty(listen.pending)
}

func TestDirectRejectInvalidSetup(t *testing.T) {
	a := require.New(t)
	o, friend := testLocalOwner(t), testLocalOwner(t)
	_, err := o.dialDirect(t.Context(), "invalid", directPolicy(friend))
	a.ErrorIs(err, ErrState)
	pool := newAdmission(initialBudgets())
	defer pool.shutdown()
	wait, err := o.waitDirect(t.Context(), pool, directPolicy(friend))
	a.NoError(err)
	_, err = wait.accept(nil, time.Now())
	a.ErrorIs(err, ErrState)
	a.ErrorIs(wait.cancel(), ErrState)
	a.Empty(o.pending)
}
