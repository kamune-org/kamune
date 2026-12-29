package peer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func recoveryOptions(o *localOwner, approve bool) directOptions {
	p := directPolicy(o)
	p.recovery = true
	p.approve = func(_ context.Context, q comparison, kind approvalKind) error {
		if kind != approveRecovery || q.candidate != o.book.key.Identity() || !approve {
			return ErrOutcome
		}
		return nil
	}
	return p
}

func TestDirectRecoveryAfterOneSidedLoss(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		a := require.New(t)
		one, two := testLocalOwner(t), testLocalOwner(t)
		x, y := directChat(t, one, two, "")
		old := peerstate.ID(x.attached.id)
		pin := x.attached.pin
		left, right := mutual(t, x, y, establishPair)
		a.NoError(left.commit())
		_, err := right.cancel()
		a.NoError(err)
		first := localState(t, one).Peers[pin.Identity]
		a.NotZero(first.Generation)
		a.Zero(localState(t, two).Peers[one.book.key.Identity()].Generation)
		dial, listen := one, two
		if reverse {
			dial, listen = listen, dial
		}
		l, r := directExchange(t, dial, listen, directPolicy(listen), directPolicy(dial))
		for _, out := range []connectedResult{l, r} {
			a.ErrorIs(out.err, ErrOutcome)
			a.Equal(stop, out.outcome)
			a.Equal(pairingMismatch, out.reason)
		}
		clash := localState(t, one)
		a.True(clash.Peers[pin.Identity].Suspended)
		a.True(clash.Peers[pin.Identity].Root == first.Root)
		a.Zero(clash.Peers[pin.Identity].Markers)
		a.True(clash.Sessions[old].Pool != (peerstate.Root{}))
		// Suspension alone does not interrupt either chat.
		a.NoError(y.send(chat, []byte("still open")))
		rec, err := x.read(false)
		a.NoError(err)
		a.Equal([]byte("still open"), rec.data)
		l, r = directExchange(t, dial, listen, recoveryOptions(listen, true), recoveryOptions(dial, false))
		for _, out := range []connectedResult{l, r} {
			a.ErrorIs(out.err, ErrOutcome)
			a.Equal(recoveryDeclined, out.reason)
		}
		afterDecline := localState(t, one).Peers[pin.Identity]
		a.True(afterDecline.Suspended)
		a.True(afterDecline.Root == first.Root)
		a.Greater(afterDecline.Authority, clash.Peers[pin.Identity].Authority)
		l, r = directExchange(t, dial, listen, recoveryOptions(listen, true), recoveryOptions(dial, true))
		a.NoError(l.err)
		a.NoError(r.err)
		a.Equal(recovery, l.outcome)
		a.NotEqual(sessionID(old), l.id)
		selected := peerstate.ID(l.id)
		restricted := localState(t, one)
		a.True(restricted.Peers[pin.Identity].Suspended)
		a.Zero(restricted.Sessions[selected].Generation)
		a.True(restricted.Sessions[selected].Pool == (peerstate.Root{}))
		pairDirect(t, l.records, r.records, replacePair)
		chosen := localState(t, one)
		next := chosen.Peers[pin.Identity]
		a.False(next.Suspended)
		a.NotEqual(first.Generation, next.Generation)
		a.True(first.Root != next.Root)
		a.Equal(next.Generation, chosen.Sessions[selected].Generation)
		a.True(chosen.Sessions[selected].Pool != (peerstate.Root{}))
		a.True(chosen.Sessions[old].Invalidated)
		a.True(chosen.Sessions[old].Pool == (peerstate.Root{}))
		a.Equal(first.Generation, chosen.Sessions[old].Generation)
		a.NoError(x.send(chat, []byte("old chat")))
		_, err = y.read(false)
		a.NoError(err)
	}
}

func TestDirectRecoveryNeedsMismatch(t *testing.T) {
	a := require.New(t)
	one, two := testLocalOwner(t), testLocalOwner(t)
	x, y := directChat(t, one, two, "")
	for _, paired := range []bool{false, true} {
		if paired {
			pairDirect(t, x, y, establishPair)
		}
		l, r := directExchange(t, one, two, recoveryOptions(two, true), recoveryOptions(one, true))
		a.ErrorIs(l.err, ErrOutcome)
		a.ErrorIs(r.err, ErrOutcome)
		a.Equal(recoveryDeclined, l.reason)
		for _, o := range []*localOwner{one, two} {
			s := localState(t, o)
			a.Len(s.Sessions, 1)
			for _, pair := range s.Peers {
				a.False(pair.Blocked())
				a.Zero(pair.Markers)
			}
		}
	}
}

func TestDirectMatchingNewRecheck(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		a := require.New(t)
		one, two := testLocalOwner(t), testLocalOwner(t)
		x, y := directChat(t, one, two, "")
		pairDirect(t, x, y, establishPair)
		pin := x.attached.pin
		a.NoError(one.port.Apply(&pin, func(l *peerstate.Ledger) error {
			r := l.Peers[pin.Identity]
			c, err := r.Arm(r.PairRevision)
			if err != nil {
				return err
			}
			return r.Lose(c)
		}))
		before := localState(t, one).Peers[pin.Identity]
		a.True(before.Blocked())
		dial, listen := one, two
		if reverse {
			dial, listen = listen, dial
		}
		l, r := directExchange(t, dial, listen, directPolicy(listen), directPolicy(dial))
		a.Error(l.err)
		a.Error(r.err)
		a.Equal(before.Markers, localState(t, one).Peers[pin.Identity].Markers)
		count := 0
		recheck := directPolicy(two)
		recheck.recheck = true
		recheck.approve = func(ctx context.Context, q comparison, kind approvalKind) error {
			if kind != clearSuspension || q.candidate != pin.Identity {
				return ErrOutcome
			}
			count++
			return ctx.Err()
		}
		if reverse {
			l, r = directExchange(t, two, one, directPolicy(one), recheck)
		} else {
			l, r = directExchange(t, one, two, recheck, directPolicy(one))
		}
		a.NoError(l.err)
		a.NoError(r.err)
		a.Equal(1, count)
		a.Equal(newSession, l.outcome)
		a.NotEqual(x.attached.id, l.id)
		session := localState(t, one)
		after := session.Peers[pin.Identity]
		a.True(after.Automatic(after.PairRevision))
		a.Zero(after.Markers)
		a.True(after.Root == before.Root)
		a.True(session.Sessions[peerstate.ID(l.id)].Pool != (peerstate.Root{}))
	}
}

func TestRevokeAllPeerChats(t *testing.T) {
	a := require.New(t)
	one, two := testLocalOwner(t), testLocalOwner(t)
	x, y := directChat(t, one, two, "")
	z, w := directChat(t, one, two, "")
	pairDirect(t, x, y, establishPair)
	pin := x.attached.pin
	p := localState(t, one).Peers[pin.Identity]
	queued, err := one.begin(t.Context(), dialer, "", false)
	a.NoError(err)
	waiting, err := one.begin(t.Context(), listener, "", true)
	a.NoError(err)
	a.NoError(one.revoke(pin, p.PairRevision))
	a.ErrorIs(waiting.ctx.Err(), context.Canceled)
	a.NoError(waiting.abandon())
	a.ErrorIs(queued.ctx.Err(), context.Canceled)
	a.NoError(queued.abandon())
	for _, r := range []records{x, z} {
		a.ErrorIs(r.send(chat, []byte("late")), ErrRetired)
		_, err := r.read(false)
		a.ErrorIs(err, ErrRetired)
	}
	for _, r := range []records{y, w} {
		_, err := r.read(false)
		a.Error(err)
		a.False(errors.Is(err, ErrPeerClose))
	}
	final := localState(t, one)
	a.Zero(final.Peers[pin.Identity].Generation)
	for _, s := range final.Sessions {
		a.True(s.Invalidated)
		a.Equal(peerstate.Closed, s.State)
	}
	a.ErrorIs(one.revoke(pin, p.PairRevision), peerstate.ErrStale)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	current, err := one.pins.Snapshot(ctx)
	a.NoError(err)
	a.Equal(pin, current)
}
