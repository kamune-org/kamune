//go:build kamune_v3_integration && (darwin || linux || windows)

package peer

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func openTestOwner(t testing.TB, store engine.V3TestOwner) *localOwner {
	t.Helper()
	a := require.New(t)
	o, err := newLocalOwner(t.Context(), store.Key, store.Pins, store.Ledger, time.Minute)
	a.NoError(err)
	alias := store.Ledger
	_, err = newLocalOwner(t.Context(), store.Key, store.Pins, alias, time.Minute)
	a.ErrorIs(err, ErrPinChanged)
	t.Cleanup(func() { _ = o.shutdown() })
	return o
}

// Include both TCP roles, fresh handshakes, pin checks, generation
// checks, pool rotation, attachment and clean detach. Exclude initial
// store creation, first contact, mutual pairing and human delays.
func BenchmarkV3DirectContinue(b *testing.B) {
	for _, name := range []string{"incognito", "sealed"} {
		b.Run(name, func(b *testing.B) {
			dial := openTestOwner(b, v3Owners(b, name == "sealed")())
			listen := openTestOwner(b, v3Owners(b, name == "sealed")())
			x, y := directChat(b, dial, listen, "")
			id := x.attached.id
			pairDirect(b, x, y, establishPair)
			x.interrupt()
			y.interrupt()
			b.ReportAllocs()
			for b.Loop() {
				dial, listen = listen, dial
				p := directPolicy(listen)
				p.prior = id
				l, r := connectDirect(b, dial, listen, p, directPolicy(dial))
				if l.err != nil || r.err != nil || l.id != id || r.id != id ||
					l.outcome != continued || r.outcome != continued {
					b.Fatalf("continuation failed: %v, %v", l.err, r.err)
				}
				l.interrupt()
				r.interrupt()
			}
		})
	}
}

// Exercise both sides of a storage error. A failed stage leaves the
// marker intact. A lost acknowledgement leaves a committed suspension.
type suspensionFault struct {
	ledgerPort
	cause error
	after bool
}

func (p suspensionFault) Apply(pin *peerpin.Revision, edit func(*peerstate.Ledger) error) error {
	var lost bool
	err := p.ledgerPort.Apply(pin, func(l *peerstate.Ledger) error {
		if err := edit(l); err != nil {
			return err
		}
		if pin != nil && l.Peers[pin.Identity].Suspended {
			if !p.after {
				return p.cause
			}
			lost = true
		}
		return nil
	})
	if err == nil && lost {
		return p.cause
	}
	return err
}

func TestV3DirectFailedSuspensionOnDisk(t *testing.T) {
	for _, after := range []bool{false, true} {
		a := require.New(t)
		open := v3Owners(t, true)
		store := open()
		dial, listen := testLocalOwner(t), openTestOwner(t, store)
		x, y := directChat(t, dial, listen, "")
		id, pin := y.attached.id, y.attached.pin
		left, right := mutual(t, x, y, establishPair)
		_, err := left.cancel()
		a.NoError(err)
		a.NoError(right.commit())
		x.interrupt()
		y.interrupt()
		before := localState(t, listen).Peers[pin.Identity]
		failure := errors.New("failed suspension")
		listen.book.mu.Lock()
		listen.port = suspensionFault{listen.port, failure, after}
		listen.book.mu.Unlock()
		client, server := directExchange(t, dial, listen, directPolicy(listen), directPolicy(dial))
		a.Error(client.err)
		a.ErrorIs(server.err, failure)
		a.ErrorIs(server.err, ErrOwnerUnavailable)
		a.Nil(server.recordState)
		a.Empty(listen.pending)
		_, err = listen.begin(t.Context(), dialer, id, false)
		a.ErrorIs(err, ErrOwnerUnavailable)
		a.ErrorIs(listen.shutdown(), failure)
		a.NoError(store.Close())
		for range 2 {
			store = open()
			listen = openTestOwner(t, store)
			rel := localState(t, listen).Peers[pin.Identity]
			a.True(rel.Blocked())
			a.Equal(after, rel.Suspended)
			a.Equal(after, rel.Markers[0] == 0)
			a.Equal(before.Generation, rel.Generation)
			a.True(before.Root == rel.Root)
			a.Equal(pin.Identity, v3Current(t, store).Identity)
			_, err = listen.begin(t.Context(), dialer, id, false)
			a.ErrorIs(err, peerstate.ErrEligibility)
			a.NoError(listen.shutdown())
			a.NoError(store.Close())
		}
	}
}

func TestV3DirectPairAndContinue(t *testing.T) {
	for _, name := range []string{"incognito", "sealed"} {
		t.Run(name, func(t *testing.T) {
			left, right := v3Owners(t, name == "sealed")(), v3Owners(t, name == "sealed")()
			dial, listen := openTestOwner(t, left), openTestOwner(t, right)
			testDirectPairAndContinue(t, dial, listen)
		})
	}
}

func TestV3DirectReopenAndRevoke(t *testing.T) {
	a := require.New(t)
	openLeft, openRight := v3Owners(t, true), v3Owners(t, true)
	left, right := openLeft(), openRight()
	dial, listen := openTestOwner(t, left), openTestOwner(t, right)
	x, y := directChat(t, dial, listen, "")
	id := x.attached.id
	pin := x.attached.pin
	pairDirect(t, x, y, establishPair)
	first := localState(t, dial)
	r := first.Peers[pin.Identity]
	a.NotZero(r.Generation)
	x.interrupt()
	y.interrupt()
	a.NoError(left.Close())
	a.NoError(right.Close())
	_, err := dial.begin(t.Context(), dialer, id, false)
	a.ErrorIs(err, ErrPairState)
	left, right = openLeft(), openRight()
	dial, listen = openTestOwner(t, left), openTestOwner(t, right)
	next := localState(t, dial)
	a.True(r.Root == next.Peers[pin.Identity].Root)
	a.True(first.Sessions[peerstate.ID(id)].Pool == next.Sessions[peerstate.ID(id)].Pool)
	a.Equal(peerstate.Detached, next.Sessions[peerstate.ID(id)].State)
	reverse, local := directChat(t, listen, dial, id)
	current := v3Current(t, left)
	a.NotSame(pin.Scope, current.Scope)
	a.Equal(pin.Identity, current.Identity)
	reverse.interrupt()
	local.interrupt()
	// Offline approval is scoped to this opening. The independent pin
	// survives and the previous revision cannot act through a copy.
	a.ErrorIs(dial.revoke(pin, r.PairRevision), ErrPinChanged)
	a.NoError(dial.revoke(current, r.PairRevision))
	a.NoError(left.Close())
	left = openLeft()
	dial = openTestOwner(t, left)
	final := localState(t, dial)
	a.Zero(final.Peers[pin.Identity].Generation)
	a.True(final.Peers[pin.Identity].Root == (peerstate.Root{}))
	a.Equal(pin.Identity, v3Current(t, left).Identity)
	s := final.Sessions[peerstate.ID(id)]
	a.True(s.Invalidated)
	a.Equal(peerstate.Closed, s.State)
	a.True(s.Pool == (peerstate.Root{}))
	_, err = dial.begin(t.Context(), dialer, id, false)
	a.ErrorIs(err, peerstate.ErrEligibility)
}

func TestV3ClientHistoryContinues(t *testing.T) {
	a := require.New(t)
	store := v3Owners(t, false)()
	a.NoError(store.Ledger.EnableClient(1))
	dial, listen := openTestOwner(t, store), openTestOwner(t, v3Owners(t, false)())
	x, y := directChat(t, dial, listen, "")
	id := x.attached.id
	a.NoError(x.send(chat, []byte("first")))
	_, err := y.read(false)
	a.NoError(err)
	pairDirect(t, x, y, establishPair)
	x.interrupt()
	y.interrupt()
	x, y = directChat(t, dial, listen, id)
	a.NoError(y.send(chat, []byte("second")))
	_, err = x.read(false)
	a.NoError(err)
	x.interrupt()
	y.interrupt()
	threads, warning, err := store.Ledger.History()
	a.NoError(err)
	a.Empty(warning)
	a.Len(threads, 1)
	a.Equal(string(id), threads[0].ID)
	m := threads[0].Messages
	a.Len(m, 2)
	a.True(m[0].Local)
	a.False(m[1].Local)
	a.Equal("first", string(m[0].Data))
	a.Equal("second", string(m[1].Data))
	a.Greater(m[1].Owner, m[0].Owner)
}
