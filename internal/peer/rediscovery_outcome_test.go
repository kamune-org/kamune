package peer

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestReconnectPeerFallback(t *testing.T) {
	for _, tc := range []struct {
		name                                          string
		missingDial, denyDial, denyWait, denyListener bool
	}{
		{"dialer missing", true, false, false, false},
		{"listener missing", false, false, false, false},
		{"dialer requires continuation", false, true, false, false},
		{"wait requires continuation", true, false, true, false},
		{"standing listener requires continuation", true, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			dial, listen, id := searchPeers(t, viaBroker, true)
			req := continueOrNew
			if tc.missingDial {
				loseData(t, dial.owner, id)
				req = wantFallback
			} else {
				loseData(t, listen.owner, id)
			}
			dial.start(t, ctx, id, tc.denyDial)
			listen.start(t, ctx, id, tc.denyWait)
			x := dial.prepare(t, ctx)
			y, err := listen.selection.shared.prepare(ctx, tc.denyListener)
			a.NoError(err)
			left, right := reconnectExchange(t, x, y, viaBroker, directPolicy(y.owner), directPolicy(x.owner))
			denied := tc.denyDial || tc.denyWait || tc.denyListener
			if denied {
				a.Equal(retryStop, left.next.action)
				a.Equal(waitStopped, listen.search.awaitShared())
				for _, r := range []reconnectResult{left, right} {
					a.ErrorIs(r.err, ErrOutcome)
					a.Equal(stop, r.outcome)
					a.Equal(continuationUnavailable, r.reason)
					a.Nil(r.recordState)
				}
			} else {
				a.NoError(left.err)
				a.NoError(right.err)
				defer left.interrupt()
				defer right.interrupt()
				a.Equal(retryAttached, left.next.action)
				a.Equal(waitAttached, listen.search.awaitShared())
				a.Equal(req, right.attached.req.mode)
				a.Equal(newSession, left.outcome)
				a.Equal(newSession, right.outcome)
				a.Equal(left.id, right.id)
				a.NotEqual(id, left.id)
			}
			for _, o := range []*localOwner{dial.owner, listen.owner} {
				a.Empty(o.held)
				a.Empty(o.pending)
				l := localState(t, o)
				prior := l.Sessions[peerstate.ID(id)]
				if denied {
					a.Len(l.Sessions, 1)
					a.Empty(prior.ReplacedBy)
					continue
				}
				a.Len(l.Sessions, 2)
				a.Equal(peerstate.ID(left.id), prior.ReplacedBy)
				a.True(prior.Pool == (peerstate.Root{}))
				fresh := l.Sessions[prior.ReplacedBy]
				a.Equal(prior.Generation, fresh.Generation)
				a.True(fresh.Pool != (peerstate.Root{}))
				a.Equal(peerstate.Active, fresh.State)
			}
		})
	}
}

func TestReconnectPeerBusyPrecedesPolicy(t *testing.T) {
	for _, test := range []string{"matched", "no wait", "no holder", "superseded pool"} {
		t.Run(test, func(t *testing.T) {
			a := require.New(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			service := viaBroker
			if test == "superseded pool" {
				service = viaRelay
			}
			dial, listen, id := searchPeers(t, service, true)
			var y, pending *setup
			if service == viaRelay {
				listen.start(t, ctx, id, false)
				y = listen.prepare(t, ctx)
				// A direct attachment intervenes while the listener
				// still has its earlier pool disposition.
				next, active := directChat(t, dial.owner, listen.owner, id)
				defer active.interrupt()
				next.interrupt()
				dial.last = next
			} else {
				loseData(t, listen.owner, id)
				if test == "matched" {
					listen.start(t, ctx, id, false)
				}
				var err error
				if test != "no holder" {
					pending, err = listen.owner.begin(ctx, dialer, id, false)
					a.NoError(err)
					defer func() { a.NoError(pending.abandon()) }()
				}
				y, err = listen.selection.shared.prepare(ctx, true)
				a.NoError(err)
			}
			dial.start(t, ctx, id, true)
			x := dial.prepare(t, ctx)
			before := localState(t, listen.owner)
			left, right := reconnectExchange(t, x, y, service, directPolicy(y.owner), directPolicy(x.owner))
			for _, out := range []reconnectResult{left, right} {
				if test == "no holder" {
					a.ErrorIs(out.err, ErrOutcome)
					a.Equal(stop, out.outcome)
				} else {
					a.ErrorIs(out.err, peerstate.ErrBusy)
					a.Equal(busy, out.outcome)
				}
			}
			if test == "no holder" {
				a.Equal(retryStop, left.next.action)
			} else {
				a.Equal(retryBusy, left.next.action)
				a.Positive(left.next.delay)
			}
			if test == "matched" {
				a.Nil(listen.search.wait.bound)
				select {
				case <-listen.search.wait.done:
					t.Fatal("Busy closed the matching wait")
				default:
				}
				listen.selection.shared.retire()
			}
			if test == "superseded pool" {
				a.Equal(retryStop, right.next.action)
				a.ErrorIs(right.err, peerstate.ErrOwner)
			}
			a.Same(pending, listen.owner.held[id])
			a.Empty(dial.owner.held)
			a.Equal(before.Sessions, localState(t, listen.owner).Sessions)
		})
	}
}

func TestReconnectPeerMismatch(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lo, hi := testLocalOwner(t), testLocalOwner(t)
	order, err := pairOrder(lo.book.key.Identity(), hi.book.key.Identity())
	a.NoError(err)
	if order != pairLo {
		lo, hi = hi, lo
	}
	left, right := directChat(t, lo, hi, "")
	id := left.attached.id
	pairDirect(t, left, right, establishPair)
	// Two internally consistent but disagreeing stored generations.
	// The synthetic service epochs deliberately remain open.
	a.NoError(lo.port.Apply(nil, func(l *peerstate.Ledger) error {
		r := l.Peers[hi.book.key.Identity()]
		_, err := rand.Read(r.Generation[:])
		l.Sessions[peerstate.ID(id)].Generation = r.Generation
		return err
	}))
	left.interrupt()
	right.interrupt()
	dial, listen, _ := searchesFor(t, viaBroker, true, lo, hi, left, right, id)
	dial.start(t, ctx, id, false)
	listen.start(t, ctx, id, false)
	x, y := dial.prepare(t, ctx), listen.prepare(t, ctx)
	d, l := reconnectExchange(t, x, y, viaBroker, directPolicy(y.owner), directPolicy(x.owner))
	for _, out := range []reconnectResult{d, l} {
		a.ErrorIs(out.err, ErrOutcome)
		a.Equal(stop, out.outcome)
		a.Equal(pairingMismatch, out.reason)
	}
	a.Equal(retryStop, d.next.action)
	a.Equal(waitStopped, listen.search.awaitShared())
	for _, p := range []*searchPeer{dial, listen} {
		state := localState(t, p.owner)
		r := state.Peers[p.selection.pin.Identity]
		a.True(r.Suspended)
		a.Zero(r.Markers)
		a.Equal(p.selection.before.Authority+1, r.Authority)
		a.Equal(p.selection.before.Generation, r.Generation)
		a.Len(state.Sessions, 1)
		a.Empty(p.owner.pending)
		a.Empty(p.owner.held)
	}
}
