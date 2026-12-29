//go:build kamune_v3_integration

package broker

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestPinnedStandingPending(t *testing.T) {
	for _, what := range []string{"stop", "selection", "owner", "suspension", "disagree"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			f := pairingFixture(t, true)
			ls, ds := fixtureRegistration(t, f, f.dial, f.listen, what == "disagree", nil)
			l, d := newContact(ls, f.listen, f.dial), newContact(ds, f.dial, f.listen)
			ctx := timedPairCtx(t)
			remote, stop := context.WithCancel(ctx)
			defer stop()
			entered, resume := l.pauseNew()
			s := standingStart(t, ctx, l, l.check.verify)
			standingLease(t, ctx, l, 1)
			dial := standingDial(t, remote, d)
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("listener verifier not reached")
			}
			h := standingLease(t, ctx, l, 2)
			a.NotZero(d.local.state(t).Peers[l.local.id].Markers)
			var want error
			switch what {
			case "stop":
				s.stop()
				want = context.Canceled
			case "selection":
				l.route.Close()
				want = peer.ErrRouting
			case "owner":
				a.NoError(l.local.peers.Close())
				want = peer.ErrOwnerUnavailable
			case "suspension":
				a.NoError(l.local.store.Ledger.Apply(nil, func(book *peerstate.Ledger) error {
					r := book.Peers[d.local.id]
					c, err := r.Arm(r.PairRevision)
					if err != nil {
						return err
					}
					_, _, err = r.Compare(c, peerstate.Generation{}, false)
					return err
				}))
				want = peerstate.ErrStale
			case "disagree":
				// The listener must be able to send the verified Stop
				// even as its own comparison revokes further orders.
				resume()
				want = peerstate.ErrStale
			}
			a.ErrorIs(endStanding(t, s), want)
			a.True(s.published.settled == h.settled)
			a.NoError(<-s.published.settled)
			a.Zero(f.l.service.counts().waiting)
			x := standingResult(t, ctx, s)
			a.True(x.transport)
			a.Error(x.err)
			a.Zero(x.chat)
			if what != "disagree" {
				stop()
			}
			y := newResult(t, ctx, dial)
			a.Error(y.err)
			a.Zero(y.chat)
			if what == "disagree" {
				a.ErrorIs(x.err, peer.ErrOutcome)
				a.ErrorIs(y.err, peer.ErrOutcome)
			}
			a.EqualValues(2, standingCreates(l.pinned))
			a.EqualValues(1, standingCreates(d.pinned))
			a.Empty(s.total)
			for _, side := range []*newSide{l, d} {
				a.Equal(int32(1), side.check.calls.Load())
				state := side.local.state(t)
				a.Empty(state.Sessions)
				r := state.Peers[side.check.want.Candidate]
				a.Zero(r.Markers)
				a.Equal(what == "disagree" || what == "suspension" && side == l, r.Suspended)
			}
		})
	}
}

// A failed peer check is one outcome, never a reason to retry a dial
// or bypass verification on the next independent incoming match.
func TestPinnedStandingRefusedPeer(t *testing.T) {
	a := require.New(t)
	f, ls, ds := registrationClock(t, nil)
	l, d := newContact(ls, f.listen, f.dial), newContact(ds, f.dial, f.listen)
	ctx := timedPairCtx(t)
	var calls atomic.Int32
	s := standingStart(t, ctx, l, func(ctx context.Context, c peer.V3BrokerComparison) error {
		if calls.Add(1) == 1 {
			return peer.ErrVerification
		}
		return l.check.verify(ctx, c)
	})
	standingLease(t, ctx, l, 1)
	first := standingDial(t, ctx, d)
	x := standingResult(t, ctx, s)
	a.True(x.transport)
	a.ErrorIs(x.err, peer.ErrVerification)
	a.Zero(x.chat)
	a.Error(newResult(t, ctx, first).err)
	a.Empty(l.local.state(t).Sessions)
	a.Empty(d.local.state(t).Sessions)
	standingLease(t, ctx, l, 2)
	other := newContact(f.freshDial(t, "192.0.2.84:7421"), f.dial, f.listen)
	second := standingDial(t, ctx, other)
	y := standingResult(t, ctx, s)
	b := newResult(t, ctx, second)
	a.NoError(y.err)
	a.NoError(b.err)
	a.Equal(int32(2), calls.Load())
	a.Equal(int32(1), l.check.calls.Load())
	a.EqualValues(1, standingCreates(d.pinned))
	standingLease(t, ctx, l, 3)
	s.stop()
	a.ErrorIs(endStanding(t, s), context.Canceled)
	a.NoError(<-s.published.settled)
	newTraffic(t, ctx, y.chat, b.chat)
}
