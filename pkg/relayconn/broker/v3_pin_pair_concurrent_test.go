//go:build kamune_v3_integration

package broker

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestV3PinnedPairCrossing(t *testing.T) {
	for _, first := range []string{"request", "proposal"} {
		t.Run(first, func(t *testing.T) {
			a := require.New(t)
			c := pairingFixtureV3(t, first == "proposal").connect(t, otherAddrV3)
			lo, hi := c.lo, c.hi
			lo.step = lo.ask(t)
			request := hi.ask(t)
			a.NoError(lo.SendPair(lo.step))
			a.NoError(hi.SendPair(request))
			if first == "request" {
				// The crossed request is a duplicate. Next returns only the
				// following chat, with no second local decision or proposal.
				hi.message(t, lo)
			}
			hi.step = hi.read(t)
			if first == "proposal" {
				hi.message(t, lo)
			}
			for _, s := range []*pairingSideV3{lo, hi} {
				same, err := s.AskToPair()
				a.NoError(err)
				a.True(same.SameAttempt(s.step))
				a.False(same.HasWrite())
			}
			_, err := hi.CancelPair(request)
			a.ErrorIs(err, peer.ErrPairStale)
			c.authorize(t)
			c.confirm(t)
			c.publish(t)
			c.checkWinner(t, 1)
		})
	}
}

func TestV3PinnedPairBusy(t *testing.T) {
	for _, first := range []string{"busy", "proposal"} {
		t.Run(first, func(t *testing.T) {
			a := require.New(t)
			f := pairingFixtureV3(t, first == "busy")
			x := f.connect(t, otherAddrV3)
			before := f.listen.state(t)
			a.Len(before.Sessions, 1)
			y := f.connect(t, netip.MustParseAddrPort("192.0.2.40:5151"))
			a.False(x.lo.SameSession(y.lo.V3TestBrokerChat))
			winner, other := x, y
			if first == "proposal" {
				winner, other = y, x
			}
			lo, hi := winner.lo, winner.hi
			// A waiting request on the other chat has no reservation.
			request := other.hi.ask(t)
			a.NoError(other.hi.SendPair(request))
			lo.step = lo.ask(t)
			a.ErrorIs(other.lo.SendPair(lo.step), peer.ErrPairState)
			a.NoError(lo.SendPair(lo.step))
			if first == "proposal" {
				hi.step = hi.read(t)
			}
			busy := other.lo.read(t)
			a.Equal(peer.V3TestPairBusy, busy.Result())
			a.False(busy.HasAttempt())
			a.ErrorIs(lo.SendPair(busy), peer.ErrPairState)
			result := other.lo.transfer(t, busy, other.hi)
			a.Equal(peer.V3TestPairBusy, result.Result())
			a.False(result.HasAttempt() || result.HasWrite())
			if first == "busy" {
				hi.step = hi.read(t)
			}
			_, err := other.hi.CancelPair(request)
			a.ErrorIs(err, peer.ErrPairRefused)
			_, err = other.lo.PairPrompt(lo.step)
			a.ErrorIs(err, peer.ErrPairState)
			q, err := hi.PairPrompt(hi.step)
			a.NoError(err)
			_, err = other.hi.DecidePair(q, true)
			a.ErrorIs(err, peer.ErrPairState)
			w, err := hi.DecidePair(q, true)
			a.NoError(err)
			a.True(hi.transfer(t, w, lo).SameAttempt(lo.step))
			a.True(lo.transfer(t, lo.decide(t, true), hi).SameAttempt(hi.step))
			winner.confirm(t)
			a.ErrorIs(other.lo.CommitPair(lo.step), peer.ErrPairState)
			winner.publish(t)
			winner.checkWinner(t, 2)
			// Check the first session by its original local ledger membership.
			for id := range before.Sessions {
				now := f.listen.state(t).Sessions[id]
				a.NotNil(now)
				a.True((now.Pool != (peerstate.Root{})) == (winner == x))
			}
			_, err = other.lo.AskToPair()
			a.ErrorIs(err, peer.ErrPairStale)
			winner.lo.message(t, winner.hi)
			other.hi.message(t, other.lo)
			other.lo.message(t, other.hi)
		})
	}
}

func TestV3PinnedPairCrossedWithdrawal(t *testing.T) {
	for _, first := range []string{"written", "pending"} {
		t.Run(first, func(t *testing.T) {
			a := require.New(t)
			c := pairingFixtureV3(t, first == "written").connect(t, otherAddrV3)
			lo, hi := c.lo, c.hi
			request := hi.ask(t)
			a.NoError(hi.SendPair(request))
			lo.step = lo.ask(t)
			a.NoError(lo.SendPair(lo.step))
			cancel, err := hi.CancelPair(request)
			a.NoError(err)
			if first == "written" {
				a.NoError(hi.SendPair(cancel))
				// A cancellation with no generation cannot end the selection.
				_, err = lo.Next()
				a.ErrorIs(err, peer.ErrPairStale)
				still, err := lo.AskToPair()
				a.NoError(err)
				a.True(still.SameAttempt(lo.step))
			}
			decline := hi.read(t)
			a.Equal(peer.V3TestPairDeclined, decline.Result())
			a.False(decline.HasAttempt())
			a.ErrorIs(hi.SendPair(cancel), peer.ErrPairStale)
			got := hi.transfer(t, decline, lo)
			a.Equal(peer.V3TestPairDeclined, got.Result())
			_, err = lo.PairPrompt(lo.step)
			a.ErrorIs(err, peer.ErrPairRefused)
			c.unpaired(t)
			hi.message(t, lo)
		})
	}
}

func TestV3PinnedPairFreshAttempt(t *testing.T) {
	a := require.New(t)
	f := pairingFixtureV3(t, false)
	x := f.connect(t, otherAddrV3)
	y := f.connect(t, netip.MustParseAddrPort("192.0.2.40:5151"))
	pending := y.hi.ask(t)
	a.NoError(y.hi.SendPair(pending))
	x.selectPair(t, true)
	prompt, err := x.hi.PairPrompt(x.hi.step)
	a.NoError(err)
	canceled, err := x.lo.CancelPair(x.lo.step)
	a.NoError(err)
	a.Equal(peer.V3TestPairCanceled, x.lo.transfer(t, canceled, x.hi).Result())
	_, err = y.lo.Next()
	a.ErrorIs(err, peer.ErrPairStale)
	for _, side := range []*pairingSideV3{x.lo, x.hi, y.lo, y.hi} {
		_, err := side.AskToPair()
		a.ErrorIs(err, peer.ErrPairStale)
	}
	x.unpaired(t)
	x.lo.message(t, x.hi)
	y.hi.message(t, y.lo)
	fresh := f.connect(t, netip.MustParseAddrPort("192.0.2.41:5152"))
	fresh.selectPair(t, false)
	_, err = x.hi.DecidePair(prompt, true)
	a.ErrorIs(err, peer.ErrPairRefused)
	_, err = fresh.hi.DecidePair(prompt, true)
	a.ErrorIs(err, peer.ErrPairState)
	a.Error(fresh.lo.CommitPair(x.lo.step))
	fresh.authorize(t)
	fresh.confirm(t)
	fresh.publish(t)
	fresh.checkWinner(t, 3)
	x.hi.message(t, x.lo)
	y.lo.message(t, y.hi)
}
