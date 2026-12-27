//go:build kamune_v3_integration

package broker

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func (c *pairingChatV3) stopSignaling(t testing.TB) {
	t.Helper()
	c.issuer.cancel()
	c.redeemer.cancel()
	c.redeemer.p.close()
	require.New(t).NoError(c.paths.close(timedPairCtxV3(t)))
}

func TestV3PinnedPairSignalingLoss(t *testing.T) {
	a := require.New(t)
	c := pairingFixtureV3(t, true).connect(t, otherAddrV3)
	c.selectPair(t, true)
	c.stopSignaling(t)
	c.l.service.shutdown()
	c.authorize(t)
	c.confirm(t)
	c.publish(t)
	c.checkWinner(t, 1)
	c.lo.message(t, c.hi)
	c.hi.message(t, c.lo)
	c.lo.Interrupt()
	c.hi.Interrupt()
	for _, p := range []chatLocalV3{c.listen, c.dial} {
		a.NoError(p.peers.Close())
		a.NoError(p.store.Close())
		a.ErrorIs(p.store.Ledger.Read(nil, func(*peerstate.Ledger) error {
			t.Fatal("closed incognito store was readable")
			return nil
		}), engine.ErrV3Closed)
		fresh := pairingOwnerV3(t, newChatStoreV3(t))
		a.False(fresh.id == p.id)
		a.Zero(fresh.pin(t))
		state := fresh.state(t)
		a.Empty(state.Peers)
		a.Empty(state.Sessions)
	}
}

func TestV3PinnedPairRefusal(t *testing.T) {
	for _, side := range []string{"higher", "lower"} {
		t.Run(side, func(t *testing.T) {
			a := require.New(t)
			c := pairingFixtureV3(t, true).connect(t, otherAddrV3)
			c.selectPair(t, side == "lower")
			yes, no := c.lo, c.hi
			if side == "lower" {
				yes, no = no, yes
			}
			a.True(yes.transfer(t, yes.decide(t, true), no).SameAttempt(no.step))
			refusal := no.decide(t, false)
			a.False(refusal.HasAttempt())
			a.Equal(peer.V3TestPairDeclined, no.transfer(t, refusal, yes).Result())
			for _, s := range []*pairingSideV3{yes, no} {
				a.Error(s.CommitPair(s.step))
				_, err := s.AskToPair()
				a.ErrorIs(err, peer.ErrPairStale)
			}
			c.unpaired(t)
			a.True(c.listen.pin(t) == c.dial.id && c.dial.pin(t) == c.listen.id)
			yes.message(t, no)
			no.message(t, yes)
		})
	}
}

func TestV3PinnedPairInterrupted(t *testing.T) {
	for _, when := range []string{"proposal", "approval", "authorized", "one confirmation", "mutual", "one saved"} {
		t.Run(when, func(t *testing.T) {
			a := require.New(t)
			c := pairingFixtureV3(t, false).connect(t, otherAddrV3)
			lo, hi := c.lo, c.hi
			c.selectPair(t, false)
			switch when {
			case "proposal":
			case "approval":
				a.True(lo.transfer(t, lo.decide(t, true), hi).SameAttempt(hi.step))
			case "authorized":
				c.authorize(t)
			case "one confirmation":
				c.authorize(t)
				w, err := hi.ConfirmPair(hi.step)
				a.NoError(err)
				a.True(hi.transfer(t, w, lo).SameAttempt(lo.step))
			case "mutual", "one saved":
				c.authorize(t)
				c.confirm(t)
				c.unpaired(t)
				if when == "one saved" {
					a.NoError(hi.CommitPair(hi.step))
				}
			}
			lo.Interrupt()
			hi.Interrupt()
			if when == "mutual" || when == "one saved" {
				a.NoError(lo.CommitPair(lo.step))
				if when == "mutual" {
					a.NoError(hi.CommitPair(hi.step))
				}
				c.checkPair(t)
			} else {
				a.Error(lo.CommitPair(lo.step))
				a.Error(hi.CommitPair(hi.step))
				c.unpaired(t)
			}
			for _, s := range []*pairingSideV3{lo, hi} {
				state := s.local.state(t)
				a.Len(state.Sessions, 1)
				for _, row := range state.Sessions {
					a.Equal(peerstate.Detached, row.State)
					activeAtCommit := when == "one saved" && s == hi
					a.True((row.Generation != (peerstate.Generation{})) == activeAtCommit)
					a.True((row.Pool != (peerstate.Root{})) == activeAtCommit)
				}
			}
			a.True(lo.local.pin(t) == hi.local.id && hi.local.pin(t) == lo.local.id)
			a.Zero(c.l.service.counts().waiting)
		})
	}
}

// Measure just the additional bilateral pairing work after the chat.
// Include a request from the higher identity, both complete proof
// exchanges and both in-memory publications. No user think time.
func BenchmarkV3PinnedPair(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		c := pairingFixtureV3(b, true).connect(b, otherAddrV3)
		a := require.New(b)
		lo, hi := c.lo, c.hi
		b.StartTimer()
		lo.step = hi.transfer(b, hi.ask(b), lo)
		hi.step = lo.transfer(b, lo.step, hi)
		left, right := lo, hi
		for range 2 {
			prompt, err := left.PairPrompt(left.step)
			a.NoError(err)
			w, err := left.DecidePair(prompt, true)
			a.NoError(err)
			a.True(left.transfer(b, w, right).SameAttempt(right.step))
			left, right = right, left
		}
		c.confirm(b)
		a.NoError(lo.CommitPair(lo.step))
		a.NoError(hi.CommitPair(hi.step))
		b.StopTimer()
		c.checkPair(b)
		c.checkWinner(b, 1)
		c.lo.Interrupt()
		c.hi.Interrupt()
		c.stopSignaling(b)
		c.l.service.shutdown()
		for _, p := range []chatLocalV3{c.listen, c.dial} {
			a.NoError(p.peers.Close())
			a.NoError(p.store.Close())
		}
		b.StartTimer()
	}
}
