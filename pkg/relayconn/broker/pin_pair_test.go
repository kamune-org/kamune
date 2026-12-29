//go:build kamune_v3_integration

package broker

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Sort the complete canonical identities independently of the driver
// so either endpoint can own either UDP socket in every test run.
type pairFixture struct {
	redacted
	l            inviting
	listen, dial chatLocal
	lowListens   bool
}

func pairingOwner(t testing.TB, store engine.V3Owner) chatLocal {
	t.Helper()
	p, err := peer.V3OpenPairingBrokerPeers(t.Context(), store)
	require.New(t).NoError(err)
	return chatWith(t, store, p)
}

func pairingFixture(t testing.TB, lowListens bool) pairFixture {
	t.Helper()
	return pairOwners(t, lowListens, pairingOwner(t, newChatStore(t)), pairingOwner(t, newChatStore(t)))
}

func pairOwners(t testing.TB, lowListens bool, left, right chatLocal) pairFixture {
	t.Helper()
	a := require.New(t)
	first, err := left.id.MarshalBinary()
	a.NoError(err)
	second, err := right.id.MarshalBinary()
	a.NoError(err)
	a.False(bytes.Equal(first, second))
	if (bytes.Compare(first, second) < 0) != lowListens {
		left, right = right, left
	}
	n := udptest.New()
	l := invitationFor(t, n, serve(t, testSocket(t, n, serverAddr)), left.store)
	a.NoError(l.automate())
	return pairFixture{l: l, listen: left, dial: right, lowListens: lowListens}
}

type pairingSide struct {
	redacted
	peer.V3BrokerChat
	local chatLocal
	step  peer.V3PairAction
}

type pairingChat struct {
	*chatPair
	lo, hi *pairingSide
}

func (f pairFixture) connect(t testing.TB, addr netip.AddrPort) *pairingChat {
	t.Helper()
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	c := newChatPair(t, f.l, f.listen, f.dial)
	var absent attest.PublicIdentity
	text, _ := c.offer(t, ctx, absent, time.Now().Add(time.Minute))
	c.join(t, ctx, addr, text, absent)
	left, right := c.exchange(t, ctx)
	a.NoError(left.err)
	a.NoError(right.err)
	a.True(left.chat.SameSession(right.chat))
	a.Equal(int32(1), c.left.calls.Load())
	a.Equal(int32(1), c.right.calls.Load())
	// Keep an independent test watchdog across the post-setup work.
	// Stop it before the test fixture releases the stores.
	done := make(chan struct{})
	stop := time.AfterFunc(20*time.Second, func() {
		defer close(done)
		left.chat.Interrupt()
		right.chat.Interrupt()
	})
	t.Cleanup(func() {
		if !stop.Stop() {
			<-done
		}
	})
	p := &pairingChat{chatPair: c,
		lo: &pairingSide{V3BrokerChat: left.chat, local: f.listen},
		hi: &pairingSide{V3BrokerChat: right.chat, local: f.dial},
	}
	if !f.lowListens {
		p.lo, p.hi = p.hi, p.lo
	}
	return p
}

func (s *pairingSide) ask(t testing.TB) peer.V3PairAction {
	t.Helper()
	w, err := s.AskToPair()
	a := require.New(t)
	a.NoError(err)
	a.True(w.HasAttempt())
	a.True(w.HasWrite())
	return w
}

func (s *pairingSide) read(t testing.TB) peer.V3PairAction {
	t.Helper()
	got, err := s.Next()
	a := require.New(t)
	a.NoError(err)
	a.Nil(got.Data)
	a.NotZero(got.Pair)
	return got.Pair
}

func (s *pairingSide) transfer(t testing.TB, w peer.V3PairAction, to *pairingSide) peer.V3PairAction {
	t.Helper()
	require.New(t).NoError(s.SendPair(w))
	return to.read(t)
}

func (s *pairingSide) message(t testing.TB, to *pairingSide) {
	t.Helper()
	a := require.New(t)
	text := []byte("ordinary chat")
	a.NoError(s.Send(text))
	ev, err := to.Next()
	a.NoError(err)
	a.Zero(ev.Pair)
	a.Equal(text, ev.Data)
}

func (s *pairingSide) decide(t testing.TB, approve bool) peer.V3PairAction {
	t.Helper()
	a := require.New(t)
	q, err := s.PairPrompt(s.step)
	a.NoError(err)
	reply, err := s.DecidePair(q, approve)
	a.NoError(err)
	a.True(reply.HasWrite())
	_, err = s.DecidePair(q, !approve)
	a.Error(err)
	return reply
}

func (c *pairingChat) selectPair(t testing.TB, highAsks bool) {
	t.Helper()
	a := require.New(t)
	lo, hi := c.lo, c.hi
	var request peer.V3PairAction
	if highAsks {
		request = hi.ask(t)
		_, err := hi.PairPrompt(request)
		a.ErrorIs(err, peer.ErrPairState)
		lo.step = hi.transfer(t, request, lo)
	} else {
		lo.step = lo.ask(t)
	}
	a.True(lo.step.HasAttempt() && lo.step.HasWrite())
	_, err := lo.PairPrompt(lo.step)
	a.ErrorIs(err, peer.ErrPairState)
	hi.step = lo.transfer(t, lo.step, hi)
	a.True(hi.step.HasAttempt() && !hi.step.HasWrite())
	a.False(hi.step.SameAttempt(request))
	if highAsks {
		_, err = hi.CancelPair(request)
		a.ErrorIs(err, peer.ErrPairStale)
	}
}

func (c *pairingChat) authorize(t testing.TB) {
	t.Helper()
	a := require.New(t)
	lo, hi := c.lo, c.hi
	proof := lo.decide(t, true)
	a.True(lo.transfer(t, proof, hi).SameAttempt(hi.step))
	_, err := hi.ConfirmPair(hi.step)
	a.ErrorIs(err, peer.ErrPairState)
	c.unpaired(t)
	proof = hi.decide(t, true)
	a.True(hi.transfer(t, proof, lo).SameAttempt(lo.step))
}

func (c *pairingChat) confirm(t testing.TB) {
	t.Helper()
	a := require.New(t)
	left, right := c.lo, c.hi
	for range 2 {
		w, err := left.ConfirmPair(left.step)
		a.NoError(err)
		a.True(left.transfer(t, w, right).SameAttempt(right.step))
		left, right = right, left
	}
}

func (c *pairingChat) unpaired(t testing.TB) {
	t.Helper()
	a := require.New(t)
	for _, s := range []*pairingSide{c.lo, c.hi} {
		l := s.local.state(t)
		a.Len(l.Peers, 1)
		for _, r := range l.Peers {
			a.True(r.Generation == (peerstate.Generation{}) && r.Root == (peerstate.Root{}))
		}
		for _, session := range l.Sessions {
			a.True(session.Generation == (peerstate.Generation{}) && session.Pool == (peerstate.Root{}))
		}
	}
}

func (c *pairingChat) publish(t testing.TB) {
	t.Helper()
	a := require.New(t)
	c.unpaired(t)
	a.NoError(c.lo.CommitPair(c.lo.step))
	a.ErrorIs(c.lo.CommitPair(c.lo.step), peer.ErrPairStale)
	a.True(c.hi.local.state(t).Peers[c.lo.local.id].Root == (peerstate.Root{}))
	a.NoError(c.hi.CommitPair(c.hi.step))
	a.ErrorIs(c.hi.CommitPair(c.hi.step), peer.ErrPairStale)
	c.checkPair(t)
}

func (c *pairingChat) checkPair(t testing.TB) {
	t.Helper()
	a := require.New(t)
	x, y := c.lo.local, c.hi.local
	a.True(x.pin(t) == y.id && y.pin(t) == x.id)
	l, r := x.state(t).Peers[y.id], y.state(t).Peers[x.id]
	a.True(l.Generation != (peerstate.Generation{}) && l.Generation == r.Generation)
	a.True(l.Root != (peerstate.Root{}) && l.Root == r.Root)
	a.False(l.Blocked() || r.Blocked())
	a.Zero(c.l.service.counts().waiting)
}

func (c *pairingChat) checkWinner(t testing.TB, total int) {
	t.Helper()
	a := require.New(t)
	first, second := c.lo.local, c.hi.local
	left, right := first.state(t), second.state(t)
	a.Len(left.Sessions, total)
	a.Len(right.Sessions, total)
	want := left.Peers[second.id].Generation
	winners := 0
	for id, s := range left.Sessions {
		other := right.Sessions[id]
		a.NotNil(other)
		a.True(s.Generation == other.Generation && s.Pool == other.Pool)
		if s.Generation == want {
			winners++
			a.True(s.Pool != (peerstate.Root{}))
			a.True(s.Pool != left.Peers[second.id].Root)
		} else {
			a.True(s.Generation == (peerstate.Generation{}) && s.Pool == (peerstate.Root{}))
		}
	}
	a.Equal(1, winners)
}

func TestPinnedPairRoles(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		lowListens, highAsks bool
	}{
		{"listener proposes", true, false},
		{"listener requests", false, true},
		{"dialer proposes", false, false},
		{"dialer requests", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			f := pairingFixture(t, tc.lowListens)
			c := f.connect(t, otherAddr)
			c.unpaired(t)
			c.selectPair(t, tc.highAsks)
			c.lo.message(t, c.hi)
			c.unpaired(t)
			c.authorize(t)
			c.hi.message(t, c.lo)
			c.confirm(t)
			c.publish(t)
			c.checkWinner(t, 1)
			c.lo.message(t, c.hi)
			c.hi.message(t, c.lo)
			_, err := f.l.issueChat(timedPairCtx(t), f.listen.peers, uint64(time.Now().Unix()+60), f.dial.id, c.left.verify)
			a.ErrorIs(err, peer.ErrOutcome)
			a.Zero(f.l.service.counts().waiting)
		})
	}
}

func timedPairCtx(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}
