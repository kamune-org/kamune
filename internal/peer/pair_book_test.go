package peer

import (
	"bytes"
	"math"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

func (o *pairTestOwner) change(id attest.PublicIdentity, v *verified) error {
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	return o.book.invalidate(id, v)
}

func TestPairRejectsOlderStartsAndStaleApprovals(t *testing.T) {
	a := require.New(t)
	left, right := pairTestPeers(t)
	tc := pairingCases()[0]
	waitingLeft, waitingRight := left.start(t), right.start(t)
	lo, hi := pairConnect(t, left, right, tc, pairPipes)
	l2, h2 := pairConnect(t, left, right, pairingCases()[1], relayMessages)
	x, y := selectBoth(t, lo, hi, establishPair, false)
	prompt, err := x.offerApproval()
	a.NoError(err)
	delayed := approvePair(t, y)
	first := x.binding.generation
	cancel, err := x.cancel()
	a.NoError(err)
	a.True(transmitPair(t, cancel, hi).canceled)
	a.EqualValues(1, left.book.revision)
	a.EqualValues(1, right.book.revision)
	// The next connection did not reveal its identity until after the
	// abort. Its earlier start still disqualifies it.
	l3, h3 := pairStartOn(t, left, right, waitingLeft, waitingRight, tc, pairPipes)
	for _, r := range []records{lo, hi, l2, h2, l3, h3} {
		_, err := r.pair.ask(establishPair)
		a.ErrorIs(err, ErrPairStale)
	}
	operation(t, h2, l2, pairing, []byte{1, 1}, ErrPairStale)
	checkChat(t, h3, l3)
	a.Nil(lo.pair.slot.selected)
	a.Nil(hi.pair.slot.selected)
	a.Empty(left.commits)
	a.Empty(right.commits)
	l4, h4 := pairConnect(t, left, right, tc, pairPipes)
	x2, y2 := selectBoth(t, l4, h4, establishPair, true)
	a.NotEqual(first, x2.binding.generation)
	_, err = prompt.decide(true)
	a.Error(err)
	a.ErrorIs(delayed.send(), ErrPairStale)
	_, err = x.cancel()
	a.Error(err)
	a.Empty(left.commits)
	a.Same(x2, l4.pair.slot.selected)
	a.Same(y2, h4.pair.slot.selected)
	proveBoth(t, x2, y2)
	confirmBoth(t, x2, y2)
	a.NoError(x2.commit())
	a.NoError(y2.commit())
	a.Len(left.commits, 1)
	a.Len(right.commits, 1)
	checkChat(t, lo, hi)
}

func TestPairStartBindsOneScopeAndOneHandshake(t *testing.T) {
	a := require.New(t)
	left, right := pairTestPeers(t)
	p := left.start(t)
	pending, wire, err := p.start(t.Context())
	a.NoError(err)
	a.NotEmpty(wire)
	pending.discard()
	_, wire, err = p.start(t.Context())
	a.ErrorIs(err, ErrPairStale)
	a.Nil(wire)
	other := right.start(t)
	other.pair = left.start(t).pair
	_, wire, err = other.start(t.Context())
	a.ErrorIs(err, ErrPairStale)
	a.Nil(wire)
	p = left.start(t)
	p.pins = testPins(p.key)
	_, wire, err = p.start(t.Context())
	a.ErrorIs(err, ErrPairStale)
	a.Nil(wire)
	left.book.budget = 0
	_, err = left.book.start()
	a.ErrorIs(err, ErrPairState)
	left.book.budget = time.Second
	left.book.revision = math.MaxUint64
	_, err = left.book.start()
	a.ErrorIs(err, ErrPairStale)
}

func TestPairCollisionChecksUseAvailableStateOnly(t *testing.T) {
	a := require.New(t)
	left, right := pairTestPeers(t)
	lo, hi := pairConnect(t, left, right, pairingCases()[2], pairPipes)
	for _, peer := range []records{lo, hi} {
		l := peer.pair
		o := l.book.owner.(*pairTestOwner)
		old := attachment{pin: l.bound.pin, id: exampleID}
		old.req.generation, old.result.generation = generation{31}, generation{32}
		o.states[old] = pairStatus{generation: generation{33}, live: true}
		for _, g := range []generation{
			{}, l.bound.req.generation, l.bound.result.generation,
			old.req.generation, old.result.generation, {33},
		} {
			l.lock()
			p, err := l.selectPair(replacePair, g)
			l.unlock()
			a.ErrorIs(err, ErrPairStale)
			a.Nil(p)
			a.Nil(l.slot.selected)
			a.Zero(o.book.revision)
		}
		delete(o.states, old)
		a.NoError(o.checkGeneration(l.bound.pin, old.req.generation))
	}
	x, y := selectBoth(t, lo, hi, replacePair, true)
	gen := x.binding.generation
	a.NotZero(gen)
	withdraw, err := x.cancel()
	a.NoError(err)
	a.True(transmitPair(t, withdraw, hi).canceled)
	a.Zero(x.binding)
	a.Zero(y.binding)
	// A local revision still invalidates the old connection. No
	// historical generation entry survives just to reject a collision.
	a.NoError(left.checkGeneration(lo.attached.pin, gen))
	a.NoError(right.checkGeneration(hi.attached.pin, gen))
	a.Empty(left.commits)
	a.Empty(right.commits)
	a.Len(left.states, 1)
	a.Len(right.states, 1)
	a.False(lo.pair.current())
	a.False(hi.pair.current())
}

func TestPairSupersededBeforeApprovalOrWrite(t *testing.T) {
	for _, name := range []string{"ownership", "pin", "revision", "inactive", "restricted", "key", "before-write", "before-confirm"} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			left, right := pairTestPeers(t)
			lo, hi := pairConnect(t, left, right, pairingCases()[0], pairPipes)
			x, y := selectBoth(t, lo, hi, establishPair, true)
			var w *pairWrite
			var q *pairPrompt
			var err error
			switch name {
			case "before-write":
				w = approvePair(t, x)
			case "before-confirm":
				proveBoth(t, x, y)
				w, err = x.confirm()
			default:
				q, err = x.offerApproval()
			}
			a.NoError(err)
			n := lo.out.count
			switch name {
			case "ownership":
				delete(left.states, lo.attached)
			case "pin", "before-write", "before-confirm":
				left.pins.change(func(p *peerpin.Revision) { p.Scope = peerpin.NewScope(lo.local) })
			case "revision":
				a.NoError(left.change(hi.local.Identity(), nil))
			case "inactive":
				left.update(lo, func(s *pairStatus) { s.live = false })
			case "restricted":
				left.update(lo, func(s *pairStatus) { s.restricted = true })
			case "key":
				lo.local.Close()
			}
			if w != nil {
				a.Error(w.send())
			} else {
				out, err := q.decide(true)
				a.Error(err)
				a.Nil(out)
			}
			a.Equal(n, lo.out.count)
			a.Empty(left.commits)
			a.Nil(x.candidate.root)
			a.True(x.ended)
			a.Nil(lo.pair.slot.selected)
		})
	}
}

func TestPairSuspensionAdoptsOnlyItsRecovery(t *testing.T) {
	a := require.New(t)
	left, right := pairTestPeers(t)
	tc := pairingCases()[2]
	early := left.start(t)
	x, y, second, proof := flights(t, t.Context(), left.start(t), right.start(t))
	c, err := x.acceptResponder(second, proof)
	a.NoError(err)
	t.Cleanup(c.h.discard)
	auth, err := c.initiate(tc.req)
	a.NoError(err)
	s, err := y.acceptInitiator(auth)
	a.NoError(err)
	t.Cleanup(s.h.discard)
	a.ErrorIs(left.change(c.pin.Identity, c), ErrPairStale)
	a.ErrorIs(right.change(freshKey(t).Identity(), s), ErrPairStale)
	a.NoError(right.change(s.pin.Identity, s))
	a.ErrorIs(right.change(s.pin.Identity, s), ErrPairStale)
	var wire bytes.Buffer
	a.NoError(s.reply(tc.d, func(sessionID) error { return nil }, wire.Write))
	_, err = c.h.open(confirm, wire.Bytes())
	a.NoError(err)
	a.NoError(left.change(c.pin.Identity, c))
	a.EqualValues(1, c.pair.revision)
	a.EqualValues(1, s.pair.revision)
	a.Less(early.pair.revision, c.pair.revision)
	l, r := pipe(t)
	lo, hi := left.install(t, c, stream{l}), right.install(t, s, stream{r})
	a.ErrorIs(left.change(c.pin.Identity, c), ErrPairStale)
	at, bt := selectBoth(t, lo, hi, replacePair, false)
	proveBoth(t, at, bt)
	confirmBoth(t, at, bt)
	a.NoError(at.commit())
	a.NoError(bt.commit())
	a.EqualValues(2, left.book.revision)
	a.EqualValues(2, right.book.revision)
}

func TestPairRequestTimeoutCrossing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		left, right := pairTestPeers(t)
		right.book.budget = time.Second
		lo, hi := pairConnect(t, left, right, pairingCases()[0], pairPipes)
		q := askPair(t, hi, establishPair)
		proposal := transmitPair(t, q.send, lo)
		time.Sleep(time.Second - time.Nanosecond)
		a.Same(q.attempt, askPair(t, hi, establishPair).attempt)
		time.Sleep(time.Nanosecond)
		out := transmitPair(t, proposal.send, hi)
		a.Equal(pairDeclined, out.result)
		a.Nil(hi.pair.slot.selected)
		a.True(hi.pair.spent)
		a.Equal(pairDeclined, transmitPair(t, out.send, lo).result)
		a.EqualValues(1, left.book.revision)
		a.Zero(right.book.revision)
		a.Empty(left.commits)
		a.Empty(right.commits)
		checkChat(t, lo, hi)
	})
}
