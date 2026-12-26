package peer

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// The test transaction records what the live owner was permitted to
// publish. It does not install a session, pool, token or storage key.
type pairTestOwner struct {
	book     pairBook
	policy   policy
	pins     *memoryPins
	states   map[attachment]pairStatus
	commits  []pairPublication
	route    []byte
	storeErr error
	before   func()
}

func pairTestPeer(t testing.TB, key peercred.Key, peer attest.PublicIdentity) *pairTestOwner {
	t.Helper()
	p := testPolicy(key, peer)
	pins := p.pins.(*memoryPins)
	o := &pairTestOwner{
		policy: p, pins: pins,
		states: make(map[attachment]pairStatus),
	}
	o.book = pairBook{owner: o, scope: pins.state.Scope, key: key, budget: time.Minute}
	t.Cleanup(func() {
		o.book.mu.Lock()
		defer o.book.mu.Unlock()
		for _, slot := range o.book.peers {
			if p := slot.selected; p != nil {
				p.end(context.Canceled)
			}
		}
		for _, stored := range o.commits {
			clear(stored.root)
		}
		clear(o.route)
	})
	return o
}

func pairTestPeers(t testing.TB) (*pairTestOwner, *pairTestOwner) {
	t.Helper()
	lo, hi := sortedKeys(t)
	return pairTestPeer(t, lo, hi.Identity()), pairTestPeer(t, hi, lo.Identity())
}

func (o *pairTestOwner) status(a attachment) (pairStatus, error) {
	current, err := o.pins.Snapshot(context.Background())
	if err != nil {
		return pairStatus{}, err
	}
	if current != a.pin {
		return pairStatus{}, ErrPinChanged
	}
	s, ok := o.states[a]
	if !ok {
		return pairStatus{}, ErrPairStale
	}
	return s, nil
}

func (o *pairTestOwner) checkGeneration(pin peerpin.Revision, gen generation) error {
	if gen == (generation{}) || pin != o.pins.state {
		return ErrPairStale
	}
	for a, s := range o.states {
		if a.pin.Identity != pin.Identity {
			continue
		}
		if s.generation == gen || s.live && (a.req.generation == gen || a.result.generation == gen) {
			return ErrPairStale
		}
	}
	for _, c := range o.commits {
		if c.attachment.pin.Identity == pin.Identity && c.generation == gen {
			return ErrPairStale
		}
	}
	return nil
}

func (o *pairTestOwner) publish(c pairPublication, borrow rootBorrow) error {
	if o.before != nil {
		o.before()
	}
	if o.storeErr != nil {
		return o.storeErr
	}
	p := o.book.slot(c.attachment.pin.Identity).selected
	if p == nil || p.link.bound != c.attachment || !p.mutual() ||
		len(c.root) != 64 || p.binding.generation != c.generation {
		return ErrPairState
	}
	if c.associate != (borrow != nil) {
		return ErrReconnectRoot
	}
	if borrow != nil {
		if err := borrow(func(root []byte) error {
			o.route = bytes.Clone(root)
			return nil
		}); err != nil {
			return err
		}
	}
	c.root = bytes.Clone(c.root)
	o.commits = append(o.commits, c)
	return nil
}

func (o *pairTestOwner) start(t testing.TB) policy {
	t.Helper()
	a := require.New(t)
	p := o.policy
	var err error
	p.pair, err = o.book.start()
	a.NoError(err)
	return p
}

func (o *pairTestOwner) install(t testing.TB, verified *verified, wire carrier) records {
	t.Helper()
	r, _ := install(t, verified, wire)
	a := r.attached
	g := a.req.generation
	if a.side == listener {
		g = a.result.generation
	}
	o.states[a] = pairStatus{
		generation: g, restricted: a.result.outcome == recovery,
		suspended: a.result.outcome == recovery && g != (generation{}),
		live:      true, eligible: true,
	}
	return r
}

func (o *pairTestOwner) update(r records, change func(*pairStatus)) {
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	a := r.pair.bound
	s := o.states[a]
	change(&s)
	o.states[a] = s
}

func pairPipes(t testing.TB) (carrier, func() carrier) {
	t.Helper()
	x, y := pipe(t)
	return stream{x}, func() carrier { return stream{y} }
}

// Use a real fresh four-flight exchange, then attach both sides to
// the supplied RFC007 record carriers.
func pairConnect(t testing.TB, lo, hi *pairTestOwner, tc pairingCase,
	connect func(testing.TB) (carrier, func() carrier),
) (records, records) {
	t.Helper()
	left, right := lo, hi
	if tc.order == pairHi {
		left, right = hi, lo
	}
	return pairStartOn(t, left, right, left.start(t), right.start(t), tc, connect)
}

func pairStartOn(t testing.TB, left, right *pairTestOwner, client, server policy, tc pairingCase,
	connect func(testing.TB) (carrier, func() carrier),
) (records, records) {
	t.Helper()
	a := require.New(t)
	pool := newAdmission(initialBudgets())
	defer pool.shutdown()
	w, accept := connect(t)
	pending, first, err := client.start(t.Context())
	a.NoError(err)
	defer pending.discard()
	sent := asyncSend(func() error { return writeFrame(w, first) })
	v := accept()
	slot, err := pool.enter(t.Context(), incoming{policy: server, wire: v, start: time.Now()})
	a.NoError(err)
	var y *verified
	var reserved sessionID
	reply := asyncSend(func() error {
		var err error
		y, err = slot.accept()
		if err != nil {
			_ = v.Close()
			return err
		}
		if y.req != tc.req {
			_ = v.Close()
			return ErrState
		}
		return slot.reply(y, tc.d, func(id sessionID) error { reserved = id; return nil })
	})
	a.NoError(<-sent)
	x, err := authenticateServer(w, pending)
	a.NoError(err)
	defer x.h.discard()
	auth, err := x.initiate(tc.req)
	a.NoError(err)
	a.NoError(writeFrame(w, auth))
	wire, err := readAuth(w, confirm)
	a.NoError(err)
	got, err := x.h.open(confirm, wire)
	a.NoError(err)
	a.Equal(tc.d, got.decision)
	a.NoError(<-reply)
	defer y.h.discard()
	c, s := left.install(t, x, w), right.install(t, y, v)
	a.NoError(slot.release(true))
	a.Equal(reserved, c.attached.id)
	a.Equal(reserved, s.attached.id)
	if tc.order == pairHi {
		return s, c
	}
	return c, s
}

func pairFresh(t testing.TB) (records, records) {
	t.Helper()
	lo, hi := pairTestPeers(t)
	return pairConnect(t, lo, hi, pairingCases()[0], pairPipes)
}

func transmitPair(t testing.TB, w *pairWrite, to records) *pairStep {
	t.Helper()
	a := require.New(t)
	a.NotNil(w)
	n := to.in.count
	sent := asyncSend(w.send)
	rec, err := to.read(true)
	a.NoError(err)
	a.NoError(<-sent)
	a.Equal(n+1, to.in.count)
	step := rec.pair
	rec.pair = nil
	a.Zero(rec)
	return step
}

func askPair(t testing.TB, r records, intent pairIntent) *pairStep {
	t.Helper()
	a := require.New(t)
	step, err := r.pair.ask(intent)
	a.NoError(err)
	a.NotNil(step.attempt)
	a.Zero(step.result)
	return step
}

func selectBoth(t testing.TB, lo, hi records, intent pairIntent, askHi bool) (*pairAttempt, *pairAttempt) {
	t.Helper()
	a := require.New(t)
	var offer *pairStep
	var request *pairAttempt
	if askHi {
		q := askPair(t, hi, intent)
		request = q.attempt
		a.Nil(hi.pair.slot.selected)
		_, err := request.offerApproval()
		a.ErrorIs(err, ErrPairState)
		offer = transmitPair(t, q.send, lo)
	} else {
		offer = askPair(t, lo, intent)
	}
	x := offer.attempt
	a.NotZero(x.binding.generation)
	_, err := x.offerApproval()
	a.ErrorIs(err, ErrPairState)
	reply := transmitPair(t, offer.send, hi)
	y := reply.attempt
	if request != nil {
		a.True(request.ended)
		a.Equal(request.deadline, y.deadline)
		a.NotSame(request, y)
	}
	a.Equal(x.binding, y.binding)
	a.Nil(x.candidate.root)
	a.Nil(y.candidate.root)
	return x, y
}

func approvePair(t testing.TB, p *pairAttempt) *pairWrite {
	t.Helper()
	a := require.New(t)
	q, err := p.offerApproval()
	a.NoError(err)
	_, err = p.offerApproval()
	a.ErrorIs(err, ErrPairState)
	w, err := q.decide(true)
	a.NoError(err)
	_, err = q.decide(true)
	a.ErrorIs(err, ErrPairState)
	a.Len(w.raw, 3407)
	return w
}

func proveBoth(t testing.TB, x, y *pairAttempt) {
	t.Helper()
	a := require.New(t)
	first := approvePair(t, x)
	in := transmitPair(t, first, y.link.conn)
	a.Same(y, in.attempt)
	a.Nil(x.candidate.root)
	a.Nil(y.candidate.root)
	_, err := y.confirm()
	a.ErrorIs(err, ErrPairState)
	second := approvePair(t, y)
	a.Nil(y.candidate.root)
	in = transmitPair(t, second, x.link.conn)
	a.Same(x, in.attempt)
	a.Len(x.candidate.root, 64)
	a.Equal(x.candidate.root, y.candidate.root)
	a.Equal(x.proofs, y.proofs)
	a.ErrorIs(first.send(), ErrPairStale)
	a.ErrorIs(second.send(), ErrPairStale)
	a.ErrorIs(x.commit(), ErrPairState)
	a.ErrorIs(y.commit(), ErrPairState)
}

func confirmOne(t testing.TB, x, y *pairAttempt) *pairWrite {
	t.Helper()
	a := require.New(t)
	w, err := x.confirm()
	a.NoError(err)
	in := transmitPair(t, w, y.link.conn)
	a.Same(y, in.attempt)
	a.True(x.localSent)
	a.True(y.remoteSeen)
	return w
}

func confirmBoth(t testing.TB, x, y *pairAttempt) {
	t.Helper()
	a := require.New(t)
	confirmOne(t, x, y)
	a.False(x.mutual())
	a.False(y.mutual())
	a.ErrorIs(x.commit(), ErrPairState)
	a.ErrorIs(y.commit(), ErrPairState)
	confirmOne(t, y, x)
	a.True(x.mutual())
	a.True(y.mutual())
}

func TestPairLiveBothOrdersAndIntents(t *testing.T) {
	cases := pairingCases()
	lost := cases[2]
	lost.id = "pair.replace-lost-listener"
	lost.d.generation = generation{}
	for _, tc := range append(cases, lost) {
		t.Run(tc.id, func(t *testing.T) {
			for _, hiFirst := range []bool{true, false} {
				a := require.New(t)
				left, right := pairTestPeers(t)
				lo, hi := pairConnect(t, left, right, tc, pairPipes)
				a.Equal(pairLo, lo.pair.position)
				a.Equal(pairHi, hi.pair.position)
				a.Nil(installed(t, lo).selected)
				a.Empty(left.commits)
				a.Empty(right.commits)
				x, y := selectBoth(t, lo, hi, tc.intent, hiFirst)
				if hiFirst {
					x, y = y, x
				}
				proveBoth(t, x, y)
				checkChat(t, hi, lo)
				confirmBoth(t, y, x)
				a.Empty(left.commits)
				a.Empty(right.commits)
				g, root := x.binding.generation, x.candidate.root
				a.NoError(x.commit())
				a.Equal(make([]byte, 64), root)
				a.ErrorIs(x.commit(), ErrPairStale)
				a.NoError(y.commit())
				a.Len(left.commits, 1)
				a.Len(right.commits, 1)
				a.Equal(g, left.commits[0].generation)
				a.Equal(g, right.commits[0].generation)
				a.Equal(lo.attached, left.commits[0].attachment)
				a.Equal(hi.attached, right.commits[0].attachment)
				a.True(left.commits[0].associate)
				a.True(right.commits[0].associate)
				a.NotEqual(make([]byte, 64), left.commits[0].root)
				a.Equal(left.commits[0].root, right.commits[0].root)
				a.NotEqual(lo.exporter, left.commits[0].root)
				a.Len(left.route, 64)
				a.Equal(left.route, right.route)
				a.NotEqual(lo.exporter, left.route)
				a.NotEqual(left.commits[0].root, left.route)
				expected, err := reconnectRoot(lo.exporter, lo.local.Identity(), hi.local.Identity(), g, lo.attached.id)
				a.NoError(err)
				a.Equal(expected, left.route)
				clear(expected)
				a.Nil(lo.pair.slot.selected)
				a.Nil(hi.pair.slot.selected)
				checkChat(t, lo, hi)
			}
		})
	}
}

func TestPairCommitFailureAndDrop(t *testing.T) {
	for _, name := range []string{"failure", "closed", "expired", "replaced", "pin", "revision", "key"} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			left, right := pairTestPeers(t)
			lo, hi := pairConnect(t, left, right, pairingCases()[2], pairPipes)
			x, y := selectBoth(t, lo, hi, replacePair, true)
			proveBoth(t, x, y)
			confirmBoth(t, x, y)
			root := x.candidate.root
			before := left.states[lo.attached]
			switch name {
			case "failure":
				left.storeErr = io.ErrShortWrite
			case "closed":
				lo.interrupt()
				a.Nil(lo.exporter)
			case "expired":
				left.update(lo, func(s *pairStatus) { s.eligible = false })
			case "replaced":
				left.update(lo, func(s *pairStatus) { s.live = false })
			case "pin":
				left.pins.change(func(p *peerpin.Revision) { p.Number++ })
			case "revision":
				left.book.mu.Lock()
				a.NoError(left.book.invalidate(hi.local.Identity(), nil))
				left.book.mu.Unlock()
			case "key":
				lo.local.Close()
			}
			err := x.commit()
			switch name {
			case "closed", "expired", "replaced":
				a.NoError(err)
				a.Len(left.commits, 1)
				a.False(left.commits[0].associate)
			default:
				a.Error(err)
				a.Empty(left.commits)
				a.Equal(before, left.states[lo.attached])
			}
			a.Equal(make([]byte, 64), root)
			a.Nil(left.route)
			a.NoError(y.commit())
			a.Len(right.route, 64)
			a.Len(right.commits, 1)
			a.Equal(y.binding.generation, right.commits[0].generation)
		})
	}
}
