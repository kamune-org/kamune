package peer

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// Exercise the real ledger transitions without the engine build tag.
// Tagged tests run the same drivers against both engine backends.
type testStatePort struct {
	sync.Mutex
	pins    *memoryPins
	ledger  *peerstate.Ledger
	claimed bool
	before  func(*peerstate.Ledger) error
	after   func(*peerstate.Ledger) error
}

func (s *testStatePort) Claim(k peercred.Key, scope *peerpin.Scope) error {
	s.Lock()
	defer s.Unlock()
	if s.claimed || scope != s.pins.state.Scope || !s.pins.state.ValidFor(k) {
		return ErrPinChanged
	}
	s.claimed = true
	return nil
}

func (s *testStatePort) Read(pin *peerpin.Revision, fn func(*peerstate.Ledger) error) error {
	return s.transaction(pin, fn, false)
}

func (s *testStatePort) Apply(pin *peerpin.Revision, fn func(*peerstate.Ledger) error) error {
	return s.transaction(pin, fn, true)
}

func (s *testStatePort) transaction(pin *peerpin.Revision, fn func(*peerstate.Ledger) error, write bool) error {
	s.Lock()
	defer s.Unlock()
	if pin != nil {
		current, err := s.pins.Snapshot(context.Background())
		if err != nil || current != *pin {
			return ErrPinChanged
		}
	}
	if write && s.before != nil {
		if err := s.before(s.ledger); err != nil {
			return err
		}
	}
	l := s.ledger.Clone()
	defer l.Discard()
	if err := fn(l); err != nil {
		return err
	}
	if !write {
		return nil
	}
	if err := l.Validate(); err != nil {
		return err
	}
	if s.after != nil {
		if err := s.after(l); err != nil {
			return err
		}
	}
	s.ledger.Discard()
	s.ledger = l.Clone()
	return nil
}

func (o *localOwner) begin(
	ctx context.Context, side role, prior sessionID, deny bool,
) (*setup, error) {
	return o.beginFor(ctx, side, prior, deny, o.pins)
}

func testLocalOwner(t *testing.T) *localOwner {
	t.Helper()
	a := require.New(t)
	key, err := peercred.Generate()
	a.NoError(err)
	t.Cleanup(key.Close)
	pins := testPins(key)
	port := &testStatePort{pins: pins, ledger: peerstate.NewLedger(key.Identity())}
	t.Cleanup(func() { port.ledger.Discard() })
	o, err := newLocalOwner(t.Context(), key, pins, port, time.Minute)
	a.NoError(err)
	t.Cleanup(func() { _ = o.shutdown() })
	return o
}

func directPolicy(other *localOwner) directOptions {
	id := other.book.key.Identity()
	return directOptions{
		expected: expectations{}.withPeers(id),
		verify: func(_ context.Context, q comparison) error {
			if q.candidate != id {
				return ErrVerification
			}
			return nil
		},
	}
}

type connectedResult struct {
	directResult
	err error
}

func connectDirect(t testing.TB, dial, listen *localOwner, p, q directOptions) (connectedResult, connectedResult) {
	t.Helper()
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	a.NoError(err)
	defer func() { _ = ln.Close() }()
	pool := newAdmission(initialBudgets())
	defer pool.shutdown()
	wait, err := listen.waitDirect(ctx, pool, q)
	a.NoError(err)
	answer := make(chan connectedResult, 1)
	go func() {
		conn, err := ln.(*net.TCPListener).AcceptTCP()
		if err != nil {
			answer <- connectedResult{err: errors.Join(err, wait.cancel())}
			return
		}
		r, err := wait.accept(conn, time.Now())
		answer <- connectedResult{r, err}
	}()
	r, err := dial.dialDirect(ctx, ln.Addr().String(), p)
	_ = ln.Close()
	return connectedResult{r, err}, <-answer
}

func directExchange(t testing.TB, dial, listen *localOwner, p, q directOptions) (connectedResult, connectedResult) {
	t.Helper()
	x, y := connectDirect(t, dial, listen, p, q)
	for _, out := range []directResult{x.directResult, y.directResult} {
		if out.recordState != nil {
			t.Cleanup(out.interrupt)
		}
	}
	return x, y
}

func directChat(t testing.TB, dial, listen *localOwner, prior sessionID) (records, records) {
	t.Helper()
	a := require.New(t)
	p := directPolicy(listen)
	p.prior = prior
	x, y := directExchange(t, dial, listen, p, directPolicy(dial))
	a.NoError(x.err)
	a.NoError(y.err)
	a.Equal(x.id, y.id)
	a.True(x.id.valid())
	a.Equal(x.outcome, y.outcome)
	if prior == "" {
		a.Equal(newSession, x.outcome)
	} else {
		a.Equal(continued, x.outcome)
		a.Equal(prior, x.id)
	}
	return x.records, y.records
}

func mutual(t testing.TB, x, y records, intent pairIntent) (*pairAttempt, *pairAttempt) {
	t.Helper()
	swapped := x.pair.position == pairHi
	if swapped {
		x, y = y, x
	}
	left, right := selectBoth(t, x, y, intent, true)
	proveBoth(t, left, right)
	confirmBoth(t, left, right)
	if swapped {
		return right, left
	}
	return left, right
}

func pairDirect(t testing.TB, x, y records, intent pairIntent) {
	t.Helper()
	a := require.New(t)
	left, right := mutual(t, x, y, intent)
	a.NoError(left.commit())
	a.NoError(right.commit())
}

func localState(t *testing.T, o *localOwner) *peerstate.Ledger {
	t.Helper()
	var state *peerstate.Ledger
	require.New(t).NoError(o.port.Read(nil, func(l *peerstate.Ledger) error {
		state = l.Clone()
		return nil
	}))
	t.Cleanup(state.Discard)
	return state
}

func TestDirectPairAndContinue(t *testing.T) {
	dial, listen := testLocalOwner(t), testLocalOwner(t)
	testDirectPairAndContinue(t, dial, listen)
}

func testDirectPairAndContinue(t *testing.T, dial, listen *localOwner) {
	a := require.New(t)
	x, y := directChat(t, dial, listen, "")
	id := x.attached.id
	friend := x.attached.pin.Identity
	peer := y.attached.pin.Identity
	a.Zero(localState(t, dial).Peers[friend].Generation)
	pairDirect(t, x, y, establishPair)
	left, right := localState(t, dial), localState(t, listen)
	a.True(left.Peers[friend].Root == right.Peers[peer].Root)
	a.NotZero(left.Peers[friend].Generation)
	a.Equal(left.Peers[friend].Generation, right.Peers[peer].Generation)
	first := left.Sessions[peerstate.ID(id)]
	a.True(first.Pool != (peerstate.Root{}))
	a.True(first.Pool == right.Sessions[peerstate.ID(id)].Pool)
	x.interrupt()
	y.interrupt()
	b, aConn := directChat(t, listen, dial, id)
	again := localState(t, dial)
	next := again.Sessions[peerstate.ID(id)]
	a.True(first.Pool != next.Pool)
	a.True(next.Pool == localState(t, listen).Sessions[peerstate.ID(id)].Pool)
	a.Equal(peerstate.Listener, next.LastRole)
	a.Equal(first.Created, next.Created)
	a.Equal(uint64(2), next.Owner)
	a.Equal(first.Generation, next.Generation)
	a.True(again.Peers[friend].Root == left.Peers[friend].Root)
	a.Zero(again.Peers[friend].Markers)
	a.NoError(b.send(chat, []byte("continued")))
	rec, err := aConn.read(true)
	a.NoError(err)
	a.Equal([]byte("continued"), rec.data)
	a.NoError(aConn.send(closeChat, nil))
	_, err = b.read(false)
	a.ErrorIs(err, ErrPeerClose)
	for _, o := range []*localOwner{dial, listen} {
		entry := localState(t, o).Sessions[peerstate.ID(id)]
		a.Equal(peerstate.Closed, entry.State)
		a.True(entry.Pool == (peerstate.Root{}))
	}
}

func TestDirectListenerKeepsOriginalContact(t *testing.T) {
	a := require.New(t)
	o, other := testLocalOwner(t), testLocalOwner(t)
	p := directPolicy(other)
	pool := newAdmission(initialBudgets())
	defer pool.shutdown()
	wait, err := o.waitDirect(t.Context(), pool, p)
	a.NoError(err)
	defer func() { a.NoError(wait.cancel()) }()
	pin := wait.setup.pin
	a.Zero(pin.Number)
	_, err = o.pins.Commit(t.Context(), pin, other.book.key.Identity())
	a.NoError(err)
	_, err = p.policy(wait.setup).prepare(t.Context(), listener)
	a.ErrorIs(err, ErrPinChanged)
}
