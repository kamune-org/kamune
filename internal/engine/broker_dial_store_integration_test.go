//go:build kamune_v3_integration && (darwin || linux || windows)

package engine

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func storedDial(t testing.TB, p brokerPair, ctx context.Context) trialFixture {
	t.Helper()
	p.target.Role, p.target.Automatic = Dial, true
	c, err := p.Ledger.SelectBrokerDial(ctx, p.Brokers, p.pin, p.target)
	require.New(t).NoError(err)
	return trialFixture{p, c, ctx}
}

func TestBrokerDialReopen(t *testing.T) {
	a := require.New(t)
	store, path, pass := testWriter(t)
	o, err := newOwner(store, nil)
	a.NoError(err)
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	p := storedDial(t, pairForBroker(t, o), ctx)
	old, setup := p.begin(t)
	live := p.activate(t, setup, 2)
	a.NoError(store.Close())
	a.True(servicePathLost(p.pref.choice.epoch.done))
	a.ErrorIs(live.check(), ErrGrant)
	fresh, err := TestReopen(path, pass)
	a.NoError(err)
	defer func() { a.NoError(fresh.Close()) }()
	next := storedDial(t, pairForBroker(t, fresh), ctx)
	a.True(next.pref.choice.current.Snapshot == p.pref.choice.current.Snapshot)
	a.True(next.pin.Identity == p.pin.Identity && next.pin.Scope != p.pin.Scope)
	_, _, err = next.Ledger.BeginBrokerTrial(ctx, next.pin, p.pref)
	a.ErrorIs(err, ErrGrant)
	q, ticket := next.begin(t)
	x := next.activate(t, ticket, 3)
	defer x.grant.Close()
	_, err = next.bind(old, x)
	a.ErrorIs(err, ErrGrant)
	_, err = next.bind(q, x)
	a.NoError(err)
}

type slowTrialRead struct {
	database
	delay  time.Duration
	before func()
}

func (s *slowTrialRead) View(f func(*bolt.Tx) error) error {
	if before := s.before; before != nil {
		s.before = nil
		before()
	}
	d := s.delay
	s.delay = 0
	time.Sleep(d)
	return s.database.View(f)
}

// Advance time inside the serialized store read, when an expiry
// callback cannot yet acquire the same lock. Equality must still lose.
func TestBrokerDialStoreWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		store, _, _ := testWriter(t)
		o, err := newOwner(store, nil)
		a.NoError(err)
		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
		defer cancel()
		p := storedDial(t, pairForBroker(t, o), ctx)
		slow := &slowTrialRead{database: store.db, delay: 10 * time.Second}
		store.db = slow
		_, _, err = p.Ledger.BeginBrokerTrial(ctx, p.pin, p.pref)
		a.ErrorIs(err, context.DeadlineExceeded)
		a.Empty(store.trust.pending)
		a.NoError(ctx.Err())
		q, setup := p.begin(t)
		live := p.activate(t, setup, 2)
		defer live.grant.Close()
		end, _ := ctx.Deadline()
		slow.delay = time.Until(end)
		_, err = p.bind(q, live)
		a.ErrorIs(err, context.DeadlineExceeded)
		_, err = p.bind(q, live)
		a.ErrorIs(err, ErrGrant)
		a.NoError(live.check())
	})
}

// Invalidate the selection after the preflight but before the store
// returns. No obsolete permit or initial grant may leave the adapter.
func TestBrokerDialLostDuringRead(t *testing.T) {
	for _, phase := range []string{"proof", "confirm", "ready"} {
		t.Run(phase, func(t *testing.T) {
			a := require.New(t)
			store, _, _ := testWriter(t)
			o, err := newOwner(store, nil)
			a.NoError(err)
			ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
			defer cancel()
			p := storedDial(t, pairForBroker(t, o), ctx)
			_, setup := p.begin(t)
			defer setup.Cancel()
			reads := &slowTrialRead{database: store.db}
			store.db = reads
			ch := p.live.channel
			path := ch.BrokerAttempt
			path.Role, path.Socket, path.Attempt[0] = Dial, 6, 6
			x, err := setup.Claim(path, make(chan struct{}))
			a.NoError(err)
			if phase == "proof" {
				reads.before = store.stopPairUse
			}
			c, question, err := x.Proof(path, ch.Identity, ch.Observed)
			a.Zero(question)
			switch phase {
			case "proof":
				a.ErrorIs(err, peerstate.ErrStale)
				a.Zero(c)
			case "confirm":
				a.NoError(err)
				reads.before = store.stopPairUse
				a.ErrorIs(c.Check(ctx, path), peerstate.ErrStale)
				setup.Cancel()
			case "ready":
				a.NoError(err)
				a.NoError(c.Check(ctx, path))
				reads.before = store.stopPairUse
				ch.BrokerAttempt, ch.First, ch.Channel[0] = path, c.First(), 6
				g, err := c.Ready(ch)
				a.ErrorIs(err, peerstate.ErrStale)
				a.Zero(g)
			}
			a.Nil(reads.before)
			a.True(servicePathLost(p.pref.choice.epoch.done))
			a.Empty(store.trust.pending)
			a.Len(store.trust.live, 1)
			a.NoError(p.live.check())
		})
	}
}
