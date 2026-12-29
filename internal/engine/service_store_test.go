//go:build darwin || linux || windows

package engine

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/servicepin"
)

func TestV3ServiceTransactions(t *testing.T) {
	a := require.New(t)
	s, path, pass := testV3Writer(t)
	pin := enrollV3Test(t, s, 7)
	var check peerstate.Check
	a.NoError(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
		r, err := v3TestPair(l, pin)
		if err != nil {
			return err
		}
		check, err = r.Arm(r.PairRevision)
		return err
	}))
	owner := s.ledger
	initial, pins := readV3Table(t, s)
	peers := readV3Leaf(t, s, "peers")
	ref := servicepin.Installation{5}
	relay := serviceKeyV3(t, "tls://a:443")
	broker := serviceKeyV3(t, "udp://a:443")
	entry := serviceReadV3(t, s, ref, relay)
	old, replacement := syntheticV3Peer(t, 70), syntheticV3Peer(t, 71)
	first := serviceEditV3(t, s, entry, servicepin.Enroll, old)
	same := serviceEditV3(t, s, first, servicepin.Use, old)
	a.Equal(first, same)
	n, _ := readV3Table(t, s)
	a.Equal(initial+1, n)
	for _, change := range []servicepin.Action{servicepin.Use, servicepin.Replace} {
		_, err := s.commitService(t.Context(), entry, change, replacement)
		a.ErrorIs(err, servicepin.ErrChanged)
	}
	n, _ = readV3Table(t, s)
	a.Equal(initial+1, n)
	fresh := serviceReadV3(t, s, ref, broker)
	changed := serviceEditV3(t, s, fresh, servicepin.Replace, replacement)
	a.EqualValues(2, changed.Number())
	a.Equal(replacement, serviceReadV3(t, s, ref, relay).Identity())
	restored := serviceEditV3(t, s, changed, servicepin.Replace, old)
	a.EqualValues(3, restored.Number())
	_, err := s.commitService(t.Context(), first, servicepin.Use, old)
	a.ErrorIs(err, servicepin.ErrChanged)
	n, sealed := readV3Table(t, s)
	a.Equal(initial+3, n)
	a.Equal(pins, sealed)
	a.Equal(peers, readV3Leaf(t, s, "peers"))
	a.Same(owner, s.ledger)
	services := readV3Leaf(t, s, "services")
	a.NoError(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
		return l.Peers[pin.Identity].Cancel(check)
	}))
	enrollV3Test(t, s, 8)
	a.Equal(services, readV3Leaf(t, s, "services"))
	a.NoError(s.Close())
	next, err := reopenV3(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	a.Equal(restored.Snapshot, serviceReadV3(t, next, ref, broker).Snapshot)
	a.Equal(restored.Number(), serviceReadV3(t, next, ref, relay).Number())
	a.False(next.ledger.Peers[pin.Identity].Blocked())
	// Even equal values on the same file do not revive an old scope.
	_, err = next.commitService(t.Context(), restored, servicepin.Replace, replacement)
	a.ErrorIs(err, servicepin.ErrChanged)
	second := serviceKeyV3(t, "wss://a:443")
	attached := serviceEditV3(t, next, serviceReadV3(t, next, ref, second), servicepin.Use, old)
	a.Equal(restored.Number(), attached.Number())
}

func TestV3PersistentServiceRace(t *testing.T) {
	for _, other := range []bool{true, false} {
		s, path, pass := testV3Writer(t)
		raceServiceV3(t, s, other)
		a := require.New(t)
		current := s.services
		a.NoError(s.Close())
		next, err := reopenV3(path, pass)
		a.NoError(err)
		a.Equal(current, next.services)
		a.NoError(next.Close())
	}
}

// An old authentic table can have exactly the expected shape. Every
// read and every update compares against this writer's committed image.
func TestV3ServiceImage(t *testing.T) {
	a := require.New(t)
	s, _, _ := testV3Writer(t)
	pin := enrollV3Test(t, s, 2)
	k := serviceKeyV3(t, "udp://broker:1")
	ref := servicepin.Installation{2}
	first := serviceEditV3(t, s, serviceReadV3(t, s, ref, k), servicepin.Enroll, syntheticV3Peer(t, 40))
	stale := readV3Leaf(t, s, "services")
	current := serviceEditV3(t, s, first, servicepin.Replace, syntheticV3Peer(t, 41))
	oldPeers := readV3Leaf(t, s, "peers")
	a.NoError(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
		_, err := v3TestPair(l, pin)
		return err
	}))
	for _, name := range []string{"identity", "peers", "services"} {
		good := readV3Leaf(t, s, name)
		var bad []byte
		switch name {
		case "identity":
			bad = readV3Leaf(t, s, name)
			bad[0] ^= 1
		case "services":
			bad = stale
		case "peers":
			bad = oldPeers
		}
		put := func(data []byte) {
			a.NoError(s.db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket([]byte(v3Bucket)).Put([]byte(name), data)
			}))
		}
		put(bad)
		revision, err := s.servicePin(t.Context(), ref, k)
		a.ErrorIs(err, ErrV3Changed)
		a.Zero(revision)
		owner, err := s.lookupService(t.Context(), k)
		a.ErrorIs(err, ErrV3Changed)
		a.Zero(owner)
		_, err = s.commitService(t.Context(), current, servicepin.Use, current.Identity())
		a.ErrorIs(err, ErrV3Changed)
		_, err = s.commitService(t.Context(), current, servicepin.Replace, first.Identity())
		a.ErrorIs(err, ErrV3Changed)
		_, err = s.pinsFor(pin.Contact).Snapshot(t.Context())
		a.ErrorIs(err, ErrV3Changed)
		a.ErrorIs(editV3Test(t.Context(), s, pin, func(*peerstate.Ledger) error {
			t.Fatal("staged peer change on an inconsistent image")
			return nil
		}), ErrV3Changed)
		put(good)
		a.Equal(current, serviceReadV3(t, s, ref, k))
	}
}

type delayedDeadlineV3 struct {
	context.Context
	until time.Time
}

func (d *delayedDeadlineV3) Deadline() (time.Time, bool) { return d.until, true }

func TestV3ServiceCommitDecision(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		want                 error
		committed, uncertain bool
	}{
		{"cancel before", context.Canceled, false, false},
		{"late timer", context.DeadlineExceeded, false, false},
		{"key closed", ErrV3Closed, false, false},
		{"cancel after", context.Canceled, true, false},
		{"uncertain rollback", ErrV3Uncertain, false, true},
		{"uncertain durable", ErrV3Uncertain, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			s, path, pass := testV3Writer(t)
			alias := *s
			key := s.key
			pin := enrollV3Test(t, s, 1)
			relay := serviceKeyV3(t, "tcp://a:2")
			winning := serviceKeyV3(t, "udp://b:3")
			ref := servicepin.Installation{6}
			old, replacement := syntheticV3Peer(t, 9), syntheticV3Peer(t, 10)
			serviceEditV3(t, s, serviceReadV3(t, s, ref, relay), servicepin.Enroll, old)
			before := serviceReadV3(t, s, ref, winning)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tx := pinTransaction{v3Database: s.db}
			switch tc.name {
			case "cancel before":
				tx.before = cancel
			case "late timer":
				deadline := &delayedDeadlineV3{Context: ctx, until: time.Now().Add(time.Hour)}
				ctx = deadline
				tx.before = func() { deadline.until = time.Now() }
			case "key closed":
				tx.before = key.Close
			case "cancel after":
				tx.after = cancel
			case "uncertain rollback":
				tx.abort = io.ErrUnexpectedEOF
			case "uncertain durable":
				tx.errorAfterCommit = io.ErrUnexpectedEOF
			}
			s.db = tx
			out, err := s.commitService(ctx, before, servicepin.Replace, replacement)
			a.ErrorIs(err, tc.want)
			a.Zero(out)
			if tc.uncertain {
				a.ErrorIs(err, io.ErrUnexpectedEOF)
				a.False(key.SameActive(key))
				a.False(pin.ValidFor(key))
				a.Zero(alias.services)
				a.Nil(alias.ledger)
				_, err = alias.servicePin(t.Context(), ref, winning)
				a.ErrorIs(err, ErrV3Closed)
				_, err = alias.pinsFor(peerpin.Contact{1}).Snapshot(t.Context())
				a.ErrorIs(err, ErrV3Closed)
				_, err = alias.commitService(t.Context(), before, servicepin.Replace, replacement)
				a.ErrorIs(err, ErrV3Closed)
			} else if tc.name != "key closed" {
				a.Equal(tc.committed, serviceReadV3(t, &alias, ref, winning).Associated())
			}
			a.NoError(alias.Close())
			next, err := reopenV3(path, pass)
			a.NoError(err)
			defer func() { a.NoError(next.Close()) }()
			previous := serviceReadV3(t, next, ref, relay)
			fresh := serviceReadV3(t, next, ref, winning)
			a.Equal(tc.committed, fresh.Associated())
			a.True(previous.Associated())
			a.Equal(previous.Number(), fresh.Number())
			a.Equal(previous.Identity(), fresh.Identity())
			if tc.committed {
				a.EqualValues(2, fresh.Number())
				a.Equal(replacement, fresh.Identity())
			} else {
				a.Equal(before.Snapshot, fresh.Snapshot)
			}
		})
	}
}
