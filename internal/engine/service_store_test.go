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

func TestServiceTransactions(t *testing.T) {
	a := require.New(t)
	s, path, pass := testWriter(t)
	pin := enrollTest(t, s, 7)
	var check peerstate.Check
	a.NoError(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
		r, err := testPair(l, pin)
		if err != nil {
			return err
		}
		check, err = r.Arm(r.PairRevision)
		return err
	}))
	owner := s.ledger
	initial, pins := readTable(t, s)
	peers := readLeaf(t, s, "peers")
	ref := servicepin.Installation{5}
	relay := serviceKey(t, "tls://a:443")
	broker := serviceKey(t, "udp://a:443")
	entry := serviceRead(t, s, ref, relay)
	old, replacement := syntheticPeer(t, 70), syntheticPeer(t, 71)
	first := serviceEdit(t, s, entry, servicepin.Enroll, old)
	same := serviceEdit(t, s, first, servicepin.Use, old)
	a.Equal(first, same)
	n, _ := readTable(t, s)
	a.Equal(initial+1, n)
	for _, change := range []servicepin.Action{servicepin.Use, servicepin.Replace} {
		_, err := s.commitService(t.Context(), entry, change, replacement)
		a.ErrorIs(err, servicepin.ErrChanged)
	}
	n, _ = readTable(t, s)
	a.Equal(initial+1, n)
	fresh := serviceRead(t, s, ref, broker)
	changed := serviceEdit(t, s, fresh, servicepin.Replace, replacement)
	a.EqualValues(2, changed.Number())
	a.Equal(replacement, serviceRead(t, s, ref, relay).Identity())
	restored := serviceEdit(t, s, changed, servicepin.Replace, old)
	a.EqualValues(3, restored.Number())
	_, err := s.commitService(t.Context(), first, servicepin.Use, old)
	a.ErrorIs(err, servicepin.ErrChanged)
	n, sealed := readTable(t, s)
	a.Equal(initial+3, n)
	a.Equal(pins, sealed)
	a.Equal(peers, readLeaf(t, s, "peers"))
	a.Same(owner, s.ledger)
	services := readLeaf(t, s, "services")
	a.NoError(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
		return l.Peers[pin.Identity].Cancel(check)
	}))
	enrollTest(t, s, 8)
	a.Equal(services, readLeaf(t, s, "services"))
	a.NoError(s.Close())
	next, err := reopen(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	a.Equal(restored.Snapshot, serviceRead(t, next, ref, broker).Snapshot)
	a.Equal(restored.Number(), serviceRead(t, next, ref, relay).Number())
	a.False(next.ledger.Peers[pin.Identity].Blocked())
	// Even equal values on the same file do not revive an old scope.
	_, err = next.commitService(t.Context(), restored, servicepin.Replace, replacement)
	a.ErrorIs(err, servicepin.ErrChanged)
	second := serviceKey(t, "wss://a:443")
	attached := serviceEdit(t, next, serviceRead(t, next, ref, second), servicepin.Use, old)
	a.Equal(restored.Number(), attached.Number())
}

func TestPersistentServiceRace(t *testing.T) {
	for _, other := range []bool{true, false} {
		s, path, pass := testWriter(t)
		raceService(t, s, other)
		a := require.New(t)
		current := s.services
		a.NoError(s.Close())
		next, err := reopen(path, pass)
		a.NoError(err)
		a.Equal(current, next.services)
		a.NoError(next.Close())
	}
}

// An old authentic table can have exactly the expected shape. Every
// read and every update compares against this writer's committed image.
func TestServiceImage(t *testing.T) {
	a := require.New(t)
	s, _, _ := testWriter(t)
	pin := enrollTest(t, s, 2)
	k := serviceKey(t, "udp://broker:1")
	ref := servicepin.Installation{2}
	first := serviceEdit(t, s, serviceRead(t, s, ref, k), servicepin.Enroll, syntheticPeer(t, 40))
	stale := readLeaf(t, s, "services")
	current := serviceEdit(t, s, first, servicepin.Replace, syntheticPeer(t, 41))
	oldPeers := readLeaf(t, s, "peers")
	a.NoError(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
		_, err := testPair(l, pin)
		return err
	}))
	for _, name := range []string{"identity", "peers", "services"} {
		good := readLeaf(t, s, name)
		var bad []byte
		switch name {
		case "identity":
			bad = readLeaf(t, s, name)
			bad[0] ^= 1
		case "services":
			bad = stale
		case "peers":
			bad = oldPeers
		}
		put := func(data []byte) {
			a.NoError(s.db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket([]byte(storeBucket)).Put([]byte(name), data)
			}))
		}
		put(bad)
		revision, err := s.servicePin(t.Context(), ref, k)
		a.ErrorIs(err, ErrChanged)
		a.Zero(revision)
		owner, err := s.lookupService(t.Context(), k)
		a.ErrorIs(err, ErrChanged)
		a.Zero(owner)
		_, err = s.commitService(t.Context(), current, servicepin.Use, current.Identity())
		a.ErrorIs(err, ErrChanged)
		_, err = s.commitService(t.Context(), current, servicepin.Replace, first.Identity())
		a.ErrorIs(err, ErrChanged)
		_, err = s.pinsFor(pin.Contact).Snapshot(t.Context())
		a.ErrorIs(err, ErrChanged)
		a.ErrorIs(editTest(t.Context(), s, pin, func(*peerstate.Ledger) error {
			t.Fatal("staged peer change on an inconsistent image")
			return nil
		}), ErrChanged)
		put(good)
		a.Equal(current, serviceRead(t, s, ref, k))
	}
}

type delayedDeadline struct {
	context.Context
	until time.Time
}

func (d *delayedDeadline) Deadline() (time.Time, bool) { return d.until, true }

func TestServiceCommitDecision(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		want                 error
		committed, uncertain bool
	}{
		{"cancel before", context.Canceled, false, false},
		{"late timer", context.DeadlineExceeded, false, false},
		{"key closed", ErrClosed, false, false},
		{"cancel after", context.Canceled, true, false},
		{"uncertain rollback", ErrUncertain, false, true},
		{"uncertain durable", ErrUncertain, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			s, path, pass := testWriter(t)
			alias := *s
			key := s.key
			pin := enrollTest(t, s, 1)
			relay := serviceKey(t, "tcp://a:2")
			winning := serviceKey(t, "udp://b:3")
			ref := servicepin.Installation{6}
			old, replacement := syntheticPeer(t, 9), syntheticPeer(t, 10)
			serviceEdit(t, s, serviceRead(t, s, ref, relay), servicepin.Enroll, old)
			before := serviceRead(t, s, ref, winning)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tx := pinTransaction{database: s.db}
			switch tc.name {
			case "cancel before":
				tx.before = cancel
			case "late timer":
				deadline := &delayedDeadline{Context: ctx, until: time.Now().Add(time.Hour)}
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
				a.ErrorIs(err, ErrClosed)
				_, err = alias.pinsFor(peerpin.Contact{1}).Snapshot(t.Context())
				a.ErrorIs(err, ErrClosed)
				_, err = alias.commitService(t.Context(), before, servicepin.Replace, replacement)
				a.ErrorIs(err, ErrClosed)
			} else if tc.name != "key closed" {
				a.Equal(tc.committed, serviceRead(t, &alias, ref, winning).Associated())
			}
			a.NoError(alias.Close())
			next, err := reopen(path, pass)
			a.NoError(err)
			defer func() { a.NoError(next.Close()) }()
			previous := serviceRead(t, next, ref, relay)
			fresh := serviceRead(t, next, ref, winning)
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
