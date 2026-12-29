//go:build darwin || linux || windows

package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

func testWriter(t testing.TB) (*profileStore, string, []byte) {
	t.Helper()
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	id, err := createStore(path, pass)
	a.NoError(err)
	s, err := reopen(path, pass)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(s.Close()) })
	a.Equal(id, s.key.Identity())
	return s, path, pass
}

func readTable(t testing.TB, s *profileStore) (int, []byte) {
	t.Helper()
	a := require.New(t)
	var number int
	var value []byte
	a.NoError(s.db.View(func(tx *bolt.Tx) error {
		number = tx.ID()
		value = bytes.Clone(tx.Bucket([]byte(storeBucket)).Get([]byte("pins")))
		return nil
	}))
	return number, value
}

func TestPersistentOwner(t *testing.T) {
	a := require.New(t)
	s, path, pass := testWriter(t)
	start, empty := readTable(t, s)
	a.Len(empty, 41)
	testPinTransactions(t, s)
	num, sealed := readTable(t, s)
	a.Equal(start+3, num)
	a.Len(sealed, 41+3*2010)
	p := s.pinsFor(peerpin.Contact{1})
	rev := pinSnapshot(t, p)
	same, err := p.Commit(t.Context(), rev, rev.Identity)
	a.NoError(err)
	a.Equal(rev, same)
	after, unchanged := readTable(t, s)
	a.Equal(num, after)
	a.Equal(sealed, unchanged)
	alias := *s
	a.NoError(s.Close())
	got, err := alias.pinsFor(rev.Contact).Snapshot(t.Context())
	a.ErrorIs(err, ErrClosed)
	a.Zero(got)
	a.False(rev.ValidFor(s.key))
	next, err := reopen(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	a.Equal(s.key.Identity(), next.key.Identity())
	q := next.pinsFor(rev.Contact)
	current := pinSnapshot(t, q)
	a.Equal(rev.Identity, current.Identity)
	a.Equal(rev.Number, current.Number)
	a.NotSame(rev.Scope, current.Scope)
	got, err = q.Commit(t.Context(), rev, rev.Identity)
	a.ErrorIs(err, peerpin.ErrChanged)
	a.Zero(got)
	got, err = p.Commit(t.Context(), rev, rev.Identity)
	a.ErrorIs(err, ErrClosed)
	a.Zero(got)
}

func TestIndependentStoreCopies(t *testing.T) {
	a := require.New(t)
	s, path, pass := testWriter(t)
	a.NoError(s.Close())
	copyPath := filepath.Join(t.TempDir(), "copy")
	raw, err := os.ReadFile(testFile(path))
	a.NoError(err)
	a.NoError(os.WriteFile(newFixture(t, copyPath), raw, 0600))
	one, err := reopen(path, pass)
	a.NoError(err)
	defer func() { a.NoError(one.Close()) }()
	two, err := reopen(copyPath, pass)
	a.NoError(err)
	defer func() { a.NoError(two.Close()) }()
	a.Equal(one.key.Identity(), two.key.Identity())
	ref := peerpin.Contact{1}
	first, second := one.pinsFor(ref), two.pinsFor(ref)
	rev := pinSnapshot(t, first)
	a.True(rev.ValidFor(one.key))
	a.False(rev.ValidFor(two.key))
	other := syntheticPeer(t, 1)
	got, err := second.Commit(t.Context(), rev, other)
	a.ErrorIs(err, peerpin.ErrChanged)
	a.Zero(got)
	got, err = first.Commit(t.Context(), rev, other)
	a.NoError(err)
	a.Equal(other, got.Identity)
	a.Zero(pinSnapshot(t, second).Identity)
}

func TestFullPinTable(t *testing.T) {
	a := require.New(t)
	s, path, pass := testWriter(t)
	_, initial := readTable(t, s)
	nonces := map[[24]byte]bool{[24]byte(initial): true}
	var expected []peerPin
	for i := 32; i > 0; i-- {
		ref := peerpin.Contact(bytes.Repeat([]byte{byte(i)}, 16))
		id := syntheticPeer(t, byte(i))
		p := s.pinsFor(ref)
		before := pinSnapshot(t, p)
		pin, err := p.Commit(t.Context(), before, id)
		a.NoError(err)
		a.Equal(id, pin.Identity)
		expected = append(expected, peerPin{contact: ref, identity: id, number: 1})
		_, v := readTable(t, s)
		a.Len(v, 41+len(expected)*2010)
		a.False(nonces[[24]byte(v)])
		nonces[[24]byte(v)] = true
	}
	num, full := readTable(t, s)
	a.Len(full, 64361)
	raw, err := s.pins.cipher.DecryptWithAD(full, s.pins.ad)
	a.NoError(err)
	a.Equal(byte(32), raw[0])
	for i, p := range expected {
		at := 1 + (31-i)*2010
		a.Equal(pinEntry(t, p.contact[0], p.identity), raw[at:at+2010])
	}
	extra := s.pinsFor(peerpin.Contact{33})
	r, err := extra.Commit(t.Context(), pinSnapshot(t, extra), syntheticPeer(t, 33))
	a.ErrorIs(err, ErrPinLimit)
	a.Zero(r)
	after, unchanged := readTable(t, s)
	a.Equal(num, after)
	a.Equal(full, unchanged)
	a.NoError(s.Close())
	data, err := os.ReadFile(testFile(path))
	a.NoError(err)
	a.LessOrEqual(len(data), bootstrapLimit)
	t.Logf("full table, database size %d bytes", len(data))
	for _, p := range expected {
		wire, err := p.identity.MarshalBinary()
		a.NoError(err)
		a.False(bytes.Contains(data, p.contact[:]))
		a.False(bytes.Contains(data, wire))
		a.False(bytes.Contains(data, wire[2:34]))
		a.False(bytes.Contains(data, wire[34:]))
	}
	next, err := reopen(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	for _, p := range expected {
		got := pinSnapshot(t, next.pinsFor(p.contact))
		a.Equal(p.identity, got.Identity)
	}
}

func TestRecheckEntirePinTable(t *testing.T) {
	a := require.New(t)
	s, _, _ := testWriter(t)
	p := s.pinsFor(peerpin.Contact{1})
	q := s.pinsFor(peerpin.Contact{2})
	a1, a2 := syntheticPeer(t, 1), syntheticPeer(t, 2)
	present, err := p.Commit(t.Context(), pinSnapshot(t, p), a1)
	a.NoError(err)
	absent := pinSnapshot(t, q)
	// Correctly sealed, but the unrelated last entry has a bad revision.
	raw := bytes.Join([][]byte{{2}, pinEntry(t, 1, a1), pinEntry(t, 3, a2)}, nil)
	copy(raw[1:], present.Contact[:])
	raw[1+2010+23] = 0
	a.NoError(s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(storeBucket))
		return b.Put([]byte("pins"), s.pins.cipher.EncryptWithAD(raw, s.pins.ad))
	}))
	num, before := readTable(t, s)
	r, err := p.Snapshot(t.Context())
	a.ErrorIs(err, ErrPins)
	a.Zero(r)
	r, err = p.Commit(t.Context(), present, a1)
	a.ErrorIs(err, ErrPins)
	a.Zero(r)
	r, err = q.Commit(t.Context(), absent, a2)
	a.ErrorIs(err, ErrPins)
	a.Zero(r)
	after, unchanged := readTable(t, s)
	a.Equal(num, after)
	a.Equal(before, unchanged)
}

// Inject only the test boundary around a real Bolt transaction. The
// production writer never accepts arbitrary update functions from callers.
type pinTransaction struct {
	database
	before, after           func()
	abort, errorAfterCommit error
}

func (d pinTransaction) Update(fn func(*bolt.Tx) error) error {
	err := d.database.Update(func(tx *bolt.Tx) error {
		if d.before != nil {
			d.before()
		}
		if err := fn(tx); err != nil {
			return err
		}
		if d.after != nil {
			d.after()
		}
		return d.abort
	})
	return errors.Join(err, d.errorAfterCommit)
}

func TestPinTransactionDecision(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		want                 error
		committed, uncertain bool
	}{
		{"cancel while waiting", context.Canceled, false, false},
		{"cancel after decision", context.Canceled, true, false},
		{"uncertain rollback", ErrUncertain, false, true},
		{"uncertain durable", ErrUncertain, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			s, path, pass := testWriter(t)
			alias := *s
			key := s.key
			p := s.pinsFor(peerpin.Contact{9})
			before := pinSnapshot(t, p)
			id := syntheticPeer(t, 10)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tx := pinTransaction{database: s.db}
			switch tc.name {
			case "cancel while waiting":
				tx.before = cancel
			case "cancel after decision":
				tx.after = cancel
			case "uncertain rollback":
				tx.abort = io.ErrUnexpectedEOF
			case "uncertain durable":
				tx.errorAfterCommit = io.ErrUnexpectedEOF
			}
			s.db = tx
			result, err := p.Commit(ctx, before, id)
			a.ErrorIs(err, tc.want)
			a.Zero(result)
			if tc.uncertain {
				a.ErrorIs(err, io.ErrUnexpectedEOF)
				r, err := alias.pinsFor(before.Contact).Snapshot(t.Context())
				a.ErrorIs(err, ErrClosed)
				a.Zero(r)
				r, err = p.Commit(t.Context(), before, id)
				a.ErrorIs(err, ErrClosed)
				a.Zero(r)
				_, err = key.SignResponder([64]byte{})
				a.ErrorIs(err, peercred.ErrClosed)
			} else {
				a.True(key.SameActive(key))
			}
			a.NoError(alias.Close())
			next, err := reopen(path, pass)
			a.NoError(err)
			defer func() { a.NoError(next.Close()) }()
			got := pinSnapshot(t, next.pinsFor(before.Contact))
			var want attest.PublicIdentity
			if tc.committed {
				want = id
			}
			a.Equal(want, got.Identity)
		})
	}
}

func TestPersistentIdentityRace(t *testing.T) {
	a := require.New(t)
	s, path, pass := testWriter(t)
	n, _ := readTable(t, s)
	testIdentityRace(t, s)
	after, _ := readTable(t, s)
	a.Equal(n+1, after)
	a.NoError(s.Close())
	next, err := reopen(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	left := pinSnapshot(t, next.pinsFor(peerpin.Contact{1}))
	right := pinSnapshot(t, next.pinsFor(peerpin.Contact{2}))
	a.EqualValues(1, left.Number+right.Number)
}
