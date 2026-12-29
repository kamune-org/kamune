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

func testV3Writer(t testing.TB) (*v3Store, string, []byte) {
	t.Helper()
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	id, err := createV3Store(path, pass)
	a.NoError(err)
	s, err := reopenV3(path, pass)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(s.Close()) })
	a.Equal(id, s.key.Identity())
	return s, path, pass
}

func readV3Table(t testing.TB, s *v3Store) (int, []byte) {
	t.Helper()
	a := require.New(t)
	var number int
	var value []byte
	a.NoError(s.db.View(func(tx *bolt.Tx) error {
		number = tx.ID()
		value = bytes.Clone(tx.Bucket([]byte(v3Bucket)).Get([]byte("pins")))
		return nil
	}))
	return number, value
}

func TestV3PersistentOwner(t *testing.T) {
	a := require.New(t)
	s, path, pass := testV3Writer(t)
	start, empty := readV3Table(t, s)
	a.Len(empty, 41)
	testV3PinTransactions(t, s)
	num, sealed := readV3Table(t, s)
	a.Equal(start+3, num)
	a.Len(sealed, 41+3*2010)
	p := s.pinsFor(peerpin.Contact{1})
	rev := pinSnapshot(t, p)
	same, err := p.Commit(t.Context(), rev, rev.Identity)
	a.NoError(err)
	a.Equal(rev, same)
	after, unchanged := readV3Table(t, s)
	a.Equal(num, after)
	a.Equal(sealed, unchanged)
	alias := *s
	a.NoError(s.Close())
	got, err := alias.pinsFor(rev.Contact).Snapshot(t.Context())
	a.ErrorIs(err, ErrV3Closed)
	a.Zero(got)
	a.False(rev.ValidFor(s.key))
	next, err := reopenV3(path, pass)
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
	a.ErrorIs(err, ErrV3Closed)
	a.Zero(got)
}

func TestV3IndependentStoreCopies(t *testing.T) {
	a := require.New(t)
	s, path, pass := testV3Writer(t)
	a.NoError(s.Close())
	copyPath := filepath.Join(t.TempDir(), "copy")
	raw, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	a.NoError(os.WriteFile(newV3Fixture(t, copyPath), raw, 0600))
	one, err := reopenV3(path, pass)
	a.NoError(err)
	defer func() { a.NoError(one.Close()) }()
	two, err := reopenV3(copyPath, pass)
	a.NoError(err)
	defer func() { a.NoError(two.Close()) }()
	a.Equal(one.key.Identity(), two.key.Identity())
	ref := peerpin.Contact{1}
	first, second := one.pinsFor(ref), two.pinsFor(ref)
	rev := pinSnapshot(t, first)
	a.True(rev.ValidFor(one.key))
	a.False(rev.ValidFor(two.key))
	other := syntheticV3Peer(t, 1)
	got, err := second.Commit(t.Context(), rev, other)
	a.ErrorIs(err, peerpin.ErrChanged)
	a.Zero(got)
	got, err = first.Commit(t.Context(), rev, other)
	a.NoError(err)
	a.Equal(other, got.Identity)
	a.Zero(pinSnapshot(t, second).Identity)
}

func TestV3FullPinTable(t *testing.T) {
	a := require.New(t)
	s, path, pass := testV3Writer(t)
	_, initial := readV3Table(t, s)
	nonces := map[[24]byte]bool{[24]byte(initial): true}
	var expected []v3Pin
	for i := 32; i > 0; i-- {
		ref := peerpin.Contact(bytes.Repeat([]byte{byte(i)}, 16))
		id := syntheticV3Peer(t, byte(i))
		p := s.pinsFor(ref)
		before := pinSnapshot(t, p)
		pin, err := p.Commit(t.Context(), before, id)
		a.NoError(err)
		a.Equal(id, pin.Identity)
		expected = append(expected, v3Pin{contact: ref, identity: id, number: 1})
		_, v := readV3Table(t, s)
		a.Len(v, 41+len(expected)*2010)
		a.False(nonces[[24]byte(v)])
		nonces[[24]byte(v)] = true
	}
	num, full := readV3Table(t, s)
	a.Len(full, 64361)
	raw, err := s.pins.cipher.DecryptWithAD(full, s.pins.ad)
	a.NoError(err)
	a.Equal(byte(32), raw[0])
	for i, p := range expected {
		at := 1 + (31-i)*2010
		a.Equal(v3PinEntry(t, p.contact[0], p.identity), raw[at:at+2010])
	}
	extra := s.pinsFor(peerpin.Contact{33})
	r, err := extra.Commit(t.Context(), pinSnapshot(t, extra), syntheticV3Peer(t, 33))
	a.ErrorIs(err, ErrV3PinLimit)
	a.Zero(r)
	after, unchanged := readV3Table(t, s)
	a.Equal(num, after)
	a.Equal(full, unchanged)
	a.NoError(s.Close())
	data, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	a.LessOrEqual(len(data), v3BootstrapLimit)
	t.Logf("full table, database size %d bytes", len(data))
	for _, p := range expected {
		wire, err := p.identity.MarshalBinary()
		a.NoError(err)
		a.False(bytes.Contains(data, p.contact[:]))
		a.False(bytes.Contains(data, wire))
		a.False(bytes.Contains(data, wire[2:34]))
		a.False(bytes.Contains(data, wire[34:]))
	}
	next, err := reopenV3(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	for _, p := range expected {
		got := pinSnapshot(t, next.pinsFor(p.contact))
		a.Equal(p.identity, got.Identity)
	}
}

func TestV3RecheckEntirePinTable(t *testing.T) {
	a := require.New(t)
	s, _, _ := testV3Writer(t)
	p := s.pinsFor(peerpin.Contact{1})
	q := s.pinsFor(peerpin.Contact{2})
	a1, a2 := syntheticV3Peer(t, 1), syntheticV3Peer(t, 2)
	present, err := p.Commit(t.Context(), pinSnapshot(t, p), a1)
	a.NoError(err)
	absent := pinSnapshot(t, q)
	// Correctly sealed, but the unrelated last entry has a bad revision.
	raw := bytes.Join([][]byte{{2}, v3PinEntry(t, 1, a1), v3PinEntry(t, 3, a2)}, nil)
	copy(raw[1:], present.Contact[:])
	raw[1+2010+23] = 0
	a.NoError(s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(v3Bucket))
		return b.Put([]byte("pins"), s.pins.cipher.EncryptWithAD(raw, s.pins.ad))
	}))
	num, before := readV3Table(t, s)
	r, err := p.Snapshot(t.Context())
	a.ErrorIs(err, ErrV3Pins)
	a.Zero(r)
	r, err = p.Commit(t.Context(), present, a1)
	a.ErrorIs(err, ErrV3Pins)
	a.Zero(r)
	r, err = q.Commit(t.Context(), absent, a2)
	a.ErrorIs(err, ErrV3Pins)
	a.Zero(r)
	after, unchanged := readV3Table(t, s)
	a.Equal(num, after)
	a.Equal(before, unchanged)
}

// Inject only the test boundary around a real Bolt transaction. The
// production writer never accepts arbitrary update functions from callers.
type pinTransaction struct {
	v3Database
	before, after           func()
	abort, errorAfterCommit error
}

func (d pinTransaction) Update(fn func(*bolt.Tx) error) error {
	err := d.v3Database.Update(func(tx *bolt.Tx) error {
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

func TestV3PinTransactionDecision(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		want                 error
		committed, uncertain bool
	}{
		{"cancel while waiting", context.Canceled, false, false},
		{"cancel after decision", context.Canceled, true, false},
		{"uncertain rollback", ErrV3Uncertain, false, true},
		{"uncertain durable", ErrV3Uncertain, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			s, path, pass := testV3Writer(t)
			alias := *s
			key := s.key
			p := s.pinsFor(peerpin.Contact{9})
			before := pinSnapshot(t, p)
			id := syntheticV3Peer(t, 10)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tx := pinTransaction{v3Database: s.db}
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
				a.ErrorIs(err, ErrV3Closed)
				a.Zero(r)
				r, err = p.Commit(t.Context(), before, id)
				a.ErrorIs(err, ErrV3Closed)
				a.Zero(r)
				_, err = key.SignResponder([64]byte{})
				a.ErrorIs(err, peercred.ErrClosed)
			} else {
				a.True(key.SameActive(key))
			}
			a.NoError(alias.Close())
			next, err := reopenV3(path, pass)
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

func TestV3PersistentIdentityRace(t *testing.T) {
	a := require.New(t)
	s, path, pass := testV3Writer(t)
	n, _ := readV3Table(t, s)
	testV3IdentityRace(t, s)
	after, _ := readV3Table(t, s)
	a.Equal(n+1, after)
	a.NoError(s.Close())
	next, err := reopenV3(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	left := pinSnapshot(t, next.pinsFor(peerpin.Contact{1}))
	right := pinSnapshot(t, next.pinsFor(peerpin.Contact{2}))
	a.EqualValues(1, left.Number+right.Number)
}
