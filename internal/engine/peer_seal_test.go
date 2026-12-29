//go:build darwin || linux || windows

package engine

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestSealedPeers(t *testing.T) {
	a := require.New(t)
	s, path, pass := testWriter(t)
	empty := readLeaf(t, s, "peers")
	a.Len(empty, 52)
	pin := enrollTest(t, s, 7)
	resealed := readLeaf(t, s, "peers")
	a.False(bytes.Equal(empty, resealed))
	a.NoError(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
		r, err := testPair(l, pin)
		if err != nil {
			return err
		}
		_, err = r.Arm(r.PairRevision)
		return err
	}))
	peer := readLeaf(t, s, "peers")
	a.Len(peer, 52+2236)
	ad := valueAD([][]byte{[]byte(storeBucket)}, []byte("peers"))
	ad = append(ad, 3, 1, 1, 5)
	ad = append(ad, readLeaf(t, s, "id")...)
	ad = append(ad, readLeaf(t, s, "salt")...)
	local, err := s.key.Identity().MarshalBinary()
	a.NoError(err)
	ad = append(ad, local...)
	ad = append(ad, 1)
	ad = append(ad, readLeaf(t, s, "pins")...)
	cipher := s.pins.cipher
	raw, err := cipher.DecryptWithAD(peer, ad)
	a.NoError(err)
	defer clear(raw)
	wire, err := pin.Identity.MarshalBinary()
	a.NoError(err)
	a.True(bytes.Equal(wire, raw[12:12+1986]))
	a.NoError(s.Close())
	disk, err := os.ReadFile(testFile(path))
	a.NoError(err)
	for _, secret := range [][]byte{wire, local, bytes.Repeat([]byte{8}, 32), bytes.Repeat([]byte{9}, 64)} {
		a.False(bytes.Contains(disk, secret))
	}
	test := func(name string, sealed []byte) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			copyPath := filepath.Join(t.TempDir(), "copy")
			file := newFixture(t, copyPath)
			a.NoError(os.WriteFile(file, disk, 0600))
			db, err := bolt.Open(file, 0600, nil)
			a.NoError(err)
			a.NoError(db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket([]byte(storeBucket)).Put([]byte("peers"), sealed)
			}))
			a.NoError(db.Close())
			checkRefusal(t, copyPath, pass, ErrPeers)
		})
	}
	test("old sealed peer table before pin enrollment", empty)
	tampered := bytes.Clone(peer)
	tampered[len(tampered)-1] ^= 1
	test("bad tag", tampered)
	wrongAD := bytes.Clone(ad)
	wrongAD[0] ^= 1
	test("purpose", cipher.EncryptWithAD(raw, wrongAD))
	unbound, err := syntheticPeer(t, 8).MarshalBinary()
	a.NoError(err)
	bad := bytes.Clone(raw)
	defer clear(bad)
	copy(bad[12:], unbound)
	test("correctly sealed unpinned remote", cipher.EncryptWithAD(bad, ad))
	copy(bad, raw)
	bad[8] = 3
	test("invalid clock evidence", cipher.EncryptWithAD(bad, ad))
	copy(bad, raw)
	bad[12+1986+129] = 2
	test("unissued marker", cipher.EncryptWithAD(bad, ad))
}

func TestInRunImage(t *testing.T) {
	a := require.New(t)
	s, _, _ := testWriter(t)
	pin := enrollTest(t, s, 4)
	snapshot := s.pinsFor(pin.Contact)
	old := readLeaf(t, s, "peers")
	a.NoError(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
		_, err := testPair(l, pin)
		return err
	}))
	// A valid earlier table with unchanged pins, or a changed immutable
	// credential, cannot replace this lifetime's last committed image.
	for _, name := range []string{"peers", "services", "wrapped", "identity", "ed25519", "mldsa65"} {
		good := readLeaf(t, s, name)
		bad := bytes.Clone(good)
		bad[0] ^= 1
		if name == "peers" {
			bad = old
		}
		put := func(raw []byte) {
			a.NoError(s.db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket([]byte(storeBucket)).Put([]byte(name), raw)
			}))
		}
		put(bad)
		got, err := snapshot.Snapshot(t.Context())
		a.ErrorIs(err, ErrChanged, name)
		a.Zero(got)
		a.ErrorIs(editTest(t.Context(), s, pin, func(*peerstate.Ledger) error {
			t.Fatal("published change on unexpected storage image")
			return nil
		}), ErrChanged)
		put(good)
		a.Equal(pin, pinSnapshot(t, snapshot))
	}
}

func TestUncertainPeerCommit(t *testing.T) {
	for _, durable := range []bool{false, true} {
		name := "rollback"
		if durable {
			name = "durable"
		}
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			s, path, pass := testWriter(t)
			pin := enrollTest(t, s, 4)
			var c peerstate.Check
			a.NoError(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				r, err := testPair(l, pin)
				if err != nil {
					return err
				}
				c, err = r.Arm(r.PairRevision)
				return err
			}))
			alias := *s
			old := s.ledger.Peers[pin.Identity]
			d := pinTransaction{database: s.db}
			fault := errors.New("unconfirmed outcome")
			if durable {
				d.errorAfterCommit = fault
			} else {
				d.abort = fault
			}
			s.db = d
			err := editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				_, _, err := l.Peers[pin.Identity].Compare(c, peerstate.Generation{}, false)
				return err
			})
			a.ErrorIs(err, fault)
			a.ErrorIs(err, ErrUncertain)
			a.True(*old == (peerstate.Relationship{}))
			a.Nil(alias.ledger)
			a.False(pin.ValidFor(alias.key))
			_, err = alias.pinsFor(pin.Contact).Snapshot(t.Context())
			a.ErrorIs(err, ErrClosed)
			for range 2 {
				next, err := reopen(path, pass)
				a.NoError(err)
				r := next.ledger.Peers[pin.Identity]
				a.True(r.Blocked())
				a.Equal(durable, r.Suspended)
				a.Equal(!durable, r.Markers[0] != 0)
				a.ErrorIs(r.Cancel(c), peerstate.ErrStale)
				a.NoError(next.Close())
			}
		})
	}
}
