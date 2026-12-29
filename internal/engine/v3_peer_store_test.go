//go:build darwin || linux || windows

package engine

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

var v3TestStart = time.Unix(1_800_000_000, 1234).UTC()

func v3TestID(n int) peerstate.ID {
	var raw [15]byte
	binary.BigEndian.PutUint64(raw[7:], uint64(n))
	return peerstate.ID(base32.StdEncoding.EncodeToString(raw[:]))
}

func enrollV3Test(t testing.TB, s *v3Store, n byte) peerpin.Revision {
	t.Helper()
	p := s.pinsFor(peerpin.Contact{n})
	snapshot, err := p.Snapshot(t.Context())
	require.New(t).NoError(err)
	current, err := p.Commit(t.Context(), snapshot, syntheticV3Peer(t, n))
	require.New(t).NoError(err)
	return current
}

func editV3Test(ctx context.Context, s *v3Store, pin peerpin.Revision, fn func(*peerstate.Ledger) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updateLocked(ctx, v3Change{pin: &pin, apply: fn})
}

func v3TestPair(l *peerstate.Ledger, pin peerpin.Revision) (*peerstate.Relationship, error) {
	pair := &peerstate.Relationship{PairRevision: peerstate.PairRevision{
		PairID: peerstate.PairID{Local: l.Local, Remote: pin.Identity, Version: 3},
	}}
	tag := pin.Contact[0]
	err := pair.Install(pair.PairRevision, peerstate.Generation{},
		peerstate.Generation(bytes.Repeat([]byte{tag + 1}, 32)), bytes.Repeat([]byte{tag + 2}, 64))
	if err != nil {
		return nil, err
	}
	l.Peers[pin.Identity] = pair
	return pair, nil
}

func v3TestSession(l *peerstate.Ledger, r *peerstate.Relationship, n int, at peerstate.Stamp) (peerstate.Handle, error) {
	b := peerstate.Binding{
		Local: l.Local, Remote: r.Remote, Version: 3, ID: v3TestID(n), Generation: r.Generation,
	}
	s, h, err := peerstate.New(b, peerstate.Listener, false, at)
	if err != nil {
		return peerstate.Handle{}, err
	}
	l.Floor = at.UTC()
	l.Sessions[s.ID] = &peerstate.Entry{
		Session: s, Pool: peerstate.Root(bytes.Repeat([]byte{byte(n%253 + 1)}, 64)),
	}
	return h, nil
}

func TestV3PeerBounds(t *testing.T) {
	for _, page := range []int{4096, 16384, 65536} {
		t.Run(fmt.Sprint(page), func(t *testing.T) {
			testV3PeerBounds(t, page)
		})
	}
}

func testV3PeerBounds(t *testing.T, page int) {
	a := require.New(t)
	path, pass := filepath.Join(t.TempDir(), "bounded"), []byte("test")
	db, err := bolt.Open(newV3Fixture(t, path), 0600, &bolt.Options{PageSize: page, MaxSize: v3BootstrapLimit})
	a.NoError(err)
	a.NoError(db.Update(func(tx *bolt.Tx) error {
		_, err := initializeV3(tx, pass)
		return err
	}))
	a.NoError(db.Close())
	s, err := reopenV3(path, pass)
	a.NoError(err)
	defer func() { a.NoError(s.Close()) }()
	a.Equal(page, s.db.(*bolt.DB).Info().PageSize)
	clock, err := peerstate.NewClock(v3TestStart, 0)
	a.NoError(err)
	at, err := clock.Observe(v3TestStart)
	a.NoError(err)
	var pin peerpin.Revision
	for i := range peerstate.PeerLimit {
		pin = enrollV3Test(t, s, byte(i+1))
		a.NoError(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
			r, err := v3TestPair(l, pin)
			if err != nil {
				return err
			}
			for range peerstate.CheckLimit {
				if _, err := r.Arm(r.PairRevision); err != nil {
					return err
				}
			}
			return nil
		}), "create pair %d", i)
		batch := 8
		if os.Getpagesize() == page {
			batch = 1
		}
		for j := 0; j < 8; j += batch {
			n := 8*i + j
			a.NoError(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				for offset := range batch {
					if _, err := v3TestSession(l, l.Peers[pin.Identity], n+offset, at); err != nil {
						return err
					}
				}
				return nil
			}), "create session %d", n)
		}
	}
	a.Len(s.ledger.Peers, 32)
	a.Len(s.ledger.Sessions, 256)
	a.ErrorIs(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
		_, err := v3TestSession(l, l.Peers[pin.Identity], 256, at)
		return err
	}), peerstate.ErrCapacity)
	service := fillServicesV3(t, s)
	a.Len(readV3Leaf(t, s, "services"), 163853)
	data := s.client
	msg := V3Message{Stored: v3TestStart, Sent: v3TestStart, Data: make([]byte, 189<<10)}
	a.NoError(data.appendChat(pin, s.ledger.Sessions[v3TestID(255)], msg))
	a.NoError(s.saveClient(data))
	a.Greater(len(readV3Leaf(t, s, "client")), 250<<10)
	identities := [2]attest.PublicIdentity{syntheticV3Peer(t, 181), service.Identity()}
	rewrites := 8
	if os.Getpagesize() == page {
		rewrites = 64
	}
	for i := range rewrites {
		if i < 4 {
			data.Settings[0].LocalName = fmt.Sprint(i)
			a.NoError(s.saveClient(data))
		}
		service, err = s.commitService(t.Context(), service, servicepin.Replace, identities[i%2])
		a.NoError(err, "replacement %d", i)
		a.NoError(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
			l.Floor++
			return nil
		}), "rewrite %d", i)
	}
	size := func() int64 {
		info, err := os.Stat(testV3File(path))
		a.NoError(err)
		a.LessOrEqual(info.Size(), int64(v3BootstrapLimit))
		return info.Size()
	}
	t.Logf("full database after 256 attachments and %d rewrites: %d bytes", rewrites, size())
	a.NoError(s.Close())
	next, err := reopenV3(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	rev := pinSnapshot(t, next.pinsFor(pin.Contact))
	a.Equal(service.Snapshot, serviceReadV3(t, next, service.Installation(), service.Key()).Snapshot)
	a.Len(next.ledger.Sessions, 256)
	a.Len(next.client.History, 1)
	a.Len(next.ledger.Peers, 32)
	for _, r := range next.ledger.Peers {
		a.True(r.Blocked())
		a.Equal(uint64(16), r.Markers[15])
	}
	for _, entry := range next.ledger.Sessions {
		a.Equal(peerstate.Unclean, entry.State)
		a.Zero(entry.Ended)
	}
	// Full, orphaned and offline. Revocation must still commit.
	a.NoError(editV3Test(t.Context(), next, rev, func(l *peerstate.Ledger) error {
		for _, s := range l.Sessions {
			if s.Remote == rev.Identity {
				s.Invalidated = true
				s.Pool = peerstate.Root{}
			}
		}
		r := l.Peers[rev.Identity]
		return r.Revoke(r.PairRevision)
	}))
	a.Zero(next.ledger.Peers[rev.Identity].Generation)
	a.Len(next.ledger.Sessions, 256)
	a.Equal(service.Snapshot, serviceReadV3(t, next, service.Installation(), service.Key()).Snapshot)
	t.Logf("database after terminal update: %d bytes", size())
}

func TestV3LedgerTransactions(t *testing.T) {
	for _, memory := range []bool{true, false} {
		name := "sealed"
		if memory {
			name = "incognito"
		}
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			var s *v3Store
			var err error
			if memory {
				s, err = newV3Memory()
				a.NoError(err)
				a.Nil(s.db)
			} else {
				s, _, _ = testV3Writer(t)
			}
			defer func() { a.NoError(s.Close()) }()
			pin := enrollV3Test(t, s, 2)
			c, err := peerstate.NewClock(v3TestStart, 0)
			a.NoError(err)
			at, err := c.Observe(v3TestStart)
			a.NoError(err)
			var check peerstate.Check
			var h peerstate.Handle
			var borrowed *peerstate.Ledger
			setup := func(l *peerstate.Ledger) error {
				borrowed = l
				r, err := v3TestPair(l, pin)
				if err != nil {
					return err
				}
				check, err = r.Arm(r.PairRevision)
				if err != nil {
					return err
				}
				h, err = v3TestSession(l, r, 2, at)
				return err
			}
			bail := errors.New("aborted staging")
			a.ErrorIs(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				if err := setup(l); err != nil {
					return err
				}
				return bail
			}), bail)
			a.Empty(s.ledger.Peers)
			a.Empty(s.ledger.Sessions)
			a.Nil(borrowed.Sessions)
			stale := check
			a.NoError(editV3Test(t.Context(), s, pin, setup))
			a.Nil(borrowed.Peers)
			a.NoError(s.ledger.Validate())
			old := s.ledger
			enrollV3Test(t, s, 3)
			a.Nil(old.Peers)
			a.True(s.ledger.Sessions[v3TestID(2)].Owns(h))
			a.False(s.ledger.Peers[pin.Identity].Blocked())
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a.ErrorIs(editV3Test(ctx, s, pin, func(l *peerstate.Ledger) error {
				cancel()
				return l.Peers[pin.Identity].Cancel(check)
			}), context.Canceled)
			wrong := pin
			wrong.Number++
			a.ErrorIs(editV3Test(t.Context(), s, wrong, func(*peerstate.Ledger) error {
				t.Fatal("edit reached with stale pin")
				return nil
			}), peerpin.ErrChanged)
			a.ErrorIs(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				return l.Peers[pin.Identity].Cancel(stale)
			}), peerstate.ErrStale)
			later, err := c.Observe(v3TestStart.Add(time.Hour))
			a.NoError(err)
			a.NoError(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				l.Floor = later.UTC()
				if err := l.Peers[pin.Identity].Cancel(check); err != nil {
					return err
				}
				return l.Sessions[v3TestID(2)].Refresh(h, later)
			}))
			a.Zero(s.ledger.Peers[pin.Identity].Markers)
			a.Equal(later, s.ledger.Sessions[v3TestID(2)].Checkpoint)
			a.ErrorIs(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				l.Floor--
				return nil
			}), peerstate.ErrTime)
			a.NoError(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				l.Uncertain = true
				return nil
			}))
			a.ErrorIs(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				l.Uncertain = false
				return nil
			}), peerstate.ErrTime)
			a.True(s.ledger.Uncertain)
			save := s.ledger
			pair := save.Peers[pin.Identity]
			entry := save.Sessions[v3TestID(2)]
			a.NoError(s.Close())
			a.Nil(save.Peers)
			a.True(*pair == (peerstate.Relationship{}))
			a.True(*entry == (peerstate.Entry{}))
			a.ErrorIs(editV3Test(t.Context(), s, pin, setup), ErrV3Closed)
		})
	}
}

func readV3Leaf(t *testing.T, s *v3Store, name string) []byte {
	t.Helper()
	var raw []byte
	require.New(t).NoError(s.db.View(func(tx *bolt.Tx) error {
		raw = bytes.Clone(tx.Bucket([]byte(v3Bucket)).Get([]byte(name)))
		return nil
	}))
	return raw
}

func BenchmarkV3PeerUpdate(b *testing.B) {
	for _, n := range []int{1, 32} {
		for _, memory := range []bool{true, false} {
			name := "sealed"
			if memory {
				name = "incognito"
			}
			b.Run(fmt.Sprintf("%s/%d", name, n), func(b *testing.B) {
				a := require.New(b)
				var s *v3Store
				if memory {
					var err error
					s, err = newV3Memory()
					a.NoError(err)
					b.Cleanup(func() { a.NoError(s.Close()) })
				} else {
					s, _, _ = testV3Writer(b)
				}
				clock, err := peerstate.NewClock(v3TestStart, 0)
				a.NoError(err)
				at, err := clock.Observe(v3TestStart)
				a.NoError(err)
				var pin peerpin.Revision
				for i := range n {
					pin = enrollV3Test(b, s, byte(i+1))
					a.NoError(editV3Test(b.Context(), s, pin, func(l *peerstate.Ledger) error {
						pair, err := v3TestPair(l, pin)
						if err != nil {
							return err
						}
						for j := range 8 {
							if _, err := v3TestSession(l, pair, 8*i+j, at); err != nil {
								return err
							}
						}
						return nil
					}))
				}
				var check peerstate.Check
				arm := true
				edit := func(l *peerstate.Ledger) error {
					r := l.Peers[pin.Identity]
					if arm {
						var err error
						check, err = r.Arm(r.PairRevision)
						return err
					}
					return r.Cancel(check)
				}
				b.ReportAllocs()
				for b.Loop() {
					if err := editV3Test(b.Context(), s, pin, edit); err != nil {
						b.Fatal(err)
					}
					arm = !arm
				}
			})
		}
	}
}
