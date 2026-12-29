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

var testStart = time.Unix(1_800_000_000, 1234).UTC()

func testID(n int) peerstate.ID {
	var raw [15]byte
	binary.BigEndian.PutUint64(raw[7:], uint64(n))
	return peerstate.ID(base32.StdEncoding.EncodeToString(raw[:]))
}

func enrollTest(t testing.TB, s *profileStore, n byte) peerpin.Revision {
	t.Helper()
	p := s.pinsFor(peerpin.Contact{n})
	snapshot, err := p.Snapshot(t.Context())
	require.New(t).NoError(err)
	current, err := p.Commit(t.Context(), snapshot, syntheticPeer(t, n))
	require.New(t).NoError(err)
	return current
}

func editTest(ctx context.Context, s *profileStore, pin peerpin.Revision, fn func(*peerstate.Ledger) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updateLocked(ctx, storeChange{pin: &pin, apply: fn})
}

func testPair(l *peerstate.Ledger, pin peerpin.Revision) (*peerstate.Relationship, error) {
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

func testSession(l *peerstate.Ledger, r *peerstate.Relationship, n int, at peerstate.Stamp) (peerstate.Handle, error) {
	b := peerstate.Binding{
		Local: l.Local, Remote: r.Remote, Version: 3, ID: testID(n), Generation: r.Generation,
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

func TestPeerBounds(t *testing.T) {
	for _, page := range []int{4096, 16384, 65536} {
		t.Run(fmt.Sprint(page), func(t *testing.T) {
			testPeerBounds(t, page)
		})
	}
}

func testPeerBounds(t *testing.T, page int) {
	a := require.New(t)
	path, pass := filepath.Join(t.TempDir(), "bounded"), []byte("test")
	db, err := bolt.Open(newFixture(t, path), 0600, &bolt.Options{PageSize: page, MaxSize: bootstrapLimit})
	a.NoError(err)
	a.NoError(db.Update(func(tx *bolt.Tx) error {
		_, err := initialize(tx, pass)
		return err
	}))
	a.NoError(db.Close())
	s, err := reopen(path, pass)
	a.NoError(err)
	defer func() { a.NoError(s.Close()) }()
	a.Equal(page, s.db.(*bolt.DB).Info().PageSize)
	clock, err := peerstate.NewClock(testStart, 0)
	a.NoError(err)
	at, err := clock.Observe(testStart)
	a.NoError(err)
	var pin peerpin.Revision
	for i := range peerstate.PeerLimit {
		pin = enrollTest(t, s, byte(i+1))
		a.NoError(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
			r, err := testPair(l, pin)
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
			a.NoError(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				for offset := range batch {
					if _, err := testSession(l, l.Peers[pin.Identity], n+offset, at); err != nil {
						return err
					}
				}
				return nil
			}), "create session %d", n)
		}
	}
	a.Len(s.ledger.Peers, 32)
	a.Len(s.ledger.Sessions, 256)
	a.ErrorIs(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
		_, err := testSession(l, l.Peers[pin.Identity], 256, at)
		return err
	}), peerstate.ErrCapacity)
	service := fillServices(t, s)
	a.Len(readLeaf(t, s, "services"), 163853)
	data := s.client
	msg := Message{Stored: testStart, Sent: testStart, Data: make([]byte, 189<<10)}
	a.NoError(data.appendChat(pin, s.ledger.Sessions[testID(255)], msg))
	a.NoError(s.saveClient(data))
	a.Greater(len(readLeaf(t, s, "client")), 250<<10)
	identities := [2]attest.PublicIdentity{syntheticPeer(t, 181), service.Identity()}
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
		a.NoError(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
			l.Floor++
			return nil
		}), "rewrite %d", i)
	}
	size := func() int64 {
		info, err := os.Stat(testFile(path))
		a.NoError(err)
		a.LessOrEqual(info.Size(), int64(bootstrapLimit))
		return info.Size()
	}
	t.Logf("full database after 256 attachments and %d rewrites: %d bytes", rewrites, size())
	a.NoError(s.Close())
	next, err := reopen(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	rev := pinSnapshot(t, next.pinsFor(pin.Contact))
	a.Equal(service.Snapshot, serviceRead(t, next, service.Installation(), service.Key()).Snapshot)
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
	a.NoError(editTest(t.Context(), next, rev, func(l *peerstate.Ledger) error {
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
	a.Equal(service.Snapshot, serviceRead(t, next, service.Installation(), service.Key()).Snapshot)
	t.Logf("database after terminal update: %d bytes", size())
}

func TestLedgerTransactions(t *testing.T) {
	for _, memory := range []bool{true, false} {
		name := "sealed"
		if memory {
			name = "incognito"
		}
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			var s *profileStore
			var err error
			if memory {
				s, err = newMemory()
				a.NoError(err)
				a.Nil(s.db)
			} else {
				s, _, _ = testWriter(t)
			}
			defer func() { a.NoError(s.Close()) }()
			pin := enrollTest(t, s, 2)
			c, err := peerstate.NewClock(testStart, 0)
			a.NoError(err)
			at, err := c.Observe(testStart)
			a.NoError(err)
			var check peerstate.Check
			var h peerstate.Handle
			var borrowed *peerstate.Ledger
			setup := func(l *peerstate.Ledger) error {
				borrowed = l
				r, err := testPair(l, pin)
				if err != nil {
					return err
				}
				check, err = r.Arm(r.PairRevision)
				if err != nil {
					return err
				}
				h, err = testSession(l, r, 2, at)
				return err
			}
			bail := errors.New("aborted staging")
			a.ErrorIs(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				if err := setup(l); err != nil {
					return err
				}
				return bail
			}), bail)
			a.Empty(s.ledger.Peers)
			a.Empty(s.ledger.Sessions)
			a.Nil(borrowed.Sessions)
			stale := check
			a.NoError(editTest(t.Context(), s, pin, setup))
			a.Nil(borrowed.Peers)
			a.NoError(s.ledger.Validate())
			old := s.ledger
			enrollTest(t, s, 3)
			a.Nil(old.Peers)
			a.True(s.ledger.Sessions[testID(2)].Owns(h))
			a.False(s.ledger.Peers[pin.Identity].Blocked())
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a.ErrorIs(editTest(ctx, s, pin, func(l *peerstate.Ledger) error {
				cancel()
				return l.Peers[pin.Identity].Cancel(check)
			}), context.Canceled)
			wrong := pin
			wrong.Number++
			a.ErrorIs(editTest(t.Context(), s, wrong, func(*peerstate.Ledger) error {
				t.Fatal("edit reached with stale pin")
				return nil
			}), peerpin.ErrChanged)
			a.ErrorIs(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				return l.Peers[pin.Identity].Cancel(stale)
			}), peerstate.ErrStale)
			later, err := c.Observe(testStart.Add(time.Hour))
			a.NoError(err)
			a.NoError(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				l.Floor = later.UTC()
				if err := l.Peers[pin.Identity].Cancel(check); err != nil {
					return err
				}
				return l.Sessions[testID(2)].Refresh(h, later)
			}))
			a.Zero(s.ledger.Peers[pin.Identity].Markers)
			a.Equal(later, s.ledger.Sessions[testID(2)].Checkpoint)
			a.ErrorIs(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				l.Floor--
				return nil
			}), peerstate.ErrTime)
			a.NoError(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				l.Uncertain = true
				return nil
			}))
			a.ErrorIs(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				l.Uncertain = false
				return nil
			}), peerstate.ErrTime)
			a.True(s.ledger.Uncertain)
			save := s.ledger
			pair := save.Peers[pin.Identity]
			entry := save.Sessions[testID(2)]
			a.NoError(s.Close())
			a.Nil(save.Peers)
			a.True(*pair == (peerstate.Relationship{}))
			a.True(*entry == (peerstate.Entry{}))
			a.ErrorIs(editTest(t.Context(), s, pin, setup), ErrClosed)
		})
	}
}

func readLeaf(t *testing.T, s *profileStore, name string) []byte {
	t.Helper()
	var raw []byte
	require.New(t).NoError(s.db.View(func(tx *bolt.Tx) error {
		raw = bytes.Clone(tx.Bucket([]byte(storeBucket)).Get([]byte(name)))
		return nil
	}))
	return raw
}

func BenchmarkPeerUpdate(b *testing.B) {
	for _, n := range []int{1, 32} {
		for _, memory := range []bool{true, false} {
			name := "sealed"
			if memory {
				name = "incognito"
			}
			b.Run(fmt.Sprintf("%s/%d", name, n), func(b *testing.B) {
				a := require.New(b)
				var s *profileStore
				if memory {
					var err error
					s, err = newMemory()
					a.NoError(err)
					b.Cleanup(func() { a.NoError(s.Close()) })
				} else {
					s, _, _ = testWriter(b)
				}
				clock, err := peerstate.NewClock(testStart, 0)
				a.NoError(err)
				at, err := clock.Observe(testStart)
				a.NoError(err)
				var pin peerpin.Revision
				for i := range n {
					pin = enrollTest(b, s, byte(i+1))
					a.NoError(editTest(b.Context(), s, pin, func(l *peerstate.Ledger) error {
						pair, err := testPair(l, pin)
						if err != nil {
							return err
						}
						for j := range 8 {
							if _, err := testSession(l, pair, 8*i+j, at); err != nil {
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
					if err := editTest(b.Context(), s, pin, edit); err != nil {
						b.Fatal(err)
					}
					arm = !arm
				}
			})
		}
	}
}
