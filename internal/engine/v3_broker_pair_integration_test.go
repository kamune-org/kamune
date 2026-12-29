//go:build kamune_v3_integration && (darwin || linux || windows)

package engine

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/serviceaddr"
)

type brokerPairV3 struct {
	V3TestOwner
	live   activeBrokerV3
	pin    peerpin.Revision
	target V3TestBrokerTarget
}

func pairForBrokerV3(t testing.TB, o V3TestOwner) brokerPairV3 {
	t.Helper()
	a := require.New(t)
	pin, err := o.Pins.Snapshot(t.Context())
	a.NoError(err)
	a.NoError(o.Ledger.Claim(o.Key, pin.Scope))
	live := activeBrokerTestV3(t, o.Brokers, 1, 1)
	target, _ := brokerTestPath(t)
	if pin.Number == 0 {
		_, err = o.Ledger.CaptureBrokerPair(t.Context(), pin, target, live.owner, live.channel, live.service)
		a.ErrorIs(err, peerpin.ErrChanged)
		pin, err = o.Pins.Commit(t.Context(), pin, syntheticV3Peer(t, 11))
		a.NoError(err)
		_, err = o.Ledger.CaptureBrokerPair(t.Context(), pin, target, live.owner, live.channel, live.service)
		a.ErrorIs(err, peerstate.ErrEligibility)
		a.NoError(o.Ledger.Apply(&pin, func(l *peerstate.Ledger) error {
			_, err := v3TestPair(l, pin)
			return err
		}))
	}
	return brokerPairV3{o, live, pin, target}
}

func (p brokerPairV3) capture(ctx context.Context) (V3TestBrokerPair, error) {
	b := p.live
	return p.Ledger.CaptureBrokerPair(ctx, p.pin, p.target, b.owner, b.channel, b.service)
}

func (p brokerPairV3) check(w V3TestBrokerPair) error {
	b := p.live
	_, err := w.Decide(b.owner, b.channel, b.service)
	return err
}

func (p brokerPairV3) edit(fn func(*peerstate.Relationship) error) error {
	return p.Ledger.Apply(&p.pin, func(l *peerstate.Ledger) error {
		return fn(l.Peers[p.pin.Identity])
	})
}

func TestV3BrokerPairBinding(t *testing.T) {
	a := require.New(t)
	p := pairForBrokerV3(t, brokerOwnerV3(t))
	other := pairForBrokerV3(t, brokerOwnerV3(t))
	w, err := p.capture(t.Context())
	a.NoError(err)
	a.NotNil(w.Done())
	a.ErrorIs(p.check(V3TestBrokerPair{}), ErrV3Grant)
	a.False(w.Automatic(nil))
	a.ErrorIs(other.check(w), ErrV3Grant)
	for _, v := range []any{w, &w} {
		a.Equal("[redacted]", fmt.Sprintf("%#v", v))
		a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
		raw, err := json.Marshal(v)
		a.NoError(err)
		a.Equal(`"[redacted]"`, string(raw))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = p.capture(ctx)
	a.ErrorIs(err, context.Canceled)
	wrong, err := serviceaddr.Parse("udp://192.0.2.3:3488", serviceaddr.Broker, serviceaddr.Manual)
	a.NoError(err)
	invalid, err := p.target.Address.Shared([32]byte{42})
	a.NoError(err)
	for _, edit := range []func(*brokerPairV3){
		func(q *brokerPairV3) { q.live = other.live },
		func(q *brokerPairV3) { q.live.owner = V3TestBrokerAuthority{} },
		func(q *brokerPairV3) { q.Ledger = other.Ledger },
		func(q *brokerPairV3) { q.Ledger = V3TestLedger{} },
		func(q *brokerPairV3) { q.target.Address = wrong },
		func(q *brokerPairV3) { q.target.Address = invalid.Address() },
		func(q *brokerPairV3) { q.target.Installation[0]++ },
		func(q *brokerPairV3) { q.target.Role = V3TestDial },
		func(q *brokerPairV3) { q.live.channel.Channel[0]++ },
		func(q *brokerPairV3) { q.live.channel.Attempt[0]++ },
		func(q *brokerPairV3) { q.live.channel.Socket++ },
		func(q *brokerPairV3) { q.live.service[0]++ },
		func(q *brokerPairV3) { q.pin.Identity = other.pin.Identity; q.pin.Scope = other.pin.Scope },
		func(q *brokerPairV3) { q.pin.Contact[0]++ },
		func(q *brokerPairV3) { q.pin.Number++ },
	} {
		bad := p
		edit(&bad)
		denied, err := bad.capture(t.Context())
		a.Error(err)
		a.Nil(denied.Done())
		a.NoError(p.check(w))
	}
	// New authenticated channel on the same installation. It can share
	// the contact signal, never the active driver's permission.
	sibling := p
	sibling.live = activeBrokerTestV3(t, p.Brokers, 1, 2)
	digest, err := sibling.live.channel.Identity.DeploymentFingerprint()
	a.NoError(err)
	shared, err := sibling.target.Address.Shared(digest)
	a.NoError(err)
	sibling.target.Address = shared.Address()
	sibling.target.Automatic = true
	second, err := sibling.capture(t.Context())
	a.NoError(err)
	a.True(second.Done() == w.Done())
	a.ErrorIs(sibling.check(w), ErrV3Grant)
	a.ErrorIs(p.check(second), ErrV3Grant)
	p.live.grant.Close()
	a.ErrorIs(p.check(w), ErrV3Grant)
	a.NoError(sibling.check(second))
	a.NoError(p.Close())
	a.True(servicePathLost(second.Done()))
	a.ErrorIs(sibling.check(second), ErrV3Grant)
}

func TestV3BrokerPairPreservesChecks(t *testing.T) {
	a := require.New(t)
	p := pairForBrokerV3(t, brokerOwnerV3(t))
	w, err := p.capture(t.Context())
	a.NoError(err)
	s := p.Brokers.store
	// A validated decision on an existing grant cannot wait for Bolt.
	s.mu.Lock()
	err = p.check(w)
	s.mu.Unlock()
	a.NoError(err)
	other := s.pinsFor(peerpin.Contact{2})
	before, err := other.Snapshot(t.Context())
	a.NoError(err)
	_, err = other.Commit(t.Context(), before, syntheticV3Peer(t, 16))
	a.NoError(err)
	for _, clean := range []bool{false, true} {
		var check peerstate.Check
		a.NoError(p.edit(func(r *peerstate.Relationship) error {
			var err error
			check, err = r.Arm(r.PairRevision)
			return err
		}))
		a.NoError(p.check(w))
		a.NoError(p.edit(func(r *peerstate.Relationship) error {
			if clean {
				return r.Cancel(check)
			}
			_, _, err := r.Compare(check, r.Generation, false)
			return err
		}))
		a.NoError(p.check(w))
	}
	same, err := p.capture(t.Context())
	a.NoError(err)
	a.True(same.Done() == w.Done())
}

func TestV3BrokerPairInvalidation(t *testing.T) {
	for _, what := range []string{"orphan", "restart", "suspension", "revocation", "different root", "failed edit"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			p := pairForBrokerV3(t, brokerOwnerV3(t))
			old, err := p.capture(t.Context())
			a.NoError(err)
			failure := errors.New("edit failed")
			err = p.edit(func(r *peerstate.Relationship) error {
				switch what {
				case "revocation":
					return r.Revoke(r.PairRevision)
				case "different root":
					r.Root[2]++
					return nil
				case "failed edit":
					r.Root[2]++
					return failure
				}
				marker, err := r.Arm(r.PairRevision)
				if err != nil {
					return err
				}
				switch what {
				case "orphan":
					return r.Lose(marker)
				case "restart":
					r.Restart()
					return nil
				default:
					_, _, err = r.Compare(marker, peerstate.Generation{}, false)
					return err
				}
			})
			if what == "failed edit" {
				a.ErrorIs(err, failure)
			} else {
				a.NoError(err)
			}
			a.True(servicePathLost(old.Done()))
			a.ErrorIs(p.check(old), peerstate.ErrStale)
			a.NoError(p.live.check())
			if what != "failed edit" && what != "different root" {
				_, err = p.capture(t.Context())
				a.ErrorIs(err, peerstate.ErrEligibility)
				// Simulate only the authorized final edit of a fresh approval.
				a.NoError(p.edit(func(r *peerstate.Relationship) error {
					if what == "revocation" {
						root := peerstate.Root{17}
						return r.Install(r.PairRevision, peerstate.Generation{}, peerstate.Generation{12}, root[:])
					}
					check, err := r.Arm(r.PairRevision)
					if err != nil {
						return err
					}
					_, clearance, err := r.Compare(check, r.Generation, true)
					if err != nil {
						return err
					}
					return r.Clear(clearance)
				}))
			}
			current, err := p.capture(t.Context())
			a.NoError(err)
			a.False(old.Done() == current.Done())
			a.ErrorIs(p.check(old), peerstate.ErrStale)
			a.NoError(p.check(current))
		})
	}
}

func TestV3IndependentContactLifetimes(t *testing.T) {
	a := require.New(t)
	ctx := t.Context()
	p := pairForBrokerV3(t, brokerOwnerV3(t))
	w, err := p.capture(ctx)
	a.NoError(err)
	port, pins, err := p.Ledger.ForContact(peerpin.Contact{2})
	a.NoError(err)
	a.ErrorIs(port.Claim(p.Key, p.pin.Scope), peerpin.ErrChanged)
	other, err := pins.Commit(ctx, pinSnapshot(t, pins), syntheticV3Peer(t, 12))
	a.NoError(err)
	a.NoError(port.Apply(&other, func(l *peerstate.Ledger) error {
		_, err := v3TestPair(l, other)
		return err
	}))
	_, _, err = p.Ledger.CaptureDirectPair(ctx, other)
	a.ErrorIs(err, peerpin.ErrChanged)
	before, done, err := port.CaptureDirectPair(ctx, other)
	a.NoError(err)
	a.NoError(p.check(w))
	a.NoError(p.Ledger.Apply(&p.pin, func(l *peerstate.Ledger) error {
		return l.Revoke(l.Peers[p.pin.Identity].PairRevision)
	}))
	a.True(servicePathLost(w.Done()))
	a.False(servicePathLost(done))
	got, live, err := port.CaptureDirectPair(ctx, other)
	a.NoError(err)
	a.Equal(before, got)
	a.Equal(done, live)
	a.NoError(p.Close())
	a.True(servicePathLost(done))
	_, _, err = port.ForContact(peerpin.Contact{3})
	a.ErrorIs(err, ErrV3Closed)
}

type failedPairUpdateV3 struct{ v3Database }

func (d failedPairUpdateV3) Update(func(*bolt.Tx) error) error { return io.ErrUnexpectedEOF }

func TestV3BrokerPairStorageFailure(t *testing.T) {
	for _, what := range []string{"read", "maintenance", "durable", "rollback"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			s, path, pass := testV3Writer(t)
			o, err := v3TestOwner(s, nil)
			a.NoError(err)
			p := pairForBrokerV3(t, o)
			w, err := p.capture(t.Context())
			a.NoError(err)
			switch what {
			case "read":
				s.db = failedServiceReadV3{s.db}
				_, err = p.capture(t.Context())
				a.ErrorIs(err, io.ErrUnexpectedEOF)
				a.ErrorIs(p.check(w), peerstate.ErrStale)
			case "maintenance":
				s.db = failedPairUpdateV3{s.db}
				err = p.edit(func(*peerstate.Relationship) error { return nil })
				a.ErrorIs(err, io.ErrUnexpectedEOF)
				a.ErrorIs(p.check(w), peerstate.ErrStale)
			default:
				var before, after error
				tx := pinTransaction{v3Database: s.db,
					before: func() { before = p.check(w) },
					after:  func() { after = p.check(w) },
				}
				if what == "durable" {
					tx.errorAfterCommit = io.ErrUnexpectedEOF
				} else {
					tx.abort = io.ErrUnexpectedEOF
				}
				s.db = tx
				err = p.edit(func(r *peerstate.Relationship) error { return r.Revoke(r.PairRevision) })
				a.ErrorIs(err, ErrV3Uncertain)
				a.NoError(before)
				a.ErrorIs(after, peerstate.ErrStale)
			}
			a.True(servicePathLost(w.Done()))
			a.NoError(s.Close())
			fresh, err := V3TestReopen(path, pass)
			a.NoError(err)
			defer func() { a.NoError(fresh.Close()) }()
			next := pairForBrokerV3(t, fresh)
			a.True(next.pin.Identity == p.pin.Identity)
			a.ErrorIs(next.check(w), ErrV3Grant)
			newUse, err := next.capture(t.Context())
			if what == "durable" {
				a.ErrorIs(err, peerstate.ErrEligibility)
				return
			}
			a.NoError(err)
			a.NoError(next.check(newUse))
		})
	}
}
