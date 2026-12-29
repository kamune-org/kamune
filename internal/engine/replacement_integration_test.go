//go:build kamune_v3_integration && (darwin || linux || windows)

package engine

import (
	"context"
	"io"
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestReplacementTransaction(t *testing.T) {
	a := require.New(t)
	ctx := t.Context()
	p := pairForBroker(t, brokerOwner(t))
	before, done, err := p.Ledger.CaptureDirectPair(ctx, p.pin)
	a.NoError(err)
	_, other, err := p.Ledger.ForContact(peerpin.Contact{2})
	a.NoError(err)
	id := syntheticPeer(t, 14)
	_, err = other.Commit(ctx, pinSnapshot(t, other), id)
	a.NoError(err)
	a.ErrorIs(p.Ledger.Replace(ctx, p.pin, before, id), peerpin.ErrChanged)
	next := syntheticPeer(t, 15)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	a.ErrorIs(p.Ledger.Replace(canceled, p.pin, before, next), context.Canceled)
	a.False(servicePathLost(done))
	a.Equal(p.pin, pinSnapshot(t, p.Pins))
	stale := before
	stale.Number++
	a.ErrorIs(p.Ledger.Replace(ctx, p.pin, stale, next), peerstate.ErrStale)
	a.NoError(p.Ledger.Replace(ctx, p.pin, before, next))
	a.True(servicePathLost(done))
	got := pinSnapshot(t, p.Pins)
	a.EqualValues(2, got.Number)
	a.Equal(next, got.Identity)
	a.NoError(p.Ledger.Read(&got, func(l *peerstate.Ledger) error {
		a.Empty(l.Peers)
		return nil
	}))
	empty := peerstate.PairRevision{PairID: peerstate.PairID{Local: p.Key.Identity(), Remote: next, Version: peerstate.Version}}
	a.NoError(p.Ledger.Replace(ctx, got, empty, p.pin.Identity))
	a.EqualValues(3, pinSnapshot(t, p.Pins).Number)
	a.ErrorIs(p.Ledger.Replace(ctx, p.pin, before, next), peerpin.ErrChanged)
	p.Brokers.store.memory[0].number = math.MaxUint64
	last := pinSnapshot(t, p.Pins)
	empty.Remote = last.Identity
	a.ErrorIs(p.Ledger.Replace(ctx, last, empty, next), peerpin.ErrChanged)
}

func TestReplacementUncertain(t *testing.T) {
	for _, abort := range []bool{false, true} {
		a := require.New(t)
		s, path, pass := testWriter(t)
		o, err := newOwner(s, nil)
		a.NoError(err)
		p := pairForBroker(t, o)
		before, _, err := p.Ledger.CaptureDirectPair(t.Context(), p.pin)
		a.NoError(err)
		tx := pinTransaction{database: s.db, errorAfterCommit: io.ErrUnexpectedEOF}
		if abort {
			tx.abort = io.ErrUnexpectedEOF
		}
		s.db = tx
		next := syntheticPeer(t, 40)
		a.ErrorIs(p.Ledger.Replace(t.Context(), p.pin, before, next), ErrUncertain)
		a.ErrorIs(p.CheckBrokerOwner(), ErrClosed)
		fresh, err := TestReopen(path, pass)
		a.NoError(err)
		got := pinSnapshot(t, fresh.Pins)
		if abort {
			a.Equal(p.pin.Identity, got.Identity)
			a.NotEmpty(fresh.Brokers.store.ledger.Peers)
		} else {
			a.Equal(next, got.Identity)
			a.Empty(fresh.Brokers.store.ledger.Peers)
		}
		a.NoError(fresh.Close())
	}
}
