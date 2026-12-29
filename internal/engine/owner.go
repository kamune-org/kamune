//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"context"
	"errors"
	"io"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
)

var ErrOwner = errors.New("invalid v3 store owner")

type Owner struct {
	file    *File
	Brokers Brokers
	Ledger  Ledger
	Pins    peerpin.Owner
	io.Closer
	Key peercred.Key
}

// CheckBrokerOwner rejects mixed ports before claiming a ledger or
// spending an order. In particular do not invoke a supplied pin adapter
// to establish that it belongs to the intended store.
func (o Owner) CheckBrokerOwner() error {
	s := o.Brokers.store
	closer, ok := o.Closer.(*profileStore)
	if s == nil || !ok || closer != s {
		return ErrOwner
	}
	p, ok := o.Pins.(contact)
	if !ok || p.ref != (peerpin.Contact{1}) || p.store != s.storeContext ||
		o.Ledger.ledgerOwner == nil || o.Ledger.store != s.storeContext ||
		o.Ledger.contact != p.ref {
		return peerpin.ErrChanged
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.key.SameActive(o.Key) {
		return ErrClosed
	}
	return nil
}

func newOwner(s *profileStore, err error) (Owner, error) {
	if err != nil {
		return Owner{}, err
	}
	return Owner{
		Brokers: Brokers{store: s},
		Ledger: Ledger{
			&ledgerOwner{store: s.storeContext}, peerpin.Contact{1},
		},
		Key: s.key, Pins: s.pinsFor(peerpin.Contact{1}), Closer: s,
	}, nil
}

// Inspection cannot associate an endpoint or change an installation.
// Callers compare the complete selection again after local approval.
func (o Owner) ServiceSelection(
	ctx context.Context, ref servicepin.Installation, key serviceaddr.Key,
) (servicepin.Snapshot, error) {
	if err := o.CheckBrokerOwner(); err != nil {
		return servicepin.Snapshot{}, err
	}
	view, err := o.Brokers.store.servicePin(ctx, ref, key)
	return view.Snapshot, err
}
