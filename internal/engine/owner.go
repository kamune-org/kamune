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

var ErrV3Owner = errors.New("invalid v3 store owner")

type V3Owner struct {
	file    *V3File
	Brokers V3Brokers
	Ledger  V3Ledger
	Pins    peerpin.Owner
	io.Closer
	Key peercred.Key
}

// CheckBrokerOwner rejects mixed ports before claiming a ledger or
// spending an order. In particular do not invoke a supplied pin adapter
// to establish that it belongs to the intended store.
func (o V3Owner) CheckBrokerOwner() error {
	s := o.Brokers.store
	closer, ok := o.Closer.(*v3Store)
	if s == nil || !ok || closer != s {
		return ErrV3Owner
	}
	p, ok := o.Pins.(v3Contact)
	if !ok || p.ref != (peerpin.Contact{1}) || p.store != s.v3Context ||
		o.Ledger.ledgerOwnerV3 == nil || o.Ledger.store != s.v3Context ||
		o.Ledger.contact != p.ref {
		return peerpin.ErrChanged
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.key.SameActive(o.Key) {
		return ErrV3Closed
	}
	return nil
}

func newV3Owner(s *v3Store, err error) (V3Owner, error) {
	if err != nil {
		return V3Owner{}, err
	}
	return V3Owner{
		Brokers: V3Brokers{store: s},
		Ledger: V3Ledger{
			&ledgerOwnerV3{store: s.v3Context}, peerpin.Contact{1},
		},
		Key: s.key, Pins: s.pinsFor(peerpin.Contact{1}), Closer: s,
	}, nil
}

// Inspection cannot associate an endpoint or change an installation.
// Callers compare the complete selection again after local approval.
func (o V3Owner) ServiceSelection(
	ctx context.Context, ref servicepin.Installation, key serviceaddr.Key,
) (servicepin.Snapshot, error) {
	if err := o.CheckBrokerOwner(); err != nil {
		return servicepin.Snapshot{}, err
	}
	view, err := o.Brokers.store.servicePin(ctx, ref, key)
	return view.Snapshot, err
}
