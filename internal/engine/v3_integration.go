//go:build kamune_v3_integration

package engine

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
)

// Test-only bridge across the two private packages. A custom build tag
// alone must not enable any prototype in a non-test executable.
var ErrV3TestOnly = errors.New("v3 integration requires a test binary")

type V3TestOwner struct {
	file    *V3TestFile
	Brokers V3TestBrokers
	Ledger  V3TestLedger
	Pins    peerpin.Owner
	io.Closer
	Key peercred.Key
}

// CheckBrokerOwner rejects mixed ports before claiming a ledger or
// spending an order. In particular do not invoke a supplied pin adapter
// to establish that it belongs to the intended store.
func (o V3TestOwner) CheckBrokerOwner() error {
	s := o.Brokers.store
	closer, ok := o.Closer.(*v3Store)
	if !testing.Testing() || s == nil || !ok || closer != s {
		return ErrV3TestOnly
	}
	p, ok := o.Pins.(v3Contact)
	if !ok || p.ref != (peerpin.Contact{1}) || p.store != s.v3Context ||
		o.Ledger.testLedgerOwner == nil || o.Ledger.store != s.v3Context ||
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

func V3TestCreate(path string, pass []byte) error {
	if !testing.Testing() {
		return ErrV3TestOnly
	}
	_, err := createV3Store(path, pass)
	return err
}

func V3TestReopen(path string, pass []byte) (V3TestOwner, error) {
	if !testing.Testing() {
		return V3TestOwner{}, ErrV3TestOnly
	}
	return v3TestOwner(reopenV3(path, pass))
}

func V3TestMemory() (V3TestOwner, error) {
	if !testing.Testing() {
		return V3TestOwner{}, ErrV3TestOnly
	}
	return v3TestOwner(newV3Memory())
}

func v3TestOwner(s *v3Store, err error) (V3TestOwner, error) {
	if err != nil {
		return V3TestOwner{}, err
	}
	return V3TestOwner{
		Brokers: V3TestBrokers{store: s},
		Ledger: V3TestLedger{
			&testLedgerOwner{store: s.v3Context}, peerpin.Contact{1},
		},
		Key: s.key, Pins: s.pinsFor(peerpin.Contact{1}), Closer: s,
	}, nil
}

// Inspection cannot associate an endpoint or change an installation.
// Callers compare the complete selection again after local approval.
func (o V3TestOwner) ServiceSelection(
	ctx context.Context, ref servicepin.Installation, key serviceaddr.Key,
) (servicepin.Snapshot, error) {
	if err := o.CheckBrokerOwner(); err != nil {
		return servicepin.Snapshot{}, err
	}
	view, err := o.Brokers.store.servicePin(ctx, ref, key)
	return view.Snapshot, err
}
