//go:build kamune_v3_integration

package engine

import (
	"errors"
	"io"
	"testing"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
)

// Test-only bridge across the two private packages. A custom build tag
// alone must not enable any prototype in a non-test executable.
var ErrV3TestOnly = errors.New("v3 integration requires a test binary")

type V3TestOwner struct {
	Brokers V3TestBrokers
	Ledger  V3TestLedger
	Pins    peerpin.Owner
	io.Closer
	Key peercred.Key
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
		Ledger:  V3TestLedger{&testLedgerOwner{store: s.v3Context}},
		Key:     s.key, Pins: s.pinsFor(peerpin.Contact{1}), Closer: s,
	}, nil
}
