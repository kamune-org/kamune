//go:build kamune_v3_integration

package engine

import (
	"testing"

	"github.com/kamune-org/kamune/pkg/attest"
)

// Only the guarded integration build can attach the peer and service
// ports to a validated store. The profile build never compiles them.
type V3FileOwner = V3TestOwner

func fileAccess() error {
	if !testing.Testing() {
		return ErrV3TestOnly
	}
	return nil
}

func fileOwner(s *v3Store, err error) (V3FileOwner, error) {
	return v3TestOwner(s, err)
}

func (o V3TestOwner) fileStore() (*v3Store, error) {
	return o.Brokers.store, o.CheckBrokerOwner()
}

func (o V3TestOwner) Identity() attest.PublicIdentity {
	return o.Key.Identity()
}

func NewV3Incognito() (V3FileOwner, error) {
	return V3TestMemory()
}
