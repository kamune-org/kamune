//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"github.com/kamune-org/kamune/pkg/attest"
)

// The network client attaches the peer and service
// ports to a validated store. The profile build never compiles them.
type V3FileOwner = V3Owner

func fileOwner(s *v3Store, err error) (V3FileOwner, error) {
	return newV3Owner(s, err)
}

func (o V3Owner) fileStore() (*v3Store, error) {
	return o.Brokers.store, o.CheckBrokerOwner()
}

func (o V3Owner) Identity() attest.PublicIdentity {
	return o.Key.Identity()
}

func NewV3Incognito() (V3FileOwner, error) {
	return fileOwner(newV3Memory())
}
