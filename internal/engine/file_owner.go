//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"github.com/kamune-org/kamune/pkg/attest"
)

// The network client attaches the peer and service
// ports to a validated store. The profile build never compiles them.
type FileOwner = Owner

func fileOwner(s *profileStore, err error) (FileOwner, error) {
	return newOwner(s, err)
}

func (o Owner) fileStore() (*profileStore, error) {
	return o.Brokers.store, o.CheckBrokerOwner()
}

func (o Owner) Identity() attest.PublicIdentity {
	return o.Key.Identity()
}

func NewIncognito() (FileOwner, error) {
	return fileOwner(newMemory())
}
