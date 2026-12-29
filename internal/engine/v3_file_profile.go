//go:build kamune_v3_profile && !kamune_v3_integration

package engine

import "github.com/kamune-org/kamune/pkg/attest"

// A local profile has no interface for signing, pinning, networking or
// changing session state. Its only public output is its public identity.
type V3FileOwner struct {
	store *v3Store
	file  *V3File
}

func fileAccess() error { return nil }

func fileOwner(s *v3Store, err error) (V3FileOwner, error) {
	return V3FileOwner{store: s}, err
}

func NewV3Incognito() (V3FileOwner, error) {
	return fileOwner(newV3Memory())
}

func (o V3FileOwner) fileStore() (*v3Store, error) {
	if o.store == nil {
		return nil, ErrV3Closed
	}
	return o.store, nil
}

func (o V3FileOwner) Identity() attest.PublicIdentity {
	return o.store.key.Identity()
}

func (o V3FileOwner) Close() error {
	return o.store.Close()
}
