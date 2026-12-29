//go:build kamune_v3_profile && !kamune_v3_integration

package engine

import "github.com/kamune-org/kamune/pkg/attest"

// A local profile has no interface for signing, pinning, networking or
// changing session state. Its only public output is its public identity.
type FileOwner struct {
	store *profileStore
	file  *File
}

func fileOwner(s *profileStore, err error) (FileOwner, error) {
	return FileOwner{store: s}, err
}

func NewIncognito() (FileOwner, error) {
	return fileOwner(newMemory())
}

func (o FileOwner) fileStore() (*profileStore, error) {
	if o.store == nil {
		return nil, ErrClosed
	}
	return o.store, nil
}

func (o FileOwner) Identity() attest.PublicIdentity {
	return o.store.key.Identity()
}

func (o FileOwner) Close() error {
	return o.store.Close()
}
