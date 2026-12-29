//go:build !kamune_v3_profile || kamune_v3_integration

package client

import (
	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
)

var (
	ErrV3Busy           = peer.ErrStorageBusy
	ErrV3SamePassphrase = engine.ErrV3SamePassphrase
)

// Errors are pre-publication only. Once Changed is true the caller
// must use the new passphrase, including after a keychain failure.
type V3Rotation struct {
	Keychain string `json:"keychain"`
	Changed  bool   `json:"changed"`
	Reopen   bool   `json:"reopen"`
}

func (c *V3Client) ChangePassphrase(
	profile string, old, next []byte, save bool,
) (V3Rotation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.active
	if p == nil || p.id != profile || p.file == nil {
		return V3Rotation{}, ErrV3Selection
	}
	f, err := p.app.RotateStorage(c.ctx, p.file, &p.owner, old, next)
	if f == nil {
		return V3Rotation{}, err
	}
	c.pending, c.replace, c.answer, p.revoke = nil, nil, nil, nil
	result := V3Rotation{Changed: true, Keychain: "unchanged"}
	if err != nil {
		// Publication succeeded but the file lifetime is no longer safe.
		// Do not write a password to the OS for an unverified path.
		c.active = nil
		_ = p.close()
		result.Reopen = true
		return result, nil
	}
	p.file = f
	account := f.Account()
	switch {
	case save:
		result.Keychain = "failed"
		if c.keychain.Set != nil &&
			c.keychain.Set(v3KeychainService, account, string(next)) == nil {
			result.Keychain = "saved"
		}
	case c.keychain.Delete != nil:
		result.Keychain = "removed"
		if c.keychain.Delete(v3KeychainService, account) != nil {
			result.Keychain = "failed"
		}
	}
	return result, nil
}
