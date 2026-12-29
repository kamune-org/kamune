//go:build kamune_v3_integration || kamune_v3_profile

// Package window contains the v3 Bus binding surface. A
// non-main package keeps Wails method IDs identical in test binaries
// and generated clients.
package window

import (
	"context"

	"github.com/kamune-org/kamune/pkg/client"
)

type V3Service struct {
	ctx      context.Context
	profiles *client.V3Client
}

func New(ctx context.Context, profiles *client.V3Client) *V3Service {
	return &V3Service{ctx: ctx, profiles: profiles}
}

func (v *V3Service) ServiceShutdown() error { return v.profiles.Close() }

type V3Choice struct {
	ID   string `json:"selection_id"`
	Path string `json:"path"`
}

// Use the exact selected path, including a store directory on Darwin.
func (v *V3Service) Select(mode, path string) (V3Choice, error) {
	s, err := v.profiles.Select(client.V3StorageRequest{
		Mode: client.V3Mode(mode), Path: path,
	})
	if err != nil {
		return V3Choice{}, err
	}
	return V3Choice{ID: s.ID(), Path: s.Path()}, nil
}

func (v *V3Service) Cancel(id string) {
	if s, err := v.profiles.Selection(id); err == nil {
		s.Cancel()
	}
}

func (v *V3Service) Submit(
	id, passphrase string, saved, remember bool,
) (client.V3Ready, error) {
	pass := []byte(passphrase)
	defer clear(pass)
	return v.profiles.Submit(id, pass, saved, remember)
}
