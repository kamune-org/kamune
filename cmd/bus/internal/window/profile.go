// Package window contains the v3 Bus binding surface. A
// non-main package keeps Wails method IDs identical in test binaries
// and generated clients.
package window

import (
	"context"

	"github.com/kamune-org/kamune/pkg/client"
)

type Service struct {
	ctx      context.Context
	profiles *client.Client
}

func New(ctx context.Context, profiles *client.Client) *Service {
	return &Service{ctx: ctx, profiles: profiles}
}

func (v *Service) ServiceShutdown() error { return v.profiles.Close() }

type Choice struct {
	ID   string `json:"selection_id"`
	Path string `json:"path"`
}

// Use the exact selected path, including a store directory on Darwin.
func (v *Service) Select(mode, path string) (Choice, error) {
	s, err := v.profiles.Select(client.StorageRequest{
		Mode: client.Mode(mode), Path: path,
	})
	if err != nil {
		return Choice{}, err
	}
	return Choice{ID: s.ID(), Path: s.Path()}, nil
}

func (v *Service) Cancel(id string) {
	if s, err := v.profiles.Selection(id); err == nil {
		s.Cancel()
	}
}

func (v *Service) Submit(
	id, passphrase string, saved, remember bool,
) (client.Ready, error) {
	pass := []byte(passphrase)
	defer clear(pass)
	return v.profiles.Submit(id, pass, saved, remember)
}
