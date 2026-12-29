//go:build kamune_v3_integration

package main

import (
	"context"
	"errors"

	"github.com/zalando/go-keyring"

	"github.com/kamune-org/kamune/cmd/bus/internal/window"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

// Bind only the service. Test controls remain with the Go owner.
type v3Session struct {
	*window.V3Service
	profiles *client.V3Client
}

func newV3Service(
	ctx context.Context, relay relayconn.V3TestClient,
) (*v3Session, error) {
	keys := client.V3Keychain{
		Get: keyring.Get, Set: keyring.Set,
		Delete: func(service, account string) error {
			err := keyring.Delete(service, account)
			if errors.Is(err, keyring.ErrNotFound) {
				return nil
			}
			return err
		},
	}
	c, err := client.NewV3(ctx, client.Bus, relay, keys)
	if err != nil {
		return nil, err
	}
	return &v3Session{V3Service: window.New(ctx, c), profiles: c}, nil
}
