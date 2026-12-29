//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"context"

	"github.com/kamune-org/kamune/cmd/bus/internal/window"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

// Bind only the service. Keep profile ownership outside Wails.
type session struct {
	*window.Service
	profiles *client.Client
}

func newService(
	ctx context.Context, relay relayconn.Client,
) (*session, error) {
	c, err := client.New(ctx, client.Bus, relay, keys())
	if err != nil {
		return nil, err
	}
	return &session{Service: window.New(ctx, c), profiles: c}, nil
}
