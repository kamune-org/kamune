//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"context"

	"github.com/kamune-org/kamune/cmd/bus/internal/window"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

// Bind only the service. Keep profile ownership outside Wails.
type v3Session struct {
	*window.V3Service
	profiles *client.V3Client
}

func newV3Service(
	ctx context.Context, relay relayconn.V3Client,
) (*v3Session, error) {
	c, err := client.NewV3(ctx, client.Bus, relay, v3Keys())
	if err != nil {
		return nil, err
	}
	return &v3Session{V3Service: window.New(ctx, c), profiles: c}, nil
}
