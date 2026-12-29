//go:build kamune_v3_integration

package main

import (
	"context"
	"io/fs"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/kamune-org/kamune/pkg/relayconn"
)

// Keep the integration window separate from main's legacy App, menu,
// assets and preferences. newV3Service refuses non-test processes.
func v3Window(
	ctx context.Context, bundle fs.FS, relay relayconn.V3TestClient,
) (application.Options, error) {
	if err := relay.Access.Check(); err != nil {
		return application.Options{}, err
	}
	service, err := newV3Service(ctx, relay)
	if err != nil {
		return application.Options{}, err
	}
	return application.Options{
		Name: "Bus v3 integration",
		Services: []application.Service{
			application.NewService(service.V3Service),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(bundle),
		},
	}, nil
}
