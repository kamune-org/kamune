//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"context"
	"errors"
	"io/fs"
	"os"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/kamune-org/kamune/pkg/relayconn"
)

// Only packaged assets may request passphrases and trust decisions.
func windowOptions(
	ctx context.Context, bundle fs.FS, relay relayconn.Client,
) (application.Options, error) {
	if os.Getenv("FRONTEND_DEVSERVER_URL") != "" {
		return application.Options{}, errors.New("expected local Bus assets")
	}
	if err := relay.Check(); err != nil {
		return application.Options{}, err
	}
	service, err := newService(ctx, relay)
	if err != nil {
		return application.Options{}, err
	}
	return application.Options{
		Name: "Bus",
		Services: []application.Service{
			application.NewService(service.Service),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(bundle),
		},
	}, nil
}
