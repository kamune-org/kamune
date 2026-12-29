//go:build kamune_v3_profile && !kamune_v3_integration && !server && !mcp

package main

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"os"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/kamune-org/kamune/cmd/bus/internal/window"
	"github.com/kamune-org/kamune/pkg/client"
)

//go:embed all:frontend/tests/dist/profile
var profileAssets embed.FS

func profileWindow(ctx context.Context) (application.Options, error) {
	// Never serve a development frontend to a passphrase prompt.
	if os.Getenv("FRONTEND_DEVSERVER_URL") != "" {
		return application.Options{}, errors.New("expected local profile assets")
	}
	bundle, err := fs.Sub(profileAssets, "frontend/tests/dist/profile")
	if err != nil {
		return application.Options{}, err
	}
	c, err := client.NewV3Offline(ctx, client.Bus, v3Keys())
	if err != nil {
		return application.Options{}, err
	}
	return application.Options{
		Name: "Bus offline profile",
		Services: []application.Service{
			application.NewService(window.New(ctx, c)),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(bundle),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
	}, nil
}

func main() {
	options, err := profileWindow(context.Background())
	if err != nil {
		os.Exit(1)
	}
	app := application.New(options)
	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title: "Bus · Offline v3 profile", Width: 760, Height: 640, URL: "/",
	})
	if err := app.Run(); err != nil {
		os.Exit(1)
	}
}
