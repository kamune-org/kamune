//go:build (!kamune_v3_profile || kamune_v3_integration) && !mcp

package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/kamune-org/kamune/pkg/relayconn"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed build/appicon.png
var appIcon []byte

func main() {
	if err := desktop(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func desktop() error {
	if !application.System.IsDesktop() {
		return errors.New("Bus requires a desktop webview")
	}
	bundle, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		return errors.New("missing Bus frontend")
	}
	relay, err := relayconn.LocalRelay()
	if err != nil {
		return errors.New("check KAMUNE_V3_RELAY_ACCESS (public or private)")
	}
	defer relay.Access.Close()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	options, err := windowOptions(ctx, bundle, relay)
	if err != nil {
		return errors.New("could not start the local Bus window")
	}
	options.Icon = appIcon
	options.Mac.ApplicationShouldTerminateAfterLastWindowClosed = true
	app := application.New(options)
	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title: "Bus · Kamune Chat", Width: 1050, Height: 720, URL: "/",
		Linux: application.LinuxWindow{Icon: appIcon},
	})
	if err := app.Run(); err != nil {
		return errors.New("Bus stopped unexpectedly")
	}
	return nil
}
