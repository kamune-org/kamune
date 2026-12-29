//go:build !kamune_v3_profile

package main

import (
	"log/slog"
	"os"
)

func main() {
	// Configure logging to stderr to keep stdout clean for JSON protocol
	daemonLogLevel.Set(slog.LevelInfo)
	handler := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: &daemonLogLevel,
	})
	slog.SetDefault(slog.New(handler))

	daemon := NewDaemon()
	daemon.Run()
}
