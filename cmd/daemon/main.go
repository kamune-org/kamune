//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/kamune-org/kamune/pkg/relayconn"
)

func main() {
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	if err := serve(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func serve() error {
	relay, err := relayconn.LocalV3Relay()
	if err != nil {
		return errors.New("check KAMUNE_V3_RELAY_ACCESS (public or private)")
	}
	defer relay.Access.Close()
	ctx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()
	in, err := processStream(os.Stdin)
	if err != nil {
		return errors.New("could not open daemon input")
	}
	out, err := processStream(os.Stdout)
	if err != nil {
		_ = in.Close()
		return errors.New("could not open daemon output")
	}
	if err := runV3Daemon(ctx, in, out, relay); err != nil &&
		!errors.Is(err, context.Canceled) {
		return errors.New("daemon stopped unexpectedly")
	}
	return nil
}
