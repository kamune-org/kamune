//go:build kamune_v3_profile && !kamune_v3_integration

package main

import (
	"context"
	"os"

	"github.com/kamune-org/kamune/pkg/client"
)

func main() {
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	err := runStream(context.Background(), os.Stdin, os.Stdout, openProfile)
	if err != nil {
		os.Exit(1)
	}
}

func openProfile(d *Daemon) (*dispatcher, error) {
	c, err := client.NewOffline(d.ctx, client.Daemon, keys())
	if err != nil {
		return nil, err
	}
	return &dispatcher{d: d, storage: c}, nil
}

// No peer, history or service workers exist in the offline build.
type workers struct{}

func (*workers) wait()                        {}
func (*dispatcher) watchProfile(client.Ready) {}

func (v *dispatcher) applicationCommand(cmd Command) {
	v.d.emitError(cmd.ID, "unknown_command", "unknown v3 command")
}
