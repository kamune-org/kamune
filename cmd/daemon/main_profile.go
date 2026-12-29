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
	err := runV3Stream(context.Background(), os.Stdin, os.Stdout, openProfile)
	if err != nil {
		os.Exit(1)
	}
}

func openProfile(d *Daemon) (*v3Daemon, error) {
	c, err := client.NewV3Offline(d.ctx, client.Daemon, v3Keys())
	if err != nil {
		return nil, err
	}
	return &v3Daemon{d: d, storage: c}, nil
}

// No peer, history or service workers exist in the offline build.
type v3Workers struct{}

func (*v3Workers) wait()                      {}
func (*v3Daemon) watchProfile(client.V3Ready) {}

func (v *v3Daemon) applicationCommand(cmd Command) {
	v.d.emitError(cmd.ID, "unknown_command", "unknown v3 command")
}
