//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"context"
	"io"

	"github.com/kamune-org/kamune/pkg/relayconn"
)

// runDaemon owns both streams. Close must unblock pending I/O. The
// caller owns the locally configured access policy until this returns.
// There is no startup ready event before an explicit profile is open.
func runDaemon(
	ctx context.Context, in io.ReadCloser, out io.WriteCloser,
	relay relayconn.Client,
) error {
	return runStream(ctx, in, out, func(d *Daemon) (*dispatcher, error) {
		if err := relay.Check(); err != nil {
			return nil, err
		}
		return d.profileClient(relay)
	})
}
