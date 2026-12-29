//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"context"
	"io"

	"github.com/kamune-org/kamune/pkg/relayconn"
)

// runV3Daemon owns both streams. Close must unblock pending I/O. The
// caller owns the locally configured access policy until this returns.
// There is no startup ready event before an explicit profile is open.
func runV3Daemon(
	ctx context.Context, in io.ReadCloser, out io.WriteCloser,
	relay relayconn.V3Client,
) error {
	return runV3Stream(ctx, in, out, func(d *Daemon) (*v3Daemon, error) {
		if err := relay.Check(); err != nil {
			return nil, err
		}
		return d.v3Client(relay)
	})
}
