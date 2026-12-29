//go:build kamune_v3_integration

package relayleg

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestV3HandshakeRejection(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply []byte
		want  error
	}{
		{"silence", nil, io.EOF},
		{"framing", []byte{0}, errV3Framing},
		{"hello", make([]byte, v3ServerSize), errV3Header},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			local, remote := net.Pipe()
			defer local.Close()
			done := make(chan error, 1)
			go func() {
				defer remote.Close()
				wire := v3Stream{remote}
				_, err := wire.read(ctx, v3Bounds{v3ClientSize, v3ClientSize})
				if err == nil && tc.reply != nil {
					err = wire.write(ctx, tc.reply)
				}
				done <- err
			}()
			access := PublicAccess()
			defer access.Close()
			_, _, err := StreamCarrier(local).Begin(ctx, access)
			a.ErrorIs(err, tc.want)
			if tc.reply == nil {
				a.NotErrorIs(err, ErrV3HandshakeRejected)
			} else {
				a.ErrorIs(err, ErrV3HandshakeRejected)
			}
			if tc.name == "framing" {
				a.ErrorIs(<-done, io.ErrClosedPipe)
			} else {
				a.NoError(<-done)
			}
		})
	}
}
