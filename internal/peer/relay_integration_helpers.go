//go:build kamune_v3_integration

package peer

import (
	"context"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Issue and begin waiting as one operation. There is no delayed
// application Accept that can restart or withhold the admission clock.
func (b *relayPeers) invite(
	ctx context.Context, target engine.V3RelayTarget,
	deployment, expected attest.PublicIdentity, expiry uint64,
	verify V3BrokerVerifier, advertised *engine.V3RelayOrigin,
) (string, <-chan relayResult, error) {
	var link string
	ch, err := b.offer(ctx, target, deployment, expected, expiry,
		verify, advertised, func(_ uint64, share func() (string, error)) error {
			var err error
			link, err = share()
			return err
		})
	return link, ch, err
}
