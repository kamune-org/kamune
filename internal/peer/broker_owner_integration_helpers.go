//go:build kamune_v3_integration

package peer

import (
	"context"

	"github.com/kamune-org/kamune/internal/engine"
)

func V3TestOpenBrokerPeers(
	ctx context.Context, store engine.V3Owner,
) (V3BrokerPeers, error) {
	return openBrokerPeers(ctx, store, false)
}
