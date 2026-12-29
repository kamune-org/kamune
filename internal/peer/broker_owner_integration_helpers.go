//go:build kamune_v3_integration

package peer

import (
	"context"

	"github.com/kamune-org/kamune/internal/engine"
)

func TestOpenBrokerPeers(
	ctx context.Context, store engine.Owner,
) (BrokerPeers, error) {
	return openBrokerPeers(ctx, store, false)
}
