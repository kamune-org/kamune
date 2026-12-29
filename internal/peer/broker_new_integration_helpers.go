//go:build kamune_v3_integration

package peer

import (
	"context"
)

// New checks before admission, then spends one KCP handoff. The open
// callback must release the broker job before returning. The original
// caller and local selection still govern the handshake.
func (v V3BrokerPairPath) New(
	ctx context.Context, b V3BrokerPeers, verify V3BrokerVerifier,
	open func(context.Context) (V3BrokerStream, error),
) (V3BrokerChat, error) {
	return v.pairedNew(ctx, b, verify, open, nil, true)
}
