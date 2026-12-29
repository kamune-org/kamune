//go:build kamune_v3_integration

package invitation

import (
	"context"
	"time"
)

// Parse once before setup. Do not expose the credential to endpoint
// selection or use either fingerprint as approval.
func V3TestParseRelay(
	text string, now time.Time,
) (V3RelayLink, V3RelayDestination, error) {
	return V3ImportRelay(context.Background(), text, now)
}
