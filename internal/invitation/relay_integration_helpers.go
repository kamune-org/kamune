//go:build kamune_v3_integration

package invitation

import (
	"context"
	"time"
)

// Parse once before setup. Do not expose the credential to endpoint
// selection or use either fingerprint as approval.
func TestParseRelay(
	text string, now time.Time,
) (RelayLink, RelayDestination, error) {
	return ImportRelay(context.Background(), text, now)
}
