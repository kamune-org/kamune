//go:build kamune_v3_integration

package invitation

import (
	"context"
	"time"
)

// TestParseBroker starts the redemption clock before any setup.
func TestParseBroker(text string, now time.Time) (BrokerLink, error) {
	return ImportBroker(context.Background(), text, now)
}
