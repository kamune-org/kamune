//go:build kamune_v3_integration

package invitation

import (
	"context"
	"time"
)

// V3TestParseBroker starts the redemption clock before any setup.
func V3TestParseBroker(text string, now time.Time) (V3BrokerLink, error) {
	return V3ImportBroker(context.Background(), text, now)
}
