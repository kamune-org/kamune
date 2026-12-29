package run

import (
	"context"

	"github.com/kamune-org/kamune/cmd/relay/internal/broker"
	"github.com/kamune-org/kamune/cmd/relay/internal/config"
	"github.com/kamune-org/kamune/cmd/relay/internal/ratelimit"
)

// newBroker binds the UDP broker with its own rate limiters, which are
// closed when ctx ends.
func newBroker(
	ctx context.Context, cfg config.Config,
) (*broker.Broker, error) {
	return broker.New(cfg.Broker, newBrokerLimits(ctx, cfg.RateLimit))
}

// newBrokerLimits builds one limiter for echo and one for REGISTER from the
// [rate_limit] settings and closes them when ctx ends. Neither shares the
// hub's limiter: UDP source addresses are unverified, so spoofed packets
// would otherwise lock the named address out of TCP, TLS and WS. Echo and
// REGISTER do not share one either, so a spray of spoofed echoes cannot
// evict REGISTER histories.
func newBrokerLimits(
	ctx context.Context, rl config.RateLimit,
) broker.Limits {
	if !rl.IsEnabled() {
		return broker.Limits{}
	}
	newAllow := func() broker.AllowFunc {
		limiter := ratelimit.New(
			int(rl.Quota), rl.TimeWindow, rl.MaxEntries,
		)
		context.AfterFunc(ctx, limiter.Close)
		return limiter.Allow
	}
	return broker.Limits{Echo: newAllow(), Register: newAllow()}
}
