package broker

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clock"
	"github.com/kamune-org/kamune/internal/peercred"
)

func serveV3(t testing.TB, pc net.PacketConn) *serviceDriverV3 {
	t.Helper()
	return serveAsV3(t, pc, deploymentV3(t).Broker())
}

func serveAsV3(t testing.TB, pc net.PacketConn, signer peercred.BrokerSigner) *serviceDriverV3 {
	t.Helper()
	return serveLimitsV3(t, pc, signer, capsV3())
}

func serveLimitsV3(t testing.TB, pc net.PacketConn, signer peercred.BrokerSigner, limits v3Limits) *serviceDriverV3 {
	t.Helper()
	s, err := newSetupServiceV3(clock.Real(), addressOfV3(t, pc),
		socketGenerationV3.Add(1), signer, setupCapsV3())
	require.New(t).NoError(err)
	s.limits = limits
	d := startServiceV3(context.Background(), pc, s)
	t.Cleanup(func() {
		d.cancel()
		if err := <-d.done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("broker driver stopped unexpectedly: %v", err)
		}
	})
	return d
}

func (d *serviceDriverV3) shutdown() {
	d.cancel()
	<-d.done
}

// Waiting for quiescence orders earlier work. The timer may resume
// afterwards, so take an owned snapshot before advancing test time.
type countsV3 struct {
	entries, channels, waiting, matches, retries, history int
	retry                                                 v3ID
}

func (d *serviceDriverV3) counts() countsV3 {
	d.mu.Lock()
	defer d.mu.Unlock()
	r := d.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	c := countsV3{
		entries: len(d.entries), channels: len(r.byID),
		waiting: len(r.waiting), matches: len(r.matches),
		retries: len(r.retries), history: r.history.count,
	}
	if c.retries == 1 {
		c.retry = r.retries[0].owner.journal.channel.id
	}
	return c
}
