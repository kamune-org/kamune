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

func serve(t testing.TB, pc net.PacketConn) *serviceDriver {
	t.Helper()
	return serveAs(t, pc, testDeployment(t).Broker())
}

func serveAs(t testing.TB, pc net.PacketConn, signer peercred.BrokerSigner) *serviceDriver {
	t.Helper()
	return serveLimits(t, pc, signer, testLimits())
}

func serveLimits(t testing.TB, pc net.PacketConn, signer peercred.BrokerSigner, limits channelLimits) *serviceDriver {
	t.Helper()
	s, err := newSetupService(clock.Real(), addressOf(t, pc),
		socketGeneration.Add(1), signer, setupCaps())
	require.New(t).NoError(err)
	s.limits = limits
	d := startService(context.Background(), pc, s)
	t.Cleanup(func() {
		d.cancel()
		if err := <-d.done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("broker driver stopped unexpectedly: %v", err)
		}
	})
	return d
}

func (d *serviceDriver) shutdown() {
	d.cancel()
	<-d.done
}

// Waiting for quiescence orders earlier work. The timer may resume
// afterwards, so take an owned snapshot before advancing test time.
type serviceCounts struct {
	entries, channels, waiting, matches, retries, history int
	retry                                                 wireID
}

func (d *serviceDriver) counts() serviceCounts {
	d.mu.Lock()
	defer d.mu.Unlock()
	r := d.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	c := serviceCounts{
		entries: len(d.entries), channels: len(r.byID),
		waiting: len(r.waiting), matches: len(r.matches),
		retries: len(r.retries), history: r.history.count,
	}
	if c.retries == 1 {
		c.retry = r.retries[0].owner.journal.channel.id
	}
	return c
}
