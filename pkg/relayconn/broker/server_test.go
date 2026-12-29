package broker

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
)

func TestServiceLimits(t *testing.T) {
	a := require.New(t)
	setup, cfg, limits := serviceCaps()
	a.Equal(setup.service.channels, cfg.channels)
	a.Equal(cfg.entries, cfg.channels*cfg.perChannel)
	a.LessOrEqual(uint64(cfg.channels)*limits.records, uint64(cfg.history.ids))
	a.Less(uint64(cfg.perChannel)*((limits.age+7)/8), limits.records)
	a.LessOrEqual(cfg.perChannel*2, cfg.perIP)
}

func TestServiceRejectsInvalidStartup(t *testing.T) {
	a := require.New(t)
	signer := testDeployment(t).Broker()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, lease := range []time.Duration{0, 19 * time.Second, time.Hour + 1} {
		pc := loopback(t)
		a.ErrorIs(Serve(ctx, pc, signer, lease), errLimit)
		a.ErrorIs(pc.Close(), net.ErrClosed)
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{})
	a.NoError(err)
	a.ErrorIs(Serve(ctx, pc, signer, time.Minute), errSource)
	pc, err = net.DialUDP("udp4", nil, loopback(t).LocalAddr().(*net.UDPAddr))
	a.NoError(err)
	a.ErrorIs(Serve(ctx, pc, signer, time.Minute), errSource)
	a.ErrorIs(Serve(ctx, loopback(t), peercred.BrokerSigner{}, time.Minute), errIdentity)
	a.ErrorIs(Serve(ctx, loopback(t), signer, time.Hour), context.Canceled)
}
