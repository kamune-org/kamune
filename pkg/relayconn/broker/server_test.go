package broker

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
)

func TestV3ServiceLimits(t *testing.T) {
	a := require.New(t)
	setup, cfg, limits := serviceCapsV3()
	a.Equal(setup.service.channels, cfg.channels)
	a.Equal(cfg.entries, cfg.channels*cfg.perChannel)
	a.LessOrEqual(uint64(cfg.channels)*limits.records, uint64(cfg.history.ids))
	a.Less(uint64(cfg.perChannel)*((limits.age+7)/8), limits.records)
	a.LessOrEqual(cfg.perChannel*2, cfg.perIP)
}

func TestV3ServiceRejectsInvalidStartup(t *testing.T) {
	a := require.New(t)
	signer := deploymentV3(t).Broker()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, lease := range []time.Duration{0, 19 * time.Second, time.Hour + 1} {
		pc := loopbackV3(t)
		a.ErrorIs(Serve(ctx, pc, signer, lease), errV3Limit)
		a.ErrorIs(pc.Close(), net.ErrClosed)
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{})
	a.NoError(err)
	a.ErrorIs(Serve(ctx, pc, signer, time.Minute), errV3Source)
	pc, err = net.DialUDP("udp4", nil, loopbackV3(t).LocalAddr().(*net.UDPAddr))
	a.NoError(err)
	a.ErrorIs(Serve(ctx, pc, signer, time.Minute), errV3Source)
	a.ErrorIs(Serve(ctx, loopbackV3(t), peercred.BrokerSigner{}, time.Minute), errV3Identity)
	a.ErrorIs(Serve(ctx, loopbackV3(t), signer, time.Hour), context.Canceled)
}
