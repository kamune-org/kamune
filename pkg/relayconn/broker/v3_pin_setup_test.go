//go:build kamune_v3_integration

package broker

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clock"
	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

// Exercise the boundaries separately to prove neither the raw fixture
// nor a second driver can take over a paused or completed exchange.
func TestV3PinnedExclusiveTransfer(t *testing.T) {
	t.Run("adopt", func(t *testing.T) { testPinnedTransferV3(t, false) })
	t.Run("canceled after ready", func(t *testing.T) { testPinnedTransferV3(t, true) })
}

func testPinnedTransferV3(t *testing.T, canceled bool) {
	t.Helper()
	a := require.New(t)
	b := pinPortV3(t)
	n := udptest.New()
	server := serveV3(t, socketV3(t, n, serverAddrV3))
	d := pinEndpointV3(t, socketV3(t, n, clientAddrV3), server.local, engine.V3TestListen)
	goal := pinTargetV3(t, server.local, d.role)
	setup := pinBeginV3(t, b, goal, server.signer.Identity())
	e := d.endpoint
	r := v3Reservation{clock: clock.Real(), route: e.route, limits: capsV3(), budget: v3SetupBudget}
	x, probe, err := startSetupV3(r, v3Approval{route: e.route, pause: true}, 0)
	a.NoError(err)
	defer x.attempt.close()
	s := x.attempt.state
	p := &pinFlightV3{timer: x, driver: d, attempt: pinAttemptV3(s, d.role)}
	p.exchange, err = setup.Claim(p.attempt, e.stop)
	a.NoError(err)
	ctx := p.exchange.WireContext()
	a.NoError(driveFlightV3(ctx, e, x, probe, nil))
	a.True(x.paused)
	_, err = p.adopt(t.Context())
	a.ErrorIs(err, errV3Ready)
	wire, _, err := p.confirm()
	a.NoError(err)
	_, _, err = p.confirm()
	a.ErrorIs(err, errV3Flight)
	_, err = x.attempt.retry()
	a.ErrorIs(err, errV3Flight)
	a.ErrorIs(driveFlightV3(ctx, e, x, wire, nil), errV3Trust)
	a.NoError(driveFlightV3(ctx, e, x, wire, p.recheck))
	a.True(x.ready)
	_, err = takeRecordsV3(x.attempt)
	a.ErrorIs(err, errV3Trust)
	a.NotNil(s.pending.keys)
	if canceled {
		setup.Cancel()
		<-p.exchange.Done()
		live, err := p.adopt(t.Context())
		a.ErrorIs(err, context.Canceled)
		a.Nil(live)
		a.Nil(d.active)
		a.NotNil(s.pending.keys)
		x.attempt.close()
		a.Nil(s.pending)
		goal.Automatic = true
		_, err = b.Begin(t.Context(), goal, server.signer.Identity())
		a.ErrorIs(err, engine.ErrV3ServiceTrust)
		return
	}
	live, err := p.adopt(t.Context())
	a.NoError(err)
	defer live.close()
	a.Nil(s.pending)
	a.Zero(s.peer)
	_, err = p.adopt(t.Context())
	a.ErrorIs(err, errV3Closed)
	_, err = takeRecordsV3(x.attempt)
	a.ErrorIs(err, errV3Closed)
}
