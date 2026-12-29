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
func TestPinnedExclusiveTransfer(t *testing.T) {
	t.Run("adopt", func(t *testing.T) { testPinnedTransfer(t, false) })
	t.Run("canceled after ready", func(t *testing.T) { testPinnedTransfer(t, true) })
}

func testPinnedTransfer(t *testing.T, canceled bool) {
	t.Helper()
	a := require.New(t)
	b := pinPort(t)
	n := udptest.New()
	server := serve(t, testSocket(t, n, serverAddr))
	d := pinEndpoint(t, testSocket(t, n, clientAddr), server.local, engine.V3Listen)
	goal := pinTarget(t, server.local, d.role)
	setup := pinBegin(t, b, goal, server.signer.Identity())
	e := d.endpoint
	r := setupReservation{clock: clock.Real(), route: e.route, limits: testLimits(), budget: setupBudget}
	x, probe, err := startSetup(r, setupApproval{route: e.route, pause: true}, 0)
	a.NoError(err)
	defer x.attempt.close()
	s := x.attempt.state
	p := &pinFlight{timer: x, driver: d, attempt: pinAttempt(s, d.role)}
	p.exchange, err = setup.Claim(p.attempt, e.stop)
	a.NoError(err)
	ctx := p.exchange.WireContext()
	a.NoError(driveFlight(ctx, e, x, probe, nil))
	a.True(x.paused)
	_, err = p.adopt(t.Context())
	a.ErrorIs(err, errReady)
	wire, _, err := p.confirm()
	a.NoError(err)
	_, _, err = p.confirm()
	a.ErrorIs(err, errFlight)
	_, err = x.attempt.retry()
	a.ErrorIs(err, errFlight)
	a.ErrorIs(driveFlight(ctx, e, x, wire, nil), errTrust)
	a.NoError(driveFlight(ctx, e, x, wire, p.recheck))
	a.True(x.ready)
	_, err = takeRecords(x.attempt)
	a.ErrorIs(err, errTrust)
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
	a.ErrorIs(err, errClosed)
	_, err = takeRecords(x.attempt)
	a.ErrorIs(err, errClosed)
}
