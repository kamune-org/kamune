//go:build kamune_v3_integration

package broker

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// Interrupt the two original UDP endpoints. No administrative chat
// interruption, forged loss reason or changes to the session store.
func loseChatV3(t testing.TB, ctx context.Context, c *pairingChatV3) {
	t.Helper()
	a := require.New(t)
	a.NoError(c.redeemer.p.driver.endpoint.Close())
	a.NoError(c.issuer.p.driver.endpoint.Close())
	for _, s := range []*pairingSideV3{c.lo, c.hi} {
		observeDropV3(t, ctx, s)
	}
}

func observeDropV3(t testing.TB, ctx context.Context, s *pairingSideV3) {
	t.Helper()
	a := require.New(t)
	done := make(chan error, 1)
	go func() {
		_, err := s.Next()
		done <- err
	}()
	select {
	case err := <-done:
		a.Error(err)
	case <-ctx.Done():
		t.Fatal("socket loss did not interrupt the peer reader")
	}
	for _, e := range s.local.state(t).Sessions {
		a.Equal(peerstate.Detached, e.State)
	}
}

func (d *newSideV3) startReconnect(ctx context.Context, previous peer.V3TestBrokerChat) <-chan pinReconnectV3 {
	done := make(chan pinReconnectV3, 1)
	go func() {
		done <- d.reconnectDial(ctx, d.route, d.local.peers, previous, false, d.check.verify)
	}()
	return done
}

func reconnectResultV3(t testing.TB, ctx context.Context, done <-chan pinReconnectV3) pinReconnectV3 {
	t.Helper()
	select {
	case v := <-done:
		t.Cleanup(v.chat.Interrupt)
		return v
	case <-ctx.Done():
		t.Fatal("broker rediscovery did not return")
		return pinReconnectV3{}
	}
}

func TestV3PinnedReconnectExchange(t *testing.T) {
	for _, what := range []string{"original direction", "reverse"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			f, prior := pairedFixtureV3(t, what != "reverse", false)
			l, d := f.newContacts(t, what == "reverse")
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			s := standingStartV3(t, ctx, l, l.check.verify)
			standingLeaseV3(t, ctx, l, 1)
			_, err := s.wait(ctx, prior.lo.V3TestBrokerChat, false)
			a.ErrorIs(err, peerstate.ErrBusy)
			x := d.reconnectDial(ctx, d.route, d.local.peers, prior.hi.V3TestBrokerChat, false, d.check.verify)
			a.ErrorIs(x.err, peerstate.ErrBusy)
			a.Nil(x.handle)
			a.Zero(standingCreatesV3(d.pinnedV3))
			newTrafficV3(t, ctx, prior.lo.V3TestBrokerChat, prior.hi.V3TestBrokerChat)
			loseChatV3(t, ctx, prior)
			before := d.local.state(t)
			a.Len(before.Sessions, 1)
			wait, err := s.wait(ctx, prior.lo.V3TestBrokerChat, false)
			a.NoError(err)
			client := d.startReconnect(ctx, prior.hi.V3TestBrokerChat)
			x = reconnectResultV3(t, ctx, client)
			a.NoError(x.err)
			y := standingResultV3(t, ctx, s)
			a.NoError(y.err)
			a.True(y.transport)
			a.Equal(peer.V3TestBrokerRetry{Attached: true}, x.retry)
			a.True(x.chat.SameSession(prior.hi.V3TestBrokerChat))
			ok, err := wait.Attached(ctx)
			a.NoError(err)
			a.True(ok)
			d.h = x.handle
			d.drained(t)
			a.EqualValues(1, standingCreatesV3(d.pinnedV3))
			standingLeaseV3(t, ctx, l, 2)
			for _, side := range []*newSideV3{l, d} {
				a.Equal(int32(1), side.check.calls.Load())
				state := side.local.state(t)
				a.Len(state.Sessions, 1)
				for id, old := range before.Sessions {
					now := state.Sessions[id]
					a.NotNil(now)
					a.Equal(peerstate.Active, now.State)
					a.Greater(now.Owner, old.Owner)
					a.True(now.Pool != (peerstate.Root{}) && now.Pool != old.Pool)
					a.True(now.Pool == l.local.state(t).Sessions[id].Pool)
					a.True(now.Generation == old.Generation)
				}
			}
			s.stop()
			a.ErrorIs(endStandingV3(t, s), context.Canceled)
			l.close()
			d.close()
			newTrafficV3(t, ctx, x.chat, y.chat)
			a.Empty(s.total)
		})
	}
}

// Measure both roles from the original interruption claims through
// attachment and refreshed registration. Exclude pairing, channel setup
// and the original standing lease.
func BenchmarkV3PinnedReconnect(b *testing.B) {
	t := &newSampleV3{B: b}
	b.Cleanup(t.finish)
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		a := require.New(b)
		f, prior := pairedFixtureV3(t, false, false)
		l, d := f.newContacts(t, true)
		ctx := timedPairCtxV3(t)
		s := standingStartV3(t, ctx, l, l.check.verify)
		standingLeaseV3(t, ctx, l, 1)
		loseChatV3(t, ctx, prior)
		b.StartTimer()
		wait, err := s.wait(ctx, prior.lo.V3TestBrokerChat, false)
		a.NoError(err)
		x := reconnectResultV3(t, ctx, d.startReconnect(ctx, prior.hi.V3TestBrokerChat))
		y := standingResultV3(t, ctx, s)
		ok, err := wait.Attached(ctx)
		standingLeaseV3(t, ctx, l, 2)
		b.StopTimer()
		a.NoError(err)
		a.NoError(x.err)
		a.NoError(y.err)
		a.True(ok && x.retry.Attached && y.chat.SameSession(x.chat))
		a.True(x.chat.SameSession(prior.hi.V3TestBrokerChat))
		t.finish()
		b.StartTimer()
	}
}

func TestV3PinnedReconnectRefusal(t *testing.T) {
	for _, what := range []string{"busy", "stop"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			f, prior := pairedFixtureV3(t, true, false)
			l, d := f.newContacts(t, false)
			ctx := timedPairCtxV3(t)
			var verified time.Time
			l.check.prompt = func(ctx context.Context) error {
				verified = time.Now()
				return ctx.Err()
			}
			s := standingStartV3(t, ctx, l, l.check.verify)
			standingLeaseV3(t, ctx, l, 1)
			// Only one peer may have observed a loss so far. The
			// listener in the second case knows its loss but has no
			// selected prior-ID wait. Neither may silently attach.
			if what == "busy" {
				a.NoError(prior.redeemer.p.driver.endpoint.Close())
				observeDropV3(t, ctx, prior.hi)
			} else {
				loseChatV3(t, ctx, prior)
			}
			x := reconnectResultV3(t, ctx, d.startReconnect(ctx, prior.hi.V3TestBrokerChat))
			reported := time.Now()
			y := standingResultV3(t, ctx, s)
			a.True(y.transport)
			if what == "busy" {
				a.ErrorIs(x.err, peerstate.ErrBusy)
				a.ErrorIs(y.err, peerstate.ErrBusy)
				a.True(x.retry.Busy)
				// Busy starts the backoff after listener verification.
				// The report gives the remainder after checking the
				// ledger again. The phase clock tests cover the exact
				// initial delay without real socket or storage latency.
				a.False(verified.IsZero())
				a.GreaterOrEqual(x.retry.Delay, time.Duration(0))
				a.GreaterOrEqual(reported.Sub(verified)+x.retry.Delay, 250*time.Millisecond)
				a.LessOrEqual(x.retry.Delay, 300*time.Millisecond)
			} else {
				a.ErrorIs(x.err, peer.ErrOutcome)
				a.ErrorIs(y.err, peer.ErrOutcome)
				a.Zero(x.retry)
			}
			a.False(x.retry.Attached || x.retry.Transient)
			a.Zero(x.chat)
			a.Zero(y.chat)
			for _, side := range []*newSideV3{l, d} {
				a.Equal(int32(1), side.check.calls.Load())
				state := side.local.state(t)
				a.Len(state.Sessions, 1)
				for _, entry := range state.Sessions {
					want := peerstate.Detached
					if side == l && what == "busy" {
						want = peerstate.Active
					}
					a.Equal(want, entry.State)
					a.EqualValues(1, entry.Owner)
					a.Zero(state.Peers[entry.Remote].Markers)
				}
			}
			a.EqualValues(1, standingCreatesV3(d.pinnedV3))
			standingLeaseV3(t, ctx, l, 2)
			a.EqualValues(2, standingCreatesV3(l.pinnedV3))
			d.h = x.handle
			d.drained(t)
		})
	}
}
