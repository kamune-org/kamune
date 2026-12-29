//go:build kamune_v3_integration && (darwin || linux || windows)

package broker

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
)

// Use the three-socket loopback harness with the same deployment pin.
// The prior chat ran in the opposite direction. Neither a channel nor a
// UDP path from that chat is reusable by either kernel socket here.
func TestPinnedReconnectNative(t *testing.T) {
	a := require.New(t)
	_, prior := pairedFixture(t, false, false)
	ctx := timedPairCtx(t)
	loseChat(t, ctx, prior)
	low, high := prior.lo.local, prior.hi.local
	pcs := nativePeerSockets(t)
	service := serve(t, pcs[serverAddr])
	lp := newChannel(t, pcs[clientAddr], low, engine.V3Listen)
	dp := newChannel(t, pcs[otherAddr], high, engine.V3Dial)
	l, d := lp.pairedContact(t, low, high), dp.pairedContact(t, high, low)
	s := standingStart(t, ctx, l, l.check.verify)
	standingLease(t, ctx, l, 1)
	wait, err := s.wait(ctx, prior.lo.V3BrokerChat, true)
	a.NoError(err)
	dial := reconnectResult(t, ctx, d.startReconnect(ctx, prior.hi.V3BrokerChat))
	a.NoError(dial.err)
	listen := standingResult(t, ctx, s)
	a.NoError(listen.err)
	a.Equal(peer.V3BrokerRetry{Attached: true}, dial.retry)
	ok, err := wait.Attached(ctx)
	a.NoError(err)
	a.True(ok)
	a.True(listen.chat.SameSession(prior.lo.V3BrokerChat))
	a.Equal(int32(1), l.check.calls.Load())
	a.Equal(int32(1), d.check.calls.Load())
	standingLease(t, ctx, l, 2)
	s.stop()
	a.ErrorIs(endStanding(t, s), context.Canceled)
	a.NoError(<-s.published.settled)
	a.NoError(l.driver.paths.close(ctx))
	d.close()
	service.shutdown()
	newTraffic(t, ctx, listen.chat, dial.chat)
}
