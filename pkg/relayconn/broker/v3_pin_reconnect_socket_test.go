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
func TestV3PinnedReconnectNative(t *testing.T) {
	a := require.New(t)
	_, prior := pairedFixtureV3(t, false, false)
	ctx := timedPairCtxV3(t)
	loseChatV3(t, ctx, prior)
	low, high := prior.lo.local, prior.hi.local
	pcs := nativePeerSocketsV3(t)
	service := serveV3(t, pcs[serverAddrV3])
	lp := newChannelV3(t, pcs[clientAddrV3], low, engine.V3TestListen)
	dp := newChannelV3(t, pcs[otherAddrV3], high, engine.V3TestDial)
	l, d := lp.pairedContact(t, low, high), dp.pairedContact(t, high, low)
	s := standingStartV3(t, ctx, l, l.check.verify)
	standingLeaseV3(t, ctx, l, 1)
	wait, err := s.wait(ctx, prior.lo.V3TestBrokerChat, true)
	a.NoError(err)
	dial := reconnectResultV3(t, ctx, d.startReconnect(ctx, prior.hi.V3TestBrokerChat))
	a.NoError(dial.err)
	listen := standingResultV3(t, ctx, s)
	a.NoError(listen.err)
	a.Equal(peer.V3TestBrokerRetry{Attached: true}, dial.retry)
	ok, err := wait.Attached(ctx)
	a.NoError(err)
	a.True(ok)
	a.True(listen.chat.SameSession(prior.lo.V3TestBrokerChat))
	a.Equal(int32(1), l.check.calls.Load())
	a.Equal(int32(1), d.check.calls.Load())
	standingLeaseV3(t, ctx, l, 2)
	s.stop()
	a.ErrorIs(endStandingV3(t, s), context.Canceled)
	a.NoError(<-s.published.settled)
	a.NoError(l.driver.paths.close(ctx))
	d.close()
	service.shutdown()
	newTrafficV3(t, ctx, listen.chat, dial.chat)
}
