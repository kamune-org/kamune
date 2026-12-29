//go:build kamune_v3_integration && (darwin || linux || windows)

package peer

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRelayPeerRestore(t *testing.T) {
	a := require.New(t)
	r := startLiveRelay(t)
	open := v3Owners(t, true)
	l, d := r.open(t, open()), r.user(t)
	x, y := r.pair(t, l, d)
	prior := relaySession(t, l, x)
	id := l.id()
	a.NoError(r.initial[1].Close())
	waitRelayLoss(t, x, y)
	a.NoError(l.close())
	a.NoError(l.store.Close())
	fresh := r.open(t, open())
	a.Equal(id, fresh.id())
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	left, right := r.routes(t, ctx, fresh, d)
	_, err := left.interrupted(ctx, x, true)
	a.ErrorIs(err, ErrRouting)
	u, v := relayChat(t, ctx, left, right)
	a.NotEqual(x.id, u.id)
	after := relaySession(t, fresh, u)
	a.Equal(prior.Generation, after.Generation)
	a.True(after.Pool != prior.Pool && after.Pool == relaySession(t, d, v).Pool)
	a.Equal(int32(1), fresh.verified.Load())
}
