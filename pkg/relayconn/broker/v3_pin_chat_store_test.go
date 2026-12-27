//go:build kamune_v3_integration && (darwin || linux || windows)

package broker

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

func TestV3PinnedChatReopen(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "client")
	pass := []byte("test")
	a.NoError(engine.V3TestCreate(path, pass))
	open := func() chatLocalV3 {
		store, err := engine.V3TestReopen(path, pass)
		a.NoError(err)
		t.Cleanup(func() { a.NoError(store.Close()) })
		return chatOwnerV3(t, store)
	}
	closeDial := func(c *chatPairV3) {
		c.redeemer.p.close()
		a.NoError(c.dial.peers.Close())
		a.NoError(c.dial.store.Close())
	}
	l := runningListenerV3(t)
	listen, dial := chatOwnerV3(t, l.local), open()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var absent attest.PublicIdentity

	// The dialer committed its own verification before the listener
	// declined. Neither side gained an attached session or pair.
	first := newChatPairV3(t, l, listen, dial)
	first.left.prompt = func(context.Context) error { return peer.ErrVerification }
	link, _ := first.offer(t, ctx, dial.id, time.Now().Add(time.Minute))
	first.join(t, ctx, otherAddrV3, link, absent)
	left, right := first.exchange(t, ctx)
	a.ErrorIs(left.err, peer.ErrVerification)
	a.Error(right.err)
	a.Equal(listen.id, dial.pin(t))
	a.Zero(listen.pin(t))
	closeDial(first)

	reopened := open()
	a.Equal(dial.id, reopened.id)
	a.Equal(listen.id, reopened.pin(t))
	a.Empty(reopened.state(t).Sessions)
	next := newChatPairV3(t, l, listen, reopened)
	a.True(next.right.want.Pinned)
	a.False(next.left.want.Pinned)
	link, _ = next.offer(t, ctx, absent, time.Now().Add(time.Minute))
	next.join(t, ctx, netip.MustParseAddrPort("192.0.2.70:8021"), link, absent)
	left, right = next.exchange(t, ctx)
	a.NoError(left.err)
	a.NoError(right.err)
	a.Equal(int32(1), next.right.calls.Load())
	chatTrafficV3(t, ctx, left.chat, right.chat)
	left.chat.Interrupt()
	right.chat.Interrupt()
	closeDial(next)

	last := open()
	a.Equal(listen.id, last.pin(t))
	state := last.state(t)
	a.Len(state.Sessions, 1)
	for _, s := range state.Sessions {
		a.Equal(peerstate.Detached, s.State)
		a.True(s.Local == dial.id && s.Remote == listen.id)
		a.Zero(s.Generation)
		a.Zero(s.Pool)
	}
}
