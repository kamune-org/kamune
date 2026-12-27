//go:build kamune_v3_integration

package broker

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

// Reuse one listener socket and selection while the first verifier
// waits. The second match from the same IP has a fresh dedicated
// socket, CID and captured association. No earlier marker belongs to it.
func TestV3PinnedNewParallel(t *testing.T) {
	a := require.New(t)
	f, prior := pairedFixtureV3(t, true, false)
	l, d := f.newContacts(t, false)
	ctx := timedPairCtxV3(t)
	matchNewV3(t, ctx, l, d)
	entered, resume := l.pauseNew()
	firstL, firstD := l.startNew(ctx), d.startNew(ctx)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("first approval never started")
	}
	l.drained(t)
	d.drained(t)
	beforeL, beforeD := l.local.state(t), d.local.state(t)
	firstMarker := beforeD.Peers[l.local.id].Markers
	a.NotZero(firstMarker)
	second := newContactV3(&registrationSideV3{pinnedV3: l.pinnedV3, route: l.route}, f.listen, f.dial)
	next := newContactV3(f.freshDial(t, "192.0.2.81:7412"), f.dial, f.listen)
	a.Equal(d.channel.Observed.Addr(), next.channel.Observed.Addr())
	a.NotEqual(d.channel.Observed.Port(), next.channel.Observed.Port())
	matchNewV3(t, ctx, next, second)
	a.NotEqual(l.h.create, second.h.create)
	y, z := second.startNew(ctx), next.startNew(ctx)
	left, right := newResultV3(t, ctx, y), newResultV3(t, ctx, z)
	a.NoError(left.err)
	a.NoError(right.err)
	newTrafficV3(t, ctx, left.chat, right.chat)
	fresh := second.attached(t, beforeL)
	mid := d.local.state(t)
	a.Equal(firstMarker, mid.Peers[l.local.id].Markers)
	a.True(mid.Sessions[fresh.ID].Pool == fresh.Pool)
	a.Empty(firstL)
	a.Empty(firstD)
	resume()
	x, w := newResultV3(t, ctx, firstL), newResultV3(t, ctx, firstD)
	a.NoError(x.err)
	a.NoError(w.err)
	a.False(x.chat.SameSession(left.chat))
	newTrafficV3(t, ctx, x.chat, w.chat)
	newTrafficV3(t, ctx, left.chat, right.chat)
	newTrafficV3(t, ctx, prior.lo.V3TestBrokerChat, prior.hi.V3TestBrokerChat)
	finalL, finalD := l.local.state(t), d.local.state(t)
	a.Len(finalL.Sessions, 3)
	a.Len(finalD.Sessions, 3)
	for id, entry := range finalL.Sessions {
		a.True(entry.State == peerstate.Active && entry.Pool == finalD.Sessions[id].Pool)
		if id != fresh.ID {
			a.True(fresh.Pool != entry.Pool)
		}
	}
	for _, s := range []*newSideV3{l, d, second, next} {
		s.drained(t)
		a.Equal(int32(1), s.check.calls.Load())
	}
	prior.checkPair(t)
	a.Zero(finalL.Peers[d.local.id].Markers)
	a.Zero(finalD.Peers[l.local.id].Markers)
}
