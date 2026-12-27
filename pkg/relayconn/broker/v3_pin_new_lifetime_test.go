//go:build kamune_v3_integration

package broker

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

func (s *newSideV3) pauseNew() (<-chan struct{}, func()) {
	entered, resume := make(chan struct{}), make(chan struct{})
	s.check.prompt = func(ctx context.Context) error {
		close(entered)
		select {
		case <-resume:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return entered, func() { close(resume) }
}

func TestV3PinnedNewAfterTransfer(t *testing.T) {
	a := require.New(t)
	f, _ := pairedFixtureV3(t, true, true)
	l, d := f.newContacts(t, false)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	matchNewV3(t, ctx, l, d)
	lm, dm := l.match(t, ctx), d.match(t, ctx)
	beforeL, beforeD := l.local.state(t), d.local.state(t)
	entered, resume := l.pauseNew()
	x, y := l.startNew(ctx), d.startNew(ctx)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("missing verifier")
	}
	// An accepted path can now outlive both signaling channels.
	// The listener has not yet armed or compared its generation.
	l.drained(t)
	d.drained(t)
	a.True(l.local.state(t).Peers[d.local.id].Attempts == beforeL.Peers[d.local.id].Attempts)
	a.NotZero(d.local.state(t).Peers[l.local.id].Markers)
	for _, s := range []*newSideV3{d, l} {
		_, err := s.pairedNew(ctx, s.h, s.local.peers, s.check.verify)
		a.ErrorIs(err, errV3Association)
		s.close()
	}
	f.l.service.shutdown()
	// The punch clock is no longer the peer's verification clock.
	end := lm.until
	if dm.until.After(end) {
		end = dm.until
	}
	timer := time.NewTimer(time.Until(end))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("channel shutdown blocked on the verifier")
	}
	a.Empty(x)
	a.Empty(y)
	resume()
	left, right := newResultV3(t, ctx, x), newResultV3(t, ctx, y)
	a.NoError(left.err)
	a.NoError(right.err)
	a.True(l.attached(t, beforeL).Pool == d.attached(t, beforeD).Pool)
	newTrafficV3(t, ctx, left.chat, right.chat)
}

func TestV3PinnedNewLostConfirm(t *testing.T) {
	t.Run("same roles", func(t *testing.T) { lostNewConfirmV3(t, false) })
	t.Run("reversed roles", func(t *testing.T) { lostNewConfirmV3(t, true) })
}

func lostNewConfirmV3(t *testing.T, reverse bool) {
	t.Helper()
	a := require.New(t)
	f, prior := pairedFixtureV3(t, false, false)
	l, d := f.newContacts(t, reverse)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	matchNewV3(t, ctx, d, l)
	beforeL, beforeD := l.local.state(t), d.local.state(t)
	a.Len(beforeL.Sessions, 1)
	a.Len(beforeD.Sessions, 1)
	for id, entry := range beforeL.Sessions {
		a.NotNil(beforeD.Sessions[id])
		a.Equal(reverse, entry.LastRole == peerstate.Dialer)
		a.Equal(reverse, beforeD.Sessions[id].LastRole == peerstate.Listener)
	}
	limited, stop := context.WithCancel(ctx)
	defer stop()
	left, y := dropNewConfirmV3(t, ctx, limited, f.l.n, l, d)
	committed := l.attached(t, beforeL)
	a.Equal(peerstate.Listener, committed.LastRole)
	stop()
	right := newResultV3(t, ctx, y)
	a.ErrorIs(right.err, context.Canceled)
	a.Zero(right.chat)
	a.Equal(int32(1), d.check.calls.Load())
	d.drained(t)
	left.chat.Interrupt()
	f.l.n.SetFilter(nil)
	afterL, afterD := l.local.state(t), d.local.state(t)
	a.Equal(peerstate.Detached, afterL.Sessions[committed.ID].State)
	a.True(afterL.Sessions[committed.ID].Pool == committed.Pool)
	a.Len(afterD.Sessions, len(beforeD.Sessions))
	a.Nil(afterD.Sessions[committed.ID])
	for id, entry := range beforeD.Sessions {
		a.NotNil(afterD.Sessions[id])
		a.True(*entry == *afterD.Sessions[id])
	}
	pair := afterD.Peers[l.local.id]
	a.True(pair.Automatic(beforeD.Peers[l.local.id].PairRevision))
	a.Zero(pair.Markers)
	prior.checkPair(t)
	// A fresh explicit New has no rights to the undelivered ID.
	next := newContactV3(l.registrationSideV3, l.local, d.local)
	p := f.l.openRoute(t, d.local, engine.V3TestDial, "192.0.2.83:7413")
	remote := p.pairedContact(t, d.local, l.local)
	matchNewV3(t, ctx, next, remote)
	x, y := next.startNew(ctx), remote.startNew(ctx)
	second, other := newResultV3(t, ctx, x), newResultV3(t, ctx, y)
	a.NoError(second.err)
	a.NoError(other.err)
	a.False(left.chat.SameSession(second.chat))
	fresh, matched := next.attached(t, afterL), remote.attached(t, afterD)
	a.True(fresh.ID == matched.ID && fresh.Pool == matched.Pool && fresh.Pool != committed.Pool)
	newTrafficV3(t, ctx, second.chat, other.chat)
	newTrafficV3(t, ctx, prior.lo.V3TestBrokerChat, prior.hi.V3TestBrokerChat)
}

// From listener verification onward withhold every listener DATA
// packet, including retries. Check both endpoints' actual progress.
// A packet count alone cannot distinguish KCP ACKs from Confirm.
func dropNewConfirmV3(
	t *testing.T, ctx, limited context.Context, n *udptest.Net, l, d *newSideV3,
) (chatResultV3, <-chan chatResultV3) {
	t.Helper()
	a := require.New(t)
	var drop atomic.Bool
	var lost atomic.Int32
	l.check.prompt = func(ctx context.Context) error {
		drop.Store(true)
		return ctx.Err()
	}
	n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
		if drop.Load() && from == l.channel.Local && to == d.channel.Local && len(b) > 0 && b[0] == 5 {
			lost.Add(1)
			return 0
		}
		return 1
	})
	x, y := l.startNew(ctx), d.startNew(limited)
	left := newResultV3(t, ctx, x)
	a.NoError(left.err)
	a.Eventually(func() bool { return lost.Load() >= 2 }, 3*time.Second, 5*time.Millisecond)
	r := d.local.state(t).Peers[l.local.id]
	a.Positive(r.Attempts)
	a.Equal([peerstate.CheckLimit]uint64{r.Attempts}, r.Markers)
	a.True(r.Automatic(r.PairRevision))
	a.NoError(ctx.Err())
	a.NoError(limited.Err())
	a.Empty(y)
	return left, y
}

func TestV3PinnedNewUnused(t *testing.T) {
	for _, what := range []string{"wrong owner", "no verifier"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			f, lr, dr := registrationClockV3(t, nil)
			l, d := newContactV3(lr, f.listen, f.dial), newContactV3(dr, f.dial, f.listen)
			ctx := timedPairCtxV3(t)
			matchNewV3(t, ctx, l, d)
			var sent atomic.Int32
			f.l.n.SetFilter(func(from, to netip.AddrPort, _ []byte) int {
				if (from == l.channel.Local && to == d.channel.Local) || (from == d.channel.Local && to == l.channel.Local) {
					sent.Add(1)
				}
				return 1
			})
			for _, s := range []*newSideV3{l, d} {
				local, verify, want := s.local.peers, s.check.verify, peer.ErrAssociation
				if what == "wrong owner" {
					local = l.local.peers
					if s == l {
						local = d.local.peers
					}
				} else {
					verify, want = nil, peer.ErrState
				}
				chat, err := s.pairedNew(ctx, s.h, local, verify)
				a.ErrorIs(err, want)
				a.Zero(chat)
				_, err = s.pairedNew(ctx, s.h, s.local.peers, s.check.verify)
				a.ErrorIs(err, errV3Association)
				s.drained(t)
				a.Zero(s.check.calls.Load())
				a.Empty(s.local.state(t).Sessions)
			}
			a.Zero(sent.Load())
			select {
			case <-d.driver.endpoint.done:
			case <-ctx.Done():
				t.Fatal("unused dial endpoint still open")
			}
			_, err := l.serviceID()
			a.NoError(err)
		})
	}
}
