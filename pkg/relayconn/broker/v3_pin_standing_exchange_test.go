//go:build kamune_v3_integration

package broker

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peer"
)

// Inspect only the fixture's own channel. Await the authenticated
// lease, not the writer counter or a service-side slot.
func standingLeaseV3(t testing.TB, ctx context.Context, l *newSideV3, create uint64) *v3Handle {
	t.Helper()
	o := l.owner
	var h *v3Handle
	for h == nil {
		o.c.mu.Lock()
		task := o.live[create]
		if task != nil && task.handle.report.published {
			h = task.handle
		}
		o.c.mu.Unlock()
		if h != nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("missing standing Register %d", create)
		case <-time.After(time.Millisecond):
		}
	}
	require.New(t).NoError(l.await(ctx, h, true))
	return h
}

func standingDialV3(t testing.TB, ctx context.Context, d *newSideV3) <-chan chatResultV3 {
	t.Helper()
	d.start(t, ctx)
	require.New(t).NoError(d.await(ctx, d.h, false))
	return d.startNew(ctx)
}

func standingResultV3(t testing.TB, ctx context.Context, s *pinStandingV3) pinStandingResultV3 {
	t.Helper()
	v, err := s.next(ctx)
	require.New(t).NoError(err)
	t.Cleanup(v.chat.Interrupt)
	return v
}

func TestV3PinnedStandingExchange(t *testing.T) {
	a := require.New(t)
	f, prior := pairedFixtureV3(t, true, false)
	l, d := f.newContacts(t, false)
	other := newContactV3(f.freshDial(t, "192.0.2.81:7412"), f.dial, f.listen)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var calls, notices, acks, accepts, kicks atomic.Int32
	entered, resume := make(chan struct{}), make(chan struct{})
	verify := func(ctx context.Context, c peer.V3TestBrokerComparison) error {
		if c != l.check.want {
			return peer.ErrVerification
		}
		if calls.Add(1) == 1 {
			close(entered)
			select {
			case <-resume:
			case <-ctx.Done():
			}
		}
		return ctx.Err()
	}
	f.l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
		switch {
		case from == l.channel.Local && to == f.l.service.local && len(b) == v3RecordCost+v3Prefix+32:
			if acks.Add(1) == 1 {
				return 0
			}
		case from == f.l.service.local && to == l.channel.Local && len(b) == v3RecordCost+v3Prefix+45:
			notices.Add(1)
		case from == l.channel.Local && to != f.l.service.local && len(b) == 1 && b[0] == 0:
			kicks.Add(1)
		case from == l.channel.Local && to == d.channel.Local && len(b) > 0 && b[0] == 4:
			if accepts.Add(1) == 1 {
				return 0
			}
		}
		return 1
	})
	before := l.local.state(t)
	s := standingStartV3(t, ctx, l, verify)
	h1 := standingLeaseV3(t, ctx, l, 1)
	first := standingDialV3(t, ctx, d)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("first verifier not reached")
	}
	h2 := standingLeaseV3(t, ctx, l, 2)
	a.NoError(<-h1.settled)
	a.Eventually(func() bool { return notices.Load() >= 2 && acks.Load() >= 2 }, 3*time.Second, 5*time.Millisecond)
	a.GreaterOrEqual(accepts.Load(), int32(2))
	a.Equal(int32(1), kicks.Load())
	a.EqualValues(2, standingCreatesV3(l.pinnedV3))
	a.NotZero(d.local.state(t).Peers[l.local.id].Markers)

	// Same IP, fresh match. The first verifier is still pending.
	second := standingDialV3(t, ctx, other)
	y := standingResultV3(t, ctx, s)
	b := newResultV3(t, ctx, second)
	a.True(y.transport)
	a.NoError(y.err)
	a.NoError(b.err)
	newTrafficV3(t, ctx, y.chat, b.chat)
	h3 := standingLeaseV3(t, ctx, l, 3)
	a.NoError(<-h2.settled)
	a.True(h1 != h2 && h2 != h3)
	a.Len(l.local.state(t).Sessions, len(before.Sessions)+1)
	a.NotZero(d.local.state(t).Peers[l.local.id].Markers)
	a.Empty(first)
	a.Empty(s.results)
	a.Equal(int32(2), kicks.Load())
	a.Equal(int32(2), calls.Load())

	// Signaling retirement cannot revoke either transferred path.
	l.close()
	a.Error(endStandingV3(t, s))
	a.ErrorIs(<-s.published.settled, errV3Uncertain)
	f.l.service.shutdown()
	close(resume)
	x := standingResultV3(t, ctx, s)
	one := newResultV3(t, ctx, first)
	a.True(x.transport)
	a.NoError(x.err)
	a.NoError(one.err)
	a.False(x.chat.SameSession(y.chat))
	_, err := s.next(ctx)
	a.ErrorIs(err, s.err)
	a.Empty(s.total)
	a.Empty(s.window)
	a.EqualValues(3, standingCreatesV3(l.pinnedV3))
	for _, side := range []*newSideV3{l, d} {
		state := side.local.state(t)
		a.Len(state.Sessions, len(before.Sessions)+2)
		a.Zero(state.Peers[side.check.want.Candidate].Markers)
	}
	prior.checkPair(t)
	newTrafficV3(t, ctx, x.chat, one.chat)
	newTrafficV3(t, ctx, y.chat, b.chat)
	newTrafficV3(t, ctx, prior.lo.V3TestBrokerChat, prior.hi.V3TestBrokerChat)
}

func TestV3PinnedStandingUnread(t *testing.T) {
	a := require.New(t)
	f, l, d := registrationClockV3(t, nil)
	left, right := newContactV3(l, f.listen, f.dial), newContactV3(d, f.dial, f.listen)
	ctx := timedPairCtxV3(t)
	s := standingStartV3(t, ctx, left, left.check.verify)
	standingLeaseV3(t, ctx, left, 1)
	y := newResultV3(t, ctx, standingDialV3(t, ctx, right))
	a.NoError(y.err)
	standingLeaseV3(t, ctx, left, 2)
	a.Eventually(func() bool { return len(s.results) == 1 }, 3*time.Second, time.Millisecond)
	detached, cancel := context.WithCancel(ctx)
	cancel()
	_, err := s.next(detached)
	a.ErrorIs(err, context.Canceled)
	a.Len(s.results, 1)
	a.Len(s.window, 2)
	s.stop()
	a.ErrorIs(endStandingV3(t, s), context.Canceled)
	a.NoError(<-s.published.settled)
	a.Zero(f.l.service.counts().waiting)
	a.Len(s.total, 1)
	x := standingResultV3(t, ctx, s)
	a.True(x.transport)
	a.NoError(x.err)
	_, err = s.next(ctx)
	a.ErrorIs(err, context.Canceled)
	a.Empty(s.total)
	newTrafficV3(t, ctx, x.chat, y.chat)
}

// Start an eligible standing listener on an authenticated channel,
// await its lease, then stop it and await protected withdrawal. Exclude
// initial channel setup and teardown from the measured interval.
func BenchmarkV3PinnedStanding(b *testing.B) {
	t := &newSampleV3{B: b}
	b.Cleanup(t.finish)
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		f, ls, _ := registrationClockV3(t, nil)
		l := newContactV3(ls, f.listen, f.dial)
		ctx, cancel := context.WithTimeout(b.Context(), 10*time.Second)
		t.Cleanup(cancel)
		b.StartTimer()
		s := standingStartV3(t, ctx, l, l.check.verify)
		standingLeaseV3(t, ctx, l, 1)
		s.stop()
		err := endStandingV3(t, s)
		withdraw := <-s.published.settled
		_, drained := s.next(ctx)
		b.StopTimer()
		a := require.New(b)
		a.ErrorIs(err, context.Canceled)
		a.ErrorIs(drained, context.Canceled)
		a.NoError(withdraw)
		a.Empty(s.total)
		a.Zero(f.l.service.counts().waiting)
		t.finish()
		b.StartTimer()
	}
}
