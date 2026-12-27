//go:build kamune_v3_integration

package broker

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
)

func TestV3PinnedRegistrationBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, l, _ := registrationClockV3(t, nil)
		ctx := registrationCtxV3(t)
		l.start(t, ctx)
		a.NoError(l.await(ctx, l.h, true))
		first := l.snapshot(t)
		p := f.l.openRoute(t, f.listen, engine.V3TestListen, "192.0.2.45:7222")
		other := &registrationSideV3{pinnedV3: p, route: p.routeFor(t, f.listen, f.dial)}
		other.start(t, ctx)
		a.ErrorIs(<-other.h.settled, errV3Denied)
		state := statusV3(t, p.owner, other.h)
		a.Equal(v3Refused, state.end.response)
		a.EqualValues(v3Busy, state.end.reason)
		time.Sleep(time.Second)
		other.released(t)
		a.EqualValues(1, other.sentCount())
		a.EqualValues(1, l.sentCount())
		a.Equal(first.lease, l.snapshot(t).lease)
		a.Equal(1, f.l.service.counts().waiting)
		l.route.Close()
		a.NoError(<-l.h.settled)
		a.Zero(f.l.service.counts().waiting)
		other.start(t, ctx)
		a.NoError(other.await(ctx, other.h, true))
		a.EqualValues(2, other.h.create)
		other.route.Close()
		a.NoError(<-other.h.settled)
		other.released(t)
	})
}

func TestV3PinnedRegistrationRefusals(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecordsV3(t, capsV3())
	for _, kind := range []byte{v3Register, v3Refresh, v3Withdraw} {
		for _, reason := range []byte{v3Stale, v3Capacity, v3Quota, v3Unknown} {
			at := clock.Now()
			reg := registerV3(1, v3Listen, v3Reuse)
			r := timingV3(t, client.ch, at, reg, time.Time{})
			h := &v3Handle{pair: &v3RouteGuard{}}
			r.report = &v3Report{self: h}
			m := newMutationV3(r, 0)
			ids := v3Counters{1, 1}
			if kind != v3Register {
				_, err := m.resolve(at, client.ch.id, examplesV3()[3].op, 0, 0)
				a.NoError(err)
				at = r.renew
				if kind == v3Withdraw {
					a.True(m.cancel(at))
				}
				req, err := m.due(at, &ids)
				a.NoError(err)
				a.Equal(kind, req.kind)
				a.NoError(m.sent(at, req, 0))
			}
			wait := r.wait
			denied := refusalV3(r.assoc.current.v3Tuple, reason)
			d, err := m.resolve(at, client.ch.id, denied, 0, 0)
			a.NoError(err)
			a.Equal(reason, d.reason)
			a.Zero(d.after)
			a.Zero(m.retryAt)
			a.Zero(r.lease)
			a.Zero(r.renew)
			if kind == v3Refresh && reason != v3Unknown {
				a.Equal(wait, r.wait)
				op, err := m.due(at.Add(time.Second), &ids)
				a.NoError(err)
				a.Zero(op)
			} else {
				a.Zero(r.wait)
			}
		}
	}
}

func TestV3PinnedRegistrationIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, l, _ := registrationClockV3(t, nil)
		ctx := registrationCtxV3(t)
		l.start(t, ctx)
		a.NoError(l.await(ctx, l.h, true))
		for _, g := range []*v3RouteGuard{nil, l.h.pair} {
			req := l.synthetic(t, listenerV3(9), time.Time{})
			req.pair = g
			req.permit.original = req
			h, err := l.run.send(ctx, pinWorkV3{register: &req})
			a.ErrorIs(err, errV3Trust)
			a.Nil(h)
		}
		a.EqualValues(1, l.sentCount())
		for range v3HandleLimit - 1 {
			f.l.offer(t, 10*time.Minute)
		}
		a.Equal(v3HandleLimit, f.l.service.counts().waiting)
		_, err := l.registerRoute(ctx, routeOrderV3(t, l.route))
		a.ErrorIs(err, errV3Limit)
		_, err = l.invite(ctx, uint64(time.Now().Unix()+600))
		a.ErrorIs(err, errV3Limit)
		a.EqualValues(v3HandleLimit, l.sentCount())
		a.Len(l.run.watches, 1)
		l.close()
		a.ErrorIs(<-l.h.settled, errV3Uncertain)
		l.released(t)
	})
}

// Measure the synchronous authority and lease checks between renewals.
// Include the full shared handle set, with no round trip in the loop.
func BenchmarkV3PinnedRegistrationStatus(b *testing.B) {
	_, l, _ := registrationClockV3(b, nil)
	ctx := registrationCtxV3(b)
	l.start(b, ctx)
	if err := l.await(ctx, l.h, true); err != nil {
		b.Fatal(err)
	}
	for range v3HandleLimit - 1 {
		h, err := l.invite(ctx, uint64(time.Now().Unix()+600))
		if err != nil {
			b.Fatal(err)
		}
		if err := l.await(ctx, h, true); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	for b.Loop() {
		state, err := l.owner.status(l.h)
		if err != nil || state.lease.IsZero() {
			b.Fatal("paired lease lost")
		}
	}
}
