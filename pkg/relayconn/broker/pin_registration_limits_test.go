//go:build kamune_v3_integration

package broker

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
)

func TestPinnedRegistrationBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, l, _ := registrationClock(t, nil)
		ctx := registrationCtx(t)
		l.start(t, ctx)
		a.NoError(l.await(ctx, l.h, true))
		first := l.snapshot(t)
		p := f.l.openRoute(t, f.listen, engine.V3Listen, "192.0.2.45:7222")
		other := &registrationSide{pinned: p, route: p.routeFor(t, f.listen, f.dial)}
		other.start(t, ctx)
		a.ErrorIs(<-other.h.settled, errDenied)
		state := status(t, p.owner, other.h)
		a.Equal(opRefused, state.end.response)
		a.EqualValues(busy, state.end.reason)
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

func TestPinnedRegistrationRefusals(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecords(t, testLimits())
	for _, kind := range []byte{opRegister, opRefresh, opWithdraw} {
		for _, reason := range []byte{stale, capacity, rateQuota, unknown} {
			at := clock.Now()
			reg := testRegister(1, roleListen, useReusable)
			r := timing(t, client.ch, at, reg, time.Time{})
			h := &registrationHandle{pair: &routeGuard{}}
			r.report = &matchReport{self: h}
			m := newMutation(r, 0)
			ids := operationCounters{1, 1}
			if kind != opRegister {
				_, err := m.resolve(at, client.ch.id, examples()[3].op, 0, 0)
				a.NoError(err)
				at = r.renew
				if kind == opWithdraw {
					a.True(m.cancel(at))
				}
				req, err := m.due(at, &ids)
				a.NoError(err)
				a.Equal(kind, req.kind)
				a.NoError(m.sent(at, req, 0))
			}
			wait := r.wait
			denied := refusalFor(r.assoc.current.opTuple, reason)
			d, err := m.resolve(at, client.ch.id, denied, 0, 0)
			a.NoError(err)
			a.Equal(reason, d.reason)
			a.Zero(d.after)
			a.Zero(m.retryAt)
			a.Zero(r.lease)
			a.Zero(r.renew)
			if kind == opRefresh && reason != unknown {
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

func TestPinnedRegistrationIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, l, _ := registrationClock(t, nil)
		ctx := registrationCtx(t)
		l.start(t, ctx)
		a.NoError(l.await(ctx, l.h, true))
		for _, g := range []*routeGuard{nil, l.h.pair} {
			req := l.synthetic(t, testListener(9), time.Time{})
			req.pair = g
			req.permit.original = req
			h, err := l.run.send(ctx, pinWork{register: &req})
			a.ErrorIs(err, errTrust)
			a.Nil(h)
		}
		a.EqualValues(1, l.sentCount())
		for range handleLimit - 1 {
			f.l.offer(t, 10*time.Minute)
		}
		a.Equal(handleLimit, f.l.service.counts().waiting)
		_, err := l.registerRoute(ctx, routeOrder(t, l.route))
		a.ErrorIs(err, errLimit)
		_, err = l.invite(ctx, uint64(time.Now().Unix()+600))
		a.ErrorIs(err, errLimit)
		a.EqualValues(handleLimit, l.sentCount())
		a.Len(l.run.watches, 1)
		l.close()
		a.ErrorIs(<-l.h.settled, errUncertain)
		l.released(t)
	})
}

// Measure the synchronous authority and lease checks between renewals.
// Include the full shared handle set, with no round trip in the loop.
func BenchmarkPinnedRegistrationStatus(b *testing.B) {
	_, l, _ := registrationClock(b, nil)
	ctx := registrationCtx(b)
	l.start(b, ctx)
	if err := l.await(ctx, l.h, true); err != nil {
		b.Fatal(err)
	}
	for range handleLimit - 1 {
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
