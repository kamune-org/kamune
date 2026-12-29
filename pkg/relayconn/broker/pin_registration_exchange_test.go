//go:build kamune_v3_integration

package broker

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
)

type registrationSide struct {
	redacted
	*pinned
	route peer.V3BrokerRoute
	h     *registrationHandle
}

func (s *registrationSide) start(t testing.TB, ctx context.Context) {
	t.Helper()
	a := require.New(t)
	q, err := s.route.Order(ctx)
	a.NoError(err)
	h, err := s.registerRoute(ctx, q)
	a.NoError(err)
	s.h = h
	a.NotNil(h.pair)
	a.Zero(h.peerOrder)
}

func (f pairFixture) routes(t testing.TB, reverse bool) (*registrationSide, *registrationSide) {
	t.Helper()
	left, right := f.listen, f.dial
	if reverse {
		left, right = right, left
	}
	l := f.l.openRoute(t, left, engine.V3Listen, "192.0.2.80:7410")
	d := f.l.openRoute(t, right, engine.V3Dial, "192.0.2.81:7411")
	return &registrationSide{pinned: l, route: l.routeFor(t, left, right)},
		&registrationSide{pinned: d, route: d.routeFor(t, right, left)}
}

func (s *registrationSide) checkWaiting(t testing.TB, service *serviceDriver, expected [32]byte) {
	t.Helper()
	a := require.New(t)
	r := service.registry
	r.mu.Lock()
	slot := r.waiting[routingID{value: expected}]
	var seen operation
	if slot != nil {
		seen = slot.serial.origin
	}
	r.mu.Unlock()
	a.NotNil(slot)
	body, err := seen.encode(c2S, useReusable)
	a.NoError(err)
	defer clear(body)
	a.Len(body, 59)
	a.True(bytes.Equal(body[operationPrefix:operationPrefix+32], expected[:]))
	a.Equal(s.owner.role, body[57])
	a.EqualValues(useReusable, body[58])
	a.Zero(seen.instance)
	a.Zero(seen.created)
	a.Zero(seen.expiry)
	o := s.owner
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	task := o.live[s.h.create]
	a.NotNil(task)
	reg := task.change.reg
	a.True(reg.assoc.register.rid == (routingID{}) && reg.assoc.current.rid == (routingID{}))
	a.Equal(seen.opTuple, reg.assoc.register.opTuple)
	a.Zero(reg.sent)
	a.Nil(reg.offer)
	a.Zero(reg.link)
	a.Zero(reg.discovery)
	a.True(s.h.pair.handle == s.h && s.h.pair.permit == nil)
}

func (s *registrationSide) match(t testing.TB, ctx context.Context) localMatch {
	t.Helper()
	a := require.New(t)
	h, o := s.h, s.owner
	a.NoError(s.await(ctx, h, false))
	state := status(t, o, h)
	a.True(state.available && state.end.complete && !state.canceled)
	a.Equal(opMatched, state.end.response)
	a.NoError(state.end.cause)
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	v, ok := o.results.waiting[h]
	a.True(ok && o.matches(h, v) && v.pair == h.pair)
	a.EqualValues(useReusable, v.use)
	a.Zero(v.delivery.inviter)
	a.Zero(v.response.instance)
	a.Zero(v.response.expiry)
	a.Equal(10*time.Second, v.until.Sub(v.delivery.accepted))
	a.Equal(0, o.results.launches)
	return v
}

func (s *registrationSide) noRawUse(t testing.TB, ctx context.Context) {
	t.Helper()
	a := require.New(t)
	h, o := s.h, s.owner
	_, err := o.take(ctx, h)
	a.ErrorIs(err, errAssociation)
	o.c.mu.Lock()
	_, err = o.takeLocked(ctx, h)
	o.c.mu.Unlock()
	a.ErrorIs(err, errAssociation)
	_, err = s.launch(ctx, h, o.role)
	a.ErrorIs(err, errAssociation)
	_, _, err = s.share(h)
	a.ErrorIs(err, errAssociation)
	if o.role == roleListen {
		paths, err := s.listenPaths()
		a.NoError(err)
		t.Cleanup(func() { a.NoError(paths.close(context.WithoutCancel(ctx))) })
		_, err = paths.admit(ctx, s.pinned, h)
		a.ErrorIs(err, errAssociation)
	} else {
		_, err = s.dialPath(ctx, h)
		a.ErrorIs(err, errAssociation)
	}
	_, err = s.serviceID()
	a.NoError(err)
}

func TestPinnedRegistrationExchange(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		reverse, dialFirst, detached bool
	}{
		{"listen first", false, false, false},
		{"dial first", false, true, true},
		{"reversed listen first", true, false, true},
		{"reversed dial first", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			f, chat := pairedFixture(t, true, tc.detached)
			l, d := f.routes(t, tc.reverse)
			first, second := l, d
			if tc.dialFirst {
				first, second = d, l
			}
			use := first.deriveRoute(t, first.route)
			defer clear(use.RID[:])
			var registers, paths atomic.Int32
			f.l.n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
				if from == l.channel.Local || from == d.channel.Local {
					if to != f.l.service.local {
						paths.Add(1)
					} else if len(raw) == 105 && raw[5] == kindRecord {
						registers.Add(1)
					}
				}
				return 1
			})
			ctx := timedPairCtx(t)
			first.start(t, ctx)
			a.NoError(first.await(ctx, first.h, true))
			first.checkWaiting(t, f.l.service, use.RID)
			second.start(t, ctx)
			x, y := l.match(t, ctx), d.match(t, ctx)
			a.True(x.response.match == y.response.match && x.response.ref != y.response.ref)
			a.True(x.response.self == y.response.peer && y.response.self == x.response.peer)
			a.Zero(f.l.service.counts().waiting)
			for _, s := range []*registrationSide{l, d} {
				before := s.match(t, ctx)
				s.noRawUse(t, ctx)
				after := s.match(t, ctx)
				a.True(before == after)
				for _, v := range []any{before, s.h.pair, s.h} {
					a.Equal("[redacted]", fmt.Sprintf("%#v", v))
					a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
					raw, err := json.Marshal(v)
					a.NoError(err)
					a.Equal(`"[redacted]"`, string(raw))
				}
			}
			_, err := d.registerRoute(ctx, routeOrder(t, d.route))
			a.ErrorIs(err, errLimit)
			l.route.Close()
			a.True(status(t, l.owner, l.h).canceled)
			a.True(status(t, d.owner, d.h).available)
			a.NoError(d.owner.cancel(d.h))
			for _, s := range []*registrationSide{l, d} {
				state := status(t, s.owner, s.h)
				a.True(state.canceled && !state.available && state.end.complete)
				a.Equal(opMatched, state.end.response)
				a.NoError(<-s.h.settled)
				s.owner.c.mu.Lock()
				a.Nil(s.h.pair.watch)
				a.Nil(s.h.pair.authority)
				a.Nil(s.h.pair.handle)
				s.owner.c.mu.Unlock()
			}
			a.Equal(int32(2), registers.Load())
			a.Zero(paths.Load())
			if !tc.detached {
				chat.lo.message(t, chat.hi)
			}
		})
	}
}
