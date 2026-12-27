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

type registrationSideV3 struct {
	v3Redacted
	*pinnedV3
	route peer.V3TestBrokerRoute
	h     *v3Handle
}

func (s *registrationSideV3) start(t testing.TB, ctx context.Context) {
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

func (f pairFixtureV3) routes(t testing.TB, reverse bool) (*registrationSideV3, *registrationSideV3) {
	t.Helper()
	left, right := f.listen, f.dial
	if reverse {
		left, right = right, left
	}
	l := f.l.openRoute(t, left, engine.V3TestListen, "192.0.2.80:7410")
	d := f.l.openRoute(t, right, engine.V3TestDial, "192.0.2.81:7411")
	return &registrationSideV3{pinnedV3: l, route: l.routeFor(t, left, right)},
		&registrationSideV3{pinnedV3: d, route: d.routeFor(t, right, left)}
}

func (s *registrationSideV3) checkWaiting(t testing.TB, service *serviceDriverV3, expected [32]byte) {
	t.Helper()
	a := require.New(t)
	r := service.registry
	r.mu.Lock()
	slot := r.waiting[v3RID{value: expected}]
	var seen v3Operation
	if slot != nil {
		seen = slot.serial.origin
	}
	r.mu.Unlock()
	a.NotNil(slot)
	body, err := seen.encode(v3C2S, v3Reuse)
	a.NoError(err)
	defer clear(body)
	a.Len(body, 59)
	a.True(bytes.Equal(body[v3Prefix:v3Prefix+32], expected[:]))
	a.Equal(s.owner.role, body[57])
	a.EqualValues(v3Reuse, body[58])
	a.Zero(seen.instance)
	a.Zero(seen.created)
	a.Zero(seen.expiry)
	o := s.owner
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	task := o.live[s.h.create]
	a.NotNil(task)
	reg := task.change.reg
	a.True(reg.assoc.register.rid == (v3RID{}) && reg.assoc.current.rid == (v3RID{}))
	a.Equal(seen.v3Tuple, reg.assoc.register.v3Tuple)
	a.Zero(reg.sent)
	a.Nil(reg.offer)
	a.Zero(reg.link)
	a.Zero(reg.discovery)
	a.True(s.h.pair.handle == s.h && s.h.pair.permit == nil)
}

func (s *registrationSideV3) match(t testing.TB, ctx context.Context) v3LocalMatch {
	t.Helper()
	a := require.New(t)
	h, o := s.h, s.owner
	a.NoError(s.await(ctx, h, false))
	state := statusV3(t, o, h)
	a.True(state.available && state.end.complete && !state.canceled)
	a.Equal(v3Matched, state.end.response)
	a.NoError(state.end.cause)
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	v, ok := o.results.waiting[h]
	a.True(ok && o.matches(h, v) && v.pair == h.pair)
	a.EqualValues(v3Reuse, v.use)
	a.Zero(v.delivery.inviter)
	a.Zero(v.response.instance)
	a.Zero(v.response.expiry)
	a.Equal(10*time.Second, v.until.Sub(v.delivery.accepted))
	a.Equal(0, o.results.launches)
	return v
}

func (s *registrationSideV3) noRawUse(t testing.TB, ctx context.Context) {
	t.Helper()
	a := require.New(t)
	h, o := s.h, s.owner
	_, err := o.take(ctx, h)
	a.ErrorIs(err, errV3Association)
	o.c.mu.Lock()
	_, err = o.takeLocked(ctx, h)
	o.c.mu.Unlock()
	a.ErrorIs(err, errV3Association)
	_, err = s.launch(ctx, h, o.role)
	a.ErrorIs(err, errV3Association)
	_, _, err = s.share(h)
	a.ErrorIs(err, errV3Association)
	if o.role == v3Listen {
		paths, err := s.listenPaths()
		a.NoError(err)
		t.Cleanup(func() { a.NoError(paths.close(context.WithoutCancel(ctx))) })
		_, err = paths.admit(ctx, s.pinnedV3, h)
		a.ErrorIs(err, errV3Association)
	} else {
		_, err = s.dialPath(ctx, h)
		a.ErrorIs(err, errV3Association)
	}
	_, err = s.serviceID()
	a.NoError(err)
}

func TestV3PinnedRegistrationExchange(t *testing.T) {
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
			f, chat := pairedFixtureV3(t, true, tc.detached)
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
					} else if len(raw) == 105 && raw[5] == v3Record {
						registers.Add(1)
					}
				}
				return 1
			})
			ctx := timedPairCtxV3(t)
			first.start(t, ctx)
			a.NoError(first.await(ctx, first.h, true))
			first.checkWaiting(t, f.l.service, use.RID)
			second.start(t, ctx)
			x, y := l.match(t, ctx), d.match(t, ctx)
			a.True(x.response.match == y.response.match && x.response.ref != y.response.ref)
			a.True(x.response.self == y.response.peer && y.response.self == x.response.peer)
			a.Zero(f.l.service.counts().waiting)
			for _, s := range []*registrationSideV3{l, d} {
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
			_, err := d.registerRoute(ctx, routeOrderV3(t, d.route))
			a.ErrorIs(err, errV3Limit)
			l.route.Close()
			a.True(statusV3(t, l.owner, l.h).canceled)
			a.True(statusV3(t, d.owner, d.h).available)
			a.NoError(d.owner.cancel(d.h))
			for _, s := range []*registrationSideV3{l, d} {
				state := statusV3(t, s.owner, s.h)
				a.True(state.canceled && !state.available && state.end.complete)
				a.Equal(v3Matched, state.end.response)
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
