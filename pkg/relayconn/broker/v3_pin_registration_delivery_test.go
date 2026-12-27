//go:build kamune_v3_integration

package broker

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// Hold the write after remote acceptance. The receive worker must
// correlate the reply without giving the caller a provisional result.
func TestV3PinnedRegistrationEarly(t *testing.T) {
	for _, what := range []string{"ok", "cancel", "disable", "revoke service", "failed write", "deadline", "idle lease"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				release := make(chan error, 1)
				defer close(release)
				f, l, d := registrationClockV3(t, release)
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				if what != "idle lease" {
					l.start(t, registrationCtxV3(t))
					a.NoError(l.await(ctx, l.h, true))
				}
				order, err := d.route.Order(ctx)
				a.NoError(err)
				done := make(chan error, 1)
				var result *v3Handle
				go func() {
					var err error
					result, err = d.registerRoute(ctx, order)
					done <- err
				}()
				synctest.Wait()
				a.Empty(done)
				o := d.owner
				var hidden *v3Handle
				o.c.mu.Lock()
				if what == "idle lease" {
					if live := o.live[1]; live != nil {
						hidden = live.handle
					}
				} else {
					for hidden = range o.results.waiting {
					}
				}
				o.c.mu.Unlock()
				a.NotNil(hidden)
				_, err = o.status(hidden)
				a.ErrorIs(err, errV3Association)
				a.ErrorIs(o.cancel(hidden), errV3Association)
				_, err = o.take(ctx, hidden)
				a.ErrorIs(err, errV3Association)
				var fault error
				switch what {
				case "cancel":
					cancel()
				case "disable", "idle lease":
					d.route.Close()
				case "revoke service":
					d.grant.Close()
				case "failed write":
					fault = io.ErrClosedPipe
				case "deadline":
					time.Sleep(time.Second)
				}
				release <- fault
				err = <-done
				synctest.Wait()
				d.h = hidden
				if what == "ok" {
					a.NoError(err)
					a.Same(hidden, result)
					d.match(t, ctx)
					a.NoError(o.cancel(result))
				} else {
					a.ErrorIs(err, errV3Uncertain)
					a.Nil(result)
					_, err = o.status(hidden)
					a.ErrorIs(err, errV3Association)
				}
				d.released(t)
				if what == "idle lease" {
					a.NoError(<-hidden.settled)
					a.EqualValues(2, d.sentCount())
				} else {
					a.NoError(<-hidden.settled)
					a.True(statusV3(t, l.owner, l.h).available)
				}
				a.Zero(f.l.service.counts().waiting)
			})
		})
	}
}

func TestV3PinnedRegistrationLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, l, d := registrationClockV3(t, nil)
		ctx := registrationCtxV3(t)
		var requests, replies, acks, notices atomic.Int32
		wires := make(chan []byte, 3)
		f.l.n.SetFilter(func(from, to netip.AddrPort, wire []byte) int {
			switch {
			case from == clientAddrV3 && len(wire) == 105:
				if requests.Add(1) <= 2 {
					wires <- bytes.Clone(wire)
				}
			case to == clientAddrV3 && len(wire) == v3RecordCost+v3Prefix+26:
				if replies.Add(1) == 1 {
					return 0
				}
			case from == clientAddrV3 && len(wire) == v3RecordCost+v3Prefix+32:
				if acks.Add(1) == 1 {
					return 0
				}
			case to == clientAddrV3 && len(wire) == v3RecordCost+v3Prefix+45:
				notices.Add(1)
			}
			return 1
		})
		start := time.Now()
		l.start(t, ctx)
		synctest.Wait()
		a.Equal(1, f.l.service.counts().waiting)
		a.Zero(statusV3(t, l.owner, l.h).lease)
		time.Sleep(250 * time.Millisecond)
		synctest.Wait()
		a.Equal(int32(2), requests.Load())
		a.Equal(int32(2), replies.Load())
		first, second := <-wires, <-wires
		a.True(bytes.Equal(first[:v3Header], second[:v3Header]))
		a.EqualValues(1, binary.BigEndian.Uint64(first[v3Header:]))
		a.EqualValues(2, binary.BigEndian.Uint64(second[v3Header:]))
		a.False(bytes.Equal(first[v3RecordHeader:], second[v3RecordHeader:]))
		reg := l.snapshot(t)
		a.EqualValues(1, reg.assoc.register.create)
		a.EqualValues(1, reg.assoc.register.operation)
		a.Equal(start.Add(time.Minute), reg.lease)
		d.start(t, ctx)
		original := l.match(t, ctx)
		d.match(t, ctx)
		time.Sleep(time.Second)
		synctest.Wait()
		a.True(original == l.match(t, ctx))
		a.Equal(int32(2), notices.Load())
		a.Equal(int32(2), acks.Load())
		a.Zero(f.l.service.counts().retries)
		a.Equal(1, f.l.service.counts().matches)
		time.Sleep(time.Until(original.until))
		a.True(statusV3(t, l.owner, l.h).expired)
		l.released(t)
		d.released(t)
	})
}

func TestV3PinnedRegistrationDeliveryDeadline(t *testing.T) {
	for _, tc := range []struct {
		name          string
		dial, initial bool
		wait          time.Duration
	}{
		{"dial", true, true, v3MatchWait},
		{"initial listen", false, true, v3MatchWait},
		{"renewal lost", false, false, time.Minute + v3MatchWait},
	} {
		for _, delta := range []time.Duration{-1, 0, 1} {
			t.Run(tc.name+"/"+delta.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := require.New(t)
					f, l, d := registrationClockV3(t, nil)
					s, other := l, d
					if tc.dial {
						s, other = d, l
					}
					ctx := registrationCtxV3(t)
					target := s.channel.Local
					held := make(chan []byte, 1)
					drop := func(from, to netip.AddrPort, raw []byte) int {
						if from == serverAddrV3 && to == target {
							if len(raw) == v3RecordCost+v3Prefix+45 {
								select {
								case held <- bytes.Clone(raw):
								default:
								}
							}
							return 0
						}
						return 1
					}
					start := time.Now()
					if tc.initial {
						f.l.n.SetFilter(drop)
					}
					s.start(t, ctx)
					synctest.Wait()
					if !tc.initial {
						a.NoError(s.await(ctx, s.h, true))
						f.l.n.SetFilter(drop)
					}
					other.start(t, ctx)
					match := other.match(t, ctx)
					synctest.Wait()
					a.Len(held, 1)
					time.Sleep(time.Until(start.Add(tc.wait + delta)))
					synctest.Wait()
					state := statusV3(t, s.owner, s.h)
					a.Zero(state.lease)
					a.False(state.available)
					a.Equal(delta >= 0, state.end.complete)
					before := s.sentCount()
					f.l.n.SetFilter(nil)
					wire := <-held
					f.l.n.Inject(serverAddrV3, target, wire)
					synctest.Wait()
					after := statusV3(t, s.owner, s.h)
					a.Equal(before+1, s.sentCount())
					if delta < 0 {
						got := s.match(t, ctx)
						a.Equal(start.Add(tc.wait+delta), got.delivery.accepted)
						a.True(got.response.match == match.response.match)
						a.NoError(s.owner.cancel(s.h))
					} else {
						a.False(after.available)
						a.ErrorIs(after.end.cause, errV3Uncertain)
					}
					f.l.n.Inject(serverAddrV3, target, wire)
					synctest.Wait()
					a.Equal(before+1, s.sentCount())
					s.released(t)
				})
			})
		}
	}
}
