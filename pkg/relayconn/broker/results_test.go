package broker

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func trackedPairV3(t testing.TB) (ownerPeerV3, ownerPeerV3, *clockV3) {
	t.Helper()
	cfg := registryCapsV3()
	cfg.lease.interval = 20 * time.Second
	r, now := registryV3(t, cfg)
	l, d := ownerPairV3(t, r, now)
	l.owner.results = newResultsV3()
	d.owner.results = newResultsV3()
	return l, d, now
}

func statusV3(t testing.TB, o *v3ClientOwner, h *v3Handle) v3HandleState {
	t.Helper()
	s, err := o.status(h)
	require.New(t).NoError(err)
	return s
}

func TestV3ResultsLeaseAndWithdrawal(t *testing.T) {
	for _, what := range []string{"withdrawn", "refused", "retire", "silence", "stale renewal"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			l, d, now := trackedPairV3(t)
			o := l.owner
			op := listenerV3(1)
			h, grant := l.start(t, op)
			s := statusV3(t, o, h)
			a.False(s.end.complete)
			a.Zero(s.lease)
			l.accept(t, grant.sender)
			<-s.changed
			s = statusV3(t, o, h)
			a.Equal(now.Now().Add(20*time.Second), s.lease)
			if what == "stale renewal" {
				now.move(19 * time.Second)
				refresh, _, err := o.step()
				a.NoError(err)
				op.role = v3Dial
				_, matched := d.start(t, op)
				wire := l.packet(t, matched.waiting)
				l.accept(t, l.send(t, refresh).sender)
				<-s.changed
				s = statusV3(t, o, h)
				a.Zero(s.lease)
				a.False(s.end.complete)
				now.move(2 * time.Second)
				_, err = o.receive(o.route, wire)
				a.NoError(err)
				s = statusV3(t, o, h)
				a.True(s.available)
				a.True(s.end.complete)
				a.Equal(v3Matched, s.end.response)
				a.Equal(v3Register, s.end.request)
				a.NoError(s.end.cause)
				return
			}
			if what == "silence" {
				now.move(20 * time.Second)
				a.Zero(statusV3(t, o, h).lease)
				<-s.changed
				now.move(v3MatchWait)
				s = statusV3(t, o, h)
				a.True(s.end.complete)
				a.ErrorIs(s.end.cause, errV3Uncertain)
				return
			}
			a.NoError(o.cancel(h))
			<-h.done
			<-s.changed
			s = statusV3(t, o, h)
			a.True(s.canceled)
			a.False(s.end.complete)
			a.Zero(s.lease)
			if what == "retire" {
				o.close()
			} else {
				packet, _, err := o.step()
				a.NoError(err)
				if what == "refused" {
					tuple := o.live[h.create].change.reg.assoc.current.v3Tuple
					_, err = o.receive(o.route, l.fakeReply(t, refusalV3(tuple, v3Stale), v3Reuse))
					a.NoError(err)
				} else {
					l.accept(t, l.send(t, packet).sender)
				}
			}
			<-s.changed
			s = statusV3(t, o, h)
			a.True(s.end.complete)
			a.False(s.available)
			if what == "withdrawn" {
				a.NoError(s.end.cause)
				a.Equal(v3Withdraw, s.end.request)
				a.Equal(v3Withdrawn, s.end.response)
			} else {
				a.ErrorIs(s.end.cause, errV3Uncertain)
				if what == "refused" {
					a.Equal(v3Refused, s.end.response)
					a.EqualValues(v3Stale, s.end.reason)
					a.ErrorIs(s.end.cause, errV3Denied)
				}
			}
		})
	}
}

func localWinnerV3(t testing.TB, discovery time.Duration) (*v3ClientOwner, *v3Handle, *clockV3, v3Event) {
	t.Helper()
	a := require.New(t)
	l, d, now := trackedPairV3(t)
	reg := registerV3(1, v3Listen, v3Once)
	reg.expiry = uint64(now.Now().Unix() + 2)
	h, replies := l.start(t, reg)
	grant := l.accept(t, replies.sender)
	req := d.intent(t, redeemV3(reg, grant.response, 1))
	if discovery > 0 {
		req.discovery = now.Now().Add(discovery)
	}
	req.inviter = v3Inviter{present: true}
	req.permit.original = req
	dh, p, err := d.owner.begin(req)
	a.NoError(err)
	matched := d.send(t, p)
	l.accept(t, matched.waiting)
	a.NoError(l.owner.cancel(h))
	a.True(statusV3(t, l.owner, h).canceled)
	got := d.accept(t, matched.sender)
	a.True(got.delivery.inviter.present)
	a.Zero(got.delivery.inviter.digest)
	d.ack(t, got)
	return d.owner, dh, now, got
}

func TestV3ResultsTake(t *testing.T) {
	for _, what := range []string{"ok", "at cutoff", "after", "discovery", "retire", "context", "changed self", "changed destination"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			var discovery time.Duration
			if what == "discovery" {
				discovery = 3 * time.Second
			}
			o, h, clock, ev := localWinnerV3(t, discovery)
			state := statusV3(t, o, h)
			a.True(state.available)
			a.Equal(v3Matched, state.end.response)
			copyOfHandle := *h
			foreign, _, _ := trackedPairV3(t)
			for _, bad := range []struct {
				o *v3ClientOwner
				h *v3Handle
			}{{o, nil}, {o, &copyOfHandle}, {foreign.owner, h}} {
				_, err := bad.o.status(bad.h)
				a.ErrorIs(err, errV3Association)
				_, err = bad.o.take(t.Context(), bad.h)
				a.ErrorIs(err, errV3Association)
				a.ErrorIs(bad.o.cancel(bad.h), errV3Association)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch what {
			case "ok":
				clock.move(10*time.Second - 1)
			case "at cutoff":
				clock.move(10 * time.Second)
			case "after":
				clock.move(10*time.Second + 1)
			case "discovery":
				clock.move(discovery)
			case "retire":
				o.close()
			case "context":
				cancel()
			case "changed self":
				o.c.observed[5]++
			case "changed destination":
				o.policy.broadcasts[ev.response.peer.Addr()] = struct{}{}
			}
			got, err := o.take(ctx, h)
			if what == "ok" {
				a.NoError(err)
				a.Equal(ev.response, got.response)
				a.Equal(ev.delivery, got.delivery)
				a.Equal(time.Nanosecond, got.until.Sub(clock.Now()))
			} else {
				a.Error(err)
				a.Zero(got)
			}
			<-state.changed
			a.False(statusV3(t, o, h).available)
			_, err = o.take(t.Context(), h)
			a.Error(err)
		})
	}
}

func TestV3ResultsCancellationRace(t *testing.T) {
	for range 10 {
		o, h, _, _ := localWinnerV3(t, 0)
		var wg sync.WaitGroup
		var errs [3]error
		wg.Go(func() { errs[0] = o.cancel(h) })
		for i := 1; i < 3; i++ {
			wg.Go(func() { _, errs[i] = o.take(t.Context(), h) })
		}
		wg.Wait()
		var wins int
		for _, err := range errs {
			if err == nil {
				wins++
			}
		}
		a := require.New(t)
		a.Equal(1, wins)
		a.Empty(o.results.waiting)
	}
}

func TestV3ResultsCapacity(t *testing.T) {
	a := require.New(t)
	l, _, clock := trackedPairV3(t)
	o := l.owner
	var first, last *v3Handle
	for i := range v3HandleLimit {
		h, _, err := o.begin(l.intent(t, listenerV3(i+1)))
		a.NoError(err)
		if first == nil {
			first = h
		}
		last = h
		op := examplesV3()[7].op
		op.v3Tuple = o.live[h.create].change.reg.assoc.register.v3Tuple
		op.match.value[2] = byte(i)
		_, err = o.receive(o.route, l.fakeReply(t, op, v3Reuse))
		a.NoError(err)
	}
	a.Empty(o.live)
	a.Len(o.results.waiting, v3HandleLimit)
	a.Len(o.late, v3HandleLimit)
	req := l.intent(t, listenerV3(401))
	_, _, err := o.begin(req)
	a.ErrorIs(err, errV3Limit)
	// Receipt eviction cannot consume the match, or vice versa.
	o.forgetOldest()
	a.NotContains(o.late, first.create)
	a.True(statusV3(t, o, first).available)
	_, err = o.take(t.Context(), last)
	a.NoError(err)
	a.Contains(o.late, last.create)
	h, _, err := o.begin(req)
	a.NoError(err)
	a.True(o.full())
	clock.move(10 * time.Second)
	a.False(o.full())
	a.Empty(o.results.waiting)
	a.Len(o.live, 1)
	a.Same(h, o.live[h.create].handle)
	a.False(statusV3(t, o, first).available)
}

func TestV3ResultsRefusal(t *testing.T) {
	l, _, _ := trackedPairV3(t)
	o := l.owner
	a := require.New(t)
	for reason := byte(0); reason <= 9; reason++ {
		h, _, err := o.begin(l.intent(t, listenerV3(int(reason)+1)))
		a.NoError(err)
		tuple := o.live[h.create].change.reg.assoc.register.v3Tuple
		raw := operationBytesV3(t, refusalV3(tuple, v3Invalid), v3Reuse)
		raw[v3Prefix] = reason
		_, err = o.receive(o.route, sealV3(t, l.service, raw))
		s := statusV3(t, o, h)
		a.True(s.end.complete)
		a.False(s.available)
		a.Equal(v3Register, s.end.request)
		a.Equal(v3Refused, s.end.response)
		a.Equal(reason, s.end.reason)
		switch reason {
		case 0, 9:
			a.ErrorIs(err, errV3Operation)
			a.ErrorIs(s.end.cause, errV3Operation)
		case v3Unknown:
			a.NoError(err)
			a.ErrorIs(s.end.cause, errV3Uncertain)
		default:
			a.NoError(err)
			a.ErrorIs(s.end.cause, errV3Denied)
		}
	}
}
