package broker

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func trackedPair(t testing.TB) (ownerPeer, ownerPeer, *testClock) {
	t.Helper()
	cfg := registryCaps()
	cfg.lease.interval = 20 * time.Second
	r, now := testRegistry(t, cfg)
	l, d := ownerPair(t, r, now)
	l.owner.results = newResults()
	d.owner.results = newResults()
	return l, d, now
}

func status(t testing.TB, o *clientOwner, h *registrationHandle) handleState {
	t.Helper()
	s, err := o.status(h)
	require.New(t).NoError(err)
	return s
}

func TestResultsLeaseAndWithdrawal(t *testing.T) {
	for _, what := range []string{"withdrawn", "refused", "retire", "silence", "stale renewal"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			l, d, now := trackedPair(t)
			o := l.owner
			op := testListener(1)
			h, grant := l.start(t, op)
			s := status(t, o, h)
			a.False(s.end.complete)
			a.Zero(s.lease)
			l.accept(t, grant.sender)
			<-s.changed
			s = status(t, o, h)
			a.Equal(now.Now().Add(20*time.Second), s.lease)
			if what == "stale renewal" {
				now.move(19 * time.Second)
				refresh, _, err := o.step()
				a.NoError(err)
				op.role = roleDial
				_, matched := d.start(t, op)
				wire := l.packet(t, matched.waiting)
				l.accept(t, l.send(t, refresh).sender)
				<-s.changed
				s = status(t, o, h)
				a.Zero(s.lease)
				a.False(s.end.complete)
				now.move(2 * time.Second)
				_, err = o.receive(o.route, wire)
				a.NoError(err)
				s = status(t, o, h)
				a.True(s.available)
				a.True(s.end.complete)
				a.Equal(opMatched, s.end.response)
				a.Equal(opRegister, s.end.request)
				a.NoError(s.end.cause)
				return
			}
			if what == "silence" {
				now.move(20 * time.Second)
				a.Zero(status(t, o, h).lease)
				<-s.changed
				now.move(matchWait)
				s = status(t, o, h)
				a.True(s.end.complete)
				a.ErrorIs(s.end.cause, errUncertain)
				return
			}
			a.NoError(o.cancel(h))
			<-h.done
			<-s.changed
			s = status(t, o, h)
			a.True(s.canceled)
			a.False(s.end.complete)
			a.Zero(s.lease)
			if what == "retire" {
				o.close()
			} else {
				packet, _, err := o.step()
				a.NoError(err)
				if what == "refused" {
					tuple := o.live[h.create].change.reg.assoc.current.opTuple
					_, err = o.receive(o.route, l.fakeReply(t, refusalFor(tuple, stale), useReusable))
					a.NoError(err)
				} else {
					l.accept(t, l.send(t, packet).sender)
				}
			}
			<-s.changed
			s = status(t, o, h)
			a.True(s.end.complete)
			a.False(s.available)
			if what == "withdrawn" {
				a.NoError(s.end.cause)
				a.Equal(opWithdraw, s.end.request)
				a.Equal(opWithdrawn, s.end.response)
			} else {
				a.ErrorIs(s.end.cause, errUncertain)
				if what == "refused" {
					a.Equal(opRefused, s.end.response)
					a.EqualValues(stale, s.end.reason)
					a.ErrorIs(s.end.cause, errDenied)
				}
			}
		})
	}
}

func localWinner(t testing.TB, discovery time.Duration) (*clientOwner, *registrationHandle, *testClock, channelEvent) {
	t.Helper()
	a := require.New(t)
	l, d, now := trackedPair(t)
	reg := testRegister(1, roleListen, useOnce)
	reg.expiry = uint64(now.Now().Unix() + 2)
	h, replies := l.start(t, reg)
	grant := l.accept(t, replies.sender)
	req := d.intent(t, redeem(reg, grant.response, 1))
	if discovery > 0 {
		req.discovery = now.Now().Add(discovery)
	}
	req.inviter = inviter{present: true}
	req.permit.original = req
	dh, p, err := d.owner.begin(req)
	a.NoError(err)
	matched := d.send(t, p)
	l.accept(t, matched.waiting)
	a.NoError(l.owner.cancel(h))
	a.True(status(t, l.owner, h).canceled)
	got := d.accept(t, matched.sender)
	a.True(got.delivery.inviter.present)
	a.Zero(got.delivery.inviter.digest)
	d.ack(t, got)
	return d.owner, dh, now, got
}

func TestResultsTake(t *testing.T) {
	for _, what := range []string{"ok", "at cutoff", "after", "discovery", "retire", "context", "changed self", "changed destination"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			var discovery time.Duration
			if what == "discovery" {
				discovery = 3 * time.Second
			}
			o, h, clock, ev := localWinner(t, discovery)
			state := status(t, o, h)
			a.True(state.available)
			a.Equal(opMatched, state.end.response)
			copyOfHandle := *h
			foreign, _, _ := trackedPair(t)
			for _, bad := range []struct {
				o *clientOwner
				h *registrationHandle
			}{{o, nil}, {o, &copyOfHandle}, {foreign.owner, h}} {
				_, err := bad.o.status(bad.h)
				a.ErrorIs(err, errAssociation)
				_, err = bad.o.take(t.Context(), bad.h)
				a.ErrorIs(err, errAssociation)
				a.ErrorIs(bad.o.cancel(bad.h), errAssociation)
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
			a.False(status(t, o, h).available)
			_, err = o.take(t.Context(), h)
			a.Error(err)
		})
	}
}

func TestResultsCancellationRace(t *testing.T) {
	for range 10 {
		o, h, _, _ := localWinner(t, 0)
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

func TestResultsCapacity(t *testing.T) {
	a := require.New(t)
	l, _, clock := trackedPair(t)
	o := l.owner
	var first, last *registrationHandle
	for i := range handleLimit {
		h, _, err := o.begin(l.intent(t, testListener(i+1)))
		a.NoError(err)
		if first == nil {
			first = h
		}
		last = h
		op := examples()[7].op
		op.opTuple = o.live[h.create].change.reg.assoc.register.opTuple
		op.match.value[2] = byte(i)
		_, err = o.receive(o.route, l.fakeReply(t, op, useReusable))
		a.NoError(err)
	}
	a.Empty(o.live)
	a.Len(o.results.waiting, handleLimit)
	a.Len(o.late, handleLimit)
	req := l.intent(t, testListener(401))
	_, _, err := o.begin(req)
	a.ErrorIs(err, errLimit)
	// Receipt eviction cannot consume the match, or vice versa.
	o.forgetOldest()
	a.NotContains(o.late, first.create)
	a.True(status(t, o, first).available)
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
	a.False(status(t, o, first).available)
}

func TestResultsRefusal(t *testing.T) {
	l, _, _ := trackedPair(t)
	o := l.owner
	a := require.New(t)
	for reason := byte(0); reason <= 9; reason++ {
		h, _, err := o.begin(l.intent(t, testListener(int(reason)+1)))
		a.NoError(err)
		tuple := o.live[h.create].change.reg.assoc.register.opTuple
		raw := operationBytes(t, refusalFor(tuple, invalid), useReusable)
		raw[operationPrefix] = reason
		_, err = o.receive(o.route, seal(t, l.service, raw))
		s := status(t, o, h)
		a.True(s.end.complete)
		a.False(s.available)
		a.Equal(opRegister, s.end.request)
		a.Equal(opRefused, s.end.response)
		a.Equal(reason, s.end.reason)
		switch reason {
		case 0, 9:
			a.ErrorIs(err, errOperation)
			a.ErrorIs(s.end.cause, errOperation)
		case unknown:
			a.NoError(err)
			a.ErrorIs(s.end.cause, errUncertain)
		default:
			a.NoError(err)
			a.ErrorIs(s.end.cause, errDenied)
		}
	}
}
