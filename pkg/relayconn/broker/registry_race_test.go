package broker

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type mutationRace struct {
	peer registryPeer
	op   operation
}

func raceRegistry(t testing.TB, calls ...mutationRace) []serviceReplies {
	t.Helper()
	wire := make([][]byte, len(calls))
	for i, call := range calls {
		wire[i] = requestWire(t, call.peer.client, call.op)
	}
	start, done := make(chan struct{}), make(chan struct{}, len(calls))
	results := make([]serviceReplies, len(calls))
	errs := make([]error, len(calls))
	for i, call := range calls {
		go func() {
			<-start
			p := call.peer
			c := p.service.ch
			results[i], errs[i] = p.r.receive(c, c.route, wire[i])
			done <- struct{}{}
		}()
	}
	close(start)
	for range calls {
		<-done
	}
	for _, err := range errs {
		require.New(t).NoError(err)
	}
	return results
}

func TestRegistryOneRedemption(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	l := joinRegistry(t, r, now, clientAddr)
	d1 := joinRegistry(t, r, now, otherAddr)
	d2 := joinRegistry(t, r, now, netip.MustParseAddrPort("192.0.2.1:4000"))
	reg := testRegister(1, roleListen, useOnce)
	accepted := l.single(t, reg, useOnce)
	dial := redeem(reg, accepted, 1)
	results := raceRegistry(t, mutationRace{d1, dial}, mutationRace{d2, dial})
	win, lose := 0, 1
	if results[0].sender.result.body.kind == opRefused {
		win, lose = lose, win
	}
	winner, loser := results[win], results[lose]
	a.EqualValues(opMatched, winner.sender.result.body.kind)
	a.EqualValues(opMatched, winner.waiting.result.body.kind)
	a.Equal(winner.sender.result.body.match, winner.waiting.result.body.match)
	a.Equal(refusalFor(dial.opTuple, unavailable), loser.sender.result.body)
	a.Zero(loser.waiting)
	a.Len(r.matches, 1)
	a.Equal(2, r.entries.Len())
	a.Empty(r.waiting)
	a.Equal(winner.waiting.result, l.submit(t, reg).sender.result)
	for i, d := range []registryPeer{d1, d2} {
		again := d.submit(t, dial)
		a.Equal(results[i].sender.result, again.sender.result)
		a.Zero(again.waiting)
	}
	// Even a client that never starts a path cannot unspend the link.
	now.move(matchWait)
	a.NoError(r.sweep())
	dial.create, dial.operation = 2, 2
	a.EqualValues(unavailable, d1.single(t, dial, useOnce).reason)
	a.Empty(r.instances)
	a.Empty(r.refs)
}

func TestRegistryMutationRace(t *testing.T) {
	for _, kind := range []byte{opRefresh, opWithdraw} {
		t.Run(fmt.Sprint(kind), func(t *testing.T) {
			a := require.New(t)
			r, now := testRegistry(t, registryCaps())
			l := joinRegistry(t, r, now, clientAddr)
			d := joinRegistry(t, r, now, otherAddr)
			reg := testRegister(1, roleListen, useOnce)
			accepted := l.single(t, reg, useOnce)
			mutation := testMutation(kind, reg, accepted, 2)
			dial := redeem(reg, accepted, 1)
			now.move(30 * time.Second)
			results := raceRegistry(t, mutationRace{l, mutation}, mutationRace{d, dial})
			first, second := results[0].sender.result.body, results[1].sender.result.body
			if first.kind == opWithdrawn {
				a.EqualValues(opWithdraw, kind)
				a.Equal(first, l.single(t, mutation, useOnce))
				a.EqualValues(unavailable, second.reason)
				a.Empty(r.matches)
			} else {
				if first.kind == opRegistered {
					a.EqualValues(opRefresh, kind)
					a.EqualValues(unknown, l.single(t, mutation, useOnce).reason)
				} else {
					a.Equal(refusalFor(mutation.opTuple, stale), first)
				}
				a.EqualValues(opMatched, second.kind)
				a.Equal(accepted.instance, second.instance)
				a.Len(r.matches, 1)
				a.Equal(second.match, l.single(t, reg, useOnce).match)
			}
			a.Empty(r.waiting)
		})
	}
}

func TestRegistryExpiry(t *testing.T) {
	for _, event := range []string{"lease", "invitation"} {
		for _, delta := range []time.Duration{-1, 0, 1} {
			t.Run(fmt.Sprintf("%s/%s", event, delta), func(t *testing.T) {
				a := require.New(t)
				limits := registryCaps()
				limits.lease.interval = 20 * time.Second
				want := unavailable
				if event == "invitation" {
					limits.lease.invitation = 20 * time.Second
					want = expired
				}
				r, now := testRegistry(t, limits)
				l := joinRegistry(t, r, now, clientAddr)
				d := joinRegistry(t, r, now, otherAddr)
				reg := testRegister(1, roleListen, useOnce)
				accepted := l.single(t, reg, useOnce)
				dial := redeem(reg, accepted, 1)
				now.move(20*time.Second + delta)
				out := d.submit(t, dial)
				if delta < 0 {
					a.EqualValues(opMatched, out.sender.result.body.kind)
					// Recovery remains possible after invitation expiry.
					now.move(time.Second)
					a.Equal(out.sender.result, d.submit(t, dial).sender.result)
				} else {
					a.Equal(refusalFor(dial.opTuple, want), out.sender.result.body)
					a.Zero(out.waiting)
					a.Empty(r.instances)
				}
				a.Empty(r.waiting)
			})
		}
	}
}

func TestRegistryCommitTime(t *testing.T) {
	for _, event := range []string{"listener lease", "listener channel", "dial channel"} {
		t.Run(event, func(t *testing.T) {
			a := require.New(t)
			r, now := testRegistry(t, registryCaps())
			l := joinRegistry(t, r, now, clientAddr)
			d := joinRegistry(t, r, now, otherAddr)
			reg := testRegister(1, roleListen, useOnce)
			accepted := l.single(t, reg, useOnce)
			dial := redeem(reg, accepted, 1)
			raw := requestWire(t, d.client, dial)
			start := now.Now()
			switch event {
			case "listener channel":
				l.service.ch.limits.age = 60
			case "dial channel":
				d.service.ch.limits.age = 60
			}
			// The service samples receipt and candidate admission,
			// checks the record twice,
			// validates it and locks both owners. Advance exactly at
			// the next sample, after the fresh IDs have been drawn.
			calls := 0
			now.source = func() time.Time {
				calls++
				if calls >= 7 {
					return start.Add(time.Minute)
				}
				return start.Add(time.Minute - 1)
			}
			out, err := r.receive(d.service.ch, d.service.ch.route, raw)
			a.GreaterOrEqual(calls, 7)
			if event == "dial channel" {
				a.ErrorIs(err, errClosed)
				a.Zero(out)
				a.Nil(d.service.ch.keys)
			} else {
				a.NoError(err)
				a.Equal(refusalFor(dial.opTuple, unavailable), out.sender.result.body)
				a.Empty(r.waiting)
			}
			a.Empty(r.matches)
		})
	}
}
