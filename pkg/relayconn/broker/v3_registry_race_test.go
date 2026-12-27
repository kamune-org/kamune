package broker

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type mutationRaceV3 struct {
	peer registryPeerV3
	op   v3Operation
}

func raceRegistryV3(t testing.TB, calls ...mutationRaceV3) []v3Replies {
	t.Helper()
	wire := make([][]byte, len(calls))
	for i, call := range calls {
		wire[i] = requestWireV3(t, call.peer.client, call.op)
	}
	start, done := make(chan struct{}), make(chan struct{}, len(calls))
	results := make([]v3Replies, len(calls))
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

func TestV3RegistryOneRedemption(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	l := joinRegistryV3(t, r, now, clientAddrV3)
	d1 := joinRegistryV3(t, r, now, otherAddrV3)
	d2 := joinRegistryV3(t, r, now, netip.MustParseAddrPort("192.0.2.1:4000"))
	reg := registerV3(1, v3Listen, v3Once)
	accepted := l.single(t, reg, v3Once)
	dial := redeemV3(reg, accepted, 1)
	results := raceRegistryV3(t, mutationRaceV3{d1, dial}, mutationRaceV3{d2, dial})
	win, lose := 0, 1
	if results[0].sender.result.body.kind == v3Refused {
		win, lose = lose, win
	}
	winner, loser := results[win], results[lose]
	a.EqualValues(v3Matched, winner.sender.result.body.kind)
	a.EqualValues(v3Matched, winner.waiting.result.body.kind)
	a.Equal(winner.sender.result.body.match, winner.waiting.result.body.match)
	a.Equal(refusalV3(dial.v3Tuple, v3Unavailable), loser.sender.result.body)
	a.Zero(loser.waiting)
	a.Len(r.matches, 1)
	a.Equal(2, r.entries.Len())
	a.Empty(r.waiting)
	a.Equal(winner.waiting.result, l.submit(t, reg).sender.result)
	for i, d := range []registryPeerV3{d1, d2} {
		again := d.submit(t, dial)
		a.Equal(results[i].sender.result, again.sender.result)
		a.Zero(again.waiting)
	}
	// Even a client that never starts a path cannot unspend the link.
	now.move(v3MatchWait)
	a.NoError(r.sweep())
	dial.create, dial.operation = 2, 2
	a.EqualValues(v3Unavailable, d1.single(t, dial, v3Once).reason)
	a.Empty(r.instances)
	a.Empty(r.refs)
}

func TestV3RegistryMutationRace(t *testing.T) {
	for _, kind := range []byte{v3Refresh, v3Withdraw} {
		t.Run(fmt.Sprint(kind), func(t *testing.T) {
			a := require.New(t)
			r, now := registryV3(t, registryCapsV3())
			l := joinRegistryV3(t, r, now, clientAddrV3)
			d := joinRegistryV3(t, r, now, otherAddrV3)
			reg := registerV3(1, v3Listen, v3Once)
			accepted := l.single(t, reg, v3Once)
			mutation := mutationV3(kind, reg, accepted, 2)
			dial := redeemV3(reg, accepted, 1)
			now.move(30 * time.Second)
			results := raceRegistryV3(t, mutationRaceV3{l, mutation}, mutationRaceV3{d, dial})
			first, second := results[0].sender.result.body, results[1].sender.result.body
			if first.kind == v3Withdrawn {
				a.EqualValues(v3Withdraw, kind)
				a.Equal(first, l.single(t, mutation, v3Once))
				a.EqualValues(v3Unavailable, second.reason)
				a.Empty(r.matches)
			} else {
				if first.kind == v3Registered {
					a.EqualValues(v3Refresh, kind)
					a.EqualValues(v3Unknown, l.single(t, mutation, v3Once).reason)
				} else {
					a.Equal(refusalV3(mutation.v3Tuple, v3Stale), first)
				}
				a.EqualValues(v3Matched, second.kind)
				a.Equal(accepted.instance, second.instance)
				a.Len(r.matches, 1)
				a.Equal(second.match, l.single(t, reg, v3Once).match)
			}
			a.Empty(r.waiting)
		})
	}
}

func TestV3RegistryExpiry(t *testing.T) {
	for _, event := range []string{"lease", "invitation"} {
		for _, delta := range []time.Duration{-1, 0, 1} {
			t.Run(fmt.Sprintf("%s/%s", event, delta), func(t *testing.T) {
				a := require.New(t)
				limits := registryCapsV3()
				limits.lease.interval = 20 * time.Second
				want := v3Unavailable
				if event == "invitation" {
					limits.lease.invitation = 20 * time.Second
					want = v3Expired
				}
				r, now := registryV3(t, limits)
				l := joinRegistryV3(t, r, now, clientAddrV3)
				d := joinRegistryV3(t, r, now, otherAddrV3)
				reg := registerV3(1, v3Listen, v3Once)
				accepted := l.single(t, reg, v3Once)
				dial := redeemV3(reg, accepted, 1)
				now.move(20*time.Second + delta)
				out := d.submit(t, dial)
				if delta < 0 {
					a.EqualValues(v3Matched, out.sender.result.body.kind)
					// Recovery remains possible after invitation expiry.
					now.move(time.Second)
					a.Equal(out.sender.result, d.submit(t, dial).sender.result)
				} else {
					a.Equal(refusalV3(dial.v3Tuple, want), out.sender.result.body)
					a.Zero(out.waiting)
					a.Empty(r.instances)
				}
				a.Empty(r.waiting)
			})
		}
	}
}

func TestV3RegistryCommitTime(t *testing.T) {
	for _, event := range []string{"listener lease", "listener channel", "dial channel"} {
		t.Run(event, func(t *testing.T) {
			a := require.New(t)
			r, now := registryV3(t, registryCapsV3())
			l := joinRegistryV3(t, r, now, clientAddrV3)
			d := joinRegistryV3(t, r, now, otherAddrV3)
			reg := registerV3(1, v3Listen, v3Once)
			accepted := l.single(t, reg, v3Once)
			dial := redeemV3(reg, accepted, 1)
			raw := requestWireV3(t, d.client, dial)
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
				a.ErrorIs(err, errV3Closed)
				a.Zero(out)
				a.Nil(d.service.ch.keys)
			} else {
				a.NoError(err)
				a.Equal(refusalV3(dial.v3Tuple, v3Unavailable), out.sender.result.body)
				a.Empty(r.waiting)
			}
			a.Empty(r.matches)
		})
	}
}
