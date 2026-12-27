package broker

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
)

func TestV3SetupServiceConfiguration(t *testing.T) {
	a := require.New(t)
	now := timeV3()
	key := deploymentV3(t).Broker()
	l := setupCapsV3()
	_, err := newSetupServiceV3(now, serverAddrV3, 0, key, l)
	a.ErrorIs(err, errV3Source)
	_, err = newSetupServiceV3(now, serverAddrV3, 1, peercred.BrokerSigner{}, l)
	a.ErrorIs(err, errV3Identity)
	_, err = newSetupServiceV3(&clockV3{}, serverAddrV3, 1, key, l)
	a.ErrorIs(err, errV3Clock)
	l.service.channels++
	_, err = newSetupServiceV3(now, serverAddrV3, 1, key, l)
	a.ErrorIs(err, errV3Limit)
}

func TestV3SetupServicePressure(t *testing.T) {
	a := require.New(t)
	now := timeV3()
	l := setupCapsV3()
	l.source = v3Counts{1, 1, 2}
	l.ip[v3ProbeWork] = 3
	l.ip[v3FragmentWork] = 4
	s := serviceV3(t, now, l)
	p := probePeerV3(t, s, clientAddrV3)
	q := probePeerV3(t, s, otherAddrV3)
	p.challenge(t)
	q.challenge(t)
	p.send(t, p.c[1], 0)
	q.reject(t, q.c[0], errV3Limit)
	a.Len(s.entries, 1)
	a.EqualValues(0, s.quota.global.used[v3SignWork])
	bad := bytes.Clone(p.c[0])
	bad[49]++
	p.reject(t, bad, errV3Cookie)
	p.reject(t, bad, errV3Cookie)
	p.reject(t, p.c[0], errV3Limit)
	p.reject(t, p.probe, errV3Conflict)
	q.reject(t, q.probe, errV3Limit)
	a.EqualValues(0, s.quota.global.used[v3SignWork])
	now.move(time.Second)
	p.flight = p.send(t, p.c[0], 7)
	p.prove(t)
	p.ready = p.send(t, p.confirm, 1)[0]
	installed := p.install(t)
	a.EqualValues(1, s.quota.global.used[v3SignWork])
	q.reject(t, q.c[1], errV3Limit)
	s.registry.detach(installed.service.ch)
	a.NoError(s.sweep())
	q.send(t, q.c[1], 0)
	a.Equal(v3Counts{1, 1, 2}, s.quota.total)
	now.move(v3SetupBudget)
	a.NoError(s.sweep())
	x := probePeerV3(t, s, clientAddrV3)
	x.challenge(t)
	x.reject(t, x.c[1], errV3Limit)
	a.Equal(v3Counts{0, 0, 2}, s.quota.total)
	a.Empty(s.registry.byID)
}

func TestV3SetupServiceWorkBeforeOutput(t *testing.T) {
	a := require.New(t)
	now := timeV3()
	l := setupCapsV3()
	l.ip[v3ReplyBytes] = v3ServerFlight
	l.ip[v3ConfirmWork] = 2
	s := serviceV3(t, now, l)
	p := probePeerV3(t, s, clientAddrV3)
	p.challenge(t)
	p.send(t, p.c[0], 0)
	// The Cookie has consumed part of this window. Even the first
	// proof must fit before any key exchange or signature work.
	p.reject(t, p.c[1], errV3Limit)
	e := s.entries[p.id]
	a.EqualValues(1, e.partial.attempt.state.in.seen)
	a.Nil(e.partial.attempt.state.pending)
	a.Zero(s.quota.global.used[v3SignWork])
	now.move(time.Second)
	p.flight = p.send(t, p.c[1], 7)
	p.prove(t)
	a.EqualValues(1, s.quota.global.used[v3SignWork])
	now.move(250 * time.Millisecond)
	p.reject(t, p.c[1], errV3Limit)
	a.Equal(1, e.partial.attempt.state.sends)
	p.reject(t, p.confirm, errV3Limit)
	a.Empty(s.registry.byID)
	a.NotNil(e.partial.attempt.state.pending.ready)
	bad := bytes.Clone(p.confirm)
	bad[v3Header]++
	p.reject(t, bad, errV3Finished)
	p.reject(t, p.confirm, errV3Limit)
	now.move(time.Second)
	p.ready = p.send(t, p.confirm, 1)[0]
	a.Len(s.registry.byID, 1)
	a.EqualValues(0, s.quota.global.used[v3SignWork])
	now.move(250 * time.Millisecond)
	p.reject(t, bad, errV3Finished)
	p.reject(t, p.confirm, errV3Limit)
	a.Equal(1, e.ready.sends)
	now.move(time.Second)
	a.Equal(p.ready, p.send(t, p.confirm, 1)[0])
	a.Equal(2, e.ready.sends)
}

func TestV3SetupServiceRotationAndRestart(t *testing.T) {
	a := require.New(t)
	now := timeV3()
	s := serviceV3(t, now, setupCapsV3())
	p := probePeerV3(t, s, clientAddrV3)
	p.challenge(t)
	// Select one B. A newer challenge for this P cannot be mixed in.
	now.move(time.Second)
	second := p.send(t, p.probe, 1)[0]
	a.NotEqual(p.cookie, second)
	p.send(t, p.c[1], 0)
	p.flight = p.send(t, p.c[0], 7)
	p.prove(t)
	now.move(250 * time.Millisecond)
	mixed := bytes.Clone(p.c[0])
	copy(mixed[v3Header:v3CookieLen], second[v3Header:])
	p.reject(t, mixed, errV3Conflict)
	a.Equal(p.flight, p.send(t, p.c[0], 7))
	s.close()
	p.reject(t, p.probe, errV3Stopped)
	s = serviceV3(t, now, setupCapsV3())
	p.s = s
	p.reject(t, p.c[0], errV3Cookie)
	p.reject(t, p.confirm, errV3Flight)
	a.Empty(s.entries)
	// Even a valid new challenge for the same P creates an
	// independent S. The prior F cannot install anything.
	b := p.send(t, p.probe, 1)[0]
	for _, c := range p.c {
		copy(c[v3Header:v3CookieLen], b[v3Header:])
	}
	p.send(t, p.c[1], 0)
	fresh := p.send(t, p.c[0], 7)
	a.NotEqual(p.flight, fresh)
	p.reject(t, p.confirm, errV3Finished)
	a.Empty(s.registry.byID)
}

func TestV3SetupServiceCommitCutoff(t *testing.T) {
	a := require.New(t)
	for _, event := range []string{"setup", "idle", "failed"} {
		now := timeV3()
		s := serviceV3(t, now, setupCapsV3())
		if event == "idle" {
			s.limits.idle = 1
		}
		p := probePeerV3(t, s, clientAddrV3)
		p.answer(t)
		p.prove(t)
		e := s.entries[p.id]
		keys := e.partial.attempt.state.pending.keys
		before := now.Now()
		after := before.Add(v3SetupBudget)
		if event == "idle" {
			after = before.Add(time.Second)
		}
		if event == "failed" {
			s.registry.limits.channels = 0
		}
		// Advance between insertion under the registry lock and
		// final publication. No other goroutine observes that entry.
		now.source = func() time.Time {
			if len(s.registry.byID) != 0 {
				return after
			}
			return before
		}
		if event == "failed" {
			p.reject(t, p.confirm, errV3Limit)
		} else {
			p.reject(t, p.confirm, errV3Expired)
		}
		a.Empty(s.registry.byID)
		a.Empty(s.registry.history.channels)
		a.Nil(e.ready)
		a.Nil(e.channel)
		a.Nil(e.partial)
		a.Zero(*keys)
		a.Equal(v3Counts{0, 0, 1}, s.quota.total)
	}
}

func TestV3SetupServiceFatalFailure(t *testing.T) {
	for _, phase := range []string{"rollback", "registry", "silent"} {
		t.Run(phase, func(t *testing.T) {
			a := require.New(t)
			now := timeV3()
			s := serviceV3(t, now, setupCapsV3())
			p := probePeerV3(t, s, clientAddrV3)
			peer := p.join(t)
			q := probePeerV3(t, s, netip.AddrPortFrom(otherAddrV3.Addr(), 5001))
			q.answer(t)
			keys := s.entries[q.id].partial.attempt.state.pending.keys
			switch phase {
			case "registry":
				s.registry.shutdown()
				q.reject(t, q.c[1], errV3Stopped)
			case "silent":
				now.move(-time.Second)
				a.ErrorIs(s.sweep(), errV3Clock)
			default:
				now.move(-time.Nanosecond)
				q.reject(t, q.c[1], errV3Clock)
			}
			a.Zero(*keys)
			a.Nil(peer.service.ch.keys)
			a.Zero(s.cookies.keys)
			a.Empty(s.entries)
			a.Empty(s.reserved)
			a.Zero(s.quota.total)
			a.True(s.closed)
			a.True(s.registry.closed)
		})
	}
}
