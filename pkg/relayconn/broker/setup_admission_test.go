package broker

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
)

func TestSetupServiceConfiguration(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	key := testDeployment(t).Broker()
	l := setupCaps()
	_, err := newSetupService(now, serverAddr, 0, key, l)
	a.ErrorIs(err, errSource)
	_, err = newSetupService(now, serverAddr, 1, peercred.BrokerSigner{}, l)
	a.ErrorIs(err, errIdentity)
	_, err = newSetupService(&testClock{}, serverAddr, 1, key, l)
	a.ErrorIs(err, errClock)
	l.service.channels++
	_, err = newSetupService(now, serverAddr, 1, key, l)
	a.ErrorIs(err, errLimit)
}

func TestSetupServicePressure(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	l := setupCaps()
	l.source = budgetCounts{1, 1, 2}
	l.ip[probeWork] = 3
	l.ip[fragmentWork] = 4
	s := service(t, now, l)
	p := probePeer(t, s, clientAddr)
	q := probePeer(t, s, otherAddr)
	p.challenge(t)
	q.challenge(t)
	p.send(t, p.c[1], 0)
	q.reject(t, q.c[0], errLimit)
	a.Len(s.entries, 1)
	a.EqualValues(0, s.quota.global.used[signWork])
	bad := bytes.Clone(p.c[0])
	bad[49]++
	p.reject(t, bad, errCookie)
	p.reject(t, bad, errCookie)
	p.reject(t, p.c[0], errLimit)
	p.reject(t, p.probe, errConflict)
	q.reject(t, q.probe, errLimit)
	a.EqualValues(0, s.quota.global.used[signWork])
	now.move(time.Second)
	p.flight = p.send(t, p.c[0], 7)
	p.prove(t)
	p.ready = p.send(t, p.confirm, 1)[0]
	installed := p.install(t)
	a.EqualValues(1, s.quota.global.used[signWork])
	q.reject(t, q.c[1], errLimit)
	s.registry.detach(installed.service.ch)
	a.NoError(s.sweep())
	q.send(t, q.c[1], 0)
	a.Equal(budgetCounts{1, 1, 2}, s.quota.total)
	now.move(setupBudget)
	a.NoError(s.sweep())
	x := probePeer(t, s, clientAddr)
	x.challenge(t)
	x.reject(t, x.c[1], errLimit)
	a.Equal(budgetCounts{0, 0, 2}, s.quota.total)
	a.Empty(s.registry.byID)
}

func TestSetupServiceWorkBeforeOutput(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	l := setupCaps()
	l.ip[replyBytes] = serverFlight
	l.ip[confirmWork] = 2
	s := service(t, now, l)
	p := probePeer(t, s, clientAddr)
	p.challenge(t)
	p.send(t, p.c[0], 0)
	// The Cookie has consumed part of this window. Even the first
	// proof must fit before any key exchange or signature work.
	p.reject(t, p.c[1], errLimit)
	e := s.entries[p.id]
	a.EqualValues(1, e.partial.attempt.state.in.seen)
	a.Nil(e.partial.attempt.state.pending)
	a.Zero(s.quota.global.used[signWork])
	now.move(time.Second)
	p.flight = p.send(t, p.c[1], 7)
	p.prove(t)
	a.EqualValues(1, s.quota.global.used[signWork])
	now.move(250 * time.Millisecond)
	p.reject(t, p.c[1], errLimit)
	a.Equal(1, e.partial.attempt.state.sends)
	p.reject(t, p.confirm, errLimit)
	a.Empty(s.registry.byID)
	a.NotNil(e.partial.attempt.state.pending.ready)
	bad := bytes.Clone(p.confirm)
	bad[headerSize]++
	p.reject(t, bad, errFinished)
	p.reject(t, p.confirm, errLimit)
	now.move(time.Second)
	p.ready = p.send(t, p.confirm, 1)[0]
	a.Len(s.registry.byID, 1)
	a.EqualValues(0, s.quota.global.used[signWork])
	now.move(250 * time.Millisecond)
	p.reject(t, bad, errFinished)
	p.reject(t, p.confirm, errLimit)
	a.Equal(1, e.ready.sends)
	now.move(time.Second)
	a.Equal(p.ready, p.send(t, p.confirm, 1)[0])
	a.Equal(2, e.ready.sends)
}

func TestSetupServiceRotationAndRestart(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	s := service(t, now, setupCaps())
	p := probePeer(t, s, clientAddr)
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
	copy(mixed[headerSize:cookieLen], second[headerSize:])
	p.reject(t, mixed, errConflict)
	a.Equal(p.flight, p.send(t, p.c[0], 7))
	s.close()
	p.reject(t, p.probe, errStopped)
	s = service(t, now, setupCaps())
	p.s = s
	p.reject(t, p.c[0], errCookie)
	p.reject(t, p.confirm, errFlight)
	a.Empty(s.entries)
	// Even a valid new challenge for the same P creates an
	// independent S. The prior F cannot install anything.
	b := p.send(t, p.probe, 1)[0]
	for _, c := range p.c {
		copy(c[headerSize:cookieLen], b[headerSize:])
	}
	p.send(t, p.c[1], 0)
	fresh := p.send(t, p.c[0], 7)
	a.NotEqual(p.flight, fresh)
	p.reject(t, p.confirm, errFinished)
	a.Empty(s.registry.byID)
}

func TestSetupServiceCommitCutoff(t *testing.T) {
	a := require.New(t)
	for _, event := range []string{"setup", "idle", "failed"} {
		now := newTestClock()
		s := service(t, now, setupCaps())
		if event == "idle" {
			s.limits.idle = 1
		}
		p := probePeer(t, s, clientAddr)
		p.answer(t)
		p.prove(t)
		e := s.entries[p.id]
		keys := e.partial.attempt.state.pending.keys
		before := now.Now()
		after := before.Add(setupBudget)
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
			p.reject(t, p.confirm, errLimit)
		} else {
			p.reject(t, p.confirm, errExpired)
		}
		a.Empty(s.registry.byID)
		a.Empty(s.registry.history.channels)
		a.Nil(e.ready)
		a.Nil(e.channel)
		a.Nil(e.partial)
		a.Zero(*keys)
		a.Equal(budgetCounts{0, 0, 1}, s.quota.total)
	}
}

func TestSetupServiceFatalFailure(t *testing.T) {
	for _, phase := range []string{"rollback", "registry", "silent"} {
		t.Run(phase, func(t *testing.T) {
			a := require.New(t)
			now := newTestClock()
			s := service(t, now, setupCaps())
			p := probePeer(t, s, clientAddr)
			peer := p.join(t)
			q := probePeer(t, s, netip.AddrPortFrom(otherAddr.Addr(), 5001))
			q.answer(t)
			keys := s.entries[q.id].partial.attempt.state.pending.keys
			switch phase {
			case "registry":
				s.registry.shutdown()
				q.reject(t, q.c[1], errStopped)
			case "silent":
				now.move(-time.Second)
				a.ErrorIs(s.sweep(), errClock)
			default:
				now.move(-time.Nanosecond)
				q.reject(t, q.c[1], errClock)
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
