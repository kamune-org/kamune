package broker

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func source(i int) netip.AddrPort {
	ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
	return netip.AddrPortFrom(ip, 4500)
}

func TestSetupServiceQuietRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		now := &testClock{source: time.Now}
		s := service(t, now, setupCaps())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		out := make(chan serviceReply)
		a.ErrorIs(s.run(ctx, nil), errLimit)
		go func() { done <- s.run(ctx, out) }()
		synctest.Wait()
		a.ErrorIs(s.run(ctx, out), errStopped)
		waiting := probePeer(t, s, clientAddr)
		waiting.answer(t)
		active := probePeer(t, s, otherAddr)
		peer := active.join(t)
		s.mu.Lock()
		keys := s.entries[waiting.id].partial.attempt.state.pending.keys
		s.mu.Unlock()
		// Cover more than one sweep batch with distinct networks.
		for i := range sweepBatch {
			addr := source(i*256 + 1)
			other := probePeer(t, s, addr)
			other.challenge(t)
			other.send(t, other.c[0], 0)
		}
		check := func(f func()) {
			synctest.Wait()
			s.mu.Lock()
			defer s.mu.Unlock()
			f()
		}
		check(func() {
			a.Equal(budgetCounts{65, 66, 66}, s.quota.total)
			a.NotNil(s.entries[active.id].ready)
		})
		time.Sleep(setupBudget)
		check(func() {
			a.Zero(*keys)
			a.Nil(s.entries[waiting.id].partial)
			a.Nil(s.entries[active.id].ready)
			a.Equal(budgetCounts{0, 1, 66}, s.quota.total)
		})
		// Registry and setup sweeps may run in either order.
		// No new packet is needed for either to retire the channel.
		time.Sleep(hold - setupBudget)
		check(func() {
			a.Empty(s.entries)
			a.Empty(s.reserved)
			a.Zero(s.quota.total)
			a.Zero(s.cookies.keys)
		})
		cancel()
		a.ErrorIs(<-done, context.Canceled)
		a.Nil(peer.service.ch.keys)
		a.Empty(s.registry.byID)
		a.ErrorIs(s.run(t.Context(), out), errStopped)
	})
}

func TestSetupServiceIdentifierLifetime(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	s := service(t, now, setupCaps())
	p := probePeer(t, s, clientAddr)
	peer := p.join(t)
	c := peer.service.ch
	start := now.Now()
	now.move(90 * time.Second)
	// An update to channel activity may win after the setup sweep
	// sampled time and before it obtained the registry lock.
	reply := peer.submit(t, testListener(1))
	s.registry.discard(reply.sender)
	s.mu.Lock()
	err := s.inspect(s.entries[p.id], start)
	s.mu.Unlock()
	a.NoError(err)
	a.NotNil(c.keys)
	now.move(30 * time.Second)
	a.NoError(s.sweep())
	a.Len(s.reserved, 1)
	a.Len(s.entries, 1)
	p.reject(t, p.probe, errConflict)
	p.reject(t, p.c[0], errCookie)
	p.reject(t, p.confirm, errFlight)
	s.registry.detach(c)
	a.NoError(s.sweep())
	a.Empty(s.entries)
	a.Empty(s.reserved)
	a.Empty(s.registry.waiting)
	// The old cookie is inadmissible. A different challenge cannot
	// recover a prior Ready or replay the original authorization.
	newCookie := p.send(t, p.probe, 1)[0]
	a.NotEqual(p.cookie, newCookie)
	p.reject(t, p.c[0], errCookie)
	p.reject(t, p.confirm, errFlight)
	a.Empty(s.registry.byID)
}

func TestSetupServiceAbandoned(t *testing.T) {
	for _, phase := range []string{"incomplete", "conflict", "proof", "confirmed", "lost"} {
		t.Run(phase, func(t *testing.T) {
			a := require.New(t)
			now := newTestClock()
			s := service(t, now, setupCaps())
			p := probePeer(t, s, clientAddr)
			switch phase {
			case "incomplete", "conflict":
				p.challenge(t)
				p.send(t, p.c[0], 0)
				if phase == "conflict" {
					changed := append([]byte(nil), p.c[0]...)
					changed[clientOffset+1]++
					p.reject(t, changed, errConflict)
					a.Nil(s.entries[p.id].partial)
				}
			case "proof":
				p.answer(t)
				p.prove(t)
			case "confirmed", "lost":
				peer := p.join(t)
				if phase == "lost" {
					s.registry.detach(peer.service.ch)
					p.reject(t, p.confirm, errFlight)
				}
			}
			now.move(setupBudget)
			p.reject(t, p.c[1], errFlight)
			p.reject(t, p.probe, errConflict)
			if p.confirm != nil {
				p.reject(t, p.confirm, errFlight)
			}
			if phase == "confirmed" {
				a.Len(s.registry.byID, 1)
				s.registry.detach(s.entries[p.id].channel)
			}
			a.NoError(s.sweep())
			a.Equal(budgetCounts{0, 0, 1}, s.quota.total)
			a.Len(s.reserved, 1)
			now.move(hold - setupBudget - 1)
			p.reject(t, p.probe, errConflict)
			now.move(1)
			a.NoError(s.sweep())
			a.Empty(s.entries)
			a.Empty(s.reserved)
			p.reject(t, p.c[0], errCookie)
		})
	}
}

func TestSetupServiceCompetingConfirmations(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	s := service(t, now, setupCaps())
	p := probePeer(t, s, clientAddr)
	p.answer(t)
	p.prove(t)
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan []byte, 16)
	for range cap(results) {
		wg.Go(func() {
			<-start
			wire, err := s.receive(p.route, p.confirm)
			if err == nil {
				results <- wire[0]
			} else if !errors.Is(err, errRetries) {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	a.Len(results, 1)
	p.ready = <-results
	peer := p.install(t)
	a.Len(s.registry.byID, 1)
	a.Equal(budgetCounts{0, 1, 1}, s.quota.total)
	now.move(time.Second)
	wg.Go(func() { s.registry.detach(peer.service.ch) })
	raw, err := s.receive(p.route, p.confirm)
	wg.Wait()
	if err == nil {
		a.Equal([][]byte{p.ready}, raw)
	} else {
		a.True(errors.Is(err, errClosed) || errors.Is(err, errFlight))
		a.Empty(raw)
	}
	p.reject(t, p.confirm, errFlight)
	a.Empty(s.registry.byID)
	a.Nil(peer.service.ch.keys)
	a.Equal(budgetCounts{0, 0, 1}, s.quota.total)
}

func TestSetupServiceCancelledHandoff(t *testing.T) {
	for _, phase := range []string{"proof", "install", "cached"} {
		t.Run(phase, func(t *testing.T) {
			a := require.New(t)
			now := newTestClock()
			s := service(t, now, setupCaps())
			p := probePeer(t, s, clientAddr)
			p.challenge(t)
			p.send(t, p.c[0], 0)
			send := p.c[1]
			e := s.entries[p.id]
			state := e.partial.attempt.state
			if phase != "proof" {
				p.flight = p.send(t, send, 7)
				p.prove(t)
				send = p.confirm
			}
			if phase == "cached" {
				p.send(t, send, 1)
				now.move(250 * time.Millisecond)
			}
			// Use the same cancellation signal as the timer owner.
			// Trigger only once the transition is in progress.
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s.done = ctx.Done()
			at := now.Now()
			now.source = func() time.Time {
				switch phase {
				case "proof":
					if state.expect == kindConfirm {
						cancel()
					}
				case "install":
					if len(s.registry.byID) > 0 {
						cancel()
					}
				case "cached":
					if s.quota.global.used[replyBytes] >= cookieLen+serverFlight+2*readyLen {
						cancel()
					}
				}
				return at
			}
			p.reject(t, send, errStopped)
			a.True(s.closed)
			a.Empty(s.entries)
			a.Nil(state.pending)
			a.Empty(s.registry.byID)
			a.Zero(s.quota.total)
		})
	}
}
