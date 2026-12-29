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

func sourceV3(i int) netip.AddrPort {
	ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
	return netip.AddrPortFrom(ip, 4500)
}

func TestV3SetupServiceQuietRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		now := &clockV3{source: time.Now}
		s := serviceV3(t, now, setupCapsV3())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		out := make(chan v3Reply)
		a.ErrorIs(s.run(ctx, nil), errV3Limit)
		go func() { done <- s.run(ctx, out) }()
		synctest.Wait()
		a.ErrorIs(s.run(ctx, out), errV3Stopped)
		waiting := probePeerV3(t, s, clientAddrV3)
		waiting.answer(t)
		active := probePeerV3(t, s, otherAddrV3)
		peer := active.join(t)
		s.mu.Lock()
		keys := s.entries[waiting.id].partial.attempt.state.pending.keys
		s.mu.Unlock()
		// Cover more than one sweep batch with distinct networks.
		for i := range v3SweepBatch {
			addr := sourceV3(i*256 + 1)
			other := probePeerV3(t, s, addr)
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
			a.Equal(v3Counts{65, 66, 66}, s.quota.total)
			a.NotNil(s.entries[active.id].ready)
		})
		time.Sleep(v3SetupBudget)
		check(func() {
			a.Zero(*keys)
			a.Nil(s.entries[waiting.id].partial)
			a.Nil(s.entries[active.id].ready)
			a.Equal(v3Counts{0, 1, 66}, s.quota.total)
		})
		// Registry and setup sweeps may run in either order.
		// No new packet is needed for either to retire the channel.
		time.Sleep(v3Hold - v3SetupBudget)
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
		a.ErrorIs(s.run(t.Context(), out), errV3Stopped)
	})
}

func TestV3SetupServiceIdentifierLifetime(t *testing.T) {
	a := require.New(t)
	now := timeV3()
	s := serviceV3(t, now, setupCapsV3())
	p := probePeerV3(t, s, clientAddrV3)
	peer := p.join(t)
	c := peer.service.ch
	start := now.Now()
	now.move(90 * time.Second)
	// An update to channel activity may win after the setup sweep
	// sampled time and before it obtained the registry lock.
	reply := peer.submit(t, listenerV3(1))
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
	p.reject(t, p.probe, errV3Conflict)
	p.reject(t, p.c[0], errV3Cookie)
	p.reject(t, p.confirm, errV3Flight)
	s.registry.detach(c)
	a.NoError(s.sweep())
	a.Empty(s.entries)
	a.Empty(s.reserved)
	a.Empty(s.registry.waiting)
	// The old cookie is inadmissible. A different challenge cannot
	// recover a prior Ready or replay the original authorization.
	newCookie := p.send(t, p.probe, 1)[0]
	a.NotEqual(p.cookie, newCookie)
	p.reject(t, p.c[0], errV3Cookie)
	p.reject(t, p.confirm, errV3Flight)
	a.Empty(s.registry.byID)
}

func TestV3SetupServiceAbandoned(t *testing.T) {
	for _, phase := range []string{"incomplete", "conflict", "proof", "confirmed", "lost"} {
		t.Run(phase, func(t *testing.T) {
			a := require.New(t)
			now := timeV3()
			s := serviceV3(t, now, setupCapsV3())
			p := probePeerV3(t, s, clientAddrV3)
			switch phase {
			case "incomplete", "conflict":
				p.challenge(t)
				p.send(t, p.c[0], 0)
				if phase == "conflict" {
					changed := append([]byte(nil), p.c[0]...)
					changed[v3COffset+1]++
					p.reject(t, changed, errV3Conflict)
					a.Nil(s.entries[p.id].partial)
				}
			case "proof":
				p.answer(t)
				p.prove(t)
			case "confirmed", "lost":
				peer := p.join(t)
				if phase == "lost" {
					s.registry.detach(peer.service.ch)
					p.reject(t, p.confirm, errV3Flight)
				}
			}
			now.move(v3SetupBudget)
			p.reject(t, p.c[1], errV3Flight)
			p.reject(t, p.probe, errV3Conflict)
			if p.confirm != nil {
				p.reject(t, p.confirm, errV3Flight)
			}
			if phase == "confirmed" {
				a.Len(s.registry.byID, 1)
				s.registry.detach(s.entries[p.id].channel)
			}
			a.NoError(s.sweep())
			a.Equal(v3Counts{0, 0, 1}, s.quota.total)
			a.Len(s.reserved, 1)
			now.move(v3Hold - v3SetupBudget - 1)
			p.reject(t, p.probe, errV3Conflict)
			now.move(1)
			a.NoError(s.sweep())
			a.Empty(s.entries)
			a.Empty(s.reserved)
			p.reject(t, p.c[0], errV3Cookie)
		})
	}
}

func TestV3SetupServiceCompetingConfirmations(t *testing.T) {
	a := require.New(t)
	now := timeV3()
	s := serviceV3(t, now, setupCapsV3())
	p := probePeerV3(t, s, clientAddrV3)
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
			} else if !errors.Is(err, errV3Retries) {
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
	a.Equal(v3Counts{0, 1, 1}, s.quota.total)
	now.move(time.Second)
	wg.Go(func() { s.registry.detach(peer.service.ch) })
	raw, err := s.receive(p.route, p.confirm)
	wg.Wait()
	if err == nil {
		a.Equal([][]byte{p.ready}, raw)
	} else {
		a.True(errors.Is(err, errV3Closed) || errors.Is(err, errV3Flight))
		a.Empty(raw)
	}
	p.reject(t, p.confirm, errV3Flight)
	a.Empty(s.registry.byID)
	a.Nil(peer.service.ch.keys)
	a.Equal(v3Counts{0, 0, 1}, s.quota.total)
}

func TestV3SetupServiceCancelledHandoff(t *testing.T) {
	for _, phase := range []string{"proof", "install", "cached"} {
		t.Run(phase, func(t *testing.T) {
			a := require.New(t)
			now := timeV3()
			s := serviceV3(t, now, setupCapsV3())
			p := probePeerV3(t, s, clientAddrV3)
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
					if state.expect == v3Confirm {
						cancel()
					}
				case "install":
					if len(s.registry.byID) > 0 {
						cancel()
					}
				case "cached":
					if s.quota.global.used[v3ReplyBytes] >= v3CookieLen+v3ServerFlight+2*v3ReadyLen {
						cancel()
					}
				}
				return at
			}
			p.reject(t, send, errV3Stopped)
			a.True(s.closed)
			a.Empty(s.entries)
			a.Nil(state.pending)
			a.Empty(s.registry.byID)
			a.Zero(s.quota.total)
		})
	}
}
