package broker

import (
	"bytes"
	"crypto/hmac"
	"errors"
	"time"
)

const serverFlight = serverLen + 7*serverOffset

func nextFlight(at time.Time, sent int) time.Time {
	return at.Add(250 * time.Millisecond << (sent - 1))
}

// The caller hands off one detached whole flight or nothing. Errors
// and partial attempts never generate a response of their own.
func (s *setupService) receive(
	route wireRoute, raw []byte,
) (wire [][]byte, err error) {
	if route.socket != s.socket || route.local != s.local ||
		!route.remote.Addr().Is4() || route.remote.Port() == 0 {
		return nil, errSource
	}
	p, err := parse(raw)
	if err != nil {
		return nil, err
	}
	var cost setupCost
	switch p.kind {
	case kindProbe:
		cost[probeWork] = 1
	case kindClient:
		// Includes verification here and at the assembly boundary.
		cost[fragmentWork] = 1
	case kindConfirm:
		cost[confirmWork] = 1
	default:
		return nil, errFlight
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if errors.Is(err, errClock) || errors.Is(err, errStopped) {
			s.stop()
		}
	}()
	now, err := s.sample()
	if err != nil {
		return nil, err
	}
	ip := route.remote.Addr()
	if err = s.quota.pay(now, ip, cost); err != nil {
		return nil, err
	}
	if e := s.entries[p.id]; e != nil {
		if err = s.inspect(e, now); err != nil {
			return nil, err
		}
		now = s.quota.last
	}
	e := s.entries[p.id]
	if p.kind == kindProbe {
		if e != nil {
			return nil, errConflict
		}
		reply := setupCost{replyBytes: cookieLen}
		if err = s.quota.pay(now, ip, reply); err != nil {
			return nil, err
		}
		b, err := s.cookies.issue(route.remote, raw)
		if err != nil {
			return nil, err
		}
		if _, err = s.sample(); err != nil {
			return nil, err
		}
		return [][]byte{b}, nil
	}
	if e != nil && e.route != route {
		return nil, errSource
	}
	if p.kind == kindClient {
		return s.fragment(route, p, e)
	}
	if e == nil {
		return nil, errFlight
	}
	return s.confirm(e, p)
}

func (s *setupService) fragment(
	route wireRoute, p wirePacket, e *setupEntry,
) ([][]byte, error) {
	pair, err := s.cookies.authenticate(route.remote, p)
	if err != nil {
		return nil, err
	}
	now, err := s.sample()
	if err != nil {
		return nil, err
	}
	if e == nil {
		e, err = s.reserve(now, route, pair)
		if err != nil {
			return nil, err
		}
	}
	part := e.partial
	if part == nil {
		return nil, errFlight
	}
	if !now.Before(e.end) {
		e.retire()
		return nil, errExpired
	}
	state := part.attempt.state
	index := int(p.raw[clientOffset-4])
	// No other code can use the reserved attempt. After answering,
	// compare the original C and challenge before retrying cached S.
	if state.expect == kindConfirm {
		start := index * split
		body := part.client[start:min(start+split, clientLen)]
		if pair != part.challenge || !bytes.Equal(body, p.raw[clientOffset:]) {
			return nil, errConflict
		}
		if state.sends >= maxSends || now.Before(part.next) {
			return nil, errRetries
		}
		cost := setupCost{replyBytes: serverFlight}
		if err = s.quota.pay(now, route.remote.Addr(), cost); err != nil {
			return nil, err
		}
		wire, err := part.attempt.retry()
		return s.afterFragment(e, wire, err)
	}
	if state.in.seen != 0 && state.in.seen&(1<<index) == 0 {
		cost := setupCost{signWork: 1, replyBytes: serverFlight}
		if err = s.quota.pay(now, route.remote.Addr(), cost); err != nil {
			return nil, err
		}
	}
	result, err := part.attempt.feed(route, p.raw)
	if err == nil && state.expect == kindClient {
		// Keep this single allocation through the signing transition.
		part.client = state.in.body
	}
	return s.afterFragment(e, result.wire, err)
}

func (s *setupService) afterFragment(
	e *setupEntry, wire [][]byte, err error,
) ([][]byte, error) {
	part := e.partial
	state := part.attempt.state
	if err != nil {
		if state.expect == 0 {
			e.retire()
		}
		return nil, err
	}
	now, err := s.sample()
	if err != nil {
		return nil, err
	}
	if now.Before(state.last) {
		return nil, errClock
	}
	if !now.Before(e.end) {
		e.retire()
		return nil, errExpired
	}
	if len(wire) != 0 {
		part.next = nextFlight(now, state.sends)
	}
	return wire, nil
}

// Charge all confirmation inputs, including invalid ones, at ingress.
// Only the exact F can justify any reply or channel installation.
func (s *setupService) confirm(
	e *setupEntry, p wirePacket,
) ([][]byte, error) {
	var expected []byte
	switch {
	case e.ready != nil:
		expected = e.ready.f[:]
	case e.partial != nil && e.partial.attempt.state.expect == kindConfirm:
		expected = e.partial.attempt.state.pending.f[:]
	default:
		return nil, errFlight
	}
	if !hmac.Equal(expected, p.raw) {
		return nil, errFinished
	}
	r := s.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	at, err := s.sampleLocked()
	if err != nil {
		return nil, err
	}
	if !at.Before(e.end) {
		e.ready = nil
		if e.partial != nil {
			e.retire()
		}
		return nil, errExpired
	}
	if e.ready != nil && at.Before(e.ready.next) {
		return nil, errRetries
	}
	if err := s.quota.pay(at, e.route.remote.Addr(),
		setupCost{replyBytes: readyLen}); err != nil {
		return nil, err
	}
	if e.ready != nil {
		return s.repeatReady(e)
	}
	return s.install(e, p)
}
