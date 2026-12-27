package broker

import (
	"bytes"
	"crypto/hmac"
	"errors"
	"time"
)

const v3ServerFlight = v3SLen + 7*v3SOffset

func nextFlightV3(at time.Time, sent int) time.Time {
	return at.Add(250 * time.Millisecond << (sent - 1))
}

// The caller hands off one detached whole flight or nothing. Errors
// and partial attempts never generate a response of their own.
func (s *v3SetupService) receive(
	route v3Route, raw []byte,
) (wire [][]byte, err error) {
	if route.socket != s.socket || route.local != s.local ||
		!route.remote.Addr().Is4() || route.remote.Port() == 0 {
		return nil, errV3Source
	}
	p, err := parseV3(raw)
	if err != nil {
		return nil, err
	}
	var cost v3Cost
	switch p.kind {
	case v3Probe:
		cost[v3ProbeWork] = 1
	case v3Client:
		// Includes verification here and at the assembly boundary.
		cost[v3FragmentWork] = 1
	case v3Confirm:
		cost[v3ConfirmWork] = 1
	default:
		return nil, errV3Flight
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if errors.Is(err, errV3Clock) || errors.Is(err, errV3Stopped) {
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
	if p.kind == v3Probe {
		if e != nil {
			return nil, errV3Conflict
		}
		reply := v3Cost{v3ReplyBytes: v3CookieLen}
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
		return nil, errV3Source
	}
	if p.kind == v3Client {
		return s.fragment(route, p, e)
	}
	if e == nil {
		return nil, errV3Flight
	}
	return s.confirm(e, p)
}

func (s *v3SetupService) fragment(
	route v3Route, p v3Packet, e *v3SetupEntry,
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
		return nil, errV3Flight
	}
	if !now.Before(e.end) {
		e.retire()
		return nil, errV3Expired
	}
	state := part.attempt.state
	index := int(p.raw[v3COffset-4])
	// No other code can use the reserved attempt. After answering,
	// compare the original C and challenge before retrying cached S.
	if state.expect == v3Confirm {
		start := index * v3Split
		body := part.client[start:min(start+v3Split, v3CLen)]
		if pair != part.challenge || !bytes.Equal(body, p.raw[v3COffset:]) {
			return nil, errV3Conflict
		}
		if state.sends >= v3MaxSends || now.Before(part.next) {
			return nil, errV3Retries
		}
		cost := v3Cost{v3ReplyBytes: v3ServerFlight}
		if err = s.quota.pay(now, route.remote.Addr(), cost); err != nil {
			return nil, err
		}
		wire, err := part.attempt.retry()
		return s.afterFragment(e, wire, err)
	}
	if state.in.seen != 0 && state.in.seen&(1<<index) == 0 {
		cost := v3Cost{v3SignWork: 1, v3ReplyBytes: v3ServerFlight}
		if err = s.quota.pay(now, route.remote.Addr(), cost); err != nil {
			return nil, err
		}
	}
	result, err := part.attempt.feed(route, p.raw)
	if err == nil && state.expect == v3Client {
		// Keep this single allocation through the signing transition.
		part.client = state.in.body
	}
	return s.afterFragment(e, result.wire, err)
}

func (s *v3SetupService) afterFragment(
	e *v3SetupEntry, wire [][]byte, err error,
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
		return nil, errV3Clock
	}
	if !now.Before(e.end) {
		e.retire()
		return nil, errV3Expired
	}
	if len(wire) != 0 {
		part.next = nextFlightV3(now, state.sends)
	}
	return wire, nil
}

// Charge all confirmation inputs, including invalid ones, at ingress.
// Only the exact F can justify any reply or channel installation.
func (s *v3SetupService) confirm(
	e *v3SetupEntry, p v3Packet,
) ([][]byte, error) {
	var expected []byte
	switch {
	case e.ready != nil:
		expected = e.ready.f[:]
	case e.partial != nil && e.partial.attempt.state.expect == v3Confirm:
		expected = e.partial.attempt.state.pending.f[:]
	default:
		return nil, errV3Flight
	}
	if !hmac.Equal(expected, p.raw) {
		return nil, errV3Finished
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
		return nil, errV3Expired
	}
	if e.ready != nil && at.Before(e.ready.next) {
		return nil, errV3Retries
	}
	if err := s.quota.pay(at, e.route.remote.Addr(),
		v3Cost{v3ReplyBytes: v3ReadyLen}); err != nil {
		return nil, err
	}
	if e.ready != nil {
		return s.repeatReady(e)
	}
	return s.install(e, p)
}
