package broker

import "bytes"

// Hold the setup and registry locks through the entire transition.
// No other operation can use this attempt or observe a half-installed
// account. Only the protected record channel receives traffic keys.
func (s *v3SetupService) install(
	e *v3SetupEntry, p v3Packet,
) ([][]byte, error) {
	r := s.registry
	part := e.partial
	state := part.attempt.state
	result, err := part.attempt.feed(e.route, p.raw)
	if err != nil {
		e.retire()
		return nil, err
	}
	c := &v3Channel{
		clock: r.clock, id: e.id, route: e.route, limits: state.limits,
		start: state.timeZero, active: state.timeZero,
		keys: state.pending.keys, observed: state.pending.observed,
	}
	cache := &v3ReadyCache{
		f: state.pending.f, wire: [v3ReadyLen]byte(result.wire[0]),
		sends: 1,
	}
	state.pending.keys = nil
	part.attempt.close()
	e.partial = nil
	c.mu.Lock()
	defer c.mu.Unlock()
	if err = r.attachLocked(c); err != nil {
		c.retire()
		e.retire()
		return nil, err
	}
	now, err := s.sampleLocked()
	a := r.byID[e.id]
	if err != nil || !now.Before(e.end) ||
		!c.limits.live(c.start, c.active, now) {
		r.drop(a)
		e.retire()
		if err != nil {
			return nil, err
		}
		return nil, errV3Expired
	}
	e.seat.installed()
	cache.next = nextFlightV3(now, 1)
	e.channel, e.ready = c, cache
	return result.wire, nil
}

// Keep the exact original Ready only within the original setup and
// send budgets. Never refresh the channel clocks, replay window or
// sequences. Losing a cache cannot evict the installed account.
func (s *v3SetupService) repeatReady(e *v3SetupEntry) ([][]byte, error) {
	r := s.registry
	c := e.channel
	c.mu.Lock()
	defer c.mu.Unlock()
	cache := e.ready
	wire := bytes.Clone(cache.wire[:])
	now, err := s.sampleLocked()
	if err != nil {
		return nil, err
	}
	a := r.byID[e.id]
	if a == nil || a.journal.channel != c || !r.current(a, now) {
		e.retire()
		return nil, errV3Closed
	}
	if !now.Before(e.end) {
		e.ready = nil
		return nil, errV3Expired
	}
	cache.sends++
	if cache.sends == v3MaxSends {
		e.ready = nil
	} else {
		cache.next = nextFlightV3(now, cache.sends)
	}
	return [][]byte{wire}, nil
}
