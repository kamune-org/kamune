package broker

// Both test owners transfer the pending keys only after their own
// checks, with the setup locked. No traffic secret is copied.
func transferRecordsV3(s *v3Setup, binding *v3ClientBinding) v3Records {
	c := &v3Channel{
		binding: binding, clock: s.clock, keys: s.pending.keys, route: s.route,
		limits: s.limits, id: s.channel, client: len(s.flight) == 0,
		start: s.timeZero, active: s.timeZero, observed: s.pending.observed,
	}
	s.pending.keys = nil
	s.discard()
	return v3Records{ch: c}
}
