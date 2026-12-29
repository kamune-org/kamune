package broker

// Both test owners transfer the pending keys only after their own
// checks, with the setup locked. No traffic secret is copied.
func transferRecords(s *channelSetup, binding *clientBinding) recordState {
	c := &channelState{
		binding: binding, clock: s.clock, keys: s.pending.keys, route: s.route,
		limits: s.limits, id: s.channel, client: len(s.flight) == 0,
		start: s.timeZero, active: s.timeZero, observed: s.pending.observed,
	}
	s.pending.keys = nil
	s.discard()
	return recordState{ch: c}
}
