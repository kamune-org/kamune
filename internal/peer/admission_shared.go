package peer

import "context"

// A per-chat cutoff or an invitation cannot control a shared listener.
// Refuse invalid combinations before displacing a waiting connection.
func (in *incoming) checkShared() error {
	r := in.shared
	if p := in.prebound; p != nil && (r != nil || in.oneTime ||
		in.cutoff.IsZero() || p.shared != nil || p.search == nil || p.ticket == nil) {
		return ErrRouting
	}
	if r == nil {
		return nil
	}
	if r.table == nil || in.oneTime || !in.cutoff.IsZero() {
		return ErrRouting
	}
	t := r.table
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.current(r) {
		return ErrRouting
	}
	return nil
}

// The admission lock already protects the stage and eviction choice.
// Recheck after table contention. The earlier live check cannot set
// the handoff timestamp or reserve space for this connection.
func (s *slot) recordHello(old *slot) (*provisionalHello, error) {
	var victim *provisionalHello
	if old != nil {
		victim = old.provisional
	}
	end, limited := s.ctx.Deadline()
	t := s.shared.table
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if now.Before(s.start) || limited && !now.Before(end) {
		return nil, context.DeadlineExceeded
	}
	return t.helloLocked(s.shared, now, s.deadline, victim)
}

// Once installed by the serial driver, the handle never changes.
// Cancellation can only retire an as-yet unidentified candidate.
func (s *slot) forgetUnknown() {
	if h := s.provisional; h != nil {
		h.route.table.discard(h)
	}
}

// Final driver cleanup, after any successful attachment has already
// been published under the session owner. A Confirm write or a slot
// transfer alone cannot report an attachment. Fail closed if the
// driver abandoned a request without settling it. Return true if
// an unresolved handoff prevented transfer.
func (s *slot) releaseHello() bool {
	h := s.provisional
	if h == nil {
		return false
	}
	t := h.route.table
	t.mu.Lock()
	defer t.mu.Unlock()
	w, ok := t.hellos[h]
	if !ok {
		return false
	}
	if w == nil {
		t.removeUnknown(h)
		t.resolved(h)
	} else if t.owns(w, h) {
		t.end(w, waitStopped)
	}
	return true
}
