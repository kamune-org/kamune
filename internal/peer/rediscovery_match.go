package peer

// Local correlation only. These are neither wire decisions nor
// permissions to grant a session or send a refusal.
type sharedDisposition byte

const (
	sharedInvalid sharedDisposition = iota
	sharedUnrelatedNew
	sharedNoWait
	sharedDuplicate
	sharedMatched
)

// Once flight 3 resolves, this hello immediately stops holding every
// other expired wait open. The winning chat may still be in Confirm.
func (t *sharedWaits) resolved(h *provisionalHello) {
	now := t.now()
	for _, w := range t.waits {
		if w.route == h.route {
			t.expireLocked(w, now)
		}
	}
}

// Abandon an unknown on rejection, cancellation, eviction or timeout.
// Even an authenticated failure before correlation identifies no
// prior ID. Only the bound driver's final decision can settle a match.
func (t *sharedWaits) discard(h *provisionalHello) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w, ok := t.hellos[h]; ok && w == nil {
		t.removeUnknown(h)
		t.resolved(h)
	}
}

// Only after verified InitiatorAuth, expectations, verifier approval
// and mandatory generation handling. The owner must still evaluate
// the exact pairing, reservation, consent and session under its lock.
// A prior-ID miss, even with fallback allowed, never becomes New.
func (t *sharedWaits) bind(
	s *listenerRevision, h *provisionalHello, req request,
) (*listenerWait, sharedDisposition) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if bound, ok := t.hellos[h]; !ok || bound != nil ||
		!t.current(s) || h.route != s {
		return nil, sharedInvalid
	}

	t.removeUnknown(h)
	defer t.resolved(h)
	if !req.validID() {
		return nil, sharedInvalid
	}
	if req.mode == wantNew {
		return nil, sharedUnrelatedNew
	}
	if req.id == "" {
		return nil, sharedInvalid
	}

	w := t.waits[req.id]
	if w == nil || !w.timely(h) {
		return nil, sharedNoWait
	}
	if w.bound != nil {
		return nil, sharedDuplicate
	}
	w.bound = h
	t.hellos[h] = w
	return w, sharedMatched
}

func (t *sharedWaits) owns(w *listenerWait, h *provisionalHello) bool {
	return w != nil && h != nil && t.waits[w.id] == w &&
		w.bound == h && t.hellos[h] == w
}

// Serialize stop, the final authorization and local publication under
// the outer owner lock. Never hold the table lock across a store call.
// Only actual local attachment counts as success. Report a final
// RFC007 transport timeout as searchTransport, and a verification
// failure as searchTerminal. Discovery alarms cannot settle a match.
func (t *sharedWaits) finish(
	w *listenerWait, h *provisionalHello, result attemptResult,
) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.owns(w, h) {
		return false
	}
	switch result {
	case searchCommitted:
		t.end(w, waitAttached)
	case searchBusy, searchTransport:
		delete(t.hellos, h)
		w.bound = nil
		t.expireLocked(w, t.now())
	case searchTerminal:
		t.end(w, waitStopped)
	case searchElapsed, searchMissing, searchOccupied:
		// A discovery timer or service result is never authoritative
		// after a handoff. Only a final handshake result belongs here.
		return false
	default:
		return false
	}
	return true
}
