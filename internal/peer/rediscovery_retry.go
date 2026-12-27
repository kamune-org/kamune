package peer

import "time"

// Final result of one attempt. The trusted driver classifies only
// definitive authenticated service replies as token misses. All
// terminal causes, including any mixed with a transient error, take
// precedence over timers, local transport close and retry hints.
type attemptResult byte

const (
	searchTerminal  attemptResult = iota + 1
	searchCommitted               // local attachment transaction succeeded
	searchBusy                    // busy session owner
	searchTransport               // independent failure before cancellation
	searchElapsed                 // timeout, including timer-induced close
	searchMissing                 // relay dial only
	searchOccupied                // listener requires a known stale occupied slot
)

func (r *rediscovery) timedOut() bool {
	return !r.watchdog.IsZero() && !r.last.Before(r.watchdog)
}

func (r *rediscovery) retryable(result attemptResult) bool {
	switch result {
	case searchTerminal, searchCommitted:
		return false
	case searchBusy, searchTransport:
		return r.stage != queuedAttempt
	case searchElapsed:
		return r.stage != queuedAttempt && r.stage != handedToPeer &&
			(r.timedOut() || !r.last.Before(r.phaseEnd))
	case searchMissing, searchOccupied:
		return r.plan.service == viaRelay &&
			(result == searchOccupied || r.side == dialer) &&
			(r.stage == findingRoute ||
				r.stage == stoppingAttempt && r.watchdog.IsZero())
	}
	return false
}

// Called after the old connection and unclaimed registration have
// been released, or after local commit. Terminal cancellation can also
// end a queued retry. Eligibility and the need to reconnect must be
// checked again before the next attempt.
func (r *rediscovery) finish(
	t *retryTicket, result attemptResult, now time.Time,
) retryDecision {
	if !r.current(t) {
		return retryDecision{}
	}
	if result == searchCommitted && r.stage == handedToPeer {
		return r.end(retryAttached)
	}
	if result == searchTerminal || !r.sample(now) || !r.retryable(result) {
		return r.end(retryStop)
	}
	if !now.Before(r.phaseEnd) {
		if result == searchBusy || result == searchTransport {
			r.backoff()
		}
		return r.stable()
	}
	if result == searchBusy {
		return r.queue(retryBusy)
	}
	if r.phase == stablePhase {
		return r.queue(retrySameRoute)
	}

	// RFC010 §9.1. A listener timeout after the first forwarded
	// Message is a transient failure even at the last pool index.
	// Use the cause observed by the driver. Transport teardown can
	// itself cross the first-frame deadline without a timeout.
	if result == searchOccupied || result == searchMissing ||
		(r.side == dialer && result == searchElapsed) {
		if r.index == poolTokens-1 {
			return r.stable()
		}
		r.index++
		return r.queue(retryNextIndex)
	}
	r.index = 0
	return r.queue(retryFromZero)
}
