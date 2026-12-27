package peer

import "time"

type firstFrameOrigin byte

const (
	relayJoin       firstFrameOrigin = iota + 1 // validated Registered on Join
	relayForward                                // first peer Message received
	brokerTransport                             // handoff after path setup
)

func (r *rediscovery) origin() firstFrameOrigin {
	if r.plan.service == viaBroker {
		return brokerTransport
	}
	if r.side == listener {
		return relayForward
	}
	return relayJoin
}

// Arm once from the actual local carrier event. Do not subtract queue
// time from the elapsed wait. Control traffic and partial peer input
// never create, refresh or end this wait. The driver also enforces any
// earlier service, path or RFC007 deadline.
func (r *rediscovery) arm(
	t *retryTicket, source firstFrameOrigin, received, now time.Time,
) (time.Time, retryDecision) {
	if !r.current(t) || r.stage != findingRoute {
		return time.Time{}, retryDecision{}
	}
	if source != r.origin() || received.Before(r.started) ||
		received.After(now) || !r.sample(now) {
		return time.Time{}, r.end(retryStop)
	}
	r.stage = waitingHello
	r.watchdog = received.Add(waitBudget)
	if !r.watchdog.Before(r.phaseEnd) {
		r.watchdog = r.phaseEnd
	}
	if !now.Before(r.watchdog) {
		return time.Time{}, r.cancelAttempt()
	}
	return r.watchdog, retryDecision{}
}

// Only the completed, validated inbound hello for this connection can
// hand off to RFC007. A timer callback can be arbitrarily late.
func (r *rediscovery) validated(
	t *retryTicket, now time.Time,
) (bool, retryDecision) {
	if !r.current(t) || r.stage != waitingHello {
		return false, retryDecision{}
	}
	if !r.sample(now) {
		return false, r.end(retryStop)
	}
	if !now.Before(r.watchdog) {
		return false, r.cancelAttempt()
	}
	r.stage = handedToPeer
	r.watchdog = time.Time{}
	return true, retryDecision{}
}

// Cancel only unclaimed setup or this attempt's connection. Do not
// start other work until the driver has released it and reported its
// final result. In particular, an already detected refusal still wins.
func (r *rediscovery) cancelAttempt() retryDecision {
	r.stage = stoppingAttempt
	return r.decision(retryCancelAttempt)
}

// A timely handoff makes *both* discovery timers inert. A queued
// backoff has no carrier to drain and can expire immediately.
func (r *rediscovery) alarm(t *retryTicket, now time.Time) retryDecision {
	if !r.current(t) || r.stage == handedToPeer || r.stage == stoppingAttempt {
		return retryDecision{}
	}
	if !r.sample(now) {
		return r.end(retryStop)
	}
	if !now.Before(r.phaseEnd) {
		if r.stage == queuedAttempt {
			return r.stable()
		}
		return r.cancelAttempt()
	}
	if r.stage == waitingHello && !now.Before(r.watchdog) {
		return r.cancelAttempt()
	}
	return retryDecision{}
}
