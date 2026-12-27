package peer

import (
	"math/rand/v2"
	"time"

	"github.com/kamune-org/kamune/internal/peerstate"
)

// RFC010 §9.3. The serial owner samples its monotonic clock inside the
// same transition as each event. No clock, lease, ID or route in this
// machine can authorize setup, ownership, verification or fallback.
const (
	poolBudget   = 30 * time.Second
	stableBudget = 120 * time.Second
)

type retryPhase byte
type retryAction byte
type retryService byte
type retryHistory byte

const (
	poolPhase retryPhase = iota + 1
	stablePhase
)

const (
	viaRelay retryService = iota + 1
	viaBroker
)

// Only start a new stable budget if it is known never to have started.
// No durable discovery clock can be inferred from a session checkpoint.
const (
	freshSearch retryHistory = iota + 1
	interruptedPool
	interruptedSearch
)

const (
	retryNone retryAction = iota // stale callback or no transition
	retryStop
	retryAttached
	retryBeginPool
	retryWait
	retryBusy
	retryNextIndex
	retryFromZero
	retryEnterStable
	retrySameRoute
	retryCancelAttempt // wait for the driver's final outcome
)

// Construct from the exact eligible session and selected service.
// stable is the enabled local direction, or zero if unavailable.
// mode is the authorized prior-ID mode, never New or Recovery.
type retryPlan struct {
	service      retryService
	history      retryHistory
	mode         peerstate.Mode
	position     pairPosition
	last, stable role
	hasPool      bool
}

// A decision authorizes no work by itself. Before actually starting,
// recheck the ticket, budget and all live eligibility constraints.
// A queued retry waits for delay, waking earlier on phase expiry.
type retryDecision struct {
	ticket           *retryTicket
	remaining, delay time.Duration
	action           retryAction
	phase            retryPhase
	side             role
	index            byte
}

// A new identity even at the same instant and index. Timers, late
// errors and work already in the queue carry their original ticket.
type retryTicket byte

type retryStage byte

const (
	queuedAttempt retryStage = iota + 1
	findingRoute
	waitingHello
	handedToPeer
	stoppingAttempt
	sharedWindow
	searchEnded
)

// Private per-request state. Serialize all uses under a single owner.
// Shared listener candidates require their own provisional handoff
// before this owner may take a verified prior-ID request.
type rediscovery struct {
	phaseStart, phaseEnd    time.Time
	last, started, watchdog time.Time
	ready                   time.Time
	ticket                  *retryTicket
	plan                    retryPlan
	phase                   retryPhase
	stage                   retryStage
	side                    role
	index                   byte
}

func beginSearch(
	p retryPlan, now time.Time,
) (*rediscovery, retryDecision) {
	r := &rediscovery{plan: p, last: now}
	if now.IsZero() || !p.position.valid() ||
		(p.service != viaBroker && p.service != viaRelay) ||
		(p.history != freshSearch && p.history != interruptedPool) ||
		(p.mode != peerstate.ContinueOnly && p.mode != peerstate.ContinueOrNew &&
			p.mode != peerstate.Fallback) ||
		(p.last != listener && p.last != dialer) {
		return r, r.end(retryStop)
	}
	if p.service == viaRelay && p.history == freshSearch &&
		p.mode != peerstate.Fallback && p.hasPool {
		r.phase, r.side = poolPhase, p.last
		r.phaseStart, r.phaseEnd = now, now.Add(poolBudget)
		return r, r.queue(retryBeginPool)
	}
	return r, r.stable()
}

func (r *rediscovery) stable() retryDecision {
	side := dialer
	if r.plan.position == pairLo {
		side = listener
	}
	if r.stage == searchEnded || r.phase == stablePhase || r.plan.stable != side {
		return r.end(retryStop)
	}
	r.phase, r.index, r.side = stablePhase, 0, side
	r.phaseStart, r.phaseEnd = r.last, r.last.Add(stableBudget)
	return r.queue(retryEnterStable)
}

// Provisional local scheduling only. Use the same initial 250 ms
// plus up to 20% jitter as broker recovery. Never replenish a pending
// wait at a phase boundary, even when the next role changes.
func (r *rediscovery) backoff() {
	r.ready = r.last.Add(250*time.Millisecond + rand.N(50*time.Millisecond+1))
}

func (r *rediscovery) decision(action retryAction) retryDecision {
	return retryDecision{ticket: r.ticket, action: action,
		phase: r.phase, index: r.index, side: r.side,
		remaining: max(0, r.phaseEnd.Sub(r.last)),
		delay:     max(0, r.ready.Sub(r.last))}
}

func (r *rediscovery) queue(action retryAction) retryDecision {
	if action == retryBusy || action == retryFromZero || action == retrySameRoute {
		r.backoff()
	}
	r.stage, r.ticket = queuedAttempt, new(retryTicket)
	r.watchdog, r.started = time.Time{}, time.Time{}
	return r.decision(action)
}

func (r *rediscovery) end(action retryAction) retryDecision {
	r.stage, r.ticket = searchEnded, nil
	r.ready = time.Time{}
	d := r.decision(action)
	d.remaining = 0
	return d
}

func (r *rediscovery) current(ticket *retryTicket) bool {
	return ticket != nil && ticket == r.ticket && r.stage != searchEnded
}

// An old task cannot advance time for its successor. A current clock
// regression is terminal. Never manufacture remaining time.
func (r *rediscovery) sample(now time.Time) bool {
	if now.IsZero() || now.Before(r.last) {
		return false
	}
	r.last = now
	return true
}

// Claim a queued decision once, after any caller backoff. The returned
// deadline still includes setup, registration and the wait for a path.
func (r *rediscovery) start(
	ticket *retryTicket, now time.Time,
) (time.Time, retryDecision) {
	if !r.current(ticket) || r.stage != queuedAttempt {
		return time.Time{}, retryDecision{}
	}
	if !r.sample(now) {
		return time.Time{}, r.end(retryStop)
	}
	if !now.Before(r.phaseEnd) {
		return time.Time{}, r.stable()
	}
	if now.Before(r.ready) {
		return time.Time{}, r.decision(retryWait)
	}
	r.ready = time.Time{}
	r.started, r.stage = now, findingRoute
	return r.phaseEnd, retryDecision{}
}
