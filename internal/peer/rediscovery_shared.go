package peer

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// A single listener selected before registration. Its immutable
// choice survives re-registration. A discovery-only listener cannot
// accept unrelated New requests. Only a standing selection may do so.
type selectedListener struct {
	routingSecret
	invalidated <-chan struct{}
	disabled    chan struct{}
	owner       *localOwner
	route       *listenerRevision
	choice      retrySelection
	standing    bool
}

// The service adapter must already have authenticated this exact
// installation, grant, caller and enabled role. Verify the independent
// ownership state before issuing any local listener revision.
func (o *localOwner) selectListener(
	s retrySelection, standing bool,
) (*selectedListener, error) {
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if o.drained != nil {
		return nil, ErrShutdown
	}
	if err := o.available(); err != nil {
		return nil, err
	}
	if s.shared != nil || s.owner == nil || s.owner != o.routeStop ||
		s.epoch == nil ||
		!s.enabled(listener) || s.pin.Number == 0 || s.pin.Scope != o.book.scope ||
		!s.pin.ValidFor(o.book.key) || s.before.Remote != s.pin.Identity ||
		s.before.Local != o.book.key.Identity() ||
		(s.service != viaBroker && s.service != viaRelay) {
		return nil, ErrRouting
	}
	if _, err := s.deployment.DeploymentFingerprint(); err != nil {
		return nil, ErrRouting
	}
	err := o.read(s.pin, func(l *peerstate.Ledger) error {
		r := l.Peers[s.pin.Identity]
		if r == nil || !r.Automatic(s.before) {
			return ErrPairStale
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if o.listeners == nil {
		o.listeners = newSharedWaits(initialBudgets())
		o.listeners.now = o.now
	}
	slot := o.book.slot(s.pin.Identity)
	if slot.listeners == nil {
		slot.listeners = make(chan struct{})
	}
	l := &selectedListener{
		invalidated: slot.listeners, disabled: make(chan struct{}),
		owner: o, route: o.listeners.selection(), choice: s, standing: standing,
	}
	l.route.selected = l
	l.choice.shared = l
	if !l.active() {
		return nil, ErrRouting
	}
	return l, nil
}

// May be called under the admission or table lock. Observe only
// immutable selection fields and irreversible local loss signals.
func (l *selectedListener) active() bool {
	s := &l.choice
	if s.shared != l || !s.enabled(listener) {
		return false
	}
	select {
	case <-l.disabled:
		return false
	case <-l.route.stopped:
		return false
	case <-l.invalidated:
		return false
	case <-s.owner:
		return false
	case <-s.epoch:
		return false
	default:
		return true
	}
}

func (l *selectedListener) retire() {
	o := l.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if l.choice.shared == l {
		select {
		case <-l.disabled:
			return
		default:
			close(l.disabled)
		}
		l.route.table.retire(l.route)
	}
}

// Owner revocation and shutdown must also reach shared work still
// waiting for a handshake, even if a service callback is delayed.
func (t *sharedWaits) invalidate(peer attest.PublicIdentity, all bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = t.closed || all
	affected := func(r *listenerRevision) bool {
		if all || r.selected != nil && r.selected.choice.pin.Identity == peer {
			r.retireLocked()
			return true
		}
		return false
	}
	for _, w := range t.waits {
		if affected(w.route) {
			t.end(w, waitStopped)
		}
	}
	for h := range t.hellos {
		if affected(h.route) {
			delete(t.hellos, h)
		}
	}
}

// Called under book.mu at each possible phase transition. Snapshot
// the sequence under the same lock as ClientHello. A valid hello
// arriving during the subsequent store check must not be lost. No
// approval can bind it until this owner releases the book.
func (q *ownedSearch) transitionTime() time.Time {
	l := q.selection.shared
	if l == nil || q.clock != nil && q.clock.phase == stablePhase ||
		l.owner != q.owner || l.choice != q.selection || l.route == nil {
		return q.owner.now()
	}
	t := l.route.table
	t.mu.Lock()
	defer t.mu.Unlock()
	q.boundary = listenerStamp{at: t.now(), order: t.sequence, route: l.route}
	return q.boundary.at
}

func (q *ownedSearch) sharing() bool {
	return q.selection.shared != nil && q.clock.phase == stablePhase &&
		q.clock.side == listener
}

// Transfer expiry to the shared table once. The prior ticket and
// its timers are now inert. Do not bind the wait to a registration
// or restart a clock when a worker becomes available.
func (q *ownedSearch) delegate() (retryDecision, error) {
	r := q.clock
	l := q.selection.shared
	t := l.route.table
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if !r.sample(now) || q.boundary.at != r.phaseStart ||
		q.boundary.route != l.route || q.wait != nil {
		return r.end(retryStop), ErrState
	}
	if err := q.signalsAt(now); err != nil {
		return r.end(retryStop), err
	}
	id := sessionID(q.loss.prior.Requested)
	w, err := t.openLocked(q.boundary, id, r.phaseEnd)
	if err != nil {
		return r.end(retryStop), err
	}
	t.expireLocked(w, now)
	if w.result != 0 {
		return r.end(retryStop), context.DeadlineExceeded
	}
	w.search, q.wait = q, w
	r.ticket, r.stage = nil, sharedWindow
	return r.decision(retryEnterStable), nil
}

// A new local owner always supersedes any old wait for the prior
// session, including an A-to-B fallback. Only the exact verified
// candidate can publish success to that wait. The book is held.
func (t *sharedWaits) attached(prior sessionID, slot *slot) {
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.waits[prior]
	if w == nil {
		return
	}
	result := waitStopped
	if slot != nil && t.owns(w, slot.provisional) {
		result = waitAttached
	}
	t.end(w, result)
}
