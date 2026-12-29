//go:build kamune_v3_integration

package broker

import (
	"maps"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
)

// A local decision to retire a still-validated signaling channel.
// No read error, timeout, broker message or opaque owner shutdown
// triggers this operation. Copies share one setup opportunity.
type pinLoss struct {
	redacted
	request *pinLostChannel
}

type pinLostChannel struct {
	redacted
	old        *pinned
	restart    engine.V3BrokerRestart
	generation <-chan struct{}
	eligible   map[*pinStandingControl]uint64
	used       atomic.Bool
}

func (p *pinned) signalLoss() (pinLoss, error) {
	var zero pinLoss
	d, o := p.driver, p.owner
	d.mu.Lock()
	valid := d.active == p && !d.stopped && d.role == engine.V3Listen
	gen := d.generation
	d.mu.Unlock()
	if !valid || gen == nil {
		return zero, errAssociation
	}
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	a, err := p.authorityLocked()
	if err != nil {
		return zero, err
	}
	if p.run == nil || !o.running || o.results == nil || o.role != roleListen {
		return zero, errAssociation
	}
	restart, err := a.auth.SignalLoss(p.channel, o.service)
	if err != nil {
		return zero, err
	}
	defer o.c.retire()
	q := &pinLostChannel{
		old: p, restart: restart, generation: gen,
		eligible: make(map[*pinStandingControl]uint64),
	}
	// Capture at loss, never from later settlement or identity equality.
	// Only an acknowledged live lease with no mutation in flight can
	// opt in. The previous remote lease may remain occupied.
	now := time.Now()
	for _, t := range o.live {
		h, m := t.handle, t.change
		if h.pair == nil || !h.report.published || h.report.canceled ||
			h.report.end.complete || m.closing || !m.reg.sent.IsZero() ||
			!m.reg.lease.After(now) || m.check(now) != nil || h.pair.check(o, now) != nil {
			continue
		}
		path, ok := h.pair.path.(*pinRoutePath)
		if !ok || path.seat == nil {
			continue
		}
		c := path.seat.control
		if c != nil && !c.departed && !c.finished.Load() && c.offer == nil {
			c.offer = &pinStandingOffer{done: make(chan struct{}), superseded: gen}
			q.eligible[c] = h.create
		}
	}
	return pinLoss{request: q}, nil
}

// The driver rechecks the setup generation while reserving connect.
// A different attempt, even one that failed before Ready, prevails.
func (q *pinLostChannel) current() error {
	p := q.old
	d := p.driver
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped || d.generation != q.generation || d.paths == nil ||
		d.active != nil || d.busy || d.role != engine.V3Listen ||
		d.endpoint.route != p.owner.route {
		return errClosed
	}
	return q.checkPolicy(d.policy)
}

func (q *pinLostChannel) checkPolicy(a addressPolicy) error {
	b := q.old.owner.policy
	if a.broker != b.broker || a.private != b.private || a.broadcasts == nil ||
		!maps.Equal(a.broadcasts, b.broadcasts) {
		return errTrust
	}
	return nil
}

type pinRestoreItem struct {
	redacted
	prior    *pinStanding
	route    peer.V3BrokerRestore
	lost     chan struct{}
	at       time.Time
	transfer pinStandingTransfer
	index    int
}

// Only after the old channel has joined all registration jobs. Leave
// the old reports, queued results and transferred verifier untouched.
func (q *pinLostChannel) item(
	batch pinStandingTransfer, old *pinStanding, index int,
) (pinRestoreItem, error) {
	var item pinRestoreItem
	if old == nil || old.self != old || old.control == nil {
		return item, errAssociation
	}
	id := q.eligible[old.control]
	if id == 0 {
		return item, errAssociation
	}
	q.eligible[old.control] = 0 // Keep the offer until the batch settles.
	if old.published.create != id {
		return item, errAssociation
	}
	batch.from = old.control
	item = pinRestoreItem{prior: old, index: index, transfer: batch}
	if err := item.transfer.check(time.Now()); err != nil {
		return item, err
	}
	// Only the original listener can grant a bounded preference.
	// The batch may end its transfer sooner, never renew that choice.
	s := old.origin
	r, err := s.route.PrepareRestore(s.caller, s.local, q.restart)
	item.route = r
	return item, err
}

func (i *pinRestoreItem) check() error {
	now := time.Now()
	if err := i.transfer.check(now); err != nil {
		return err
	}
	return i.route.Watch().CheckAt(now)
}

// Abandoning a validated loss spends the same single-use decision as
// restore. The old registration may still be retiring on its own.
func (r pinLoss) discard() {
	if q := r.request; q != nil && q.used.CompareAndSwap(false, true) {
		q.resolve()
	}
}

func (q *pinLostChannel) resolve() {
	for c := range q.eligible {
		close(c.offer.done)
	}
	clear(q.eligible)
}
