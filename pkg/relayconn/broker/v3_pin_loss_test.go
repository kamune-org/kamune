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
type pinLossV3 struct {
	v3Redacted
	request *pinLostChannelV3
}

type pinLostChannelV3 struct {
	v3Redacted
	old        *pinnedV3
	restart    engine.V3TestBrokerRestart
	generation <-chan struct{}
	eligible   map[*pinStandingControlV3]uint64
	used       atomic.Bool
}

func (p *pinnedV3) signalLoss() (pinLossV3, error) {
	var zero pinLossV3
	d, o := p.driver, p.owner
	d.mu.Lock()
	valid := d.active == p && !d.stopped && d.role == engine.V3TestListen
	gen := d.generation
	d.mu.Unlock()
	if !valid || gen == nil {
		return zero, errV3Association
	}
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	a, err := p.authorityLocked()
	if err != nil {
		return zero, err
	}
	if p.run == nil || !o.running || o.results == nil || o.role != v3Listen {
		return zero, errV3Association
	}
	restart, err := a.auth.SignalLoss(p.channel, o.service)
	if err != nil {
		return zero, err
	}
	defer o.c.retire()
	q := &pinLostChannelV3{
		old: p, restart: restart, generation: gen,
		eligible: make(map[*pinStandingControlV3]uint64),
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
		path, ok := h.pair.path.(*pinRoutePathV3)
		if !ok || path.seat == nil {
			continue
		}
		c := path.seat.control
		if c != nil && !c.departed && !c.finished.Load() && c.offer == nil {
			c.offer = &pinStandingOfferV3{done: make(chan struct{}), superseded: gen}
			q.eligible[c] = h.create
		}
	}
	return pinLossV3{request: q}, nil
}

// The driver rechecks the setup generation while reserving connect.
// A different attempt, even one that failed before Ready, prevails.
func (q *pinLostChannelV3) current() error {
	p := q.old
	d := p.driver
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped || d.generation != q.generation || d.paths == nil ||
		d.active != nil || d.busy || d.role != engine.V3TestListen ||
		d.endpoint.route != p.owner.route {
		return errV3Closed
	}
	return q.checkPolicy(d.policy)
}

func (q *pinLostChannelV3) checkPolicy(a v3AddressPolicy) error {
	b := q.old.owner.policy
	if a.broker != b.broker || a.private != b.private || a.broadcasts == nil ||
		!maps.Equal(a.broadcasts, b.broadcasts) {
		return errV3Trust
	}
	return nil
}

type pinRestoreItemV3 struct {
	v3Redacted
	prior    *pinStandingV3
	route    peer.V3TestBrokerRestore
	lost     chan struct{}
	at       time.Time
	transfer pinStandingTransferV3
	index    int
}

// Only after the old channel has joined all registration jobs. Leave
// the old reports, queued results and transferred verifier untouched.
func (q *pinLostChannelV3) item(
	batch pinStandingTransferV3, old *pinStandingV3, index int,
) (pinRestoreItemV3, error) {
	var item pinRestoreItemV3
	if old == nil || old.self != old || old.control == nil {
		return item, errV3Association
	}
	id := q.eligible[old.control]
	if id == 0 {
		return item, errV3Association
	}
	q.eligible[old.control] = 0 // Keep the offer until the batch settles.
	if old.published.create != id {
		return item, errV3Association
	}
	batch.from = old.control
	item = pinRestoreItemV3{prior: old, index: index, transfer: batch}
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

func (i *pinRestoreItemV3) check() error {
	now := time.Now()
	if err := i.transfer.check(now); err != nil {
		return err
	}
	return i.route.Watch().CheckAt(now)
}

// Abandoning a validated loss spends the same single-use decision as
// restore. The old registration may still be retiring on its own.
func (r pinLossV3) discard() {
	if q := r.request; q != nil && q.used.CompareAndSwap(false, true) {
		q.resolve()
	}
}

func (q *pinLostChannelV3) resolve() {
	for c := range q.eligible {
		close(c.offer.done)
	}
	clear(q.eligible)
}
