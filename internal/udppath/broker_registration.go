package udppath

import (
	"crypto/rand"
	"net/netip"
	"time"
)

// One index per persistent listener. K is the protocol owner's exact
// service, direction, identity pair and generation. Never index by IP,
// RID, channel or the incarnation of the local owner.
type BrokerRoutes[K comparable] struct {
	srv     *Server
	entries map[K]*brokerRoute
}

func NewBrokerRoutes[K comparable, T BrokerAssociation[T]](
	l *BrokerListener[T],
) *BrokerRoutes[K] {
	return &BrokerRoutes[K]{srv: l.srv, entries: make(map[K]*brokerRoute)}
}

// A delivery or registration decision may wait for the path lock.
// Recheck the original cutoffs and loss signals after that wait.
type BrokerDecision struct {
	Lifetime        BrokerLifetime
	Checked, Cutoff time.Time
}

func (d BrokerDecision) Live(now time.Time) bool {
	return !d.Checked.IsZero() && !d.Cutoff.IsZero() &&
		!now.Before(d.Checked) && !now.Round(0).Before(d.Checked.Round(0)) &&
		beforeBrokerDeadline(now, d.Cutoff) && d.Lifetime.complete() &&
		d.Lifetime.live()
}

// Reserve only at first Register handoff. A second registration must
// wait for settlement or first accepted delivery. A new owner blocks
// delayed installation and kick callbacks, leaving a live admission
// and its exact INIT retries alone until a successor match arrives.
func (b *BrokerRoutes[K]) Reserve(
	key K, check BrokerDecision,
) (BrokerSlot, error) {
	if b == nil || b.srv == nil {
		return BrokerSlot{}, ErrBrokerMatch
	}
	s := b.srv
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || !s.broker.expire(s.clk.Now()) {
		return BrokerSlot{}, ErrBrokerMatch
	}
	// At most one entry per outstanding handle or installed match.
	// Reap only when no outstanding callback can revive this route.
	const pendingLimit = 256
	pending := 0
	for k, r := range b.entries {
		if !r.latest.used {
			pending++
		} else if r.installed == nil {
			delete(b.entries, k)
		}
	}
	r := b.entries[key]
	if r != nil && !r.latest.used && !r.latest.delivered {
		return BrokerSlot{}, ErrBrokerMatch
	}
	if pending >= pendingLimit {
		return BrokerSlot{}, ErrBrokerFull
	}
	now := s.clk.Now()
	if !check.Live(now) {
		return BrokerSlot{}, ErrBrokerMatch
	}
	if r == nil {
		r = &brokerRoute{srv: s}
		b.entries[key] = r
	} else {
		close(r.latest.superseded)
	}
	r.latest = &brokerOwner{
		route: r, registered: now,
		lost: make(chan struct{}), superseded: make(chan struct{}),
	}
	return BrokerSlot{r.latest}, nil
}

func (slot BrokerSlot) Registered() time.Time {
	if slot.owner == nil {
		return time.Time{}
	}
	return slot.owner.registered
}

// Superseded wakes work waiting to install or dispatch. Once installed,
// admission has its own lifetime, independent of this signal.
func (slot BrokerSlot) Superseded() <-chan struct{} {
	if slot.owner == nil {
		return nil
	}
	return slot.owner.superseded
}

// BrokerDelivery binds the first acceptance to one subsequent install.
// Copies share a single right. No listener callbacks run under Server.mu.
type BrokerDelivery[T BrokerAssociation[T]] struct {
	snapshot *brokerSnapshot[T]
	slot     BrokerSlot
	lifetime BrokerLifetime
	accepted time.Time
	peer     netip.AddrPort
}

func (d BrokerDelivery[T]) Accepted() time.Time { return d.accepted }

func (b BrokerLifetime) complete() bool {
	return b.Channel != nil && b.Grant != nil &&
		b.Endpoint != nil && b.Owner != nil && b.Pair != nil &&
		b.Disabled != nil && b.Caller != nil
}

// Match is the local recipient's atomic delivery decision. The caller
// holds the authenticated channel lock and supplies the earlier service
// decision time and strict delivery cutoff. This must precede result
// publication, writer waits and any other fallible work after delivery.
func (l *BrokerListener[T]) Match(
	slot BrokerSlot, peer netip.AddrPort, checked, cutoff time.Time,
	association T, life BrokerLifetime,
) (BrokerDelivery[T], error) {
	var zero BrokerDelivery[T]
	o := slot.owner
	if o == nil || o.route.srv != l.srv || o.superseded == nil ||
		life.Canceled != nil {
		return zero, ErrBrokerMatch
	}
	peer = unmap(peer)
	if !peer.Addr().Is4() || checkTarget(peer) != nil {
		return zero, ErrBadAddr
	}
	value, ok := association.BrokerSnapshot()
	if !ok {
		return zero, ErrBrokerMatch
	}
	s := l.srv
	d := BrokerDelivery[T]{
		snapshot: &brokerSnapshot[T]{s, value}, slot: slot,
		peer: peer, lifetime: life,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clk.Now()
	check := BrokerDecision{Lifetime: life, Checked: checked, Cutoff: cutoff}
	if s.closing || o.used || o.delivered || o.route.latest != o ||
		now.Before(o.registered) || !check.Live(now) || !s.broker.expire(now) {
		return zero, ErrBrokerMatch
	}
	o.delivered = true
	d.accepted = now
	s.broker.retire(o.route.installed)
	return d, nil
}

// Install cannot repeat acceptance or retire a newer entry. The caller
// supplies any earlier channel, operation and launch limits. The match
// wait has ended and cannot shorten or replenish the punch window.
func (d BrokerDelivery[T]) Install(
	deadline time.Time, canceled <-chan struct{},
) error {
	if d.snapshot == nil {
		return ErrBrokerMatch
	}
	end := d.accepted.Add(punchWindow)
	if deadline.Before(end) {
		end = deadline
	}
	o := d.slot.owner
	m := &brokerMatch{
		owner: o, peer: d.peer, received: d.accepted, end: end,
		association: d.snapshot, lifetime: d.lifetime,
	}
	m.lifetime.Canceled = canceled
	_, _ = rand.Read(m.secret[:])
	s := d.snapshot.srv
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || o.used || !o.delivered || o.route.latest != o {
		clear(m.secret[:])
		return ErrBrokerMatch
	}
	o.used = true
	now := s.clk.Now()
	if !s.broker.expire(now) || !m.current(now) {
		clear(m.secret[:])
		return ErrBrokerMatch
	}
	if !s.broker.insert(m) {
		clear(m.secret[:])
		return ErrBrokerFull
	}
	return nil
}
