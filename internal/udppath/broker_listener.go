package udppath

import (
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"
)

var (
	ErrBrokerMatch = errors.New("udp path: invalid or inactive broker match")
	ErrBrokerFull  = errors.New("udp path: broker admission full")
)

const (
	brokerWindow  = 60 * time.Second
	brokerIPs     = 64
	brokerPerIP   = 4
	brokerEntries = 128
	brokerKeys    = 1024

	// Cookies use whole seconds, accept one second of future skew
	// and include the last second of the lifetime.
	brokerRetention = CookieLifetime + cookieSkew + time.Second
)

// BrokerAssociation must return an immutable local value containing the
// registration, match, listener role and all original peer constraints,
// including any required generation. Reject an incomplete association.
// Never include channel secrets, mutable owner state or a live lookup.
type BrokerAssociation[T any] interface {
	BrokerSnapshot() (T, bool)
}

// BrokerListener only hands out paths together with their association.
// The registration owner supplies a private immutable association type.
// No method checks broker credentials, address policy or peer trust.
type BrokerListener[T BrokerAssociation[T]] struct {
	srv *Server
}

// Keep the type and the originating listener even after retirement.
type brokerBinding interface{ brokerSnapshot() }

func (*brokerSnapshot[T]) brokerSnapshot() {}

type brokerSnapshot[T BrokerAssociation[T]] struct {
	srv   *Server
	value T
}

func NewBrokerListener[T BrokerAssociation[T]](
	pc net.PacketConn, cfg Config,
) (*BrokerListener[T], error) {
	if cfg.KnockKey != nil {
		return nil, ErrBrokerMatch
	}
	book := &brokerAdmissions{
		retired: make(map[initKey]time.Time),
	}
	s, err := startPathServer(pc, cfg, policy{}, book)
	if err != nil {
		return nil, err
	}
	return &BrokerListener[T]{srv: s}, nil
}

func (l *BrokerListener[T]) Close() error { return l.srv.Close() }

func (l *BrokerListener[T]) Accept() (*Path, T, error) {
	var zero T
	p, err := l.srv.Accept()
	if err != nil {
		return nil, zero, err
	}
	b, ok := p.entry.association.(*brokerSnapshot[T])
	if !ok || b == nil || b.srv != l.srv {
		// The underlying Accept already transferred this path to us.
		if p.entry.lost != nil {
			close(p.entry.lost)
		}
		_ = p.Close()
		return nil, zero, ErrBrokerMatch
	}
	return p, b.value, nil
}

// A BrokerRoute belongs to one local service, direction, pair and
// generation across channel changes. Use a new route for an independent
// registration. Only the registration owner may allocate these handles.
type BrokerRoute struct{ state *brokerRoute }

type brokerRoute struct {
	srv       *Server
	latest    *brokerOwner
	installed *brokerMatch
}

// A BrokerSlot represents a single local registration instance. Copies
// cannot install twice, change the deadline or repeat a kick.
type BrokerSlot struct{ owner *brokerOwner }

type brokerOwner struct {
	route      *brokerRoute
	lost       chan struct{}
	superseded chan struct{} // non-nil only for a managed registration
	registered time.Time
	delivered  bool
	used       bool
}

func (l *BrokerListener[T]) Route() BrokerRoute {
	return BrokerRoute{&brokerRoute{srv: l.srv}}
}

// Begin orders registrations without retiring an earlier admission.
// Supersession takes effect only on the successor's first match.
func (r BrokerRoute) Begin() BrokerSlot {
	if r.state == nil {
		return BrokerSlot{}
	}
	s := r.state.srv
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return BrokerSlot{}
	}
	r.state.latest = &brokerOwner{route: r.state, lost: make(chan struct{})}
	return BrokerSlot{r.state.latest}
}

// LostBeforeAccept is meaningful after successful installation. It
// closes if this slot can no longer produce an accepted path. At INIT
// insertion the pending path takes over the signal from the match.
// Retirement then stops retries without interrupting a valid handoff.
// A successful Accept leaves the signal open, even on later path loss.
func (slot BrokerSlot) LostBeforeAccept() <-chan struct{} {
	if slot.owner == nil {
		return nil
	}
	return slot.owner.lost
}

// BrokerLifetime carries close-only signals. The protocol owner
// can retire its channel before its grant is released. Never call
// the owner or the store under the path table lock.
type BrokerLifetime struct {
	Canceled, Channel, Grant, Endpoint <-chan struct{}
	Owner, Pair, Disabled, Caller      <-chan struct{}
}

func (b BrokerLifetime) live() bool {
	select {
	case <-b.Canceled:
	case <-b.Channel:
	case <-b.Grant:
	case <-b.Endpoint:
	case <-b.Owner:
	case <-b.Pair:
	case <-b.Disabled:
	case <-b.Caller:
	default:
		return true
	}
	return false
}

// InstallScoped requires the original channel and grant signals.
// Canceled may be nil for a noncancelable caller. Use the earliest
// applicable deadline. Insertion freezes the path association. Later
// retirement stops new attempts and INIT retries only.
func (l *BrokerListener[T]) InstallScoped(
	slot BrokerSlot, peer netip.AddrPort, received, deadline time.Time,
	association T, lifetime BrokerLifetime,
) error {
	return l.install(slot, peer, received, deadline, association, &lifetime)
}

// Install consumes the first validated delivery, including on refusal.
// received is the original local acceptance time. Supply the earlier
// punch or discovery deadline when applicable. Use zero only without
// a local terminal signal. Validate the observed peer before calling.
func (l *BrokerListener[T]) Install(
	slot BrokerSlot, peer netip.AddrPort, received, deadline time.Time,
	association T,
) error {
	return l.install(slot, peer, received, deadline, association, nil)
}

func (l *BrokerListener[T]) install(
	slot BrokerSlot, peer netip.AddrPort, received, deadline time.Time,
	association T, lifetime *BrokerLifetime,
) error {
	s := l.srv
	o := slot.owner
	if o == nil || o.route.srv != s || o.superseded != nil {
		return ErrBrokerMatch
	}
	value, ok := association.BrokerSnapshot()
	peer = unmap(peer)
	if !peer.Addr().Is4() || checkTarget(peer) != nil {
		return ErrBadAddr
	}
	end := received.Add(brokerWindow)
	if !deadline.IsZero() && deadline.Before(end) {
		end = deadline
	}
	m := &brokerMatch{
		owner: o, peer: peer, received: received, end: end,
		association: &brokerSnapshot[T]{s, value},
	}
	if lifetime != nil {
		m.lifetime = *lifetime
		ok = ok && lifetime.Channel != nil && lifetime.Grant != nil &&
			!deadline.IsZero()
	}
	_, _ = rand.Read(m.secret[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || o.used || o.route.latest != o {
		clear(m.secret[:])
		return ErrBrokerMatch
	}
	o.used = true
	b := s.broker
	now := s.clk.Now()
	stable := b.expire(now)
	b.retire(o.route.installed)
	if !ok || received.IsZero() || !m.current(now) || !stable {
		clear(m.secret[:])
		return ErrBrokerMatch
	}
	if !b.insert(m) {
		clear(m.secret[:])
		return ErrBrokerFull
	}
	return nil
}

// Retire cancels this exact registration, even before first delivery.
// An old callback can never retire a later admission.
func (slot BrokerSlot) Retire() {
	o := slot.owner
	if o == nil {
		return
	}
	s := o.route.srv
	s.mu.Lock()
	defer s.mu.Unlock()
	o.used = true
	if m := o.route.installed; m != nil && m.owner == o {
		s.broker.retire(m)
	}
}

// TakeKick is the last ownership check at dispatch. Spend once before
// socket I/O, even if the write fails. The endpoint must bound the write.
func (slot BrokerSlot) TakeKick() (netip.AddrPort, bool) {
	o := slot.owner
	if o == nil {
		return netip.AddrPort{}, false
	}
	s := o.route.srv
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clk.Now()
	s.broker.expire(now)
	m := o.route.installed
	if s.closing || o.route.latest != o || m == nil || m.owner != o ||
		m.kicked || m.claim != nil ||
		!beforeBrokerDeadline(now, m.received.Add(punchWindow)) {
		return netip.AddrPort{}, false
	}
	m.kicked = true
	return m.peer, true
}

// Server.mu serializes this book with path lifetime and insertion.
// The book holds no index of outstanding or discarded registrations.
type brokerAdmissions struct {
	retired map[initKey]time.Time
	last    time.Time
	live    []*brokerMatch
}

type brokerMatch struct {
	association brokerBinding
	lifetime    BrokerLifetime
	owner       *brokerOwner
	claim       *Path
	received    time.Time
	end         time.Time
	peer        netip.AddrPort
	secret      [secretLen]byte
	cookie      [cookieLen]byte
	kicked      bool
}

// Require both elapsed and wall time to be inside the window. Round(0)
// removes the monotonic reading before a wall time comparison.
func beforeBrokerDeadline(a, b time.Time) bool {
	return a.Before(b) && a.Round(0).Before(b.Round(0))
}

func (m *brokerMatch) current(now time.Time) bool {
	return m.lifetime.live() && !now.Before(m.received) &&
		!now.Round(0).Before(m.received.Round(0)) &&
		beforeBrokerDeadline(now, m.end)
}

func (b *brokerAdmissions) expire(now time.Time) bool {
	rollback := now.Before(b.last) || now.Round(0).Before(b.last.Round(0))
	if !rollback {
		b.last = now
	}
	b.live = slices.DeleteFunc(b.live, func(m *brokerMatch) bool {
		if !rollback && m.current(now) {
			return false
		}
		m.discard()
		return true
	})
	return !rollback
}

func (m *brokerMatch) discard() {
	m.owner.route.installed = nil
	if m.claim == nil {
		close(m.owner.lost)
	}
	m.claim = nil
	m.association = nil
	m.lifetime = BrokerLifetime{}
	clear(m.cookie[:])
	clear(m.secret[:])
}

func (b *brokerAdmissions) retire(m *brokerMatch) {
	if m != nil {
		if i := slices.Index(b.live, m); i >= 0 {
			m.discard()
			b.live = slices.Delete(b.live, i, i+1)
		}
	}
}

func (b *brokerAdmissions) insert(m *brokerMatch) bool {
	if len(b.live) >= brokerEntries {
		return false
	}
	counts := make(map[netip.Addr]int, brokerIPs)
	for _, other := range b.live {
		counts[other.peer.Addr()]++
	}
	ip := m.peer.Addr()
	if counts[ip] >= brokerPerIP {
		return false
	}
	if counts[ip] == 0 {
		for len(counts) >= brokerIPs {
			old := b.live[0]
			addr := old.peer.Addr()
			counts[addr]--
			if counts[addr] == 0 {
				delete(counts, addr)
			}
			b.retire(old)
		}
	}
	// Insert after ties in serialized local receipt order.
	i := len(b.live)
	for i > 0 && m.received.Before(b.live[i-1].received) {
		i--
	}
	b.live = slices.Insert(b.live, i, m)
	m.owner.route.installed = m
	return true
}
