package broker

import (
	"container/list"
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/clock"
	"github.com/kamune-org/kamune/internal/peercred"
)

var errV3Stopped = errors.New("broker setup service stopped")

// Hold identifiers through all live use and at least as long as any
// previously issued cookie can validate, even with a stalled UTC clock.
const v3Hold = 2 * v3CookieSeconds * time.Second

// One service instance owns the socket generation, cookie secrets and
// setup attempts. Lock setup before registry, then channel. The setup
// lock serializes one transient flight. No physical I/O under a lock.
type v3SetupService struct {
	v3Redacted
	registry *v3Registry
	quota    *v3SetupQuota
	signer   peercred.BrokerSigner
	cookies  *v3Cookies
	entries  map[v3ID]*v3SetupEntry
	reserved map[v3ID]bool
	cancel   context.CancelFunc
	done     <-chan struct{}
	local    netip.AddrPort
	watch    list.List
	limits   v3Limits
	socket   uint64
	mu       sync.Mutex
	closed   bool
}

type v3SetupEntry struct {
	v3Redacted
	seat        *v3Seat
	watch       *list.Element
	partial     *v3Partial
	channel     *v3Channel
	ready       *v3ReadyCache
	end, hold   time.Time
	route       v3Route
	attempt, id v3ID
}

type v3Partial struct {
	v3Redacted
	attempt   v3Attempt
	next      time.Time
	client    []byte
	challenge v3Challenge
}

type v3ReadyCache struct {
	v3Redacted
	next  time.Time
	f     [v3ConfirmLen]byte
	wire  [v3ReadyLen]byte
	sends int
}

func newSetupServiceV3(
	c clock.Clock, local netip.AddrPort, socket uint64,
	signer peercred.BrokerSigner, limits v3SetupLimits,
) (*v3SetupService, error) {
	return setupWithRegistryV3(c, local, socket, signer, limits,
		registryCapsV3())
}

func setupWithRegistryV3(
	c clock.Clock, local netip.AddrPort, socket uint64,
	signer peercred.BrokerSigner, limits v3SetupLimits, cfg v3RegistryLimits,
) (*v3SetupService, error) {
	if _, err := addressV3(local); err != nil || socket == 0 {
		return nil, errV3Source
	}
	if _, err := signer.Identity().BrokerServiceID(); err != nil {
		return nil, errV3Identity
	}
	if limits.service.channels > cfg.channels {
		return nil, errV3Limit
	}
	r, err := newRegistryV3(c, cfg)
	if err != nil {
		return nil, err
	}
	at := c.Now()
	if at.IsZero() {
		return nil, errV3Clock
	}
	return &v3SetupService{
		registry: r, quota: newQuotaV3(at, limits), signer: signer,
		cookies: &v3Cookies{clock: c}, entries: make(map[v3ID]*v3SetupEntry),
		reserved: make(map[v3ID]bool), limits: capsV3(),
		socket: socket, local: local,
	}, nil
}

// Sample after lock waits and again before handing off output.
func (s *v3SetupService) sampleLocked() (time.Time, error) {
	r := s.registry
	if s.closed || r.closed {
		return time.Time{}, errV3Stopped
	}
	at := r.clock.Now()
	select {
	case <-s.done:
		return time.Time{}, errV3Stopped
	default:
	}
	if r.history.failed || at.IsZero() || at.Before(s.quota.last) ||
		at.Before(r.history.last) {
		return time.Time{}, errV3Clock
	}
	s.quota.last = at
	return at, nil
}

func (s *v3SetupService) sample() (time.Time, error) {
	s.registry.mu.Lock()
	defer s.registry.mu.Unlock()
	return s.sampleLocked()
}

func (s *v3SetupService) reserve(
	at time.Time, route v3Route, challenge v3Challenge,
) (*v3SetupEntry, error) {
	seat, err := s.quota.reserve(route.remote.Addr())
	if err != nil {
		return nil, err
	}
	id, err := randomIDV3()
	if err != nil || s.reserved[id] {
		seat.forget()
		return nil, errV3Key
	}
	budget := v3Reservation{
		clock: s.registry.clock, route: route, limits: s.limits,
		budget: v3SetupBudget,
	}
	a, err := awaitV3(budget, challenge.id(), id, s.cookies, s.signer)
	if err != nil {
		seat.forget()
		return nil, err
	}
	if a.state.start.Before(at) {
		a.close()
		seat.forget()
		return nil, errV3Clock
	}
	a.state.start = at
	e := &v3SetupEntry{
		seat: seat, id: id, route: route, attempt: challenge.id(),
		end: at.Add(v3SetupBudget), hold: at.Add(v3Hold),
		partial: &v3Partial{attempt: a, challenge: challenge},
	}
	e.watch = s.watch.PushBack(e)
	s.entries[e.attempt], s.reserved[id] = e, true
	return e, nil
}

func (e *v3SetupEntry) retire() {
	if e.partial != nil {
		e.partial.attempt.close()
		e.partial = nil
	}
	e.channel, e.ready = nil, nil
	e.seat.retired()
}

func (s *v3SetupService) forget(e *v3SetupEntry) {
	e.seat.forget()
	s.watch.Remove(e.watch)
	delete(s.entries, e.attempt)
	delete(s.reserved, e.id)
}

// A retained identifier is never an authorization. A live entry can
// keep its channel long after the Ready retry cache has expired.
func (s *v3SetupService) inspect(e *v3SetupEntry, now time.Time) error {
	if c := e.channel; c != nil {
		r := s.registry
		r.mu.Lock()
		c.mu.Lock()
		var err error
		now, err = s.sampleLocked()
		if err != nil {
			c.mu.Unlock()
			r.mu.Unlock()
			return err
		}
		a := r.byID[e.id]
		if a == nil || a.journal.channel != c || !r.current(a, now) {
			e.retire()
		}
		c.mu.Unlock()
		r.mu.Unlock()
	}
	if !now.Before(e.end) {
		e.ready = nil
		if e.partial != nil {
			e.retire()
		}
	}
	if e.partial == nil && e.channel == nil && !now.Before(e.hold) {
		s.forget(e)
	}
	return nil
}

func (s *v3SetupService) stop() {
	if s.closed {
		return
	}
	s.closed = true
	if s.cancel != nil {
		s.cancel()
	}
	s.registry.shutdown()
	for _, e := range s.entries {
		e.retire()
		s.forget(e)
	}
	s.cookies.close()
	s.signer = peercred.BrokerSigner{}
}

func (s *v3SetupService) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stop()
}
