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

var errStopped = errors.New("broker setup service stopped")

// Hold identifiers through all live use and at least as long as any
// previously issued cookie can validate, even with a stalled UTC clock.
const hold = 2 * cookieSeconds * time.Second

// One service instance owns the socket generation, cookie secrets and
// setup attempts. Lock setup before registry, then channel. The setup
// lock serializes one transient flight. No physical I/O under a lock.
type setupService struct {
	redacted
	registry *registry
	quota    *setupQuota
	signer   peercred.BrokerSigner
	cookies  *cookieKeys
	entries  map[wireID]*setupEntry
	reserved map[wireID]bool
	cancel   context.CancelFunc
	done     <-chan struct{}
	local    netip.AddrPort
	watch    list.List
	limits   channelLimits
	socket   uint64
	mu       sync.Mutex
	closed   bool
}

type setupEntry struct {
	redacted
	seat        *seat
	watch       *list.Element
	partial     *partial
	channel     *channelState
	ready       *readyCache
	end, hold   time.Time
	route       wireRoute
	attempt, id wireID
}

type partial struct {
	redacted
	attempt   setupAttempt
	next      time.Time
	client    []byte
	challenge setupChallenge
}

type readyCache struct {
	redacted
	next  time.Time
	f     [confirmLen]byte
	wire  [readyLen]byte
	sends int
}

func newSetupService(
	c clock.Clock, local netip.AddrPort, socket uint64,
	signer peercred.BrokerSigner, limits setupLimits,
) (*setupService, error) {
	return setupWithRegistry(c, local, socket, signer, limits,
		registryCaps())
}

func setupWithRegistry(
	c clock.Clock, local netip.AddrPort, socket uint64,
	signer peercred.BrokerSigner, limits setupLimits, cfg registryLimits,
) (*setupService, error) {
	if _, err := address(local); err != nil || socket == 0 {
		return nil, errSource
	}
	if _, err := signer.Identity().BrokerServiceID(); err != nil {
		return nil, errIdentity
	}
	if limits.service.channels > cfg.channels {
		return nil, errLimit
	}
	r, err := newRegistry(c, cfg)
	if err != nil {
		return nil, err
	}
	at := c.Now()
	if at.IsZero() {
		return nil, errClock
	}
	return &setupService{
		registry: r, quota: newQuota(at, limits), signer: signer,
		cookies: &cookieKeys{clock: c}, entries: make(map[wireID]*setupEntry),
		reserved: make(map[wireID]bool), limits: testLimits(),
		socket: socket, local: local,
	}, nil
}

// Sample after lock waits and again before handing off output.
func (s *setupService) sampleLocked() (time.Time, error) {
	r := s.registry
	if s.closed || r.closed {
		return time.Time{}, errStopped
	}
	at := r.clock.Now()
	select {
	case <-s.done:
		return time.Time{}, errStopped
	default:
	}
	if r.history.failed || at.IsZero() || at.Before(s.quota.last) ||
		at.Before(r.history.last) {
		return time.Time{}, errClock
	}
	s.quota.last = at
	return at, nil
}

func (s *setupService) sample() (time.Time, error) {
	s.registry.mu.Lock()
	defer s.registry.mu.Unlock()
	return s.sampleLocked()
}

func (s *setupService) reserve(
	at time.Time, route wireRoute, challenge setupChallenge,
) (*setupEntry, error) {
	seat, err := s.quota.reserve(route.remote.Addr())
	if err != nil {
		return nil, err
	}
	id, err := randomID()
	if err != nil || s.reserved[id] {
		seat.forget()
		return nil, errKey
	}
	budget := setupReservation{
		clock: s.registry.clock, route: route, limits: s.limits,
		budget: setupBudget,
	}
	a, err := await(budget, challenge.id(), id, s.cookies, s.signer)
	if err != nil {
		seat.forget()
		return nil, err
	}
	if a.state.start.Before(at) {
		a.close()
		seat.forget()
		return nil, errClock
	}
	a.state.start = at
	e := &setupEntry{
		seat: seat, id: id, route: route, attempt: challenge.id(),
		end: at.Add(setupBudget), hold: at.Add(hold),
		partial: &partial{attempt: a, challenge: challenge},
	}
	e.watch = s.watch.PushBack(e)
	s.entries[e.attempt], s.reserved[id] = e, true
	return e, nil
}

func (e *setupEntry) retire() {
	if e.partial != nil {
		e.partial.attempt.close()
		e.partial = nil
	}
	e.channel, e.ready = nil, nil
	e.seat.retired()
}

func (s *setupService) forget(e *setupEntry) {
	e.seat.forget()
	s.watch.Remove(e.watch)
	delete(s.entries, e.attempt)
	delete(s.reserved, e.id)
}

// A retained identifier is never an authorization. A live entry can
// keep its channel long after the Ready retry cache has expired.
func (s *setupService) inspect(e *setupEntry, now time.Time) error {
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

func (s *setupService) stop() {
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

func (s *setupService) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stop()
}
