//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/clock"
	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/pkg/attest"
)

// A single owner drives one endpoint. No caller supplies proof
// or Ready fields. A successful dial and all failed dial attempts
// consume their socket reservation. The path reader stays independent.
type pinDriver struct {
	redacted
	endpoint      *socketEndpoint
	active        *pinned
	starting      *pinConnect
	generation    chan struct{} // superseded by an unrelated setup
	paths         *pinPaths
	policy        addressPolicy
	mu            sync.Mutex
	role          engine.V3BrokerRole
	busy, stopped bool
	trial         bool // dedicated reconnect attempt
}

type pinConnect struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func (d *pinDriver) release(p *pinned) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.active == p {
		d.active = nil
		if d.starting == nil && d.role == engine.V3Listen {
			d.busy = false
		}
	}
}

func (d *pinDriver) connect(
	caller context.Context, setup engine.V3BrokerSetup,
) (*pinned, engine.V3BrokerQuestion, error) {
	return d.connectAfter(caller, setup, nil)
}

func (d *pinDriver) connectAfter(
	caller context.Context, setup engine.V3BrokerSetup, previous <-chan struct{},
) (*pinned, engine.V3BrokerQuestion, error) {
	var none engine.V3BrokerQuestion
	d.mu.Lock()
	if d.busy || d.stopped || previous != nil && previous != d.generation {
		d.mu.Unlock()
		return nil, none, errFlight
	}
	caller, cancel := context.WithCancel(caller)
	start := &pinConnect{cancel: cancel, done: make(chan struct{})}
	d.busy, d.starting = true, start
	if previous == nil && d.generation != nil {
		close(d.generation)
	}
	d.generation = make(chan struct{})
	d.mu.Unlock()
	defer func() {
		cancel()
		d.mu.Lock()
		if d.active == nil && d.role == engine.V3Listen {
			d.busy = false
		}
		d.starting = nil
		close(start.done)
		d.mu.Unlock()
	}()
	e := d.endpoint
	r := setupReservation{
		clock: clock.Real(), route: e.route,
		limits: testLimits(), budget: setupBudget,
	}
	x, probe, err := startSetup(r, setupApproval{route: e.route, pause: true}, 20)
	if err != nil {
		return nil, none, err
	}
	defer x.attempt.close()
	s := x.attempt.state
	p := &pinFlight{timer: x, driver: d, attempt: pinAttempt(s, d.role)}
	p.exchange, err = setup.Claim(p.attempt, e.stop)
	if err != nil {
		return nil, none, err
	}
	defer setup.Cancel()
	if err := caller.Err(); err != nil {
		return nil, none, err
	}
	stop := context.AfterFunc(caller, setup.Cancel)
	defer stop()
	if q, err := p.flights(caller, probe); err != nil {
		return nil, q, err
	}
	owner, err := p.adopt(caller)
	if err != nil {
		return nil, none, err
	}
	return owner, none, nil
}

// Both the caller and the claimed ticket bound the wire work.
// Adoption ends the ticket context even on success.
func (p *pinFlight) flights(
	caller context.Context, probe [][]byte,
) (engine.V3BrokerQuestion, error) {
	var none engine.V3BrokerQuestion
	x, e := p.timer, p.driver.endpoint
	s := x.attempt.state
	ticket := p.exchange.WireContext()
	deadline, ok := ticket.Deadline()
	if !ok || !time.Now().Before(deadline) {
		return none, errExpired
	}
	ctx, cancel := context.WithDeadline(caller, deadline)
	defer cancel()
	//nolint:contextcheck // Store revocation must also end a live caller's flight.
	stop := context.AfterFunc(ticket, cancel)
	defer stop()
	if err := ticket.Err(); err != nil {
		return none, err
	}
	end, _ := ctx.Deadline()
	s.budget = min(s.budget, end.Sub(s.start))
	var observe func(time.Time, error) error
	if p.driver.trial {
		observe = func(next time.Time, cause error) error {
			return p.dialSilence(caller, ticket, next, cause)
		}
	}
	if err := driveObservedFlight(ctx, e, x, probe, nil, observe); err != nil {
		return none, err
	}
	wire, q, err := p.confirm()
	if err != nil {
		return q, err
	}
	if err := driveObservedFlight(
		ctx, e, x, wire, p.recheck, observe,
	); err != nil {
		return none, err
	}
	return none, nil
}

func pinAttempt(
	s *channelSetup, role engine.V3BrokerRole,
) engine.V3BrokerAttempt {
	return engine.V3BrokerAttempt{
		Local: s.route.local, Remote: s.route.remote, Socket: s.route.socket,
		Attempt: s.id, Role: role,
	}
}

// Only this serialized driver moves a verified attempt out of pause.
// A local permit releases one Confirm flight and its identical retries.
type pinFlight struct {
	redacted
	timer    *setupTimer
	driver   *pinDriver
	exchange engine.V3BrokerExchange
	attempt  engine.V3BrokerAttempt
	permit   engine.V3BrokerConfirm
}

type pinProof struct {
	identity attest.PublicIdentity
	pending  *setupPending
	observed netip.AddrPort
}

func (p *pinFlight) checkLocked(s *channelSetup) error {
	if err := s.check(); err != nil {
		return err
	}
	if !p.timer.gated || !s.approval.pause || s.route != p.driver.endpoint.route ||
		pinAttempt(s, p.driver.role) != p.attempt ||
		s.pending == nil || s.pending.keys == nil {
		return errTrust
	}
	return nil
}

func (p *pinFlight) paused() (pinProof, error) {
	s := p.timer.attempt.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := p.checkLocked(s); err != nil {
		return pinProof{}, err
	}
	if !p.timer.paused || s.expect != paused || s.pending.ready == nil ||
		s.sends != 0 || len(s.flight) != 0 || !s.timeZero.IsZero() {
		return pinProof{}, errFlight
	}
	return pinProof{
		identity: s.peer, pending: s.pending,
		observed: readAddress(s.pending.observed[:]),
	}, nil
}

func (p *pinFlight) confirm() ([][]byte, engine.V3BrokerQuestion, error) {
	var none engine.V3BrokerQuestion
	proof, err := p.paused()
	if err != nil {
		return nil, none, err
	}
	// Never hold a transport or setup lock across a store wait.
	permit, q, err := p.exchange.Proof(p.attempt, proof.identity, proof.observed)
	if err != nil {
		return nil, q, err
	}
	x := p.timer
	s := x.attempt.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := p.checkLocked(s); err != nil {
		return nil, none, err
	}
	if !x.paused || s.expect != paused ||
		s.pending != proof.pending || s.peer != proof.identity ||
		readAddress(s.pending.observed[:]) != proof.observed ||
		permit.First().Before(s.start) || permit.First().After(s.last) {
		return nil, none, errTrust
	}
	p.permit = permit
	s.timeZero = permit.First()
	s.setFlight(kindReady, [][]byte{s.pending.f[:]})
	wire, err := s.send()
	if err != nil {
		return nil, none, err
	}
	x.paused, x.writing = false, true
	return wire, none, nil
}

func (p *pinFlight) recheck() error {
	if err := p.permit.Check(p.exchange.WireContext(), p.attempt); err != nil {
		return err
	}
	s := p.timer.attempt.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := p.checkLocked(s); err != nil {
		return err
	}
	if s.expect != kindReady || !p.timer.writing ||
		s.timeZero != p.permit.First() {
		return errFlight
	}
	return nil
}
