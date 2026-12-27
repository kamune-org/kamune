//go:build kamune_v3_integration

package broker

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clock"
	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
	"github.com/kamune-org/kamune/pkg/attest"
)

// A single test owner drives one endpoint. No caller supplies proof
// or Ready fields. A successful dial and all failed dial attempts
// consume their socket reservation. The path reader stays independent.
type pinDriverV3 struct {
	v3Redacted
	endpoint      *v3Endpoint
	policy        v3AddressPolicy
	role          engine.V3TestBrokerRole
	active        *pinnedV3
	starting      *pinConnectV3
	generation    chan struct{} // superseded by an unrelated setup
	paths         *pinPathsV3
	mu            sync.Mutex
	busy, stopped bool
	trial         bool // dedicated fresh dial only
}

type pinConnectV3 struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func (d *pinDriverV3) release(p *pinnedV3) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.active == p {
		d.active = nil
		if d.starting == nil && d.role == engine.V3TestListen {
			d.busy = false
		}
	}
}

func (d *pinDriverV3) connect(caller context.Context, setup engine.V3TestBrokerSetup) (*pinnedV3, engine.V3TestBrokerQuestion, error) {
	return d.connectAfter(caller, setup, nil)
}

func (d *pinDriverV3) connectAfter(
	caller context.Context, setup engine.V3TestBrokerSetup, previous <-chan struct{},
) (*pinnedV3, engine.V3TestBrokerQuestion, error) {
	var none engine.V3TestBrokerQuestion
	d.mu.Lock()
	if d.busy || d.stopped || previous != nil && previous != d.generation {
		d.mu.Unlock()
		return nil, none, errV3Flight
	}
	caller, cancel := context.WithCancel(caller)
	start := &pinConnectV3{cancel: cancel, done: make(chan struct{})}
	d.busy, d.starting = true, start
	if previous == nil && d.generation != nil {
		close(d.generation)
	}
	d.generation = make(chan struct{})
	d.mu.Unlock()
	defer func() {
		cancel()
		d.mu.Lock()
		if d.active == nil && d.role == engine.V3TestListen {
			d.busy = false
		}
		d.starting = nil
		close(start.done)
		d.mu.Unlock()
	}()
	e := d.endpoint
	r := v3Reservation{clock: clock.Real(), route: e.route, limits: capsV3(), budget: v3SetupBudget}
	x, probe, err := startSetupV3(r, v3Approval{route: e.route, pause: true}, 20)
	if err != nil {
		return nil, none, err
	}
	defer x.attempt.close()
	s := x.attempt.state
	p := &pinFlightV3{timer: x, driver: d, attempt: pinAttemptV3(s, d.role)}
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
func (p *pinFlightV3) flights(caller context.Context, probe [][]byte) (engine.V3TestBrokerQuestion, error) {
	var none engine.V3TestBrokerQuestion
	x, e := p.timer, p.driver.endpoint
	s := x.attempt.state
	ticket := p.exchange.WireContext()
	deadline, ok := ticket.Deadline()
	if !ok || !time.Now().Before(deadline) {
		return none, errV3Expired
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
	if err := driveObservedFlightV3(ctx, e, x, probe, nil, observe); err != nil {
		return none, err
	}
	wire, q, err := p.confirm()
	if err != nil {
		return q, err
	}
	if err := driveObservedFlightV3(ctx, e, x, wire, p.recheck, observe); err != nil {
		return none, err
	}
	return none, nil
}

func pinAttemptV3(s *v3Setup, role engine.V3TestBrokerRole) engine.V3TestBrokerAttempt {
	return engine.V3TestBrokerAttempt{
		Local: s.route.local, Remote: s.route.remote, Socket: s.route.socket,
		Attempt: s.id, Role: role,
	}
}

// Only this serialized driver moves a verified attempt out of pause.
// A local permit releases one Confirm flight and its identical retries.
type pinFlightV3 struct {
	v3Redacted
	timer    *v3SetupTimer
	driver   *pinDriverV3
	exchange engine.V3TestBrokerExchange
	attempt  engine.V3TestBrokerAttempt
	permit   engine.V3TestBrokerConfirm
}

type pinProofV3 struct {
	identity attest.PublicIdentity
	pending  *v3Pending
	observed netip.AddrPort
}

func (p *pinFlightV3) checkLocked(s *v3Setup) error {
	if err := s.check(); err != nil {
		return err
	}
	if !p.timer.gated || !s.approval.pause || s.route != p.driver.endpoint.route ||
		pinAttemptV3(s, p.driver.role) != p.attempt ||
		s.pending == nil || s.pending.keys == nil {
		return errV3Trust
	}
	return nil
}

func (p *pinFlightV3) paused() (pinProofV3, error) {
	s := p.timer.attempt.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := p.checkLocked(s); err != nil {
		return pinProofV3{}, err
	}
	if !p.timer.paused || s.expect != v3Paused || s.pending.ready == nil ||
		s.sends != 0 || len(s.flight) != 0 || !s.timeZero.IsZero() {
		return pinProofV3{}, errV3Flight
	}
	return pinProofV3{
		identity: s.peer, pending: s.pending,
		observed: readAddressV3(s.pending.observed[:]),
	}, nil
}

func (p *pinFlightV3) confirm() ([][]byte, engine.V3TestBrokerQuestion, error) {
	var none engine.V3TestBrokerQuestion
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
	if !x.paused || s.expect != v3Paused ||
		s.pending != proof.pending || s.peer != proof.identity ||
		readAddressV3(s.pending.observed[:]) != proof.observed ||
		permit.First().Before(s.start) || permit.First().After(s.last) {
		return nil, none, errV3Trust
	}
	p.permit = permit
	s.timeZero = permit.First()
	s.setFlight(v3Ready, [][]byte{s.pending.f[:]})
	wire, err := s.send()
	if err != nil {
		return nil, none, err
	}
	x.paused, x.writing = false, true
	return wire, none, nil
}

func (p *pinFlightV3) recheck() error {
	if err := p.permit.Check(p.exchange.WireContext(), p.attempt); err != nil {
		return err
	}
	s := p.timer.attempt.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := p.checkLocked(s); err != nil {
		return err
	}
	if s.expect != v3Ready || !p.timer.writing || s.timeZero != p.permit.First() {
		return errV3Flight
	}
	return nil
}

// Exercise the boundaries separately to prove neither the raw fixture
// nor a second driver can take over a paused or completed exchange.
func TestV3PinnedExclusiveTransfer(t *testing.T) {
	t.Run("adopt", func(t *testing.T) { testPinnedTransferV3(t, false) })
	t.Run("canceled after ready", func(t *testing.T) { testPinnedTransferV3(t, true) })
}

func testPinnedTransferV3(t *testing.T, canceled bool) {
	t.Helper()
	a := require.New(t)
	b := pinPortV3(t)
	n := udptest.New()
	server := serveV3(t, socketV3(t, n, serverAddrV3))
	d := pinEndpointV3(t, socketV3(t, n, clientAddrV3), server.local, engine.V3TestListen)
	goal := pinTargetV3(t, server.local, d.role)
	setup := pinBeginV3(t, b, goal, server.signer.Identity())
	e := d.endpoint
	r := v3Reservation{clock: clock.Real(), route: e.route, limits: capsV3(), budget: v3SetupBudget}
	x, probe, err := startSetupV3(r, v3Approval{route: e.route, pause: true}, 0)
	a.NoError(err)
	defer x.attempt.close()
	s := x.attempt.state
	p := &pinFlightV3{timer: x, driver: d, attempt: pinAttemptV3(s, d.role)}
	p.exchange, err = setup.Claim(p.attempt, e.stop)
	a.NoError(err)
	ctx := p.exchange.WireContext()
	a.NoError(driveFlightV3(ctx, e, x, probe, nil))
	a.True(x.paused)
	_, err = p.adopt(t.Context())
	a.ErrorIs(err, errV3Ready)
	wire, _, err := p.confirm()
	a.NoError(err)
	_, _, err = p.confirm()
	a.ErrorIs(err, errV3Flight)
	_, err = x.attempt.retry()
	a.ErrorIs(err, errV3Flight)
	a.ErrorIs(driveFlightV3(ctx, e, x, wire, nil), errV3Trust)
	a.NoError(driveFlightV3(ctx, e, x, wire, p.recheck))
	a.True(x.ready)
	_, err = takeRecordsV3(x.attempt)
	a.ErrorIs(err, errV3Trust)
	a.NotNil(s.pending.keys)
	if canceled {
		setup.Cancel()
		<-p.exchange.Done()
		live, err := p.adopt(t.Context())
		a.ErrorIs(err, context.Canceled)
		a.Nil(live)
		a.Nil(d.active)
		a.NotNil(s.pending.keys)
		x.attempt.close()
		a.Nil(s.pending)
		goal.Automatic = true
		_, err = b.Begin(t.Context(), goal, server.signer.Identity())
		a.ErrorIs(err, engine.ErrV3ServiceTrust)
		return
	}
	live, err := p.adopt(t.Context())
	a.NoError(err)
	defer live.close()
	a.Nil(s.pending)
	a.Zero(s.peer)
	_, err = p.adopt(t.Context())
	a.ErrorIs(err, errV3Closed)
	_, err = takeRecordsV3(x.attempt)
	a.ErrorIs(err, errV3Closed)
}
