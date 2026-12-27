//go:build kamune_v3_integration

package broker

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/peer"
)

// Bound active workers and unread outcomes together. Each waiting
// registration already owns space for its possible result.
const standingWindowV3 = 4

type pinStandingResultV3 struct {
	v3Redacted
	chat      peer.V3TestBrokerChat
	err       error
	transport bool
}

// done ends registration only. A transferred handshake may still
// publish a chat. Drain next even after stop. Read err and published
// only after done. A failed successor can have no published handle.
// Its error (including uncertainty) belongs to err alone.
type pinStandingV3 struct {
	v3Redacted
	self          *pinStandingV3
	origin        pinStandingChoiceV3
	control       *pinStandingControlV3
	stop          context.CancelFunc
	done          chan struct{}
	results       chan pinStandingResultV3
	window, total chan struct{}
	err           error
	published     pinPublishedV3
}

// Only the last published create can have a separate settlement.
// Its snapshot at the end of the wait may precede withdrawal.
type pinPublishedV3 struct {
	v3Redacted
	create  uint64
	settled <-chan error
	end     v3Terminal
}

func (s *pinStandingV3) giveBack() {
	<-s.total
	<-s.window
}

// A canceled read never cancels a listener. Successful handoffs are
// delivered once, including when the consumer falls behind.
func (s *pinStandingV3) next(ctx context.Context) (pinStandingResultV3, error) {
	if err := ctx.Err(); err != nil {
		return pinStandingResultV3{}, err
	}
	select {
	case <-ctx.Done():
		return pinStandingResultV3{}, ctx.Err()
	case v, ok := <-s.results:
		if !ok {
			return pinStandingResultV3{}, s.err
		}
		s.giveBack()
		return v, nil
	}
}

// Kept by the caller only. No peer or verifier reference belongs
// to the broker socket, channel, registration or UDP path table.
type pinStandingChoiceV3 struct {
	v3Redacted
	caller context.Context
	route  peer.V3TestBrokerRoute
	local  peer.V3TestBrokerPeers
	verify peer.V3TestBrokerVerifier
	peer   *pinStandingPeerV3
}

type pinStandingRunV3 struct {
	pinStandingChoiceV3
	listener *pinStandingV3
	p        *pinnedV3
	ctx      context.Context
	cancel   context.CancelFunc
	seat     *pinStandingSeatV3
	workers  sync.WaitGroup
	jitter   uint8
	held     bool
}

// Only explicit standing listeners may automatically make new orders.
// The first Register is synchronous. No implicit channel restoration,
// discovery phase, replacement pin or background service selection.
func (p *pinnedV3) startStanding(
	caller context.Context, route peer.V3TestBrokerRoute,
	local peer.V3TestBrokerPeers, verify peer.V3TestBrokerVerifier,
) (*pinStandingV3, error) {
	if p.owner.role != v3Listen || verify == nil {
		return nil, errV3Association
	}
	selected, err := route.Standing(caller, local)
	if err != nil {
		return nil, err
	}
	s, err := p.startChoice(pinStandingChoiceV3{
		caller: caller, route: route, local: local, verify: verify,
		peer: &pinStandingPeerV3{listener: selected},
	}, make(chan struct{}, standingWindowV3), nil)
	if err != nil {
		selected.Close()
	}
	return s, err
}

func (p *pinnedV3) startChoice(
	choice pinStandingChoiceV3, window chan struct{}, transfer *pinStandingTransferV3,
) (*pinStandingV3, error) {
	if p.owner.role != v3Listen || choice.verify == nil || choice.peer == nil {
		return nil, errV3Association
	}
	ctx, cancel := context.WithCancel(choice.caller)
	r := &pinStandingRunV3{pinStandingChoiceV3: choice, p: p, ctx: ctx, cancel: cancel}
	s, err := r.begin(window, transfer)
	if err != nil {
		cancel()
	}
	return s, err
}

func (r *pinStandingRunV3) begin(
	window chan struct{}, transfer *pinStandingTransferV3,
) (*pinStandingV3, error) {
	order, err := r.peer.listener.Order(r.route)
	if err != nil {
		return nil, err
	}
	defer order.Discard()
	watch, err := order.Observe(r.local)
	if err != nil {
		return nil, err
	}
	p := r.p
	// Reject a foreign channel before claiming a socket reader.
	prep, err := p.prepareRoute(order)
	if err != nil {
		return nil, err
	}
	defer prep.finish()
	l, err := p.listenPaths()
	if err != nil {
		return nil, err
	}
	book := &l.registrations
	select {
	case book.credits <- struct{}{}:
	default:
		return nil, errV3Limit
	}
	select {
	case window <- struct{}{}:
	default:
		<-book.credits
		return nil, errV3Limit
	}
	o := p.owner
	o.c.mu.Lock()
	if _, err = p.authorityLocked(); err != nil {
		o.c.mu.Unlock()
		<-window
		<-book.credits
		return nil, err
	}
	p.jobs.Add(1)
	ended := o.results.ended
	r.jitter = o.loss
	o.c.mu.Unlock()
	control := &pinStandingControlV3{stopped: make(chan struct{})}
	cancel, selected := r.cancel, r.peer.listener
	s := &pinStandingV3{
		done: make(chan struct{}), origin: r.pinStandingChoiceV3, control: control,
		stop: func() {
			if control.stop() {
				cancel()
				selected.Close()
			}
		},
		total: book.credits, window: window,
		results: make(chan pinStandingResultV3, standingWindowV3),
	}
	s.self = s
	r.listener = s
	r.held = true
	seat := &pinStandingSeatV3{
		control: control, book: book, watch: watch,
		stopped: make(chan struct{}), lost: make(chan struct{}),
	}
	r.seat = seat
	go func() {
		watch.WaitForDispatch(seat.stopped, ended)
		close(seat.lost)
	}()
	h, err := p.registerPrepared(r.ctx, prep, seat, transfer)
	if err != nil {
		seat.release()
		s.giveBack()
		p.jobs.Done()
		return nil, err
	}
	go r.serve(h)
	return s, nil
}

func (r *pinStandingRunV3) serve(h *v3Handle) {
	s := r.listener
	s.err = r.loop(h)
	if r.held {
		s.giveBack()
	}
	o := r.p.owner
	o.c.mu.Lock()
	s.control.departed = true
	offer := s.control.offer
	o.c.mu.Unlock()
	r.seat.release()
	close(s.done)
	r.p.jobs.Done()
	// Channel retirement must not wait for or cancel an RFC007
	// verifier. A listener's own suspension may still send Stop.
	r.workers.Wait()
	r.cancel()
	close(s.results)
	r.releasePeer(offer)
}

func (r *pinStandingRunV3) loop(h *v3Handle) error {
	s := r.listener
	var refusals uint8
	for {
		s.published = pinPublishedV3{create: h.create, settled: h.settled}
		err := r.p.await(r.ctx, h, false)
		if err != nil {
			// Wake cleanup synchronously even if the route watcher is
			// delayed. Never consume the separate settlement channel.
			_ = r.p.owner.cancel(h)
		}
		state, check := r.p.owner.status(h)
		if check != nil {
			return errors.Join(err, check)
		}
		s.published.end = state.end
		if err != nil {
			if check = r.seat.check(); check != nil {
				return errors.Join(err, check)
			}
			if !retryStandingV3(state, refusals) {
				return err
			}
			if err = r.pause(retryDelayV3(refusals, r.jitter)); err != nil {
				return err
			}
			refusals++
		} else {
			if err = r.dispatch(h); err != nil {
				return err
			}
			refusals = 0
			if err = r.space(); err != nil {
				return err
			}
		}
		if err = r.seat.check(); err != nil {
			return err
		}
		order, err := r.peer.listener.Order(r.route)
		if err != nil {
			return err
		}
		h, err = r.p.registerForSeat(r.ctx, order, r.seat)
		if err != nil {
			return err
		}
	}
}

// A wakeup, a refused Refresh or an uncertain outcome cannot authorize
// a fresh Register. Consult the exact authenticated terminal operation.
func retryStandingV3(state v3HandleState, refusals uint8) bool {
	return refusals < v3RefusalRetries && retryRegisterV3(state)
}

func retryRegisterV3(state v3HandleState) bool {
	t := state.end
	if state.available || state.expired || state.canceled || !t.complete ||
		t.request != v3Register || t.response != v3Refused ||
		t.cause != errV3Denied { //nolint:errorlint // A joined failure is never definitive.
		return false
	}
	switch t.reason {
	case v3Busy, v3Unavailable, v3Capacity, v3Quota:
		return true
	}
	return false
}

func (r *pinStandingRunV3) pause(delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-r.seat.lost:
	}
	return r.seat.check()
}

// Wait for a local consumer only outside a registration. A saturated
// socket refuses fresh work without taking another owner's credit.
func (r *pinStandingRunV3) space() error {
	s := r.listener
	select {
	case <-r.seat.lost:
		return r.seat.check()
	case s.window <- struct{}{}:
	}
	select {
	case s.total <- struct{}{}:
		r.held = true
		return nil
	default:
		<-s.window
		return errV3Limit
	}
}

// A successor Register can suppress a late kick. Wait for exactly
// this dispatch to finish, never for peer traffic or a verifier.
func (r *pinStandingRunV3) dispatch(h *v3Handle) error {
	a, err := r.p.launchForSeat(r.ctx, h, v3Listen, r.seat)
	if err != nil {
		_ = r.p.owner.cancel(h)
		return err
	}
	if !r.peer.hold() {
		a.dropUnusedPair()
		return errV3Closed
	}
	a.dispatched = make(chan struct{})
	r.held = false
	r.workers.Go(func() {
		r.listener.results <- r.runPeer(a)
	})
	<-a.dispatched
	return nil
}
