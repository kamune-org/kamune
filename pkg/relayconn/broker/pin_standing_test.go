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
const standingWindow = 4

type pinStandingResult struct {
	redacted
	chat      peer.V3BrokerChat
	err       error
	transport bool
}

// done ends registration only. A transferred handshake may still
// publish a chat. Drain next even after stop. Read err and published
// only after done. A failed successor can have no published handle.
// Its error (including uncertainty) belongs to err alone.
type pinStanding struct {
	redacted
	self          *pinStanding
	origin        pinStandingChoice
	control       *pinStandingControl
	stop          context.CancelFunc
	done          chan struct{}
	results       chan pinStandingResult
	window, total chan struct{}
	err           error
	published     pinPublished
}

// Only the last published create can have a separate settlement.
// Its snapshot at the end of the wait may precede withdrawal.
type pinPublished struct {
	redacted
	create  uint64
	settled <-chan error
	end     terminalResult
}

func (s *pinStanding) giveBack() {
	<-s.total
	<-s.window
}

// A canceled read never cancels a listener. Successful handoffs are
// delivered once, including when the consumer falls behind.
func (s *pinStanding) next(ctx context.Context) (pinStandingResult, error) {
	if err := ctx.Err(); err != nil {
		return pinStandingResult{}, err
	}
	select {
	case <-ctx.Done():
		return pinStandingResult{}, ctx.Err()
	case v, ok := <-s.results:
		if !ok {
			return pinStandingResult{}, s.err
		}
		s.giveBack()
		return v, nil
	}
}

// Kept by the caller only. No peer or verifier reference belongs
// to the broker socket, channel, registration or UDP path table.
type pinStandingChoice struct {
	redacted
	caller context.Context
	route  peer.V3BrokerRoute
	local  peer.V3BrokerPeers
	verify peer.V3BrokerVerifier
	peer   *pinStandingPeer
}

type pinStandingRun struct {
	pinStandingChoice
	listener *pinStanding
	p        *pinned
	ctx      context.Context
	cancel   context.CancelFunc
	seat     *pinStandingSeat
	workers  sync.WaitGroup
	jitter   uint8
	held     bool
}

// Only explicit standing listeners may automatically make new orders.
// The first Register is synchronous. No implicit channel restoration,
// discovery phase, replacement pin or background service selection.
func (p *pinned) startStanding(
	caller context.Context, route peer.V3BrokerRoute,
	local peer.V3BrokerPeers, verify peer.V3BrokerVerifier,
) (*pinStanding, error) {
	if p.owner.role != roleListen || verify == nil {
		return nil, errAssociation
	}
	selected, err := route.Standing(caller, local)
	if err != nil {
		return nil, err
	}
	s, err := p.startChoice(pinStandingChoice{
		caller: caller, route: route, local: local, verify: verify,
		peer: &pinStandingPeer{listener: selected},
	}, make(chan struct{}, standingWindow), nil)
	if err != nil {
		selected.Close()
	}
	return s, err
}

func (p *pinned) startChoice(
	choice pinStandingChoice, window chan struct{}, transfer *pinStandingTransfer,
) (*pinStanding, error) {
	if p.owner.role != roleListen || choice.verify == nil || choice.peer == nil {
		return nil, errAssociation
	}
	ctx, cancel := context.WithCancel(choice.caller)
	r := &pinStandingRun{pinStandingChoice: choice, p: p, ctx: ctx, cancel: cancel}
	s, err := r.begin(window, transfer)
	if err != nil {
		cancel()
	}
	return s, err
}

func (r *pinStandingRun) begin(
	window chan struct{}, transfer *pinStandingTransfer,
) (*pinStanding, error) {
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
		return nil, errLimit
	}
	select {
	case window <- struct{}{}:
	default:
		<-book.credits
		return nil, errLimit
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
	control := &pinStandingControl{stopped: make(chan struct{})}
	cancel, selected := r.cancel, r.peer.listener
	s := &pinStanding{
		done: make(chan struct{}), origin: r.pinStandingChoice, control: control,
		stop: func() {
			if control.stop() {
				cancel()
				selected.Close()
			}
		},
		total: book.credits, window: window,
		results: make(chan pinStandingResult, standingWindow),
	}
	s.self = s
	r.listener = s
	r.held = true
	seat := &pinStandingSeat{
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

func (r *pinStandingRun) serve(h *registrationHandle) {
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

func (r *pinStandingRun) loop(h *registrationHandle) error {
	s := r.listener
	var refusals uint8
	for {
		s.published = pinPublished{create: h.create, settled: h.settled}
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
			if !retryStanding(state, refusals) {
				return err
			}
			if err = r.pause(retryDelay(refusals, r.jitter)); err != nil {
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
func retryStanding(state handleState, refusals uint8) bool {
	return refusals < refusalRetries && retryRegister(state)
}

func (r *pinStandingRun) pause(delay time.Duration) error {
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
func (r *pinStandingRun) space() error {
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
		return errLimit
	}
}

// A successor Register can suppress a late kick. Wait for exactly
// this dispatch to finish, never for peer traffic or a verifier.
func (r *pinStandingRun) dispatch(h *registrationHandle) error {
	a, err := r.p.launchForSeat(r.ctx, h, roleListen, r.seat)
	if err != nil {
		_ = r.p.owner.cancel(h)
		return err
	}
	if !r.peer.hold() {
		a.dropUnusedPair()
		return errClosed
	}
	a.dispatched = make(chan struct{})
	r.held = false
	r.workers.Go(func() {
		r.listener.results <- r.runPeer(a)
	})
	<-a.dispatched
	return nil
}
