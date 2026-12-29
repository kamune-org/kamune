//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"errors"
	"maps"
	"net"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
)

// The peer keeps the search. This connector owns only the local
// broker policy and a source of fresh, unconnected UDP sockets.
type pinFreshDial struct {
	redacted
	socket func(context.Context) (net.PacketConn, error)
	policy addressPolicy
}

func (f pinFreshDial) connect(
	ctx context.Context, setup engine.V3BrokerSetup,
	bind peer.V3BrokerBind, consume peer.V3BrokerConsume,
) error {
	if f.socket == nil || f.policy.broadcasts == nil || bind == nil || consume == nil {
		return errAssociation
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	pc, err := f.socket(ctx)
	if err != nil {
		return err
	}
	if pc == nil {
		return errSource
	}
	e, err := openEndpoint(pc, f.policy.broker, pause)
	if err != nil {
		return errors.Join(err, pc.Close())
	}
	f.policy.broadcasts = maps.Clone(f.policy.broadcasts)
	driver := &pinDriver{
		endpoint: e, role: engine.V3Dial, policy: f.policy, trial: true,
	}
	p, question, err := driver.connect(ctx, setup)
	if err == nil {
		d := pinReconnectDial{p: p}
		err = d.exchange(ctx, bind, consume)
		p.close()
	} else {
		question.Cancel()
	}
	if err != nil {
		if closeErr := e.Close(); closeErr != nil {
			return errors.Join(err, closeErr)
		}
	}
	// Only the captured RFC008 path can now own a live socket.
	return err
}

// Only silence while waiting for an actual sent flight at its own
// setup deadline is a transient setup timeout. The ticket's AfterFunc
// can wake the child with Canceled. Inspect the original ticket before
// cleanup. A shorter channel or caller deadline is independently final.
//
//nolint:errorlint // Only exact timer wakes can represent silence.
func (p *pinFlight) dialSilence(
	ctx, ticket context.Context, next time.Time, cause error,
) error {
	end, ok := ticket.Deadline()
	if !ok || !next.Equal(end) || time.Now().Before(end) ||
		cause != context.Canceled && cause != context.DeadlineExceeded ||
		ctx.Err() != nil || ticket.Err() == context.Canceled {
		return cause
	}
	if limit, ok := ctx.Deadline(); !ok || !time.Now().Before(limit) {
		return cause
	}
	select {
	case <-p.driver.endpoint.stop:
		return cause
	default:
	}
	s := p.timer.attempt.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sends == 0 || p.timer.writing || !s.cutoff().Equal(end) ||
		!s.timeZero.IsZero() && !end.Before(s.timeZero.Add(
			time.Duration(min(s.limits.idle, s.limits.age))*time.Second)) {
		return cause
	}
	return peer.ErrBrokerTransient
}

// Never call the peer while holding the broker channel lock.
func (p *pinned) dialOrder(
	bind peer.V3BrokerBind,
) (peer.V3BrokerRouteOrder, error) {
	o := p.owner
	o.c.mu.Lock()
	a, err := p.authorityLocked()
	id := o.service
	o.c.mu.Unlock()
	if err != nil {
		return peer.V3BrokerRouteOrder{}, err
	}
	return bind(a.auth, a.channel, id)
}

// Bind a single activated channel and consume its dedicated launch.
// Settle unclaimed registrations even after caller cancellation.
// Signal teardown finishes before the peer verifier or any retry.
//
//nolint:errorlint // Wrapped, mixed and uncertain causes must stop.
func (d *pinReconnectDial) exchange(
	ctx context.Context, bind peer.V3BrokerBind, consume peer.V3BrokerConsume,
) error {
	p := d.p
	if err := p.automate(); err != nil {
		return err
	}
	order, err := p.dialOrder(bind)
	if err != nil {
		return err
	}
	path, open, err := d.register(ctx, order)
	if err == nil {
		err = consume(path, open)
	} else if err == errDenied && d.h != nil {
		// Inspect the authenticated terminal operation before teardown
		// closes the channel. Never reuse this socket or registration.
		state, read := p.owner.status(d.h)
		_, live := p.serviceID()
		if read == nil && live == nil && ctx.Err() == nil && retryRegister(state) {
			err = peer.ErrBrokerTransient
		}
	}
	if cleanup := d.release(ctx); cleanup != nil {
		err = errors.Join(err, cleanup)
	}
	if d.h != nil {
		state, read := p.owner.status(d.h)
		if read != nil || !knownDialResult(state.end) {
			err = errors.Join(errUncertain, err, read, state.end.cause)
		}
	}
	return err
}

// The wait may have ended on local cancellation before observing a
// final report. Inspect it without consuming the observer's settlement.
//
//nolint:errorlint // A mixed refusal is not a definitive outcome.
func knownDialResult(t terminalResult) bool {
	if !t.complete {
		return false
	}
	switch t.response {
	case opMatched:
		return t.request == opRegister && t.cause == nil
	case opWithdrawn:
		return t.request == opWithdraw && t.cause == nil
	case opRefused:
		return t.request == opRegister && t.reason >= invalid &&
			t.reason <= rateQuota && t.cause == errDenied
	}
	return false
}

func retryRegister(state handleState) bool {
	t := state.end
	if state.available || state.expired || state.canceled || !t.complete ||
		t.request != opRegister || t.response != opRefused ||
		//nolint:errorlint // A joined failure is never definitive.
		t.cause != errDenied {
		return false
	}
	switch t.reason {
	case busy, unavailable, capacity, rateQuota:
		return true
	}
	return false
}
