//go:build kamune_v3_integration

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
type pinFreshDialV3 struct {
	v3Redacted
	socket func(context.Context) (net.PacketConn, error)
	policy v3AddressPolicy
}

func (f pinFreshDialV3) connect(
	ctx context.Context, setup engine.V3TestBrokerSetup,
	bind peer.V3TestBrokerBind, consume peer.V3TestBrokerConsume,
) error {
	if f.socket == nil || f.policy.broadcasts == nil || bind == nil || consume == nil {
		return errV3Association
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	pc, err := f.socket(ctx)
	if err != nil {
		return err
	}
	if pc == nil {
		return errV3Source
	}
	e, err := openEndpointV3(pc, f.policy.broker, pauseV3)
	if err != nil {
		return errors.Join(err, pc.Close())
	}
	f.policy.broadcasts = maps.Clone(f.policy.broadcasts)
	driver := &pinDriverV3{
		endpoint: e, role: engine.V3TestDial, policy: f.policy, trial: true,
	}
	p, question, err := driver.connect(ctx, setup)
	if err == nil {
		d := pinReconnectDialV3{p: p}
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
func (p *pinFlightV3) dialSilence(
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
func (p *pinnedV3) dialOrder(bind peer.V3TestBrokerBind) (peer.V3TestBrokerRouteOrder, error) {
	o := p.owner
	o.c.mu.Lock()
	a, err := p.authorityLocked()
	id := o.service
	o.c.mu.Unlock()
	if err != nil {
		return peer.V3TestBrokerRouteOrder{}, err
	}
	return bind(a.auth, a.channel, id)
}

// Bind a single activated channel and consume its dedicated launch.
// Settle unclaimed registrations even after caller cancellation.
// Signal teardown finishes before the peer verifier or any retry.
//
//nolint:errorlint // Wrapped, mixed and uncertain causes must stop.
func (d *pinReconnectDialV3) exchange(
	ctx context.Context, bind peer.V3TestBrokerBind, consume peer.V3TestBrokerConsume,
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
	} else if err == errV3Denied && d.h != nil {
		// Inspect the authenticated terminal operation before teardown
		// closes the channel. Never reuse this socket or registration.
		state, read := p.owner.status(d.h)
		_, live := p.serviceID()
		if read == nil && live == nil && ctx.Err() == nil && retryRegisterV3(state) {
			err = peer.ErrBrokerTransient
		}
	}
	if cleanup := d.release(ctx); cleanup != nil {
		err = errors.Join(err, cleanup)
	}
	if d.h != nil {
		state, read := p.owner.status(d.h)
		if read != nil || !knownDialResultV3(state.end) {
			err = errors.Join(errV3Uncertain, err, read, state.end.cause)
		}
	}
	return err
}

// The wait may have ended on local cancellation before observing a
// final report. Inspect it without consuming the observer's settlement.
//
//nolint:errorlint // A mixed refusal is not a definitive outcome.
func knownDialResultV3(t v3Terminal) bool {
	if !t.complete {
		return false
	}
	switch t.response {
	case v3Matched:
		return t.request == v3Register && t.cause == nil
	case v3Withdrawn:
		return t.request == v3Withdraw && t.cause == nil
	case v3Refused:
		return t.request == v3Register && t.reason >= v3Invalid && t.reason <= v3Quota && t.cause == errV3Denied
	}
	return false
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
