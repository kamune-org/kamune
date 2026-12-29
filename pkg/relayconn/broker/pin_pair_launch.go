//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/peer"
)

func (r *pinRoutePath) check(at time.Time) error {
	select {
	case <-r.superseded():
		return errAssociation
	default:
		return r.watch.CheckAt(at)
	}
}

func (r *pinRoutePath) matches(
	p *pinned, h *registrationHandle, v localMatch,
) bool {
	op := v.response
	return r.endpoint == p.driver.endpoint && r.grant == p.grant.Done() &&
		v.pair == h.pair && v.use == useReusable && op.expiry == 0 &&
		v.delivery.inviter == (inviter{}) && h.peerOrder == (invitation.Attempt{}) &&
		v.delivery.accepted.Equal(r.path.Accepted()) &&
		r.path.Matches(r.slot, pairedNotice(v.channel, op), op.peer)
}

// Transfer the exact authorization and result into a single launch.
// Never release a foreign owner's reservation or close its endpoint.
func (p *pinned) launchPair(
	ctx context.Context, h *registrationHandle, side byte,
) (*pinLaunch, error) {
	return p.launchForSeat(ctx, h, side, nil)
}

func (p *pinned) launchForSeat(
	ctx context.Context, h *registrationHandle, side byte, seat *pinStandingSeat,
) (*pinLaunch, error) {
	o := p.owner
	discard := false
	o.c.mu.Lock()
	defer func() {
		o.c.mu.Unlock()
		if discard {
			_ = p.driver.endpoint.Close()
		}
	}()
	if p.run == nil || p.run.p != p || o.role != side || !o.tracks(h) ||
		!h.report.published || h.pair == nil || h.pair.handle != h || o.draining {
		return nil, errAssociation
	}
	v, ok := o.results.waiting[h]
	r, paired := h.pair.path.(*pinRoutePath)
	if !ok || !paired || r.seat != seat || !r.matches(p, h, v) {
		return nil, errAssociation
	}
	now, err := o.current()
	if err == nil {
		err = h.pair.check(o, now)
	}
	if err == nil && !o.matches(h, v) {
		err = errAssociation
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && (now.Before(v.delivery.accepted) || !now.Before(v.until)) {
		h.report.expired = true
		err = errExpired
	}
	if err != nil {
		if o.abandon(h) && !h.report.expired {
			h.report.canceled = true
		}
		discard = side == roleDial
		return nil, err
	}
	h.pair.path = nil
	o.abandon(h)
	o.results.launches++
	p.jobs.Add(1)
	return &pinLaunch{p: p, h: h, ctx: ctx, v: v, pair: r}, nil
}

// Interrupt a contended writer and the RFC008 dial on any original
// loss. The same signals must also pass synchronously at each handoff.
// Join this waiter before the launch ends, including on failed setup.
func (a *pinLaunch) dispatchWait(
	ctx context.Context,
) (context.Context, context.CancelFunc, func()) {
	wait, cancel := context.WithCancel(ctx)
	stop := a.p.interruptOnRetirement(cancel)
	var done chan struct{}
	if r := a.pair; r != nil {
		done = make(chan struct{})
		go func() {
			defer close(done)
			if r.watch.WaitForDispatch(wait.Done(), r.superseded()) {
				cancel()
			}
		}()
	}
	return wait, cancel, func() {
		stop()
		cancel()
		if done != nil {
			<-done
		}
	}
}

// Finish the broker job immediately after dispatch, before waiting
// for the path reader. Only the exact admission owns INIT retries.
// An inserted path and its KCP stream may outlive this channel.
func (a *pinLaunch) acceptPair() (peer.V3BrokerStream, error) {
	r := a.pair
	if r == nil || r.paths == nil || a.v.response.role != roleListen ||
		!r.claimed.CompareAndSwap(false, true) {
		return peer.V3BrokerStream{}, errAssociation
	}
	start := time.Now()
	done := false
	defer func() {
		if !done {
			r.retire()
			a.done()
		}
	}()
	l := r.paths
	return r.path.Accept(a.ctx, l.listener, a.v.until, func(install peer.V3BrokerInstall) error {
		_, err := l.kickWith(a.ctx, a, start, install)
		a.done()
		done = true
		return err
	})
}

func (a *pinLaunch) dialPair() (peer.V3BrokerStream, error) {
	var zero peer.V3BrokerStream
	r := a.pair
	if r == nil || r.paths != nil || a.v.response.role != roleDial ||
		!r.claimed.CompareAndSwap(false, true) {
		return zero, errAssociation
	}
	defer a.done()
	defer r.retire()
	dial, err := r.path.Dialer()
	if err == nil {
		var handoff pinHandoff
		handoff, err = a.dialWith(a.ctx, dial)
		if err == nil {
			return handoff.open()
		}
	}
	_ = a.p.driver.endpoint.Close()
	return zero, err
}

func (a *pinLaunch) openPair(ctx context.Context) (peer.V3BrokerStream, error) {
	// Use the pending peer's child, including shutdown of its owner.
	a.ctx = ctx
	if a.v.response.role == roleListen {
		return a.acceptPair()
	}
	return a.dialPair()
}

// A refusal before dispatch still spends the launch. Once claimed,
// only the selected path driver may release its job and socket.
func (a *pinLaunch) dropUnusedPair() {
	if !a.pair.claimed.CompareAndSwap(false, true) {
		return
	}
	a.pair.retire()
	if a.v.response.role == roleDial {
		_ = a.p.driver.endpoint.Close()
	}
	a.done()
}
