//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/udppath"
)

// A bounded local launch, never passed to the path table or to KCP.
// Consume under the same lock as cancellation, including the original
// result slot in the count through dispatch. An admitted failure spends
// a dedicated dial endpoint. A foreign handle cannot spend it.
type pinLaunch struct {
	redacted
	p          *pinned
	pair       *pinRoutePath
	h          *registrationHandle
	ctx        context.Context
	v          localMatch
	started    atomic.Bool
	dispatched chan struct{} // standing listener only
}

func (p *pinned) launchFor(
	ctx context.Context, h *registrationHandle, side byte,
	order invitation.Attempt,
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
		!h.report.published || h.pair != nil || h.peerOrder != order || o.draining {
		return nil, errAssociation
	}
	if v, ok := o.results.waiting[h]; !ok || v.pair != nil {
		return nil, errAssociation
	}
	v, err := o.takeLocked(ctx, h)
	if err != nil {
		discard = side == roleDial
		return nil, err
	}
	o.results.launches++
	p.jobs.Add(1)
	return &pinLaunch{p: p, h: h, ctx: ctx, v: v}, nil
}

func (a *pinLaunch) done() {
	o := a.p.owner
	o.c.mu.Lock()
	o.results.launches--
	o.c.mu.Unlock()
	if a.pair != nil {
		a.pair.releaseSingle()
	}
	a.p.jobs.Done()
	if a.dispatched != nil {
		close(a.dispatched)
	}
}

func (a *pinLaunch) invitation() (peer.V3BrokerMatch, error) {
	v := a.v
	m := v.response
	i := v.delivery.inviter
	if a.h.pair != nil || v.pair != nil || v.use != useOnce ||
		m.instance == (instanceID{}) || m.expiry == 0 {
		return peer.V3BrokerMatch{}, errAssociation
	}
	var role peer.V3BrokerRole
	switch {
	case m.role == roleListen && i == (inviter{}):
		role = peer.V3BrokerListen
	case m.role == roleDial && i.consistent():
		role = peer.V3BrokerDial
	default:
		return peer.V3BrokerMatch{}, errAssociation
	}
	return peer.V3BrokerMatch{
		Attempt: a.h.peerOrder, Create: m.create, Channel: v.channel, Reference: m.ref.value,
		Match: m.match.value, Instance: m.instance.value, Role: role,
		HasInviter: i.present, Inviter: i.digest, Expected: i.expected,
	}, nil
}

// An independent decision after every writer wait and immediately
// before handoff. The invitation cutoff applied to acceptance only.
// Snapshot a conservative channel cutoff for pending admission.
func (a *pinLaunch) check() (time.Time, error) {
	return a.checkLaunch(true)
}

// After RFC008 reports pure exhaustion, check every other live bound.
// This observation never authorizes a packet or extends path setup.
func (a *pinLaunch) checkLaunch(punch bool) (time.Time, error) {
	p := a.p
	d, o := p.driver, p.owner
	d.mu.Lock()
	active := d.active == p && !d.stopped
	d.mu.Unlock()
	if !active {
		return time.Time{}, errClosed
	}
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := p.authorityLocked(); err != nil {
		return time.Time{}, err
	}
	if p.channel.Role != d.role || !o.matches(a.h, a.v) ||
		o.route != d.endpoint.route || !o.tracks(a.h) || a.h.report.canceled {
		return time.Time{}, errAssociation
	}
	if err := a.ctx.Err(); err != nil {
		return time.Time{}, err
	}
	end := c.start.Add(time.Duration(c.limits.age) * time.Second)
	limit := func(t time.Time) {
		if t.Before(end) {
			end = t
		}
	}
	if punch {
		limit(a.v.until)
	}
	limit(c.active.Add(time.Duration(c.limits.idle) * time.Second))
	if deadline, ok := a.ctx.Deadline(); ok {
		limit(deadline)
	}
	now, err := o.authorize(c.clock.Now(), c.active)
	if err != nil {
		return time.Time{}, err
	}
	if a.pair != nil {
		if o.draining || a.h.pair == nil || a.v.pair != a.h.pair {
			return time.Time{}, errAssociation
		}
		if err := a.pair.check(now); err != nil {
			return time.Time{}, err
		}
		limit(a.pair.watch.Deadline())
	}
	if a.v.delivery.accepted.IsZero() || now.Before(a.v.delivery.accepted) || !now.Before(end) {
		return time.Time{}, errExpired
	}
	return end, nil
}

func (l *pinPaths) owns(p *pinned) bool {
	if l == nil || p == nil || p.driver != l.driver || p.driver.role != engine.V3Listen || l.life.Err() != nil {
		return false
	}
	l.driver.mu.Lock()
	defer l.driver.mu.Unlock()
	return l.driver.paths == l && l.driver.active == p && !l.driver.stopped
}

func (l *pinPaths) kick(
	ctx context.Context, a *pinLaunch, m peer.V3BrokerMatch, start time.Time,
) (udppath.BrokerSlot, error) {
	var zero udppath.BrokerSlot
	p := a.p
	if a.pair != nil || a.h.pair != nil || !l.owns(p) || m.Attempt != a.h.peerOrder {
		return zero, errAssociation
	}
	return l.kickWith(ctx, a, start, func(end time.Time, canceled <-chan struct{}) (udppath.BrokerSlot, error) {
		life := udppath.BrokerLifetime{
			Canceled: canceled, Channel: p.owner.results.ended, Grant: p.grant.Done(),
		}
		return l.listener.Install(m, a.v.response.peer, a.v.delivery.accepted, end, life)
	})
}

func (l *pinPaths) kickWith(
	ctx context.Context, a *pinLaunch, start time.Time,
	install peer.V3BrokerInstall,
) (udppath.BrokerSlot, error) {
	var zero udppath.BrokerSlot
	if !l.owns(a.p) || !a.started.CompareAndSwap(false, true) {
		return zero, errAssociation
	}
	end, err := a.check()
	if err != nil {
		return zero, err
	}
	if capAt := start.Add(time.Second); capAt.Before(end) {
		end = capAt
	}
	wait, cancel, release := a.dispatchWait(ctx)
	closing := l.interruptOnShutdown(cancel)
	defer func() { closing(); release() }()
	w, err := l.driver.endpoint.reserveBroker(wait, end)
	if err != nil {
		return zero, err
	}
	defer w.release()
	end, err = a.check()
	if err != nil {
		return zero, err
	}
	if err = w.check(time.Now()); err != nil {
		return zero, err
	}
	target := a.v.response.peer
	slot, err := install(end, ctx.Done())
	if err != nil {
		return zero, err
	}
	ok := false
	defer func() {
		if !ok {
			slot.Retire()
		}
	}()
	if _, err = a.check(); err != nil {
		return zero, err
	}
	to, live := slot.TakeKick()
	if !live || to != target {
		return zero, udppath.ErrBrokerMatch
	}
	if err = w.writeTo([]byte{0}, to); err != nil {
		return zero, err
	}
	if err = w.check(time.Now()); err != nil {
		return zero, err
	}
	if _, err = a.check(); err != nil {
		return zero, err
	}
	ok = true
	return slot, nil
}

// Only the dedicated dial queue needs a launch check after waiting for
// the shared writer. Detach the check before the legitimate data path
// starts. Nothing in the established socket keeps an owner alive.
type pinDialSocket struct {
	packetConn
	pending atomic.Pointer[pinLaunch]
}

func (s *pinDialSocket) WriteTo(raw []byte, to net.Addr) (int, error) {
	a := s.pending.Load()
	if a == nil {
		return s.packetConn.WriteTo(raw, to)
	}
	dst, ok := udpAddress(to)
	if !ok || dst != a.v.response.peer {
		return 0, errDestination
	}
	e := s.endpoint
	if err := e.acquire(a.ctx, true, time.Time{}); err != nil {
		return 0, err
	}
	defer e.release()
	if _, err := a.check(); err != nil {
		return 0, err
	}
	return e.write(raw, to)
}

type pinHandoff struct {
	redacted
	socket *pinDialSocket
	path   *udppath.Path
	dial   peer.V3BrokerDialer
}

func (a *pinLaunch) dialTo(
	ctx context.Context, m peer.V3BrokerMatch,
) (pinHandoff, error) {
	var zero pinHandoff
	if a.pair != nil || a.h.pair != nil || a.v.response.role != roleDial ||
		m.Attempt != a.h.peerOrder {
		return zero, errAssociation
	}
	dial, err := m.Dialer(a.v.response.peer)
	if err != nil {
		return zero, err
	}
	return a.dialWith(ctx, dial)
}

func (a *pinLaunch) dialWith(
	ctx context.Context, dial peer.V3BrokerDialer,
) (pinHandoff, error) {
	var zero pinHandoff
	if !a.started.CompareAndSwap(false, true) {
		return zero, errAssociation
	}
	e := a.p.driver.endpoint
	target := a.v.response.peer
	if _, err := a.check(); err != nil {
		return zero, err
	}
	wait, _, release := a.dispatchWait(ctx)
	defer release()
	pc := &pinDialSocket{packetConn: packetConn{e}}
	pc.pending.Store(a)
	d := a.v.delivery
	path, err := udppath.DialBroker(wait, pc, target, d.accepted, d.discovery)
	if a.p.driver.trial && a.pair != nil && wait.Err() == nil &&
		err == udppath.ErrPunchExhausted { //nolint:errorlint // Mixed failure is terminal.
		if _, check := a.checkLaunch(false); check == nil {
			return zero, peer.ErrBrokerTransient
		}
	}
	if err != nil {
		return zero, err
	}
	return pinHandoff{socket: pc, path: path, dial: dial}, nil
}

func (h pinHandoff) open() (peer.V3BrokerStream, error) {
	var zero peer.V3BrokerStream
	if h.socket == nil || h.path == nil {
		return zero, errAssociation
	}
	a := h.socket.pending.Swap(nil)
	if a == nil {
		return zero, errAssociation
	}
	if _, err := a.check(); err != nil {
		// No published path or other consumer. Interrupt any pending
		// setup I/O before discarding the path.
		_ = h.socket.Close()
		return zero, errors.Join(err, h.path.Close())
	}
	return h.dial.Open(h.path)
}
