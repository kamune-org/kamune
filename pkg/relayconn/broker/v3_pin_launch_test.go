//go:build kamune_v3_integration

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
type pinLaunchV3 struct {
	v3Redacted
	p          *pinnedV3
	pair       *pinRoutePathV3
	h          *v3Handle
	ctx        context.Context
	v          v3LocalMatch
	started    atomic.Bool
	dispatched chan struct{} // standing listener only
}

func (p *pinnedV3) launch(ctx context.Context, h *v3Handle, side byte) (*pinLaunchV3, error) {
	return p.launchFor(ctx, h, side, invitation.Attempt{})
}

func (p *pinnedV3) launchFor(ctx context.Context, h *v3Handle, side byte, order invitation.Attempt) (*pinLaunchV3, error) {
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
		return nil, errV3Association
	}
	if v, ok := o.results.waiting[h]; !ok || v.pair != nil {
		return nil, errV3Association
	}
	v, err := o.takeLocked(ctx, h)
	if err != nil {
		discard = side == v3Dial
		return nil, err
	}
	o.results.launches++
	p.jobs.Add(1)
	return &pinLaunchV3{p: p, h: h, ctx: ctx, v: v}, nil
}

func (a *pinLaunchV3) done() {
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

func (a *pinLaunchV3) invitation() (peer.V3TestBrokerMatch, error) {
	v := a.v
	m := v.response
	i := v.delivery.inviter
	if a.h.pair != nil || v.pair != nil || v.use != v3Once || m.instance == (v3Instance{}) || m.expiry == 0 {
		return peer.V3TestBrokerMatch{}, errV3Association
	}
	var role peer.V3TestBrokerRole
	switch {
	case m.role == v3Listen && i == (v3Inviter{}):
		role = peer.V3TestBrokerListen
	case m.role == v3Dial && i.consistent():
		role = peer.V3TestBrokerDial
	default:
		return peer.V3TestBrokerMatch{}, errV3Association
	}
	return peer.V3TestBrokerMatch{
		Attempt: a.h.peerOrder, Create: m.create, Channel: v.channel, Reference: m.ref.value,
		Match: m.match.value, Instance: m.instance.value, Role: role,
		HasInviter: i.present, Inviter: i.digest, Expected: i.expected,
	}, nil
}

// An independent decision after every writer wait and immediately
// before handoff. The invitation cutoff applied to acceptance only.
// Snapshot a conservative channel cutoff for pending admission.
func (a *pinLaunchV3) check() (time.Time, error) {
	return a.checkLaunch(true)
}

// After RFC008 reports pure exhaustion, check every other live bound.
// This observation never authorizes a packet or extends path setup.
func (a *pinLaunchV3) checkLaunch(punch bool) (time.Time, error) {
	p := a.p
	d, o := p.driver, p.owner
	d.mu.Lock()
	active := d.active == p && !d.stopped
	d.mu.Unlock()
	if !active {
		return time.Time{}, errV3Closed
	}
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := p.authorityLocked(); err != nil {
		return time.Time{}, err
	}
	if p.channel.Role != d.role || !o.matches(a.h, a.v) ||
		o.route != d.endpoint.route || !o.tracks(a.h) || a.h.report.canceled {
		return time.Time{}, errV3Association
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
			return time.Time{}, errV3Association
		}
		if err := a.pair.check(now); err != nil {
			return time.Time{}, err
		}
		limit(a.pair.watch.Deadline())
	}
	if a.v.delivery.accepted.IsZero() || now.Before(a.v.delivery.accepted) || !now.Before(end) {
		return time.Time{}, errV3Expired
	}
	return end, nil
}

// One installation before one literal kick. Reserve the shared
// writer first so no new COOKIE for this fresh secret can have
// reached the peer before TakeKick. An unsuccessful check is final.
func (l *pinPathsV3) admit(ctx context.Context, p *pinnedV3, h *v3Handle) (udppath.BrokerSlot, error) {
	var zero udppath.BrokerSlot
	start := time.Now()
	if !l.owns(p) {
		return zero, errV3Association
	}
	a, err := p.launch(ctx, h, v3Listen)
	if err != nil {
		return zero, err
	}
	defer a.done()
	m, err := a.invitation()
	if err != nil {
		return zero, err
	}
	return l.kick(ctx, a, m, start)
}

func (l *pinPathsV3) owns(p *pinnedV3) bool {
	if l == nil || p == nil || p.driver != l.driver || p.driver.role != engine.V3TestListen || l.life.Err() != nil {
		return false
	}
	l.driver.mu.Lock()
	defer l.driver.mu.Unlock()
	return l.driver.paths == l && l.driver.active == p && !l.driver.stopped
}

func (l *pinPathsV3) kick(ctx context.Context, a *pinLaunchV3, m peer.V3TestBrokerMatch, start time.Time) (udppath.BrokerSlot, error) {
	var zero udppath.BrokerSlot
	p := a.p
	if a.pair != nil || a.h.pair != nil || !l.owns(p) || m.Attempt != a.h.peerOrder {
		return zero, errV3Association
	}
	return l.kickWith(ctx, a, start, func(end time.Time, canceled <-chan struct{}) (udppath.BrokerSlot, error) {
		life := udppath.BrokerLifetime{
			Canceled: canceled, Channel: p.owner.results.ended, Grant: p.grant.Done(),
		}
		return l.listener.Install(m, a.v.response.peer, a.v.delivery.accepted, end, life)
	})
}

func (l *pinPathsV3) kickWith(
	ctx context.Context, a *pinLaunchV3, start time.Time, install peer.V3TestBrokerInstall,
) (udppath.BrokerSlot, error) {
	var zero udppath.BrokerSlot
	if !l.owns(a.p) || !a.started.CompareAndSwap(false, true) {
		return zero, errV3Association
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
type pinDialSocketV3 struct {
	v3PacketConn
	pending atomic.Pointer[pinLaunchV3]
}

func (s *pinDialSocketV3) WriteTo(raw []byte, to net.Addr) (int, error) {
	a := s.pending.Load()
	if a == nil {
		return s.v3PacketConn.WriteTo(raw, to)
	}
	dst, ok := udpAddressV3(to)
	if !ok || dst != a.v.response.peer {
		return 0, errV3Destination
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

func (p *pinnedV3) dialPath(ctx context.Context, h *v3Handle) (peer.V3TestBrokerStream, error) {
	var zero peer.V3TestBrokerStream
	if p.driver.role != engine.V3TestDial {
		return zero, errV3Association
	}
	a, err := p.launch(ctx, h, v3Dial)
	if err != nil {
		return zero, err
	}
	defer a.done()
	handoff, err := a.establish(ctx)
	if err != nil {
		_ = p.driver.endpoint.Close()
		return zero, err
	}
	return handoff.open()
}

type pinHandoffV3 struct {
	v3Redacted
	socket *pinDialSocketV3
	path   *udppath.Path
	dial   peer.V3TestBrokerDialer
}

// Hold the unpublished path only until the final authority decision.
func (a *pinLaunchV3) establish(ctx context.Context) (pinHandoffV3, error) {
	m, err := a.invitation()
	if err != nil {
		return pinHandoffV3{}, err
	}
	if m.Attempt != (invitation.Attempt{}) {
		return pinHandoffV3{}, errV3Association
	}
	return a.dialTo(ctx, m)
}

func (a *pinLaunchV3) dialTo(ctx context.Context, m peer.V3TestBrokerMatch) (pinHandoffV3, error) {
	var zero pinHandoffV3
	if a.pair != nil || a.h.pair != nil || a.v.response.role != v3Dial || m.Attempt != a.h.peerOrder {
		return zero, errV3Association
	}
	dial, err := m.Dialer(a.v.response.peer)
	if err != nil {
		return zero, err
	}
	return a.dialWith(ctx, dial)
}

func (a *pinLaunchV3) dialWith(ctx context.Context, dial peer.V3TestBrokerDialer) (pinHandoffV3, error) {
	var zero pinHandoffV3
	if !a.started.CompareAndSwap(false, true) {
		return zero, errV3Association
	}
	e := a.p.driver.endpoint
	target := a.v.response.peer
	if _, err := a.check(); err != nil {
		return zero, err
	}
	wait, _, release := a.dispatchWait(ctx)
	defer release()
	pc := &pinDialSocketV3{v3PacketConn: v3PacketConn{e}}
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
	return pinHandoffV3{socket: pc, path: path, dial: dial}, nil
}

func (h pinHandoffV3) open() (peer.V3TestBrokerStream, error) {
	var zero peer.V3TestBrokerStream
	if h.socket == nil || h.path == nil {
		return zero, errV3Association
	}
	a := h.socket.pending.Swap(nil)
	if a == nil {
		return zero, errV3Association
	}
	if _, err := a.check(); err != nil {
		// No published path or other consumer. Interrupt any pending
		// setup I/O before discarding the path.
		_ = h.socket.Close()
		return zero, errors.Join(err, h.path.Close())
	}
	return h.dial.Open(h.path)
}
