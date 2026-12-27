package engine

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/serviceaddr"
)

var ErrV3Grant = errors.New("inactive service channel")

// Test fixtures stand in for verified role-specific outcomes. The
// protocol owners validate the wire values, token echo, invitation
// clocks, channel binding and negotiated limits before this transition.
type v3BrokerReady struct {
	channel   [16]byte
	age, idle time.Duration
}

type v3Registered struct {
	at    time.Time
	offer invitation.Acceptance // zero on reusable routes
}

type v3Handoff struct {
	permit     v3Permit
	registered v3Registered
	ready      v3BrokerReady
}

// The broker's idle and age clocks both started at first Confirm.
// The record owner continues to enforce idle, age and key usage.
// A relay invitation has its own clock only until a timely join.
// Require its original cutoff through this adoption. The relay leg
// owner must still check the invitation at each subsequent transition.
func (h *v3Handoff) cutoff(
	role serviceaddr.Role, now time.Time,
) (time.Time, error) {
	start := h.permit.at
	if now.Before(start) {
		return time.Time{}, ErrV3ServiceTrust
	}
	switch role {
	case serviceaddr.Broker:
		r := h.ready
		if h.registered != (v3Registered{}) || r.channel == ([16]byte{}) ||
			r.age <= 0 || r.idle <= 0 {
			return time.Time{}, ErrV3ServiceTrust
		}
		return start.Add(min(r.age, r.idle)), nil
	case serviceaddr.Relay:
		r := h.registered
		if h.ready != (v3BrokerReady{}) ||
			r.at.Before(start) || r.at.After(now) {
			return time.Time{}, ErrV3ServiceTrust
		}
		if r.offer == (invitation.Acceptance{}) {
			return time.Time{}, nil
		}
		if r.offer.Instance == ([16]byte{}) || r.offer.Expiry == 0 ||
			r.offer.Expiry > math.MaxInt64 || r.offer.Until.IsZero() {
			return time.Time{}, ErrV3ServiceTrust
		}
		return r.offer.Until, nil
	default:
		return time.Time{}, ErrV3ServiceTrust
	}
}

// Keep both elapsed and wall limits through the storage decision.
// A deadline timer alone can miss a UTC jump during a blocked write.
type v3Decision struct {
	pathDone <-chan struct{}
	winner   *v3Ticket
	end      time.Time
	last     time.Time
	expiry   uint64
}

func (d *v3Decision) check(now time.Time) error {
	if servicePathLost(d.pathDone) {
		return ErrV3Request
	}
	if !d.end.IsZero() && !now.Before(d.end) {
		return context.DeadlineExceeded
	}
	if d.expiry != 0 {
		if now.UTC().Before(d.last.UTC()) {
			return invitation.ErrClock
		}
		if now.Unix() >= int64(d.expiry) {
			return invitation.ErrExpired
		}
		d.last = now
	}
	return nil
}

func (s *v3Context) checkDecision(
	ctx context.Context, d *v3Decision,
) error {
	if err := s.serviceCheck(ctx); err != nil {
		return err
	}
	return d.check(time.Now())
}

type v3Grant struct{ done chan struct{} }

type v3Authorization struct {
	timer   *time.Timer
	current v3ServiceRevision
	v3Handoff
	target v3ServiceTarget
}

func (s *v3Context) retireGrant(g *v3Grant) {
	active := s.trust.live[g]
	if active == nil {
		return
	}
	delete(s.trust.live, g)
	if active.timer != nil {
		active.timer.Stop()
	}
	close(g.done)
}

func (s *v3Context) dropGrant(g *v3Grant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retireGrant(g)
}

func (s *v3Store) adoptBroker(
	permit v3Permit, ready v3BrokerReady,
) (*v3Grant, error) {
	return s.adoptService(serviceaddr.Broker, v3Handoff{
		permit: permit, ready: ready,
	})
}

func (s *v3Store) adoptRelay(
	permit v3Permit, registered v3Registered,
) (*v3Grant, error) {
	return s.adoptService(serviceaddr.Relay, v3Handoff{
		permit: permit, registered: registered,
	})
}

// Commit and transfer the reserved slot under one lock. Even a late
// error after committing a pin suppresses publication of the channel.
// Only the successful grant outlives the setup context.
func (s *v3Context) adoptService(
	role serviceaddr.Role, handoff v3Handoff,
) (*v3Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.released(handoff.permit, role)
	if p == nil {
		return nil, ErrV3Request
	}
	t := p.permit.setup
	defer s.retireRequest(t)
	end, err := handoff.cutoff(role, time.Now())
	if err != nil {
		return nil, err
	}
	d := &v3Decision{
		winner: t, pathDone: p.pathDone, end: end, last: handoff.registered.at,
		expiry: handoff.registered.offer.Expiry,
	}
	if !p.want.matches(p.want.pin) {
		return nil, ErrV3ServiceTrust
	}
	current, err := s.commitServiceLocked(
		p.ctx, p.before, p.action, p.want.pin, d,
	)
	if err != nil {
		return nil, err
	}
	if s.trust.live == nil {
		s.trust.live = make(map[*v3Grant]*v3Authorization)
	}
	g := &v3Grant{done: make(chan struct{})}
	active := &v3Authorization{
		current: current, target: p.target, v3Handoff: handoff,
	}
	s.trust.live[g] = active
	if role == serviceaddr.Broker {
		hard := handoff.permit.at.Add(handoff.ready.age)
		active.timer = time.AfterFunc(time.Until(hard), func() {
			s.dropGrant(g)
		})
	}
	if err := s.checkDecision(p.ctx, d); err != nil {
		s.retireGrant(g)
		return nil, err
	}
	return g, nil
}

// Check owner membership on every use, including after waiting for
// the lock. The protocol owner must independently check the exact leg
// and its current limits. A grant is never authority over a peer.
func (s *v3Context) checkGrant(
	ctx context.Context, g *v3Grant, target v3ServiceTarget,
) error {
	if err := s.serviceCheck(ctx); err != nil {
		return err
	}
	active := s.trust.live[g]
	if active == nil || active.target != target {
		return ErrV3Grant
	}
	v, err := s.services.Snapshot(target.ref, target.address.Key())
	if err != nil || active.current.Snapshot != v ||
		active.current.scope != s.scope || !v.Associated() ||
		servicePathLost(active.permit.pathDone) {
		s.retireGrant(g)
		return ErrV3Grant
	}
	if target.role == serviceaddr.Broker &&
		!time.Now().Before(active.permit.at.Add(active.ready.age)) {
		s.retireGrant(g)
		return ErrV3Grant
	}
	return nil
}

func (s *v3Store) brokerServiceID(
	ctx context.Context, g *v3Grant, target v3ServiceTarget,
) ([32]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.brokerIDLocked(ctx, g, target)
}

func (s *v3Context) brokerIDLocked(
	ctx context.Context, g *v3Grant, target v3ServiceTarget,
) ([32]byte, error) {
	if target.role != serviceaddr.Broker {
		return [32]byte{}, ErrV3Grant
	}
	if err := s.checkGrant(ctx, g, target); err != nil {
		return [32]byte{}, err
	}
	id, err := s.trust.live[g].current.Identity().BrokerServiceID()
	if err != nil {
		return [32]byte{}, err
	}
	if err := s.checkGrant(ctx, g, target); err != nil {
		return [32]byte{}, err
	}
	return id, nil
}
