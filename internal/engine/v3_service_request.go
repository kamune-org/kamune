package engine

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

var (
	ErrV3ServiceTrust = errors.New("deployment trust check failed")
	ErrV3Request      = errors.New("inactive service request")
	ErrV3RequestLimit = errors.New("service request capacity reached")
)

const (
	v3RequestLimit = 64
	v3PromptLimit  = 2 * time.Minute
)

type v3Operation byte

const (
	v3Dial v3Operation = iota + 1
	v3Listen
)

// A supplied constraint may rule out a candidate. Presence is
// independent of the digest value. It cannot grant approval.
type v3Expectation struct {
	pin         attest.PublicIdentity
	digest      [32]byte
	constrained bool
}

func (e *v3Expectation) matches(id attest.PublicIdentity) bool {
	if id == (attest.PublicIdentity{}) ||
		e.pin != (attest.PublicIdentity{}) && e.pin != id {
		return false
	}
	if e.constrained {
		d, err := id.DeploymentFingerprint()
		return err == nil && d == e.digest
	}
	return e.digest == [32]byte{}
}

func (e *v3Expectation) add(other v3Expectation) error {
	if !other.constrained && other.digest != [32]byte{} {
		return ErrV3ServiceTrust
	}
	if other.constrained {
		if e.constrained && e.digest != other.digest {
			return ErrV3ServiceTrust
		}
		e.constrained, e.digest = true, other.digest
	}
	if other.pin != (attest.PublicIdentity{}) {
		if !e.matches(other.pin) {
			return ErrV3ServiceTrust
		}
		e.pin = other.pin
	}
	if e.pin != (attest.PublicIdentity{}) && !e.matches(e.pin) {
		return ErrV3ServiceTrust
	}
	return nil
}

// Only the synthetic test driver supplies independently provisioned
// credentials. Never construct this from an imported address.
type v3Provision struct{ verified v3Expectation }

type v3ServiceTarget struct {
	required  v3Expectation
	address   serviceaddr.Address
	ref       servicepin.Installation
	role      serviceaddr.Role
	operation v3Operation
	automatic bool
}

func (t v3ServiceTarget) expectations() (v3Expectation, error) {
	k := t.address.Key()
	if t.ref == (servicepin.Installation{}) || k == (serviceaddr.Key{}) ||
		t.role != serviceaddr.Relay && t.role != serviceaddr.Broker ||
		(t.role == serviceaddr.Broker) != (k.Transport() == serviceaddr.UDP) ||
		t.operation != v3Listen && t.operation != v3Dial {
		return v3Expectation{}, ErrV3ServiceTrust
	}
	d, ok := t.address.Constraint()
	e := v3Expectation{digest: d, constrained: ok}
	if err := e.add(t.required); err != nil {
		return v3Expectation{}, err
	}
	return e, nil
}

type v3Phase byte

const (
	v3Handshake v3Phase = iota + 1
	v3Prompt
	v3Proven
	v3Released
)

// Membership by pointer is authoritative. A ticket identifies one
// setup or prompt generation only, even within the same operation.
type v3Ticket struct {
	done      chan struct{}
	committed atomic.Bool
}

type v3ServicePlan struct {
	before v3ServiceRevision
	want   v3Expectation
	target v3ServiceTarget
	action servicepin.Action // zero means discovery only
}

type v3Pending struct {
	pathDone <-chan struct{}
	permit   v3Permit
	root     context.Context
	ctx      context.Context
	cancel   context.CancelFunc
	stop     func() bool
	v3ServicePlan
	remote netip.AddrPort // Frozen broker address for this setup only.
	phase  v3Phase
}

// A single owner per open lifetime, including incognito. Protect all
// fields and phase changes with v3Context.mu. No network callbacks.
type v3Trust struct {
	pending map[*v3Ticket]*v3Pending
	live    map[*v3Grant]*v3Authorization
	// Protect only the batch of irrevocable grant signals. Writers
	// already hold the store lock. Readers never enter that lock.
	gate sync.RWMutex
}

func (s *v3Context) retireRequest(t *v3Ticket) {
	p := s.trust.pending[t]
	if p == nil {
		return
	}
	delete(s.trust.pending, t)
	p.stop()
	p.cancel()
	close(t.done)
}

func (s *v3Context) retireServices() {
	for t := range s.trust.pending {
		s.retireRequest(t)
	}
	s.trust.gate.Lock()
	for g := range s.trust.live {
		s.retireGrant(g)
	}
	s.trust.gate.Unlock()
}

func (s *v3Context) cancelRequest(t *v3Ticket) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retireRequest(t)
}

// A new pin can also disqualify a competing enrollment on a different
// reference. Do not let it become valid again after later replacement.
func (s *v3Context) serviceChanged(
	before, after servicepin.Snapshot, winner *v3Ticket,
) {
	if before == after {
		return
	}
	changed := before.Number() != after.Number()
	for ticket, p := range s.trust.pending {
		if ticket == winner {
			continue
		}
		if p.before.Key() == after.Key() ||
			changed && (p.target.ref == after.Installation() ||
				p.want.pin == after.Identity() ||
				p.want.constrained && p.want.matches(after.Identity())) {
			s.retireRequest(ticket)
		}
	}
	if changed {
		s.trust.gate.Lock()
		for g, active := range s.trust.live {
			if active.current.Installation() == after.Installation() {
				s.retireGrant(g)
			}
		}
		s.trust.gate.Unlock()
	}
}

func (s *v3Context) issue(
	parent context.Context, plan v3ServicePlan, phase v3Phase, start time.Time,
) (*v3Ticket, error) {
	if len(s.trust.pending) >= v3RequestLimit {
		return nil, ErrV3RequestLimit
	}
	budget := 30 * time.Second
	if phase == v3Prompt {
		budget = v3PromptLimit
	} else if plan.target.role == serviceaddr.Broker {
		budget = 10 * time.Second
	}
	ctx, cancel := context.WithDeadline(parent, start.Add(budget))
	if err := s.serviceCheck(ctx); err != nil {
		cancel()
		return nil, err
	}
	t := &v3Ticket{done: make(chan struct{})}
	if s.trust.pending == nil {
		s.trust.pending = make(map[*v3Ticket]*v3Pending)
	}
	s.trust.pending[t] = &v3Pending{
		root: parent, ctx: ctx, cancel: cancel,
		phase: phase, v3ServicePlan: plan,
		stop: context.AfterFunc(ctx, func() { s.cancelRequest(t) }),
	}
	return t, nil
}

// Snapshot before dialing. The selected installation and endpoint
// binding are local decisions. A manual discovery on an unknown
// installation can at most produce a verification prompt.
func (s *v3Context) planService(
	ctx context.Context, target v3ServiceTarget,
) (v3ServicePlan, error) {
	want, err := target.expectations()
	if err != nil {
		return v3ServicePlan{}, err
	}
	if err := s.serviceCheck(ctx); err != nil {
		return v3ServicePlan{}, err
	}
	if len(s.trust.pending) >= v3RequestLimit {
		return v3ServicePlan{}, ErrV3RequestLimit
	}
	if err := s.checkServiceImage(ctx); err != nil {
		return v3ServicePlan{}, err
	}
	view, err := s.services.Snapshot(target.ref, target.address.Key())
	if err != nil {
		return v3ServicePlan{}, err
	}
	return v3ServicePlan{
		target: target, want: want,
		before: v3ServiceRevision{Snapshot: view, scope: s.scope},
	}, nil
}

func (s *v3Store) startService(
	ctx context.Context, target v3ServiceTarget, prior v3Provision,
) (*v3Ticket, error) {
	at := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.planService(ctx, target)
	if err != nil {
		return nil, err
	}
	if err := p.want.add(prior.verified); err != nil {
		return nil, err
	}
	switch {
	case p.before.Number() != 0:
		if err := p.want.add(v3Expectation{pin: p.before.Identity()}); err != nil {
			return nil, err
		}
		p.action = servicepin.Use
	case target.automatic:
		return nil, ErrV3ServiceTrust
	case prior.verified != (v3Expectation{}):
		p.action = servicepin.Enroll
	}
	return s.issue(ctx, p, v3Handshake, at)
}

// Unbound attempts and prompts have no attached transport. An
// endpoint owner can irrevocably signal loss without the store lock.
func servicePathLost(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// Retire only the affected attempt on a failed recheck. A store close
// or an unusable signing scope invalidates all generations.
func (s *v3Context) recheckRequest(p *v3Pending) error {
	if err := s.checkServiceImage(p.ctx); err != nil {
		return err
	}
	current, err := s.services.Snapshot(p.target.ref, p.target.address.Key())
	if err != nil || p.before.scope != s.scope || p.before.Snapshot != current {
		return servicepin.ErrChanged
	}
	if p.action != 0 {
		_, _, err = s.services.Apply(current, p.action, p.want.pin)
		if err != nil {
			return err
		}
	}
	if servicePathLost(p.pathDone) {
		return ErrV3Request
	}
	return s.serviceCheck(p.ctx)
}
