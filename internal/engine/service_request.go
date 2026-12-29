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
	ErrServiceTrust = errors.New("deployment trust check failed")
	ErrRequest      = errors.New("inactive service request")
	ErrRequestLimit = errors.New("service request capacity reached")
)

const (
	requestLimit = 64
	promptLimit  = 2 * time.Minute
)

type serviceOperation byte

const (
	roleDial serviceOperation = iota + 1
	roleListen
)

// A supplied constraint may rule out a candidate. Presence is
// independent of the digest value. It cannot grant approval.
type expectation struct {
	pin         attest.PublicIdentity
	digest      [32]byte
	constrained bool
}

func (e *expectation) matches(id attest.PublicIdentity) bool {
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

func (e *expectation) add(other expectation) error {
	if !other.constrained && other.digest != [32]byte{} {
		return ErrServiceTrust
	}
	if other.constrained {
		if e.constrained && e.digest != other.digest {
			return ErrServiceTrust
		}
		e.constrained, e.digest = true, other.digest
	}
	if other.pin != (attest.PublicIdentity{}) {
		if !e.matches(other.pin) {
			return ErrServiceTrust
		}
		e.pin = other.pin
	}
	if e.pin != (attest.PublicIdentity{}) && !e.matches(e.pin) {
		return ErrServiceTrust
	}
	return nil
}

// Only the synthetic test driver supplies independently provisioned
// credentials. Never construct this from an imported address.
type provision struct{ verified expectation }

type serviceTarget struct {
	required  expectation
	address   serviceaddr.Address
	ref       servicepin.Installation
	role      serviceaddr.Role
	operation serviceOperation
	automatic bool
}

func (t serviceTarget) expectations() (expectation, error) {
	k := t.address.Key()
	if t.ref == (servicepin.Installation{}) || k == (serviceaddr.Key{}) ||
		t.role != serviceaddr.Relay && t.role != serviceaddr.Broker ||
		(t.role == serviceaddr.Broker) != (k.Transport() == serviceaddr.UDP) ||
		t.operation != roleListen && t.operation != roleDial {
		return expectation{}, ErrServiceTrust
	}
	d, ok := t.address.Constraint()
	e := expectation{digest: d, constrained: ok}
	if err := e.add(t.required); err != nil {
		return expectation{}, err
	}
	return e, nil
}

type servicePhase byte

const (
	handshake servicePhase = iota + 1
	servicePrompt
	proven
	released
)

// Membership by pointer is authoritative. A ticket identifies one
// setup or prompt generation only, even within the same operation.
type serviceTicket struct {
	done      chan struct{}
	committed atomic.Bool
}

type servicePlan struct {
	before serviceRevision
	want   expectation
	target serviceTarget
	action servicepin.Action // zero means discovery only
}

type servicePending struct {
	pathDone <-chan struct{}
	permit   servicePermit
	root     context.Context
	ctx      context.Context
	cancel   context.CancelFunc
	stop     func() bool
	servicePlan
	remote netip.AddrPort // Frozen broker address for this setup only.
	phase  servicePhase
}

// A single owner per open lifetime, including incognito. Protect all
// fields and phase changes with storeContext.mu. No network callbacks.
type trust struct {
	pending map[*serviceTicket]*servicePending
	live    map[*serviceGrant]*authorization
	// Protect only the batch of irrevocable grant signals. Writers
	// already hold the store lock. Readers never enter that lock.
	gate sync.RWMutex
}

func (s *storeContext) retireRequest(t *serviceTicket) {
	p := s.trust.pending[t]
	if p == nil {
		return
	}
	delete(s.trust.pending, t)
	p.stop()
	p.cancel()
	close(t.done)
}

func (s *storeContext) retireServices() {
	for t := range s.trust.pending {
		s.retireRequest(t)
	}
	s.trust.gate.Lock()
	for g := range s.trust.live {
		s.retireGrant(g)
	}
	s.trust.gate.Unlock()
}

func (s *storeContext) cancelRequest(t *serviceTicket) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retireRequest(t)
}

// A new pin can also disqualify a competing enrollment on a different
// reference. Do not let it become valid again after later replacement.
func (s *storeContext) serviceChanged(
	before, after servicepin.Snapshot, winner *serviceTicket,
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

func (s *storeContext) issue(
	parent context.Context, plan servicePlan, phase servicePhase, start time.Time,
) (*serviceTicket, error) {
	if len(s.trust.pending) >= requestLimit {
		return nil, ErrRequestLimit
	}
	budget := 30 * time.Second
	if phase == servicePrompt {
		budget = promptLimit
	} else if plan.target.role == serviceaddr.Broker {
		budget = 10 * time.Second
	}
	ctx, cancel := context.WithDeadline(parent, start.Add(budget))
	if err := s.serviceCheck(ctx); err != nil {
		cancel()
		return nil, err
	}
	t := &serviceTicket{done: make(chan struct{})}
	if s.trust.pending == nil {
		s.trust.pending = make(map[*serviceTicket]*servicePending)
	}
	s.trust.pending[t] = &servicePending{
		root: parent, ctx: ctx, cancel: cancel,
		phase: phase, servicePlan: plan,
		stop: context.AfterFunc(ctx, func() { s.cancelRequest(t) }),
	}
	return t, nil
}

// Snapshot before dialing. The selected installation and endpoint
// binding are local decisions. A manual discovery on an unknown
// installation can at most produce a verification prompt.
func (s *storeContext) planService(
	ctx context.Context, target serviceTarget,
) (servicePlan, error) {
	want, err := target.expectations()
	if err != nil {
		return servicePlan{}, err
	}
	if err := s.serviceCheck(ctx); err != nil {
		return servicePlan{}, err
	}
	if len(s.trust.pending) >= requestLimit {
		return servicePlan{}, ErrRequestLimit
	}
	if err := s.checkServiceImage(ctx); err != nil {
		return servicePlan{}, err
	}
	view, err := s.services.Snapshot(target.ref, target.address.Key())
	if err != nil {
		return servicePlan{}, err
	}
	return servicePlan{
		target: target, want: want,
		before: serviceRevision{Snapshot: view, scope: s.scope},
	}, nil
}

func (s *profileStore) startService(
	ctx context.Context, target serviceTarget, prior provision,
) (*serviceTicket, error) {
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
		if err := p.want.add(expectation{pin: p.before.Identity()}); err != nil {
			return nil, err
		}
		p.action = servicepin.Use
	case target.automatic:
		return nil, ErrServiceTrust
	case prior.verified != (expectation{}):
		p.action = servicepin.Enroll
	}
	return s.issue(ctx, p, handshake, at)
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
func (s *storeContext) recheckRequest(p *servicePending) error {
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
		return ErrRequest
	}
	return s.serviceCheck(p.ctx)
}
