package engine

import (
	"context"
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

var ErrApprovalRequired = errors.New("deployment verification required")

// Only test fixtures supply these events. A real adapter must bind both
// deployment proofs and Finished to this exact role and fresh attempt.
// Neither this value nor a successful comparison authorizes publication.
type serviceProof struct {
	setup    *serviceTicket
	identity attest.PublicIdentity
	role     serviceaddr.Role
}

// The owner keeps the authoritative plan. A response must identify
// that prompt and all its original constraints. No handshake state or
// private material survives to wait for a decision.
type serviceQuestion struct {
	ticket    *serviceTicket
	candidate attest.PublicIdentity
	serviceRevision
	target serviceTarget
	action servicepin.Action
}

func (p *servicePlan) question(t *serviceTicket) serviceQuestion {
	return serviceQuestion{
		ticket: t, candidate: p.want.pin, serviceRevision: p.before,
		target: p.target, action: p.action,
	}
}

// Explicit replacement starts from a selected installation and a
// separately supplied candidate. An ordinary mismatch never enters here.
func (s *profileStore) askReplacement(
	ctx context.Context, target serviceTarget, candidate attest.PublicIdentity,
) (serviceQuestion, error) {
	at := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if target.automatic {
		return serviceQuestion{}, ErrServiceTrust
	}
	p, err := s.planService(ctx, target)
	if err != nil {
		return serviceQuestion{}, err
	}
	if !p.want.matches(candidate) {
		return serviceQuestion{}, ErrServiceTrust
	}
	p.action, p.want.pin = servicepin.Replace, candidate
	_, _, err = s.services.Apply(p.before.Snapshot, p.action, candidate)
	if err != nil {
		return serviceQuestion{}, err
	}
	t, err := s.issue(ctx, p, servicePrompt, at)
	if err != nil {
		return serviceQuestion{}, err
	}
	return p.question(t), nil
}

func (s *profileStore) proveService(
	t *serviceTicket, proof serviceProof,
) (serviceQuestion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.trust.pending[t]
	if p == nil || p.phase != handshake || proof.setup != t {
		return serviceQuestion{}, ErrRequest
	}
	if proof.role != p.target.role || !p.want.matches(proof.identity) {
		s.retireRequest(t)
		return serviceQuestion{}, ErrServiceTrust
	}
	p.want.pin = proof.identity
	if err := s.recheckRequest(p); err != nil {
		s.retireRequest(t)
		return serviceQuestion{}, err
	}
	if p.action != 0 {
		p.phase = proven
		return serviceQuestion{}, nil
	}
	// Close discovery before returning a candidate. No Confirm, relay
	// registration or service ID is available from this generation.
	plan := p.servicePlan
	s.retireRequest(t)
	plan.action = servicepin.Enroll
	prompt, err := s.issue(p.root, plan, servicePrompt, time.Now())
	if err != nil {
		return serviceQuestion{}, err
	}
	return plan.question(prompt), ErrApprovalRequired
}

// Independent comparison of the entire candidate, simulated in tests.
// Even an invalid answer consumes its request. A fresh attempt must
// prove the approved identity again under the full fingerprint.
func (s *profileStore) approveService(
	q serviceQuestion, compared attest.PublicIdentity,
) (*serviceTicket, error) {
	at := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.trust.pending[q.ticket]
	if p == nil || p.phase != servicePrompt {
		return nil, ErrRequest
	}
	if q != p.question(q.ticket) || compared != p.want.pin {
		s.retireRequest(q.ticket)
		return nil, ErrServiceTrust
	}
	if err := s.recheckRequest(p); err != nil {
		s.retireRequest(q.ticket)
		return nil, err
	}
	plan := p.servicePlan
	s.retireRequest(q.ticket)
	fp, err := compared.DeploymentFingerprint()
	if err != nil {
		return nil, ErrServiceTrust
	}
	plan.want.digest, plan.want.constrained = fp, true
	return s.issue(p.root, plan, handshake, at)
}
