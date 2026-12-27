package engine

import (
	"context"
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

var ErrV3ApprovalRequired = errors.New("deployment verification required")

// Only test fixtures supply these events. A real adapter must bind both
// deployment proofs and Finished to this exact role and fresh attempt.
// Neither this value nor a successful comparison authorizes publication.
type v3Proof struct {
	setup    *v3Ticket
	identity attest.PublicIdentity
	role     serviceaddr.Role
}

// The owner keeps the authoritative plan. A response must identify
// that prompt and all its original constraints. No handshake state or
// private material survives to wait for a decision.
type v3Question struct {
	ticket    *v3Ticket
	candidate attest.PublicIdentity
	v3ServiceRevision
	target v3ServiceTarget
	action servicepin.Action
}

func (p *v3ServicePlan) question(t *v3Ticket) v3Question {
	return v3Question{
		ticket: t, candidate: p.want.pin, v3ServiceRevision: p.before,
		target: p.target, action: p.action,
	}
}

// Explicit replacement starts from a selected installation and a
// separately supplied candidate. An ordinary mismatch never enters here.
func (s *v3Store) askReplacement(
	ctx context.Context, target v3ServiceTarget, candidate attest.PublicIdentity,
) (v3Question, error) {
	at := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if target.automatic {
		return v3Question{}, ErrV3ServiceTrust
	}
	p, err := s.planService(ctx, target)
	if err != nil {
		return v3Question{}, err
	}
	if !p.want.matches(candidate) {
		return v3Question{}, ErrV3ServiceTrust
	}
	p.action, p.want.pin = servicepin.Replace, candidate
	_, _, err = s.services.Apply(p.before.Snapshot, p.action, candidate)
	if err != nil {
		return v3Question{}, err
	}
	t, err := s.issue(ctx, p, v3Prompt, at)
	if err != nil {
		return v3Question{}, err
	}
	return p.question(t), nil
}

func (s *v3Store) proveService(
	t *v3Ticket, proof v3Proof,
) (v3Question, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.trust.pending[t]
	if p == nil || p.phase != v3Handshake || proof.setup != t {
		return v3Question{}, ErrV3Request
	}
	if proof.role != p.target.role || !p.want.matches(proof.identity) {
		s.retireRequest(t)
		return v3Question{}, ErrV3ServiceTrust
	}
	p.want.pin = proof.identity
	if err := s.recheckRequest(p); err != nil {
		s.retireRequest(t)
		return v3Question{}, err
	}
	if p.action != 0 {
		p.phase = v3Proven
		return v3Question{}, nil
	}
	// Close discovery before returning a candidate. No Confirm, relay
	// registration or service ID is available from this generation.
	plan := p.v3ServicePlan
	s.retireRequest(t)
	plan.action = servicepin.Enroll
	prompt, err := s.issue(p.root, plan, v3Prompt, time.Now())
	if err != nil {
		return v3Question{}, err
	}
	return plan.question(prompt), ErrV3ApprovalRequired
}

// Independent comparison of the entire candidate, simulated in tests.
// Even an invalid answer consumes its request. A fresh attempt must
// prove the approved identity again under the full fingerprint.
func (s *v3Store) approveService(
	q v3Question, compared attest.PublicIdentity,
) (*v3Ticket, error) {
	at := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.trust.pending[q.ticket]
	if p == nil || p.phase != v3Prompt {
		return nil, ErrV3Request
	}
	if q != p.question(q.ticket) || compared != p.want.pin {
		s.retireRequest(q.ticket)
		return nil, ErrV3ServiceTrust
	}
	if err := s.recheckRequest(p); err != nil {
		s.retireRequest(q.ticket)
		return nil, err
	}
	plan := p.v3ServicePlan
	s.retireRequest(q.ticket)
	fp, err := compared.DeploymentFingerprint()
	if err != nil {
		return nil, ErrV3ServiceTrust
	}
	plan.want.digest, plan.want.constrained = fp, true
	return s.issue(p.root, plan, v3Handshake, at)
}
