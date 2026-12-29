package engine

import (
	"context"

	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Test-only mutation without a winning channel. It must still retire
// conflicting approvals and existing channels under this same lock.
func (s *profileStore) commitService(
	ctx context.Context, before serviceRevision,
	action servicepin.Action, id attest.PublicIdentity,
) (serviceRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitServiceLocked(ctx, before, action, id, &serviceDecision{})
}
