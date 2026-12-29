package engine

import (
	"context"

	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Test-only mutation without a winning channel. It must still retire
// conflicting approvals and existing channels under this same lock.
func (s *v3Store) commitService(
	ctx context.Context, before v3ServiceRevision,
	action servicepin.Action, id attest.PublicIdentity,
) (v3ServiceRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitServiceLocked(ctx, before, action, id, &v3Decision{})
}
