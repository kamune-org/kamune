package peer

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/peerstate"
)

// Additional constraints on a setup over an explicitly paired route.
// The revision and epoch come from before registration. Neither a
// fresh pin lookup nor a successful path may replace that selection.
// The owner book protects the single post-suspension refusal.
type pairedSetup struct {
	owner, epoch, disabled, caller <-chan struct{}
	end                            time.Time
	before                         peerstate.PairRevision
	refusal                        uint64
}

func (p *pairedSetup) current() bool {
	if p.epoch == nil {
		return false
	}
	select {
	case <-p.epoch:
		return false
	default:
		return true
	}
}

func (p *pairedSetup) permits(r *peerstate.Relationship) bool {
	return p.current() && r != nil && r.Automatic(p.before)
}

// A verified current mismatch is evidence even after cancellation.
// Check local policy separately at each decision that grants rights.
func (p *pairedSetup) policy() error {
	if p.owner == nil || p.disabled == nil || p.caller == nil ||
		p.end.IsZero() {
		return ErrRouting
	}
	if !time.Now().Before(p.end) {
		return context.DeadlineExceeded
	}
	select {
	case <-p.owner:
		return ErrOwnerUnavailable
	case <-p.disabled:
		return ErrRouting
	case <-p.caller:
		return context.Canceled
	default:
		return nil
	}
}
