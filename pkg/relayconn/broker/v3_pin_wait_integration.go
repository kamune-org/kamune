//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"time"
)

// Keep registration settlement separate from local match expiry.
func (s v3HandleState) terminalError() error {
	switch {
	case s.canceled:
		return context.Canceled
	case s.expired:
		return errV3Expired
	case !s.end.complete || s.available:
		return nil
	case s.end.cause != nil:
		return s.end.cause
	default:
		return errV3Association
	}
}

// Wait only on this registration. Canceling the wait itself grants no
// rights and never changes another registration's result or deadline.
func (p *pinnedV3) await(ctx context.Context, h *v3Handle, lease bool) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		state, err := p.owner.status(h)
		if err != nil {
			return err
		}
		if err := state.terminalError(); err != nil {
			return err
		}
		if lease && state.lease.After(time.Now()) || !lease && state.available {
			return nil
		}
		if state.end.complete {
			return errV3Association
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-state.changed:
		}
	}
}
