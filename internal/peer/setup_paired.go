package peer

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/udppath"
)

// An explicit paired direct setup has no service search or shared
// discovery window. Only the original listener can admit its path.
type directPairPath struct {
	driver   *setup
	path     *udppath.Path
	original udppath.Direct
}

// Additional constraints on a setup over an explicitly paired route.
// The revision and epoch come from before registration. Neither a
// fresh pin lookup nor a successful path may replace that selection.
// The owner book protects the single post-suspension refusal.
type pairedSetup struct {
	direct                         *directPairPath
	reconnect                      *reconnectSetup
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
	if d := p.direct; d != nil && p.refusal == 0 {
		if p.reconnect != nil || d.driver == nil ||
			d.driver.side == listener && !d.original.Permits(d.path) {
			return ErrRouting
		}
	}
	now := time.Now()
	if r := p.reconnect; r != nil {
		if p.refusal == 0 {
			if err := r.live(now); err != nil {
				return err
			}
		} else if r.shared != nil {
			// External retirement still suppresses a mismatch Stop.
			select {
			case <-r.shared.disabled:
				return ErrRouting
			default:
			}
		}
	}
	if !now.Before(p.end) {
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

// Stop blocked reads and prompts on loss of the original local policy.
// Invalidation during comparison must wait for the book before deciding
// whether this is the listener's own refusal. Never cancel a committed
// attachment because its registration or selection has since ended.
func (x *setup) watchPaired() func() {
	p := x.paired
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		epoch := p.epoch
		var disabled, retired, invalid, caller, window <-chan struct{}
		var bound <-chan *listenerWait
		if r := p.reconnect; r != nil && r.shared != nil {
			retired, invalid = r.shared.route.stopped, r.shared.invalidated
			bound, disabled = r.bound, r.shared.disabled
		}
		for {
			lost := false
			select {
			case <-stop:
				return
			case <-x.ctx.Done():
				return
			case w := <-bound:
				// Only the verified candidate is tied to this chat.
				bound, window, caller = nil, w.done, w.search.caller
				continue
			case <-epoch:
				lost = true
			case <-retired:
				lost = true
			case <-invalid:
				lost = true
			case <-caller:
			case <-window:
			case <-disabled:
			case <-p.owner:
			case <-p.caller:
			case <-p.disabled:
			}
			x.owner.book.mu.Lock()
			if lost && p.refusal != 0 {
				epoch, invalid, retired = nil, nil, nil
				x.owner.book.mu.Unlock()
				continue
			}
			if _, ok := x.owner.pending[x]; ok {
				x.cancel()
			}
			x.owner.book.mu.Unlock()
			return
		}
	}()
	return func() { close(stop); <-done }
}
