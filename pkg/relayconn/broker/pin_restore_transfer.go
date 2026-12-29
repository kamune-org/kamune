//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"sync/atomic"
	"time"
)

// Only an opaque marker and a local stop signal reach the socket.
// Automatic cleanup cancels this attempt's workers, never the right
// to request one explicit replacement after local channel loss.
type pinStandingControl struct {
	redacted
	stopped  chan struct{}
	finished atomic.Bool
	// Protected by the channel lock through registration retirement.
	offer    *pinStandingOffer
	departed bool
}

func (c *pinStandingControl) stop() bool {
	if !c.finished.CompareAndSwap(false, true) {
		return false
	}
	close(c.stopped)
	return true
}

// No peer reference enters the channel. Only the single winner of
// restore or discard can publish an outcome by closing done.
type pinStandingOffer struct {
	done        chan struct{}
	superseded  <-chan struct{}
	transferred bool
}

// Check the extra cancellation sources only through publication of
// the first fresh Register. Do not put either on a transferred path.
type pinStandingTransfer struct {
	redacted
	from     *pinStandingControl
	canceled <-chan struct{}
	until    time.Time
}

// A batch contributes only its deadline and cancellation signal.
// Each item adds its own independent stop before the first check.
func restoreBatch(ctx context.Context) pinStandingTransfer {
	end, _ := ctx.Deadline()
	return pinStandingTransfer{until: end, canceled: ctx.Done()}
}

func (t *pinStandingTransfer) check(now time.Time) error {
	if t == nil {
		return nil
	}
	if !t.until.IsZero() && !now.Before(t.until) {
		return context.DeadlineExceeded
	}
	if t.from.finished.Load() {
		return context.Canceled
	}
	select {
	case <-t.canceled:
		return context.Canceled
	default:
		return nil
	}
}

// Serialize with the original stop under the new channel's ordinary
// send decision. A failed registration still spends the old transfer.
func (t *pinStandingTransfer) publish(at time.Time) error {
	if t == nil {
		return nil
	}
	if err := t.check(at); err != nil {
		return err
	}
	if !t.from.finished.CompareAndSwap(false, true) {
		return context.Canceled
	}
	return nil
}

func (t *pinStandingTransfer) interrupt(
	ctx context.Context, cancel context.CancelFunc,
) func() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-t.from.stopped:
			cancel()
		case <-t.canceled:
			cancel()
		case <-ctx.Done():
		}
	}()
	return func() { cancel(); <-done }
}
