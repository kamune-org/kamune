package udppath

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// ErrPunchExhausted ends this broker match. Another attempt requires
// a fresh match, even if the listener's outcome is unknown. Only the
// exact sentinel represents exhaustion without a separate failure.
var ErrPunchExhausted = errors.New("udp path: broker punch exhausted")

const punchWindow = 10 * time.Second

// DialBroker borrows the dedicated endpoint queue for a single match.
// The registration owner must validate and consume that match before
// dispatch. matched is its first local acceptance time. discovery is
// the original absolute phase deadline or zero outside rediscovery.
// A successful path takes ownership. On failure the caller owns pc.
func DialBroker(
	ctx context.Context, pc net.PacketConn, peer netip.AddrPort,
	matched, discovery time.Time,
) (*Path, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if matched.IsZero() || matched.After(time.Now()) {
		return nil, fmt.Errorf("invalid broker match time: %w", ErrPunchExhausted)
	}
	if !peer.Addr().Unmap().Is4() {
		return nil, ErrBadAddr
	}
	b := &punchBudget{
		cancelled: ctx.Err,
		end:       matched.Add(punchWindow),
		cause:     ErrPunchExhausted,
	}
	if !discovery.IsZero() && !discovery.After(b.end) {
		b.end, b.cause = discovery, context.DeadlineExceeded
	}
	if dl, ok := ctx.Deadline(); ok && !dl.After(b.end) {
		b.end, b.cause = dl, context.DeadlineExceeded
	}
	return dial(ctx, pc, peer, Config{}, b)
}

type punchBudget struct {
	cancelled func() error
	cause     error
	end       time.Time
}

func (b *punchBudget) bound(next time.Time) time.Time {
	if b != nil && (next.IsZero() || b.end.Before(next)) {
		return b.end
	}
	return next
}

// Check the final wait independently of socket timer delivery. A
// queued ACCEPT cannot win a race against expiry at the same instant.
func (d *dialer) checkPunch(now time.Time) error {
	if d.punch == nil {
		return nil
	}
	if err := d.punch.cancelled(); err != nil {
		return err
	}
	if !now.Before(d.punch.end) {
		return d.punch.cause
	}
	if d.step == initSent && d.tries == initTries && !now.Before(d.nextAt) {
		return ErrPunchExhausted
	}
	return nil
}

func (d *dialer) punchTimer(now time.Time) error {
	if err := d.checkPunch(now); err != nil {
		return err
	}
	if d.punch != nil {
		return d.onTimer(now)
	}
	return nil
}

// Install the write cutoff before the first HELLO and before arming
// cancellation. No path write can outlive the remaining punch budget.
func (b *punchBudget) begin(pc net.PacketConn) error {
	if b == nil {
		return nil
	}
	if err := pc.SetWriteDeadline(b.end); err != nil {
		return fmt.Errorf("udp path write deadline: %w", err)
	}
	return nil
}
