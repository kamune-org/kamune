package broker

import (
	"context"
	"errors"
	"time"
)

// Step once around the bounded set, sending at most one packet.
// Rotation after every visit keeps new work behind existing owners.
// A zero wake time means to continue immediately after this handoff.
func (o *clientOwner) step() (recordHandoff, time.Time, error) {
	return o.stepWrite(nil)
}

func (o *clientOwner) stepWrite(
	w *brokerWriter,
) (recordHandoff, time.Time, error) {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	return o.stepLocked(w)
}

func (o *clientOwner) stepLocked(
	w *brokerWriter,
) (recordHandoff, time.Time, error) {
	c := o.c
	if err := o.check(); err != nil {
		return recordHandoff{}, time.Time{}, err
	}
	if err := o.canWrite(w); err != nil {
		return recordHandoff{}, time.Time{}, err
	}
	now := c.clock.Now()
	o.expire(now)
	// Recheck invitation UTC limits even without another packet.
	next := now.Add(time.Second)
	earlier := func(at time.Time) {
		if !at.IsZero() && at.Before(next) {
			next = at
		}
	}
	earlier(c.start.Add(time.Duration(c.limits.age) * time.Second))
	earlier(c.active.Add(time.Duration(c.limits.idle) * time.Second))
	if e := o.receipts.Front(); e != nil {
		earlier(e.Value.(*deliveryReceipt).end)
	}
	for range o.active.Len() {
		e := o.active.Front()
		o.active.MoveToBack(e)
		t := e.Value.(*task)
		if o.lostRoute(t, now) {
			continue
		}
		m := t.change
		r := m.reg
		op, err := m.due(now, &o.ids)
		if err != nil {
			o.finish(t, now, errUncertain, true)
			continue
		}
		if op.kind == 0 {
			earlier(r.wait)
			earlier(r.lease)
			earlier(r.renew)
			earlier(m.retryAt)
			continue
		}
		if t.handle.pair != nil && c.exchangeCapacity(op.kind) != nil {
			o.finish(t, now, errUncertain, true)
			continue
		}
		var lost bool
		packet, err := o.seal(w, op, r.assoc.register.use,
			func(at time.Time) error {
				lost = o.lostRoute(t, at)
				if lost {
					return context.Canceled
				}
				return m.sent(at, op, o.loss)
			})
		if lost {
			// A canceled task was either settled or queued for its
			// exact withdrawal. Neither may be finished a second time.
			return recordHandoff{}, time.Time{}, nil
		}
		if err != nil && c.keys != nil {
			if w != nil && w.check(c.clock.Now()) != nil {
				// A writer timeout did not change the pending operation.
				return recordHandoff{}, time.Time{}, err
			}
			// The lease can expire during sealing. Its original
			// match window survives if no local cancellation won.
			if !errors.Is(err, errLease) || m.closing || r.wait.IsZero() {
				o.finish(t, c.clock.Now(), errUncertain, true)
			}
			return recordHandoff{}, time.Time{}, nil
		}
		return packet, time.Time{}, err
	}
	return recordHandoff{}, next, nil
}

// The private driver treats a completed handoff as transmission.
// A lost datagram never resets the first-send origin. Live socket
// write scheduling and service trust remain separate gates.
func (o *clientOwner) run(ctx context.Context, out chan<- recordHandoff) error {
	if out == nil || cap(out) > handleLimit {
		return errLimit
	}
	c := o.c
	c.mu.Lock()
	if o.running || o.check() != nil {
		c.mu.Unlock()
		return errClosed
	}
	o.running = true
	c.mu.Unlock()
	defer o.close()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		packet, next, err := o.step()
		if err != nil {
			return err
		}
		if packet.wire != nil {
			select {
			case out <- packet:
			default:
				clear(packet.wire)
			}
		}
		delay := next.Sub(c.clock.Now())
		if delay <= 0 {
			continue
		}
		timer.Reset(delay)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-o.wake:
		case <-timer.C:
		}
	}
}
