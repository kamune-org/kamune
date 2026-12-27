package broker

import (
	"context"
	"errors"
	"time"
)

// Step once around the bounded set, sending at most one packet.
// Rotation after every visit keeps new work behind existing owners.
// A zero wake time means to continue immediately after this handoff.
func (o *v3ClientOwner) step() (v3Handoff, time.Time, error) {
	return o.stepWrite(nil)
}

func (o *v3ClientOwner) stepWrite(
	w *v3BrokerWriter,
) (v3Handoff, time.Time, error) {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	return o.stepLocked(w)
}

func (o *v3ClientOwner) stepLocked(
	w *v3BrokerWriter,
) (v3Handoff, time.Time, error) {
	c := o.c
	if err := o.check(); err != nil {
		return v3Handoff{}, time.Time{}, err
	}
	if err := o.canWrite(w); err != nil {
		return v3Handoff{}, time.Time{}, err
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
		earlier(e.Value.(*v3Receipt).end)
	}
	for range o.active.Len() {
		e := o.active.Front()
		o.active.MoveToBack(e)
		t := e.Value.(*v3Task)
		if o.lostRoute(t, now) {
			continue
		}
		m := t.change
		r := m.reg
		op, err := m.due(now, &o.ids)
		if err != nil {
			o.finish(t, now, errV3Uncertain, true)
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
			o.finish(t, now, errV3Uncertain, true)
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
			return v3Handoff{}, time.Time{}, nil
		}
		if err != nil && c.keys != nil {
			if w != nil && w.check(c.clock.Now()) != nil {
				// A writer timeout did not change the pending operation.
				return v3Handoff{}, time.Time{}, err
			}
			// The lease can expire during sealing. Its original
			// match window survives if no local cancellation won.
			if !errors.Is(err, errV3Lease) || m.closing || r.wait.IsZero() {
				o.finish(t, c.clock.Now(), errV3Uncertain, true)
			}
			return v3Handoff{}, time.Time{}, nil
		}
		return packet, time.Time{}, err
	}
	return v3Handoff{}, next, nil
}

// The private driver treats a completed handoff as transmission.
// A lost datagram never resets the first-send origin. Live socket
// write scheduling and service trust remain separate gates.
func (o *v3ClientOwner) run(ctx context.Context, out chan<- v3Handoff) error {
	if out == nil || cap(out) > v3HandleLimit {
		return errV3Limit
	}
	c := o.c
	c.mu.Lock()
	if o.running || o.check() != nil {
		c.mu.Unlock()
		return errV3Closed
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
