//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"errors"
	"os"
	"time"
)

// A zero value polls the serialized owner once for due work.
// Only previously approved fixtures supply a registration here.
type pinWork struct {
	scheduled *pinRun
	register  *intent
	ack       *acknowledgment
	transfer  *pinStandingTransfer
}

// Select an upper bound before queuing, not an operation. Refreshes,
// withdrawals and retries are selected only after acquiring the
// shared writer. No request can extend a prior wait or deadline.
func (work pinWork) cutoff(o *clientOwner, until time.Time) (time.Time, error) {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	now, err := o.current()
	if err != nil {
		return time.Time{}, err
	}
	limit := func(at time.Time) {
		if !at.IsZero() && at.Before(until) {
			until = at
		}
	}
	limit(c.start.Add(time.Duration(c.limits.age) * time.Second))
	limit(c.active.Add(time.Duration(c.limits.idle) * time.Second))
	switch {
	case work.register != nil:
		r := work.register
		if r.permit == nil || r.permit.owner != o || r.permit.original != *r {
			return time.Time{}, errTrust
		}
		if err := o.checkOrder(r, now); err != nil {
			return time.Time{}, err
		}
		if work.transfer != nil {
			limit(work.transfer.until)
		}
		if r.pair != nil {
			limit(r.pair.watch.Deadline())
		}
		limit(r.discovery)
		if r.register.use == useOnce {
			end, err := r.link.Until(now)
			if err != nil {
				return time.Time{}, err
			}
			limit(end)
		}
	case work.ack != nil:
		e := o.late[work.ack.create]
		if e == nil || e.Value.(*deliveryReceipt).pending != work.ack {
			return time.Time{}, errAssociation
		}
		limit(e.Value.(*deliveryReceipt).end)
	default:
		if work.scheduled != nil {
			for e := o.receipts.Front(); e != nil; e = e.Next() {
				v := e.Value.(*deliveryReceipt)
				if v.pending != nil && v.end.After(now) {
					limit(v.end)
					break
				}
			}
		}
		for _, task := range o.live {
			r := task.change.reg
			if r.wait.After(now) {
				limit(r.wait)
			}
			if r.lease.After(now) {
				limit(r.lease)
			}
		}
	}
	return until, nil
}

func (work pinWork) seal(
	o *clientOwner, w *brokerWriter,
) (*registrationHandle, recordHandoff, time.Time, error) {
	switch {
	case work.register != nil:
		if err := work.transfer.check(time.Now()); err != nil {
			return nil, recordHandoff{}, time.Time{}, err
		}
		h, p, err := o.beginWrite(w, *work.register)
		return h, p, time.Time{}, err
	case work.ack != nil:
		p, err := o.ackWrite(w, work.ack)
		return nil, p, time.Time{}, err
	case work.scheduled != nil:
		p, next, err := work.scheduled.pick(w)
		return nil, p, next, err
	default:
		p, next, err := o.stepWrite(w)
		return nil, p, next, err
	}
}

// An error after committing a new request must leave no unclaimed
// handle which can retry, renew or deliver a match. An existing
// handle retains its own ordered mutation and uncertainty clocks.
func (p *pinned) sent(
	ctx context.Context, h *registrationHandle, until time.Time, err error,
	transfer *pinStandingTransfer,
) error {
	o := p.owner
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	now, check := o.current()
	if err == nil {
		err = check
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && !now.Before(until) {
		err = os.ErrDeadlineExceeded
	}
	if h != nil {
		if err == nil && o.draining {
			err = errClosed
		}
		if err == nil {
			err = h.pair.check(o, now)
		}
		if err == nil {
			err = transfer.publish(now)
		}
		t := o.live[h.create]
		if t == nil || t.handle != h {
			// A provisional match or refusal can already be terminal.
			if err == nil && (!o.tracks(h) || !h.report.end.complete) {
				err = errAssociation
			}
		} else {
			if err == nil {
				err = t.change.check(now)
			}
			if err != nil {
				if h.pair == nil {
					o.finish(t, now, errUncertain, true)
				} else if !t.change.closing {
					_ = o.cancelTaskAt(t, now)
				}
			}
		}
		if o.tracks(h) {
			if err == nil {
				h.report.published = true
				o.releaseSettled(h)
			} else {
				o.abandon(h)
				h.pair.release()
			}
		}
	}
	if err == nil {
		return nil
	}
	return errors.Join(errUncertain, err)
}

func (p *pinned) dispatch(
	ctx context.Context, work pinWork,
) (*registrationHandle, time.Time, error) {
	start := time.Now()
	if !p.writer.TryLock() {
		return nil, time.Time{}, errFlight
	}
	defer p.writer.Unlock()
	if p.run != nil {
		return nil, time.Time{}, errFlight
	}
	return p.dispatchOne(ctx, work, start.Add(time.Second))
}

func (p *pinned) dispatchOne(
	ctx context.Context, work pinWork, until time.Time,
) (*registrationHandle, time.Time, error) {
	if err := ctx.Err(); err != nil {
		return nil, time.Time{}, err
	}
	wait, cancel := context.WithCancel(ctx)
	stop := p.interruptOnRetirement(cancel)
	defer func() { stop(); cancel() }()
	end, err := work.cutoff(p.owner, until)
	if err != nil {
		return nil, time.Time{}, err
	}
	w, err := p.driver.endpoint.reserveBroker(wait, end)
	if err != nil {
		return nil, time.Time{}, err
	}
	if work.register != nil && p.run == nil {
		c := p.owner.c
		c.mu.Lock()
		p.publishing = make(chan struct{})
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			close(p.publishing)
			p.publishing = nil
			c.mu.Unlock()
		}()
	}
	h, packet, next, err := work.seal(p.owner, w)
	if err != nil || packet.wire == nil {
		w.release()
		return nil, next, err
	}
	err = work.write(w, packet.wire)
	clear(packet.wire)
	w.release()
	if err = p.sent(wait, h, w.until, err, work.transfer); err != nil {
		return nil, time.Time{}, err
	}
	return h, next, nil
}

// Sealing can wait on both channel and path ownership. Check the
// original transfer synchronously again before giving bytes to UDP.
// The caller still retires a withheld handoff through sent.
func (work pinWork) write(w *brokerWriter, wire []byte) error {
	if err := work.transfer.check(time.Now()); err != nil {
		return err
	}
	return w.send(wire)
}

func (p *pinned) begin(
	ctx context.Context, req intent,
) (*registrationHandle, error) {
	h, _, err := p.dispatch(ctx, pinWork{register: &req})
	return h, err
}

func (p *pinned) step(ctx context.Context) (time.Time, error) {
	_, next, err := p.dispatch(ctx, pinWork{})
	return next, err
}

func (p *pinned) ack(ctx context.Context, ack *acknowledgment) error {
	if ack == nil {
		return errAssociation
	}
	_, _, err := p.dispatch(ctx, pinWork{ack: ack})
	return err
}
