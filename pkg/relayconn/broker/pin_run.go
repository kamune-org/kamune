//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"errors"
	"os"
	"time"
)

// Exactly one automatic consumer of this broker queue. Path traffic
// continues through the existing PacketConn. A turn is shared only by
// one local registration and the scheduler. No request queue.
type pinRun struct {
	redacted
	p         *pinned
	turn      chan struct{}
	watches   chan struct{}
	last      uint64
	preferAck bool
}

func (p *pinned) automate() error {
	if !p.reader.TryLock() {
		return errFlight
	}
	defer p.reader.Unlock()
	if !p.writer.TryLock() {
		return errFlight
	}
	defer p.writer.Unlock()
	o := p.owner
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := p.authorityLocked(); err != nil {
		return err
	}
	if p.entering || p.run != nil || o.running || o.results != nil ||
		o.ids.create != 0 || c.tx.records != 0 || c.rx.records != 0 {
		return errFlight
	}
	a := &pinRun{
		p: p, turn: make(chan struct{}, 1),
		watches: make(chan struct{}, handleLimit),
	}
	p.run = a
	o.running = true
	o.results = newResults()
	p.jobs.Go(a.receive)
	p.jobs.Go(a.schedule)
	p.jobs.Go(a.sweep)
	return nil
}

// A malformed packet or rejected operation cannot interrupt unrelated
// registrations. The endpoint handles read backoff. Only the owner
// and its independent lifetime checks can retire this channel.
func (a *pinRun) receive() {
	p := a.p
	for p.life.Err() == nil {
		if _, err := p.nextRecord(p.life); err != nil {
			select {
			case <-p.driver.endpoint.stop:
				return
			case <-p.owner.ended:
				return
			default:
			}
		}
	}
}

// The original bound covers both waiting for the dispatch turn and
// acquiring the socket. Recompute earlier bounds after each wait.
func (a *pinRun) send(
	ctx context.Context, work pinWork,
) (*registrationHandle, error) {
	p := a.p
	end, err := work.cutoff(p.owner, time.Now().Add(time.Second))
	if err != nil {
		return nil, err
	}
	timer := time.NewTimer(time.Until(end))
	defer timer.Stop()
	select {
	case a.turn <- struct{}{}:
		defer func() { <-a.turn }()
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.life.Done():
		return nil, errClosed
	case <-timer.C:
		return nil, os.ErrDeadlineExceeded
	}
	h, _, err := p.dispatchOne(ctx, work, end)
	return h, err
}

// Rotate without changing the FIFO used by bounded late receipts.
// A creation number cannot retain receipt nodes after retirement.
// Evicted and expired cursors restart at the front.
func (a *pinRun) nextAck() *acknowledgment {
	o := a.p.owner
	receipts := &o.receipts
	e := receipts.Front()
	if last := o.late[a.last]; last != nil {
		e = last.Next()
	}
	for range receipts.Len() {
		if e == nil {
			e = receipts.Front()
		}
		if ticket := e.Value.(*deliveryReceipt).pending; ticket != nil {
			a.last = ticket.create
			return ticket
		}
		e = e.Next()
	}
	a.last = 0
	return nil
}

// Pick after obtaining the actual writer. A duplicate may have
// replaced a pending ACK while we waited. Alternate ACKs and ordered
// mutations when both are due, preserving rotation within each class.
func (a *pinRun) pick(w *brokerWriter) (recordHandoff, time.Time, error) {
	o := a.p.owner
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := o.check(); err != nil {
		return recordHandoff{}, time.Time{}, err
	}
	o.expire(c.clock.Now())
	ack := func(t *acknowledgment) (recordHandoff, time.Time, error) {
		a.preferAck = false
		packet, err := o.ackLocked(w, t)
		return packet, time.Time{}, err
	}
	if a.preferAck {
		if t := a.nextAck(); t != nil {
			return ack(t)
		}
	}
	packet, next, err := o.stepLocked(w)
	if err != nil || w.sealed {
		a.preferAck = true
		return packet, next, err
	}
	if t := a.nextAck(); t != nil {
		return ack(t)
	}
	return packet, next, nil
}

// Never call due to inspect a timer. It may consume a mutation ID.
// The sweeper considers expiry only, even if a send is blocked.
func (a *pinRun) inspect(writer bool) time.Time {
	o := a.p.owner
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	now, err := o.current()
	if err != nil {
		return time.Time{}
	}
	o.expire(now)
	o.expireMatches(now)
	next := now.Add(time.Second)
	limit := func(at time.Time) {
		if !at.IsZero() && at.Before(next) {
			next = at
		}
	}
	for _, v := range o.results.waiting {
		limit(v.until)
	}
	for e := o.receipts.Front(); e != nil; e = e.Next() {
		v := e.Value.(*deliveryReceipt)
		limit(v.end)
		if writer && v.pending != nil {
			limit(now)
			break
		}
		if !writer {
			break
		}
	}
	for _, t := range o.live {
		if o.lostRoute(t, now) {
			continue
		}
		m := t.change
		if err := m.check(now); err != nil {
			o.finish(t, now, errUncertain, true)
			continue
		}
		r := m.reg
		limit(r.wait)
		limit(r.lease)
		if writer {
			if r.sent.IsZero() {
				limit(r.renew)
			} else {
				limit(m.retryAt)
			}
		}
	}
	return next
}

func (a *pinRun) wait(
	timer *time.Timer, at time.Time, wake <-chan struct{},
) bool {
	if at.IsZero() {
		return false
	}
	timer.Reset(time.Until(at))
	select {
	case <-a.p.life.Done():
		return false
	case <-timer.C:
	case <-wake:
	}
	return true
}

func (a *pinRun) sweep() {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for a.wait(timer, a.inspect(false), a.p.owner.results.alarm) {
	}
}

func (a *pinRun) schedule() {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	ctx := a.p.life
	for ctx.Err() == nil {
		at := a.inspect(true)
		if at.IsZero() {
			return
		}
		if at.After(time.Now()) {
			if !a.wait(timer, at, a.p.owner.wake) {
				return
			}
			continue
		}
		started := time.Now()
		_, err := a.send(ctx, pinWork{scheduled: a})
		if err == nil || errors.Is(err, errUncertain) {
			continue
		}
		// Pace immediate reservation failures, even a deadline error
		// from the socket. Count any wait already spent. A committed
		// operation already has its own loss timer.
		if !a.wait(timer, started.Add(retryDelay(0, 0)), nil) {
			return
		}
	}
}
