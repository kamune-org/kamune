package broker

import (
	"container/heap"
	"context"
	"math/rand/v2"
	"time"
)

// One indexed node per recipient, removed immediately on ACK or loss
// of ownership. The result and its original deadline live on the slot.
type retryHeap []*registrationSlot

func (q *retryHeap) Len() int { return len(*q) }

func (q *retryHeap) Less(i, j int) bool {
	return (*q)[i].notice.due.Before((*q)[j].notice.due)
}

func (q *retryHeap) Swap(i, j int) {
	slots := *q
	slots[i], slots[j] = slots[j], slots[i]
	slots[i].notice.index, slots[j].notice.index = i, j
}

func (q *retryHeap) Push(value any) {
	s := value.(*registrationSlot)
	s.notice.index = len(*q)
	*q = append(*q, s)
}

func (q *retryHeap) Pop() any {
	i := len(*q) - 1
	s := (*q)[i]
	(*q)[i] = nil
	*q = (*q)[:i]
	s.notice.index = -1
	s.notice.due = time.Time{}
	return s
}

const maxRetries = 7

// Local scheduling jitter only. No key or identifier uses this source.
// Seven nominal waits total 23.75 seconds. Delays consume the original W.
func retryDelay(attempt, jitter uint8) time.Duration {
	base := 250 * time.Millisecond << min(attempt, 5)
	extra := base * time.Duration(jitter) / 100
	return base + rand.N(extra+1)
}

func (r *registry) schedule(s *registrationSlot, now time.Time) {
	n := s.notice
	if n.acked || n.attempts >= maxRetries {
		return
	}
	due := now.Add(retryDelay(n.attempts, r.limits.jitter))
	if !due.Before(n.result.committed.Add(matchWait)) {
		return
	}
	n.due = due
	heap.Push(&r.retries, s)
	if n.index == 0 && n.attempts == 0 {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

func (r *registry) stopDelivery(s *registrationSlot) {
	n := s.notice
	r.release(n.pending)
	if n.index >= 0 {
		heap.Remove(&r.retries, n.index)
	}
}

// Pop before checking liveness. Retirement may remove other recipients
// from the same heap. Schedule from actual processing time, never the
// previous due time, even when a whole interval was missed.
func (r *registry) retry(s *registrationSlot) (serviceReply, error) {
	c := s.owner.journal.channel
	c.mu.Lock()
	defer c.mu.Unlock()
	now := r.clock.Now()
	if err := r.history.sweep(now); err != nil {
		return serviceReply{}, err
	}
	if !r.current(s.owner, now) || r.check(s, now) != nil {
		return serviceReply{}, nil
	}
	s.notice.attempts++
	r.schedule(s, now)
	out := serviceReply{channel: c, result: s.notice.result}
	return r.enqueue(out, now, true), nil
}

// Leave any larger due backlog at the front for the next batch.
func (r *registry) due(
	dst *[sweepBatch]serviceReply,
) (int, time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock.Now()
	if err := r.history.sweep(now); err != nil {
		return 0, time.Time{}, err
	}
	count := 0
	for range sweepBatch {
		if len(r.retries) == 0 || now.Before(r.retries[0].notice.due) {
			break
		}
		s := heap.Pop(&r.retries).(*registrationSlot)
		reply, err := r.retry(s)
		if err != nil {
			return 0, time.Time{}, err
		}
		if reply.ticket != nil {
			dst[count] = reply
			count++
		}
	}
	if len(r.retries) == 0 {
		return count, time.Time{}, nil
	}
	return count, r.retries[0].notice.due, nil
}

func (r *registry) sweepBatches() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := max(1, r.channels.Len(), r.entries.Len(),
		r.history.recent.Len(), r.outbound.Len())
	return (total + sweepBatch - 1) / sweepBatch
}

// The driver owns service lifetime. On cancellation invalidate all
// queued work, release reservations and erase keys. Never close a
// caller-owned output channel or a peer socket.
func (r *registry) shutdown() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed, r.running = true, false
	for r.channels.Len() != 0 {
		a := r.channels.Front().Value.(*account)
		c := a.journal.channel
		c.mu.Lock()
		r.drop(a)
		c.mu.Unlock()
	}
}

// One independent owner. Its channels use the same time source as
// the timer (time.Now, including inside synctest). Physical I/O and
// enrollment remain outside the private service.
func (r *registry) run(ctx context.Context, out chan<- serviceReply) error {
	if out == nil || cap(out) > r.limits.outbound {
		return errLimit
	}
	r.mu.Lock()
	if r.running || r.closed {
		r.mu.Unlock()
		return errClosed
	}
	r.running = true
	r.mu.Unlock()
	defer r.shutdown()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	var batch [sweepBatch]serviceReply
	var sweepAt time.Time
	remaining := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := r.clock.Now()
		if remaining == 0 && !now.Before(sweepAt) {
			remaining = r.sweepBatches()
			sweepAt = now.Add(time.Second)
		}
		if remaining > 0 {
			if err := r.sweep(); err != nil {
				return err
			}
			remaining--
		}
		n, next, err := r.due(&batch)
		if err != nil {
			return err
		}
		for i := range n {
			select {
			case out <- batch[i]:
			default:
				r.discard(batch[i])
			}
			batch[i] = serviceReply{}
		}
		if remaining > 0 {
			continue
		}
		if next.IsZero() || sweepAt.Before(next) {
			next = sweepAt
		}
		delay := next.Sub(r.clock.Now())
		if delay <= 0 {
			continue
		}
		timer.Reset(delay)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.wake:
		case <-timer.C:
		}
	}
}
