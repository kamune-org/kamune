package broker

import (
	"container/list"
	"time"
)

const v3QueueAge = time.Second

// A nonzero-sized ticket identifies one handoff. The owner keeps
// the original tuple, body, class, route and timing. A copy of the
// outward handle cannot change that binding or seal a second time.
type v3Ticket byte

type v3Dispatch struct {
	v3Redacted
	owner       *v3Account
	element     *list.Element
	unsolicited *v3Notice
	issued      time.Time
	route       v3Route
	reply       v3Reply
}

type v3Handoff struct {
	v3Redacted
	wire  []byte
	route v3Route
}

// Queue pressure loses a response, never the committed outcome. Only
// unsolicited sends supersede prior unsolicited work. A new request
// for the exact original outcome has its own reply even after ACK.
func (r *v3Registry) enqueue(
	reply v3Reply, now time.Time, unsolicited bool,
) v3Reply {
	c := reply.channel
	if c == nil {
		return v3Reply{}
	}
	a := r.byID[c.id]
	if a == nil || a.journal.channel != c {
		return v3Reply{}
	}
	var notice *v3Notice
	if unsolicited {
		s := a.slots[reply.result.body.create]
		if s == nil || s.notice == nil || s.notice.acked ||
			s.notice.result != reply.result {
			return v3Reply{}
		}
		notice = s.notice
		r.release(notice.pending)
	}
	r.expireReplies(now)
	if !r.takeRoom(a, reply.result.body.create, reply.class) {
		return v3Reply{}
	}
	reply.ticket = new(v3Ticket)
	p := &v3Dispatch{
		owner: a, unsolicited: notice, issued: now,
		route: c.route, reply: reply,
	}
	p.element = r.outbound.PushBack(p)
	a.pending[reply.ticket] = p
	if notice != nil {
		notice.pending = p
	}
	return reply
}

func (r *v3Registry) release(p *v3Dispatch) {
	if p == nil || p.owner.pending[p.reply.ticket] != p {
		return
	}
	r.giveRoom(p)
	if p.unsolicited != nil && p.unsolicited.pending == p {
		p.unsolicited.pending = nil
	}
	r.outbound.Remove(p.element)
	delete(p.owner.pending, p.reply.ticket)
}

func (r *v3Registry) expireReplies(now time.Time) {
	for range v3SweepBatch {
		first := r.outbound.Front()
		if first == nil {
			return
		}
		p := first.Value.(*v3Dispatch)
		if now.Sub(p.issued) < v3QueueAge {
			return
		}
		r.release(p)
	}
}

func (r *v3Registry) pending(reply v3Reply) *v3Dispatch {
	c := reply.channel
	if c == nil {
		return nil
	}
	a := r.byID[c.id]
	if a == nil || a.journal.channel != c {
		return nil
	}
	p := a.pending[reply.ticket]
	if p == nil || p.reply != reply {
		return nil
	}
	return p
}

// A downstream queue can reject immediately without waiting for TTL.
func (r *v3Registry) discard(reply v3Reply) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.release(r.pending(reply))
}

// Check after taking the single-use ticket and again at handoff. Time
// advancing during sealing can invalidate a grant or end a delivery.
func (r *v3Registry) eligible(p *v3Dispatch, now time.Time) bool {
	if now.Before(p.issued) || now.Sub(p.issued) >= v3QueueAge {
		return false
	}
	out := p.reply.result
	op := out.body
	switch op.kind {
	case v3Refused, v3Withdrawn:
		return true
	case v3Registered, v3Matched:
		s := p.owner.slots[op.create]
		if s == nil || r.check(s, now) != nil {
			return false
		}
		if op.kind == v3Matched {
			return s.notice != nil && s.notice.result == out &&
				(p.unsolicited == nil || !s.notice.acked)
		}
		end := out.committed.Add(time.Duration(op.lease) * time.Second)
		return s.lease != nil && s.serial.number == op.number &&
			s.registered(op.v3Tuple) == op && s.lease.end.Equal(end)
	default:
		return false
	}
}

// Seal immediately at dispatch. The registry publishes no ciphertext
// from a stale ticket. A successful final exact-fit send can retire its
// account and hand off once. Socket I/O belongs outside both locks.
func (r *v3Registry) seal(reply v3Reply) (v3Handoff, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.pending(reply)
	if p == nil {
		return v3Handoff{}, errV3Association
	}
	r.release(p)
	c := reply.channel
	c.mu.Lock()
	defer c.mu.Unlock()
	now := r.clock.Now()
	if err := r.history.sweep(now); err != nil {
		return v3Handoff{}, err
	}
	if !r.current(p.owner, now) {
		return v3Handoff{}, errV3Closed
	}
	if c.route != p.route || !r.eligible(p, now) {
		return v3Handoff{}, errV3Expired
	}
	body, err := reply.result.body.encode(v3S2C, reply.result.use)
	if err != nil {
		return v3Handoff{}, err
	}
	if err := r.payReply(p, now, len(body)+v3RecordCost); err != nil {
		clear(body)
		return v3Handoff{}, err
	}
	active := c.active
	wire, err := c.sealLocked(p.route, body)
	clear(body)
	if c.keys == nil {
		defer r.drop(p.owner)
	}
	if err != nil {
		return v3Handoff{}, err
	}
	// sealLocked samples the shared clock after encryption. A
	// suppressed send consumes its sequence but buys no idle time.
	if err = r.history.sweep(c.active); err == nil && !r.eligible(p, c.active) {
		err = errV3Expired
	}
	if err != nil {
		c.active = active
		clear(wire)
		return v3Handoff{}, err
	}
	return v3Handoff{route: p.route, wire: wire}, nil
}
