package broker

import (
	"container/list"
	"time"
)

const queueAge = time.Second

// A nonzero-sized ticket identifies one handoff. The owner keeps
// the original tuple, body, class, route and timing. A copy of the
// outward handle cannot change that binding or seal a second time.
type dispatchTicket byte

type dispatch struct {
	redacted
	owner       *account
	element     *list.Element
	unsolicited *matchNotice
	issued      time.Time
	route       wireRoute
	reply       serviceReply
}

type recordHandoff struct {
	redacted
	wire  []byte
	route wireRoute
}

// Queue pressure loses a response, never the committed outcome. Only
// unsolicited sends supersede prior unsolicited work. A new request
// for the exact original outcome has its own reply even after ACK.
func (r *registry) enqueue(
	reply serviceReply, now time.Time, unsolicited bool,
) serviceReply {
	c := reply.channel
	if c == nil {
		return serviceReply{}
	}
	a := r.byID[c.id]
	if a == nil || a.journal.channel != c {
		return serviceReply{}
	}
	var notice *matchNotice
	if unsolicited {
		s := a.slots[reply.result.body.create]
		if s == nil || s.notice == nil || s.notice.acked ||
			s.notice.result != reply.result {
			return serviceReply{}
		}
		notice = s.notice
		r.release(notice.pending)
	}
	r.expireReplies(now)
	if !r.takeRoom(a, reply.result.body.create, reply.class) {
		return serviceReply{}
	}
	reply.ticket = new(dispatchTicket)
	p := &dispatch{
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

func (r *registry) release(p *dispatch) {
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

func (r *registry) expireReplies(now time.Time) {
	for range sweepBatch {
		first := r.outbound.Front()
		if first == nil {
			return
		}
		p := first.Value.(*dispatch)
		if now.Sub(p.issued) < queueAge {
			return
		}
		r.release(p)
	}
}

func (r *registry) pending(reply serviceReply) *dispatch {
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
func (r *registry) discard(reply serviceReply) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.release(r.pending(reply))
}

// Check after taking the single-use ticket and again at handoff. Time
// advancing during sealing can invalidate a grant or end a delivery.
func (r *registry) eligible(p *dispatch, now time.Time) bool {
	if now.Before(p.issued) || now.Sub(p.issued) >= queueAge {
		return false
	}
	out := p.reply.result
	op := out.body
	switch op.kind {
	case opRefused, opWithdrawn:
		return true
	case opRegistered, opMatched:
		s := p.owner.slots[op.create]
		if s == nil || r.check(s, now) != nil {
			return false
		}
		if op.kind == opMatched {
			return s.notice != nil && s.notice.result == out &&
				(p.unsolicited == nil || !s.notice.acked)
		}
		end := out.committed.Add(time.Duration(op.lease) * time.Second)
		return s.lease != nil && s.serial.number == op.number &&
			s.registered(op.opTuple) == op && s.lease.end.Equal(end)
	default:
		return false
	}
}

// Seal immediately at dispatch. The registry publishes no ciphertext
// from a stale ticket. A successful final exact-fit send can retire its
// account and hand off once. Socket I/O belongs outside both locks.
func (r *registry) seal(reply serviceReply) (recordHandoff, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.pending(reply)
	if p == nil {
		return recordHandoff{}, errAssociation
	}
	r.release(p)
	c := reply.channel
	c.mu.Lock()
	defer c.mu.Unlock()
	now := r.clock.Now()
	if err := r.history.sweep(now); err != nil {
		return recordHandoff{}, err
	}
	if !r.current(p.owner, now) {
		return recordHandoff{}, errClosed
	}
	if c.route != p.route || !r.eligible(p, now) {
		return recordHandoff{}, errExpired
	}
	body, err := reply.result.body.encode(s2C, reply.result.use)
	if err != nil {
		return recordHandoff{}, err
	}
	if err := r.payReply(p, now, len(body)+recordOverhead); err != nil {
		clear(body)
		return recordHandoff{}, err
	}
	active := c.active
	wire, err := c.sealLocked(p.route, body)
	clear(body)
	if c.keys == nil {
		defer r.drop(p.owner)
	}
	if err != nil {
		return recordHandoff{}, err
	}
	// sealLocked samples the shared clock after encryption. A
	// suppressed send consumes its sequence but buys no idle time.
	if err = r.history.sweep(c.active); err == nil && !r.eligible(p, c.active) {
		err = errExpired
	}
	if err != nil {
		c.active = active
		clear(wire)
		return recordHandoff{}, err
	}
	return recordHandoff{route: p.route, wire: wire}, nil
}
