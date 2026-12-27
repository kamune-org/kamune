package broker

import (
	"net/netip"
	"time"
)

// Separate meters from setup and independent input and output costs.
// Unauthenticated candidates spend only the first allowance.
const (
	v3CandidateWork = iota
	v3RegisterWork
	v3MutationWork
	v3PayloadBytes
	v3OrdinaryBytes
)

const (
	v3WorkPerCreate = 16
	v3QueuePerClass = 2
)

type v3RequestLimits struct {
	v3RateLimits
	channel v3Cost
}

func requestCapsV3() v3RequestLimits {
	return v3RequestLimits{
		v3RateLimits: v3RateLimits{
			global: v3Cost{65536, 32768, 32768, 16 << 20, 8 << 20},
			ip:     v3Cost{2048, 1024, 1024, 512 << 10, 256 << 10},
			subnet: v3Cost{8192, 4096, 4096, 2 << 20, 1 << 20},
		},
		channel: v3Cost{0, 512, 512, 128 << 10, 64 << 10},
	}
}

// Acknowledgments share the mutation allowance. They have no reply.
// Both recipients of a match, scheduled notices and explicit pulls
// use the ordinary queue and byte allowance.
type v3OpClass uint8

const (
	v3Ordinary v3OpClass = iota
	v3Maintenance
)

func classV3(op v3Operation) v3OpClass {
	if op.kind == v3Register {
		return v3Ordinary
	}
	return v3Maintenance
}

type v3ClassCounts [2]uint8

func (r *v3Registry) advanceWindow(a *v3Account, now time.Time) {
	window := now.Sub(r.rates.start) / time.Second
	if window > a.meter.window {
		a.meter = v3Meter{window: window}
		a.work = nil
	}
}

// A failed clock at either accounting boundary poisons the same
// history. Returning to a later time cannot restart this service.
func (r *v3Registry) spend(
	now time.Time, ip netip.Addr, cost v3Cost,
) error {
	if r.history.failed || now.IsZero() || now.Before(r.history.last) ||
		now.Before(r.rates.last) {
		r.history.failed = true
		return errV3Clock
	}
	return r.rates.charge(now, ip, &r.limits.requests.v3RateLimits, cost)
}

// The registry lock covers every tier. Check the most specific
// allowance first. A full creation or channel cannot spend the
// remaining shared authenticated capacity.
func (r *v3Registry) charge(
	a *v3Account, now time.Time, cost v3Cost,
) error {
	l := &r.limits.requests
	r.advanceWindow(a, now)
	if !a.meter.fits(a.meter.window, l.channel, cost) {
		return errV3Limit
	}
	err := r.spend(now, a.addr.Addr(), cost)
	if err != nil {
		return err
	}
	a.meter.pay(cost)
	return nil
}

func (r *v3Registry) admit(
	a *v3Account, now time.Time, op v3Operation,
) error {
	r.advanceWindow(a, now)
	class := classV3(op)
	work := a.work[op.create]
	if work[class] >= v3WorkPerCreate {
		return errV3Limit
	}
	cost := v3Cost{v3RegisterWork: 1}
	if class == v3Maintenance {
		cost = v3Cost{v3MutationWork: 1}
	}
	if err := r.charge(a, now, cost); err != nil {
		return err
	}
	// At most 512 + 512 authenticated creations in a window.
	if a.work == nil {
		a.work = make(map[uint64]v3ClassCounts)
	}
	work[class]++
	a.work[op.create] = work
	return nil
}

func (r *v3Registry) payReply(
	p *v3Dispatch, now time.Time, size int,
) error {
	cost := v3Cost{v3PayloadBytes: uint32(size)}
	if p.reply.class == v3Ordinary {
		cost[v3OrdinaryBytes] = uint32(size)
	}
	return r.charge(p.owner, now, cost)
}

// Tickets outlive rate-window changes. Count them until actual
// release. Never use a per-second counter for pending memory.
func (r *v3Registry) takeRoom(
	a *v3Account, create uint64, class v3OpClass,
) bool {
	l := &r.limits
	count := a.queued[create]
	if count[class] >= v3QueuePerClass || len(a.pending) >= l.channelQueue ||
		r.outbound.Len() >= l.outbound {
		return false
	}
	if class == v3Ordinary {
		if a.ordinary >= l.channelQueue/2 || r.ordinary >= l.outbound/2 {
			return false
		}
		a.ordinary++
		r.ordinary++
	}
	count[class]++
	a.queued[create] = count
	return true
}

func (r *v3Registry) giveRoom(p *v3Dispatch) {
	a, create := p.owner, p.reply.result.body.create
	count := a.queued[create]
	count[p.reply.class]--
	if count == (v3ClassCounts{}) {
		delete(a.queued, create)
	} else {
		a.queued[create] = count
	}
	if p.reply.class == v3Ordinary {
		a.ordinary--
		r.ordinary--
	}
}
