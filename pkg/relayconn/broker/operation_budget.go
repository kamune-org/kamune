package broker

import (
	"net/netip"
	"time"
)

// Separate meters from setup and independent input and output costs.
// Unauthenticated candidates spend only the first allowance.
const (
	candidateWork = iota
	registerWork
	mutationWork
	payloadBytes
	ordinaryBytes
)

const (
	workPerCreate = 16
	queuePerClass = 2
)

type requestLimits struct {
	rateLimits
	channel setupCost
}

func requestCaps() requestLimits {
	return requestLimits{
		rateLimits: rateLimits{
			global: setupCost{65536, 32768, 32768, 16 << 20, 8 << 20},
			ip:     setupCost{2048, 1024, 1024, 512 << 10, 256 << 10},
			subnet: setupCost{8192, 4096, 4096, 2 << 20, 1 << 20},
		},
		channel: setupCost{0, 512, 512, 128 << 10, 64 << 10},
	}
}

// Acknowledgments share the mutation allowance. They have no reply.
// Both recipients of a match, scheduled notices and explicit pulls
// use the ordinary queue and byte allowance.
type opClass uint8

const (
	ordinary opClass = iota
	maintenance
)

func class(op operation) opClass {
	if op.kind == opRegister {
		return ordinary
	}
	return maintenance
}

type classCounts [2]uint8

func (r *registry) advanceWindow(a *account, now time.Time) {
	window := now.Sub(r.rates.start) / time.Second
	if window > a.meter.window {
		a.meter = rateMeter{window: window}
		a.work = nil
	}
}

// A failed clock at either accounting boundary poisons the same
// history. Returning to a later time cannot restart this service.
func (r *registry) spend(
	now time.Time, ip netip.Addr, cost setupCost,
) error {
	if r.history.failed || now.IsZero() || now.Before(r.history.last) ||
		now.Before(r.rates.last) {
		r.history.failed = true
		return errClock
	}
	return r.rates.charge(now, ip, &r.limits.requests.rateLimits, cost)
}

// The registry lock covers every tier. Check the most specific
// allowance first. A full creation or channel cannot spend the
// remaining shared authenticated capacity.
func (r *registry) charge(
	a *account, now time.Time, cost setupCost,
) error {
	l := &r.limits.requests
	r.advanceWindow(a, now)
	if !a.meter.fits(a.meter.window, l.channel, cost) {
		return errLimit
	}
	err := r.spend(now, a.addr.Addr(), cost)
	if err != nil {
		return err
	}
	a.meter.pay(cost)
	return nil
}

func (r *registry) admit(
	a *account, now time.Time, op operation,
) error {
	r.advanceWindow(a, now)
	class := class(op)
	work := a.work[op.create]
	if work[class] >= workPerCreate {
		return errLimit
	}
	cost := setupCost{registerWork: 1}
	if class == maintenance {
		cost = setupCost{mutationWork: 1}
	}
	if err := r.charge(a, now, cost); err != nil {
		return err
	}
	// At most 512 + 512 authenticated creations in a window.
	if a.work == nil {
		a.work = make(map[uint64]classCounts)
	}
	work[class]++
	a.work[op.create] = work
	return nil
}

func (r *registry) payReply(
	p *dispatch, now time.Time, size int,
) error {
	cost := setupCost{payloadBytes: uint32(size)}
	if p.reply.class == ordinary {
		cost[ordinaryBytes] = uint32(size)
	}
	return r.charge(p.owner, now, cost)
}

// Tickets outlive rate-window changes. Count them until actual
// release. Never use a per-second counter for pending memory.
func (r *registry) takeRoom(
	a *account, create uint64, class opClass,
) bool {
	l := &r.limits
	count := a.queued[create]
	if count[class] >= queuePerClass || len(a.pending) >= l.channelQueue ||
		r.outbound.Len() >= l.outbound {
		return false
	}
	if class == ordinary {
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

func (r *registry) giveRoom(p *dispatch) {
	a, create := p.owner, p.reply.result.body.create
	count := a.queued[create]
	count[p.reply.class]--
	if count == (classCounts{}) {
		delete(a.queued, create)
	} else {
		a.queued[create] = count
	}
	if p.reply.class == ordinary {
		a.ordinary--
		r.ordinary--
	}
}
