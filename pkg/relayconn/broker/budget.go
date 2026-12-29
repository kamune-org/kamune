package broker

import (
	"hash/maphash"
	"net/netip"
	"time"
)

// Independent of path admission, channel traffic and registration
// quotas. These are private test ceilings for a single broker service.
const (
	helloCost = clientLen + serverFlight
	readyCost = confirmLen + readyLen
)

const (
	probeWork = iota
	fragmentWork
	confirmWork
	signWork
	replyBytes
	resources
)

type setupCost [resources]uint32

// One second of service time, aligned to the same origin at all
// scopes. Two full allowances can occur across a window boundary.
type rateMeter struct {
	window time.Duration
	used   setupCost
}

func (m *rateMeter) fits(window time.Duration, rate, cost setupCost) bool {
	if m.window != window {
		*m = rateMeter{window: window}
	}
	for i, n := range cost {
		if m.used[i] > rate[i] || n > rate[i]-m.used[i] {
			return false
		}
	}
	return true
}

func (m *rateMeter) pay(cost setupCost) {
	for i, n := range cost {
		m.used[i] += n
	}
}

type budgetCounts struct {
	pending, channels, retained int
}

func (n budgetCounts) room(limit budgetCounts) bool {
	return n.pending < limit.pending && n.channels < limit.channels &&
		n.retained < limit.retained
}

type rateLimits struct {
	global, ip, subnet setupCost
}

type setupLimits struct {
	rateLimits
	service, source, network budgetCounts
	helloBytes, readyBytes   int
}

func setupCaps() setupLimits {
	return setupLimits{
		service:    budgetCounts{1024, 4096, 65536},
		source:     budgetCounts{32, 256, 1024},
		network:    budgetCounts{128, 1024, 8192},
		helloBytes: 8 << 20, readyBytes: 4096 * readyCost,
		rateLimits: rateLimits{
			global: setupCost{4096, 8192, 2048, 256, 4 << 20},
			ip:     setupCost{32, 128, 32, 8, 128 << 10},
			subnet: setupCost{256, 1024, 256, 64, 1 << 20},
		},
	}
}

// The single setup owner serializes all charges. Unvalidated sources
// never allocate a map entry. A collision shares the same allowance,
// even when the UDP port changes. Exact counts start after validation.
type setupQuota struct {
	redacted
	ips      map[netip.Addr]budgetCounts
	networks map[netip.Prefix]budgetCounts
	*rateMeters
	total  budgetCounts
	limits setupLimits
}

// Each class of service has independent indices, origins and rates.
type rateMeters struct {
	start, last time.Time
	seed        maphash.Seed
	global      rateMeter
	sources     [4096]rateMeter
	subnets     [1024]rateMeter
}

func newMeters(now time.Time) *rateMeters {
	return &rateMeters{start: now, last: now, seed: maphash.MakeSeed()}
}

func newQuota(now time.Time, limits setupLimits) *setupQuota {
	return &setupQuota{
		rateMeters: newMeters(now), limits: limits,
		ips:      make(map[netip.Addr]budgetCounts),
		networks: make(map[netip.Prefix]budgetCounts),
	}
}

func networkPrefix(ip netip.Addr) netip.Prefix {
	return netip.PrefixFrom(ip, 24).Masked()
}

func (q *rateMeters) meters(ip netip.Addr) (*rateMeter, *rateMeter) {
	i := maphash.Comparable(q.seed, ip) % uint64(len(q.sources))
	j := maphash.Comparable(q.seed, networkPrefix(ip)) % uint64(len(q.subnets))
	return &q.sources[i], &q.subnets[j]
}

func (q *setupQuota) pay(
	now time.Time, ip netip.Addr, cost setupCost,
) error {
	return q.charge(now, ip, &q.limits.rateLimits, cost)
}

func (q *rateMeters) charge(
	now time.Time, ip netip.Addr, l *rateLimits, cost setupCost,
) error {
	if now.IsZero() || now.Before(q.last) {
		return errClock
	}
	q.last = now
	if !ip.Is4() {
		return errSource
	}
	epoch := now.Sub(q.start) / time.Second
	addr, subnet := q.meters(ip)
	if !q.global.fits(epoch, l.global, cost) ||
		!addr.fits(epoch, l.ip, cost) || !subnet.fits(epoch, l.subnet, cost) {
		return errLimit
	}
	q.global.pay(cost)
	addr.pay(cost)
	subnet.pay(cost)
	return nil
}

// A reservation can only shrink. Reserve future channel and duplicate
// history capacity up front. Abandoning an attempt releases its channel
// but cannot refund work or release replay protection early.
type seat struct {
	redacted
	quota *setupQuota
	ip    netip.Addr
	held  budgetCounts
}

func (q *setupQuota) reserve(ip netip.Addr) (*seat, error) {
	if !ip.Is4() {
		return nil, errSource
	}
	l := &q.limits
	if !q.total.room(l.service) || !q.ips[ip].room(l.source) ||
		!q.networks[networkPrefix(ip)].room(l.network) ||
		q.total.pending >= l.helloBytes/helloCost ||
		q.total.channels >= l.readyBytes/readyCost {
		return nil, errLimit
	}
	s := &seat{quota: q, ip: ip}
	s.set(budgetCounts{1, 1, 1})
	return s, nil
}

func (n budgetCounts) adjust(old, next budgetCounts) budgetCounts {
	n.pending += next.pending - old.pending
	n.channels += next.channels - old.channels
	n.retained += next.retained - old.retained
	return n
}

func (s *seat) set(next budgetCounts) {
	q := s.quota
	ip, network := s.ip, networkPrefix(s.ip)
	q.total = q.total.adjust(s.held, next)
	addr := q.ips[ip].adjust(s.held, next)
	net := q.networks[network].adjust(s.held, next)
	if addr.retained == 0 {
		delete(q.ips, ip)
	} else {
		q.ips[ip] = addr
	}
	if net.retained == 0 {
		delete(q.networks, network)
	} else {
		q.networks[network] = net
	}
	s.held = next
}

func (s *seat) installed() {
	n := s.held
	n.pending = 0
	s.set(n)
}

func (s *seat) retired() {
	s.set(budgetCounts{retained: s.held.retained})
}

func (s *seat) forget() { s.set(budgetCounts{}) }
