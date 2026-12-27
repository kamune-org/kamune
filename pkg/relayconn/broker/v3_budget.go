package broker

import (
	"hash/maphash"
	"net/netip"
	"time"
)

// Independent of path admission, channel traffic and registration
// quotas. These are private test ceilings for a single broker service.
const (
	v3HelloCost = v3CLen + v3ServerFlight
	v3ReadyCost = v3ConfirmLen + v3ReadyLen
)

const (
	v3ProbeWork = iota
	v3FragmentWork
	v3ConfirmWork
	v3SignWork
	v3ReplyBytes
	v3Resources
)

type v3Cost [v3Resources]uint32

// One second of service time, aligned to the same origin at all
// scopes. Two full allowances can occur across a window boundary.
type v3Meter struct {
	window time.Duration
	used   v3Cost
}

func (m *v3Meter) fits(window time.Duration, rate, cost v3Cost) bool {
	if m.window != window {
		*m = v3Meter{window: window}
	}
	for i, n := range cost {
		if m.used[i] > rate[i] || n > rate[i]-m.used[i] {
			return false
		}
	}
	return true
}

func (m *v3Meter) pay(cost v3Cost) {
	for i, n := range cost {
		m.used[i] += n
	}
}

type v3Counts struct {
	pending, channels, retained int
}

func (n v3Counts) room(limit v3Counts) bool {
	return n.pending < limit.pending && n.channels < limit.channels &&
		n.retained < limit.retained
}

type v3RateLimits struct {
	global, ip, subnet v3Cost
}

type v3SetupLimits struct {
	v3RateLimits
	service, source, network v3Counts
	helloBytes, readyBytes   int
}

func setupCapsV3() v3SetupLimits {
	return v3SetupLimits{
		service:    v3Counts{1024, 4096, 65536},
		source:     v3Counts{32, 256, 1024},
		network:    v3Counts{128, 1024, 8192},
		helloBytes: 8 << 20, readyBytes: 4096 * v3ReadyCost,
		v3RateLimits: v3RateLimits{
			global: v3Cost{4096, 8192, 2048, 256, 4 << 20},
			ip:     v3Cost{32, 128, 32, 8, 128 << 10},
			subnet: v3Cost{256, 1024, 256, 64, 1 << 20},
		},
	}
}

// The single setup owner serializes all charges. Unvalidated sources
// never allocate a map entry. A collision shares the same allowance,
// even when the UDP port changes. Exact counts start after validation.
type v3SetupQuota struct {
	v3Redacted
	ips      map[netip.Addr]v3Counts
	networks map[netip.Prefix]v3Counts
	*v3Meters
	total  v3Counts
	limits v3SetupLimits
}

// Each class of service has independent indices, origins and rates.
type v3Meters struct {
	start, last time.Time
	seed        maphash.Seed
	global      v3Meter
	sources     [4096]v3Meter
	subnets     [1024]v3Meter
}

func newMetersV3(now time.Time) *v3Meters {
	return &v3Meters{start: now, last: now, seed: maphash.MakeSeed()}
}

func newQuotaV3(now time.Time, limits v3SetupLimits) *v3SetupQuota {
	return &v3SetupQuota{
		v3Meters: newMetersV3(now), limits: limits,
		ips:      make(map[netip.Addr]v3Counts),
		networks: make(map[netip.Prefix]v3Counts),
	}
}

func networkV3(ip netip.Addr) netip.Prefix {
	return netip.PrefixFrom(ip, 24).Masked()
}

func (q *v3Meters) meters(ip netip.Addr) (*v3Meter, *v3Meter) {
	i := maphash.Comparable(q.seed, ip) % uint64(len(q.sources))
	j := maphash.Comparable(q.seed, networkV3(ip)) % uint64(len(q.subnets))
	return &q.sources[i], &q.subnets[j]
}

func (q *v3SetupQuota) pay(
	now time.Time, ip netip.Addr, cost v3Cost,
) error {
	return q.charge(now, ip, &q.limits.v3RateLimits, cost)
}

func (q *v3Meters) charge(
	now time.Time, ip netip.Addr, l *v3RateLimits, cost v3Cost,
) error {
	if now.IsZero() || now.Before(q.last) {
		return errV3Clock
	}
	q.last = now
	if !ip.Is4() {
		return errV3Source
	}
	epoch := now.Sub(q.start) / time.Second
	addr, subnet := q.meters(ip)
	if !q.global.fits(epoch, l.global, cost) ||
		!addr.fits(epoch, l.ip, cost) || !subnet.fits(epoch, l.subnet, cost) {
		return errV3Limit
	}
	q.global.pay(cost)
	addr.pay(cost)
	subnet.pay(cost)
	return nil
}

// A reservation can only shrink. Reserve future channel and duplicate
// history capacity up front. Abandoning an attempt releases its channel
// but cannot refund work or release replay protection early.
type v3Seat struct {
	v3Redacted
	quota *v3SetupQuota
	ip    netip.Addr
	held  v3Counts
}

func (q *v3SetupQuota) reserve(ip netip.Addr) (*v3Seat, error) {
	if !ip.Is4() {
		return nil, errV3Source
	}
	l := &q.limits
	if !q.total.room(l.service) || !q.ips[ip].room(l.source) ||
		!q.networks[networkV3(ip)].room(l.network) ||
		q.total.pending >= l.helloBytes/v3HelloCost ||
		q.total.channels >= l.readyBytes/v3ReadyCost {
		return nil, errV3Limit
	}
	s := &v3Seat{quota: q, ip: ip}
	s.set(v3Counts{1, 1, 1})
	return s, nil
}

func (n v3Counts) adjust(old, next v3Counts) v3Counts {
	n.pending += next.pending - old.pending
	n.channels += next.channels - old.channels
	n.retained += next.retained - old.retained
	return n
}

func (s *v3Seat) set(next v3Counts) {
	q := s.quota
	ip, network := s.ip, networkV3(s.ip)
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

func (s *v3Seat) installed() {
	n := s.held
	n.pending = 0
	s.set(n)
}

func (s *v3Seat) retired() {
	s.set(v3Counts{retained: s.held.retained})
}

func (s *v3Seat) forget() { s.set(v3Counts{}) }
