package broker

import (
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestV3SetupRateWindows(t *testing.T) {
	a := require.New(t)
	start := timeV3().Now()
	at := start.Add(time.Second - 1)
	ip := clientAddrV3.Addr()
	for resource := range v3Resources {
		for tier := range 3 {
			limits := setupCapsV3()
			scope := []*v3Cost{&limits.ip, &limits.subnet, &limits.global}[tier]
			scope[resource] = 2
			q := newQuotaV3(start, limits)
			// Choose distinct rate indices so this case tests each
			// scope in isolation. Shared indices are tested below.
			home, local := q.meters(ip)
			var same, far netip.Addr
			for i := range 256 {
				near := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
				other := netip.AddrFrom4([4]byte{10, 10, byte(i), 7})
				left, _ := q.meters(near)
				right, subnet := q.meters(other)
				if left != home && right != home && right != left && subnet != local {
					same, far = near, other
					break
				}
			}
			a.True(far.IsValid())
			var cost v3Cost
			cost[resource] = 2
			a.NoError(q.pay(at, ip, cost))
			before := q.global
			a.ErrorIs(q.pay(at, ip, cost), errV3Limit)
			a.Equal(before, q.global)
			if tier == 0 {
				a.NoError(q.pay(at, same, cost))
			} else {
				a.ErrorIs(q.pay(at, same, cost), errV3Limit)
			}
			if tier == 2 {
				a.ErrorIs(q.pay(at, far, cost), errV3Limit)
			} else {
				a.NoError(q.pay(at, far, cost))
			}
			atNext := at.Add(1)
			a.NoError(q.pay(atNext, ip, cost))
			cost[resource] = math.MaxUint32
			a.ErrorIs(q.pay(atNext, ip, cost), errV3Limit)
			a.ErrorIs(q.pay(at, ip, cost), errV3Clock)
			a.Empty(q.ips)
			a.Empty(q.networks)
		}
	}
}

func TestV3SetupRateCollision(t *testing.T) {
	a := require.New(t)
	start := timeV3().Now()
	for _, source := range []bool{false, true} {
		q := newQuotaV3(start, setupCapsV3())
		seen := make(map[*v3Meter]netip.Addr)
		var first, second netip.Addr
		for i := range len(q.sources) + 1 {
			ip := netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1})
			addr, network := q.meters(ip)
			index := network
			if source {
				index = addr
			}
			if other, ok := seen[index]; ok {
				first, second = other, ip
				break
			}
			seen[index] = ip
		}
		a.NotEqual(first, second)
		q.limits.ip[v3ProbeWork] = 2
		q.limits.subnet[v3ProbeWork] = 2
		unit := v3Cost{v3ProbeWork: 1}
		a.NoError(q.pay(start, first, unit))
		a.NoError(q.pay(start, second, unit))
		a.ErrorIs(q.pay(start, first, unit), errV3Limit)
		a.ErrorIs(q.pay(start, second, unit), errV3Limit)
		a.EqualValues(2, q.global.used[v3ProbeWork])
		a.Empty(q.ips)
		a.Empty(q.networks)
	}
}

func TestV3SetupReservations(t *testing.T) {
	a := require.New(t)
	a.Equal(8039, v3HelloCost)
	a.Equal(172, v3ReadyCost)
	ip := clientAddrV3.Addr()
	same, far := ip.Next(), serverAddrV3.Addr()
	for _, tier := range []string{"ip", "network", "global"} {
		for _, kind := range []string{"pending", "channel", "history"} {
			t.Run(tier+"/"+kind, func(t *testing.T) {
				a := require.New(t)
				l := setupCapsV3()
				count := &l.service
				candidate := far
				switch tier {
				case "ip":
					count = &l.source
					candidate = ip
				case "network":
					count = &l.network
					candidate = same
				}
				switch kind {
				case "pending":
					count.pending = 1
				case "channel":
					count.channels = 1
				case "history":
					count.retained = 1
				}
				q := newQuotaV3(timeV3().Now(), l)
				s, err := q.reserve(ip)
				a.NoError(err)
				a.Equal(v3Counts{1, 1, 1}, q.total)
				_, err = q.reserve(candidate)
				a.ErrorIs(err, errV3Limit)
				s.installed()
				a.Equal(v3Counts{0, 1, 1}, q.total)
				if kind != "pending" {
					_, err = q.reserve(candidate)
					a.ErrorIs(err, errV3Limit)
				}
				s.retired()
				s.retired()
				a.Equal(v3Counts{0, 0, 1}, q.total)
				if kind == "history" {
					_, err = q.reserve(candidate)
					a.ErrorIs(err, errV3Limit)
				}
				s.forget()
				a.Empty(q.networks)
				a.Empty(q.ips)
				a.Zero(q.total)
				next, err := q.reserve(candidate)
				a.NoError(err)
				s.forget()
				a.Equal(v3Counts{1, 1, 1}, q.total)
				next.retired()
				a.Equal(v3Counts{0, 0, 1}, q.total)
				next.forget()
				a.Zero(q.total)
			})
		}
	}
}

func TestV3SetupBudgetBytes(t *testing.T) {
	a := require.New(t)
	at := timeV3().Now()
	ip := clientAddrV3.Addr()
	for _, hello := range []bool{false, true} {
		l := setupCapsV3()
		if hello {
			l.helloBytes = 2*v3HelloCost - 1
		} else {
			l.readyBytes = 2*v3ReadyCost - 1
		}
		q := newQuotaV3(at, l)
		_, err := q.reserve(netip.IPv6Loopback())
		a.ErrorIs(err, errV3Source)
		a.ErrorIs(q.pay(at, netip.Addr{}, v3Cost{}), errV3Source)
		first, err := q.reserve(ip)
		a.NoError(err)
		_, err = q.reserve(ip)
		a.ErrorIs(err, errV3Limit)
		first.installed()
		if !hello {
			_, err = q.reserve(ip)
			a.ErrorIs(err, errV3Limit)
			first.retired()
		}
		_, err = q.reserve(ip)
		a.NoError(err)
	}
}

func TestV3SetupCombinedWork(t *testing.T) {
	a := require.New(t)
	at := timeV3().Now()
	ip := clientAddrV3.Addr()
	q := newQuotaV3(at, setupCapsV3())
	a.NoError(q.pay(at, ip, v3Cost{v3FragmentWork: 2}))
	a.NoError(q.pay(at, ip, v3Cost{v3SignWork: 1, v3ReplyBytes: 6774}))
	a.NoError(q.pay(at, ip, v3Cost{v3ConfirmWork: 1, v3ReplyBytes: 86}))
	cost := v3Cost{v3SignWork: 1, v3ReplyBytes: 128 << 10}
	a.ErrorIs(q.pay(at, ip, cost), errV3Limit)
	a.Equal(v3Cost{0, 2, 1, 1, 6860}, q.global.used)
}
