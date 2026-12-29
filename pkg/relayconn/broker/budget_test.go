package broker

import (
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSetupRateWindows(t *testing.T) {
	a := require.New(t)
	start := newTestClock().Now()
	at := start.Add(time.Second - 1)
	ip := clientAddr.Addr()
	for resource := range resources {
		for tier := range 3 {
			limits := setupCaps()
			scope := []*setupCost{&limits.ip, &limits.subnet, &limits.global}[tier]
			scope[resource] = 2
			q := newQuota(start, limits)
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
			var cost setupCost
			cost[resource] = 2
			a.NoError(q.pay(at, ip, cost))
			before := q.global
			a.ErrorIs(q.pay(at, ip, cost), errLimit)
			a.Equal(before, q.global)
			if tier == 0 {
				a.NoError(q.pay(at, same, cost))
			} else {
				a.ErrorIs(q.pay(at, same, cost), errLimit)
			}
			if tier == 2 {
				a.ErrorIs(q.pay(at, far, cost), errLimit)
			} else {
				a.NoError(q.pay(at, far, cost))
			}
			atNext := at.Add(1)
			a.NoError(q.pay(atNext, ip, cost))
			cost[resource] = math.MaxUint32
			a.ErrorIs(q.pay(atNext, ip, cost), errLimit)
			a.ErrorIs(q.pay(at, ip, cost), errClock)
			a.Empty(q.ips)
			a.Empty(q.networks)
		}
	}
}

func TestSetupRateCollision(t *testing.T) {
	a := require.New(t)
	start := newTestClock().Now()
	for _, source := range []bool{false, true} {
		q := newQuota(start, setupCaps())
		seen := make(map[*rateMeter]netip.Addr)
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
		q.limits.ip[probeWork] = 2
		q.limits.subnet[probeWork] = 2
		unit := setupCost{probeWork: 1}
		a.NoError(q.pay(start, first, unit))
		a.NoError(q.pay(start, second, unit))
		a.ErrorIs(q.pay(start, first, unit), errLimit)
		a.ErrorIs(q.pay(start, second, unit), errLimit)
		a.EqualValues(2, q.global.used[probeWork])
		a.Empty(q.ips)
		a.Empty(q.networks)
	}
}

func TestSetupReservations(t *testing.T) {
	a := require.New(t)
	a.Equal(8039, helloCost)
	a.Equal(172, readyCost)
	ip := clientAddr.Addr()
	same, far := ip.Next(), serverAddr.Addr()
	for _, tier := range []string{"ip", "network", "global"} {
		for _, kind := range []string{"pending", "channel", "history"} {
			t.Run(tier+"/"+kind, func(t *testing.T) {
				a := require.New(t)
				l := setupCaps()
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
				q := newQuota(newTestClock().Now(), l)
				s, err := q.reserve(ip)
				a.NoError(err)
				a.Equal(budgetCounts{1, 1, 1}, q.total)
				_, err = q.reserve(candidate)
				a.ErrorIs(err, errLimit)
				s.installed()
				a.Equal(budgetCounts{0, 1, 1}, q.total)
				if kind != "pending" {
					_, err = q.reserve(candidate)
					a.ErrorIs(err, errLimit)
				}
				s.retired()
				s.retired()
				a.Equal(budgetCounts{0, 0, 1}, q.total)
				if kind == "history" {
					_, err = q.reserve(candidate)
					a.ErrorIs(err, errLimit)
				}
				s.forget()
				a.Empty(q.networks)
				a.Empty(q.ips)
				a.Zero(q.total)
				next, err := q.reserve(candidate)
				a.NoError(err)
				s.forget()
				a.Equal(budgetCounts{1, 1, 1}, q.total)
				next.retired()
				a.Equal(budgetCounts{0, 0, 1}, q.total)
				next.forget()
				a.Zero(q.total)
			})
		}
	}
}

func TestSetupBudgetBytes(t *testing.T) {
	a := require.New(t)
	at := newTestClock().Now()
	ip := clientAddr.Addr()
	for _, hello := range []bool{false, true} {
		l := setupCaps()
		if hello {
			l.helloBytes = 2*helloCost - 1
		} else {
			l.readyBytes = 2*readyCost - 1
		}
		q := newQuota(at, l)
		_, err := q.reserve(netip.IPv6Loopback())
		a.ErrorIs(err, errSource)
		a.ErrorIs(q.pay(at, netip.Addr{}, setupCost{}), errSource)
		first, err := q.reserve(ip)
		a.NoError(err)
		_, err = q.reserve(ip)
		a.ErrorIs(err, errLimit)
		first.installed()
		if !hello {
			_, err = q.reserve(ip)
			a.ErrorIs(err, errLimit)
			first.retired()
		}
		_, err = q.reserve(ip)
		a.NoError(err)
	}
}

func TestSetupCombinedWork(t *testing.T) {
	a := require.New(t)
	at := newTestClock().Now()
	ip := clientAddr.Addr()
	q := newQuota(at, setupCaps())
	a.NoError(q.pay(at, ip, setupCost{fragmentWork: 2}))
	a.NoError(q.pay(at, ip, setupCost{signWork: 1, replyBytes: 6774}))
	a.NoError(q.pay(at, ip, setupCost{confirmWork: 1, replyBytes: 86}))
	cost := setupCost{signWork: 1, replyBytes: 128 << 10}
	a.ErrorIs(q.pay(at, ip, cost), errLimit)
	a.Equal(setupCost{0, 2, 1, 1, 6860}, q.global.used)
}
