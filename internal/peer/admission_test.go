package peer

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/admit"
)

func newArrival(t testing.TB, addr string, reliable bool) incoming {
	t.Helper()
	c, accept := relayMessages(t)
	t.Cleanup(func() { _ = c.Close() })
	in := incoming{wire: accept(), start: time.Now(), revision: 13}
	if addr != "" {
		in.policy.path = path{remote: netip.MustParseAddrPort(addr), returnRoutable: reliable}
	}
	return in
}

func admitted(t testing.TB, pool *admission, in incoming) *slot {
	t.Helper()
	a := require.New(t)
	s, err := pool.enter(t.Context(), in)
	a.NoError(err)
	t.Cleanup(func() { _ = s.release(false) })
	return s
}

func checkDrained(t testing.TB, pool *admission) {
	t.Helper()
	a := require.New(t)
	pool.mu.Lock()
	defer pool.mu.Unlock()
	a.Empty(pool.active)
	a.Empty(pool.waiting)
	a.Empty(pool.hello)
	a.Empty(pool.sources)
	a.Zero(pool.auth)
	a.Zero(len(pool.workers))
}

func TestAdmissionBudgets(t *testing.T) {
	a := require.New(t)
	b := initialBudgets()
	a.Equal(256, b.wait)
	a.Equal(256, b.hello)
	a.Equal(256, b.auth)
	a.Equal(16, b.source)
	a.Equal(admit.Rate{PerSecond: 8, Burst: 16}, b.hostRate)
	a.Equal(admit.Rate{PerSecond: 32, Burst: 64}, b.networkRate)
	a.EqualValues(b.totalRate.PerSecond*2, b.totalRate.Burst)
	a.Equal(10*time.Second, waitBudget)
	a.Equal(180*time.Second, helloBudget)
	a.Equal(150*time.Second, verifyBudget)
	a.Equal(30*time.Second, finishBudget)
}

func TestAdmissionNetworkEviction(t *testing.T) {
	a := require.New(t)
	b := budgets{wait: 3, hello: 1, auth: 2, source: 4}
	pool := newAdmission(b)
	const left = "192.0.2.1:1"
	const right = "198.51.100.2:1"
	first := admitted(t, pool, newArrival(t, left, true))
	second := admitted(t, pool, newArrival(t, right, true))
	third := admitted(t, pool, newArrival(t, "192.0.2.2:5", true))
	matched := newArrival(t, "", false)
	matched.oneTime = true
	denied, err := pool.enter(t.Context(), matched)
	a.ErrorIs(err, ErrAdmission)
	a.Nil(denied)
	a.NoError(first.live(waiting))
	last := admitted(t, pool, newArrival(t, "192.0.2.4:7", true))
	a.ErrorIs(first.live(waiting), ErrEvicted)
	a.ErrorIs(first.release(false), ErrEvicted)
	for _, s := range []*slot{second, third, last} {
		a.NoError(s.live(waiting))
		a.NoError(s.release(false))
	}
	checkDrained(t, pool)
}

func TestAdmissionLimitsDrainingWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		pool := newAdmission(budgets{wait: 1, hello: 1, auth: 1, source: 4})
		raw := recorded(t).input(t, "client_hello")
		old := admitted(t, pool, newArrival(t, "", false))
		_, err := old.admitHello(raw)
		a.NoError(err)
		next := admitted(t, pool, newArrival(t, "", false))
		done := asyncSend(func() error { _, err := next.admitHello(raw); return err })
		synctest.Wait()
		a.ErrorIs(old.live(helloStage), ErrEvicted)
		a.Equal(1, len(pool.workers))
		a.NoError(next.live(helloStage))
		select {
		case <-done:
			t.Fatal("recycled a worker before the previous driver returned")
		default:
		}
		waiter := admitted(t, pool, newArrival(t, "", false))
		denied, err := pool.enter(t.Context(), newArrival(t, "", false))
		a.ErrorIs(err, ErrAdmission)
		a.Nil(denied)
		_, err = old.admitProof()
		a.ErrorIs(err, ErrEvicted)
		a.ErrorIs(old.release(false), ErrEvicted)
		a.NoError(<-done)
		_, err = next.admitProof()
		a.NoError(err)
		a.Zero(len(pool.workers))
		_, err = waiter.admitHello(raw)
		a.NoError(err)
		_, err = waiter.admitProof()
		a.ErrorIs(err, ErrAdmission)
		a.NoError(next.live(authenticated))
		a.NoError(waiter.release(false))
		a.NoError(next.release(false))
		checkDrained(t, pool)
	})
}

func TestAdmissionAttribution(t *testing.T) {
	a := require.New(t)
	pool := newAdmission(budgets{wait: 5, hello: 3, auth: 3, source: 1})
	raw := recorded(t).input(t, "client_hello")
	for _, ips := range [][2]string{
		{"192.0.2.9:8", "[::ffff:192.0.2.9]:97"},
		{"[2001:db8::1]:2", "[2001:db8::a]:9"},
	} {
		first := admitted(t, pool, newArrival(t, ips[0], true))
		blocked, err := pool.enter(t.Context(), newArrival(t, ips[1], true))
		a.ErrorIs(err, ErrAdmission)
		a.Nil(blocked)
		unreliable := admitted(t, pool, newArrival(t, ips[1], false))
		a.Equal("addressless", unreliable.network)
		a.False(unreliable.counted)
		_, err = unreliable.admitHello(raw)
		a.NoError(err)
		_, err = unreliable.admitProof()
		a.ErrorIs(err, ErrAdmission)
		a.NoError(unreliable.release(false))
		a.NoError(first.release(false))
		second := admitted(t, pool, newArrival(t, ips[1], false))
		_, err = second.admitHello(raw)
		a.NoError(err)
		_, err = second.admitProof()
		a.NoError(err)
		a.True(second.counted)
		_, err = pool.enter(t.Context(), newArrival(t, ips[0], true))
		a.ErrorIs(err, ErrAdmission)
		a.NoError(second.release(false))
		checkDrained(t, pool)
	}
}

func TestAdmissionRateBeforeWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		rate := admit.Rate{PerSecond: 1, Burst: 1}
		for _, level := range []string{"source", "network", "addressless", "global"} {
			b := budgets{wait: 2, hello: 1, auth: 1, source: 8}
			first := newArrival(t, "192.0.2.4:1", true)
			next := newArrival(t, "192.0.2.4:2", true)
			switch level {
			case "source":
				b.hostRate = rate
			case "network":
				b.networkRate = rate
				next = newArrival(t, "192.0.2.67:1", true)
			case "addressless":
				b.hostRate = rate
				b.networkRate = rate
				first.policy.path.returnRoutable = false
				next = newArrival(t, "", false)
			case "global":
				b.totalRate = rate
				next = newArrival(t, "", false)
			}
			pool := newAdmission(b)
			s := admitted(t, pool, first)
			denied, err := pool.enter(t.Context(), next)
			a.ErrorIs(err, ErrAdmission)
			a.Nil(denied)
			a.Len(pool.active, 1)
			a.Zero(len(pool.workers))
			a.NoError(s.release(false))
			time.Sleep(time.Second)
			again := newArrival(t, "", false)
			again.policy = next.policy
			a.NoError(admitted(t, pool, again).release(false))
			checkDrained(t, pool)
		}
	})
}

func TestAdmissionClockBoundaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		pool := newAdmission(budgets{wait: 1, hello: 1, auth: 1, source: 1})
		raw := recorded(t).input(t, "client_hello")
		for _, expired := range []stage{waiting, helloStage, authenticated, finishing} {
			for _, delta := range []time.Duration{-1, 0, 1} {
				in := newArrival(t, "", false)
				in.start = time.Now().Add(-9 * time.Second)
				in.oneTime = true
				s := admitted(t, pool, in)
				a.Equal(time.Second, time.Until(s.deadline))
				if expired > waiting {
					_, err := s.admitHello(raw)
					a.NoError(err)
				}
				if expired > helloStage {
					_, err := s.admitProof()
					a.NoError(err)
				}
				if expired > authenticated {
					a.NoError(s.approved())
				}
				time.Sleep(time.Until(s.deadline) + delta)
				synctest.Wait()
				err := s.live(expired)
				if delta < 0 {
					a.NoError(err)
					a.NoError(s.release(false))
				} else {
					a.ErrorIs(err, context.DeadlineExceeded)
					a.ErrorIs(s.release(false), context.DeadlineExceeded)
				}
				checkDrained(t, pool)
			}
		}
	})
}

func TestDiscoveryDeadlineEndsAtValidHello(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		pool := newAdmission(initialBudgets())
		raw := recorded(t).input(t, "client_hello")
		for _, delta := range []time.Duration{-1, 0, 1} {
			in := newArrival(t, "", false)
			in.cutoff = time.Now().Add(2 * time.Second)
			s := admitted(t, pool, in)
			first, err := s.admitHello(raw[:clientSize-1])
			a.ErrorIs(err, ErrFrame)
			a.Nil(first)
			a.True(s.handoff.IsZero())
			time.Sleep(2*time.Second + delta)
			_, err = s.admitHello(raw)
			if delta < 0 {
				a.NoError(err)
				a.Equal(in.cutoff.Add(delta), s.handoff)
				a.Equal(in.start, s.start)
				a.Equal(in.revision, s.revision)
				a.Equal(s.handoff.Add(helloBudget), s.deadline)
				time.Sleep(11 * time.Second)
				a.NoError(s.live(helloStage))
				a.NoError(s.release(false))
			} else {
				a.ErrorIs(err, context.DeadlineExceeded)
				a.True(s.handoff.IsZero())
				_ = s.release(false)
			}
			checkDrained(t, pool)
		}
		in := newArrival(t, "", false)
		in.start = time.Now().Add(-waitBudget)
		in.oneTime = true
		denied, err := pool.enter(t.Context(), in)
		a.ErrorIs(err, context.DeadlineExceeded)
		a.Nil(denied)
		checkDrained(t, pool)
	})
}
