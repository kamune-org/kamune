package udppath

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

func routeLifetime() (BrokerLifetime, []chan struct{}) {
	loss := make([]chan struct{}, 7)
	for i := range loss {
		loss[i] = make(chan struct{})
	}
	return BrokerLifetime{
		Channel: loss[0], Grant: loss[1], Endpoint: loss[2],
		Owner: loss[3], Pair: loss[4], Disabled: loss[5], Caller: loss[6],
	}, loss
}

func reserveMatchSlot(r *BrokerRoutes[int], key int) (BrokerSlot, error) {
	life, _ := routeLifetime()
	now := r.srv.clk.Now()
	return r.Reserve(key, BrokerDecision{Lifetime: life, Checked: now, Cutoff: now.Add(time.Second)})
}

func TestBrokerRegistrationDelivery(t *testing.T) {
	for _, ip := range []byte{21, 22} {
		synctest.Test(t, func(t *testing.T) {
			a := require.New(t)
			n := udptest.New()
			l := matchListener(t, n, Config{})
			routes := NewBrokerRoutes[int](l)
			life, _ := routeLifetime()
			start := time.Now()
			end := start.Add(time.Minute)
			first, err := reserveMatchSlot(routes, 1)
			a.NoError(err)
			_, err = reserveMatchSlot(routes, 1)
			a.ErrorIs(err, ErrBrokerMatch)
			_, err = l.Match(first, matchPeer(21), start, end, matchFixture{}, life)
			a.ErrorIs(err, ErrBrokerMatch)
			a.ErrorIs(l.Install(first, matchPeer(21), start, end, fixture(1)), ErrBrokerMatch)
			d1, err := l.Match(first, matchPeer(21), start, end, fixture(1), life)
			a.NoError(err)
			a.Equal(start, d1.Accepted())
			a.NoError(d1.Install(end, nil))
			_, err = l.Match(first, matchPeer(ip), start, end, fixture(2), life)
			a.ErrorIs(err, ErrBrokerMatch)
			old := first.owner.route.installed
			c := newRawClient(t, n, directIP, listenAddr(l.srv))
			cookie := cookieBarrier(t, c, 1)
			priv := newPrivate(t)
			init := encodeInit(1, cookie, priv.PublicKey().Bytes(), nil)
			c.send(init)
			accept, ok := c.accept(1, time.Second)
			a.True(ok)
			synctest.Wait()
			a.NotNil(old.claim)
			second, err := reserveMatchSlot(routes, 1)
			a.NoError(err)
			<-first.Superseded()
			// A failed successor has no effect on an exact INIT retry.
			_, err = l.Match(second, matchPeer(ip), start, time.Now(), fixture(2), life)
			a.ErrorIs(err, ErrBrokerMatch)
			second.Retire()
			next, err := reserveMatchSlot(routes, 1)
			a.NoError(err)
			c.send(init)
			again, ok := c.accept(1, time.Second)
			a.True(ok)
			a.Equal(accept, again)
			// Retire at delivery, while the new writer is still blocked.
			d2, err := l.Match(next, matchPeer(ip), start, end, fixture(2), life)
			a.NoError(err)
			a.Zero(old.secret)
			a.Nil(old.claim)
			a.Nil(next.owner.route.installed)
			c.send(init)
			a.Empty(c.drain(time.Millisecond))
			a.Empty(c.dropHello(2))
			a.NoError(d2.Install(end, nil))
			first.Retire()
			second.Retire()
			a.ErrorIs(d1.Install(end, nil), ErrBrokerMatch)
			a.ErrorIs(d2.Install(end, nil), ErrBrokerMatch)
			dst, ok := next.TakeKick()
			a.True(ok)
			a.Equal(matchPeer(ip), dst)
			_, ok = next.TakeKick()
			a.False(ok)
			c.send(init)
			a.Empty(c.drain(time.Millisecond))
			// The old pending path still owns its original snapshot.
			reply, err := parseAccept(accept)
			a.NoError(err)
			keys, err := clientKeys(priv, cookie, accept, reply)
			a.NoError(err)
			c.data(rawPath{cid: 1, sid: reply.sid, keys: keys}, 1, []byte{1})
			synctest.Wait()
			a.Equal(1, l.srv.queuedCount())
			p, got, err := l.Accept()
			a.NoError(err)
			a.Equal(fixture(1), got)
			a.False(lostBeforeAccept(first))
			a.Same(next.owner, first.owner.route.installed.owner)
			_ = p.Close()
		})
	}
}

func TestBrokerRegistrationCheckpoints(t *testing.T) {
	for _, when := range []string{"delivery", "install", "kick"} {
		t.Run(when, func(t *testing.T) {
			a := require.New(t)
			clk := testClock()
			l := matchListener(t, udptest.New(), Config{Clock: clk})
			routes := NewBrokerRoutes[int](l)
			start := clk.Now()
			end := start.Add(2 * punchWindow)
			for i := range 7 {
				life, loss := routeLifetime()
				slot, err := reserveMatchSlot(routes, 1)
				a.NoError(err)
				if when == "delivery" {
					close(loss[i])
				}
				d, err := l.Match(slot, matchPeer(1), start, end, fixture(1), life)
				if when == "delivery" {
					a.ErrorIs(err, ErrBrokerMatch)
					slot.Retire()
					continue
				}
				a.NoError(err)
				if when == "install" {
					close(loss[i])
					a.ErrorIs(d.Install(end, nil), ErrBrokerMatch)
					continue
				}
				a.NoError(d.Install(end, nil))
				close(loss[i])
				_, ok := slot.TakeKick()
				a.False(ok)
				a.True(lostBeforeAccept(slot))
			}
			a.Empty(l.srv.broker.live)
		})
	}
}

func TestBrokerRegistrationBoundaries(t *testing.T) {
	a := require.New(t)
	clk := testClock()
	l := matchListener(t, udptest.New(), Config{Clock: clk})
	routes := NewBrokerRoutes[int](l)
	start := clk.Now()
	life, _ := routeLifetime()
	peer := matchPeer(2)
	end := start.Add(time.Second)
	slot, err := reserveMatchSlot(routes, 1)
	a.NoError(err)
	for _, bad := range []BrokerSlot{{}, l.Route().Begin()} {
		_, err = l.Match(bad, peer, start, end, fixture(1), life)
		a.ErrorIs(err, ErrBrokerMatch)
	}
	_, err = l.Match(slot, peer, start, end, fixture(1), BrokerLifetime{})
	a.ErrorIs(err, ErrBrokerMatch)
	_, err = l.Match(slot, netip.AddrPort{}, start, end, fixture(1), life)
	a.ErrorIs(err, ErrBadAddr)
	_, err = l.Match(slot, peer, start.Add(1), end, fixture(1), life)
	a.ErrorIs(err, ErrBrokerMatch)
	clk.Advance(time.Second - 1)
	d, err := l.Match(slot, peer, start, end, fixture(1), life)
	a.NoError(err)
	a.Equal(clk.Now(), d.Accepted())
	clk.Advance(punchWindow - 1)
	a.NoError(d.Install(end.Add(time.Minute), nil))
	clk.Advance(1)
	_, ok := slot.TakeKick()
	a.False(ok)
	a.True(lostBeforeAccept(slot))
	end = clk.Now().Add(time.Second)
	next, err := reserveMatchSlot(routes, 1)
	a.NoError(err)
	clk.Advance(time.Second)
	_, err = l.Match(next, peer, start, end, fixture(2), life)
	a.ErrorIs(err, ErrBrokerMatch)
	next.Retire()
}

func TestBrokerRegistrationOrder(t *testing.T) {
	a := require.New(t)
	l := matchListener(t, udptest.New(), Config{})
	routes := NewBrokerRoutes[int](l)
	start := time.Now()
	end := start.Add(time.Minute)
	life, _ := routeLifetime()
	first, err := reserveMatchSlot(routes, 1)
	a.NoError(err)
	d, err := l.Match(first, matchPeer(1), start, end, fixture(1), life)
	a.NoError(err)
	second, err := reserveMatchSlot(routes, 1)
	a.NoError(err)
	a.ErrorIs(d.Install(end, nil), ErrBrokerMatch)
	second.Retire()
	a.ErrorIs(d.Install(end, nil), ErrBrokerMatch)
	first.Retire()
	owner, err := reserveMatchSlot(routes, 1)
	a.NoError(err)
	d, err = l.Match(owner, matchPeer(1), start, end, fixture(2), life)
	a.NoError(err)
	a.NoError(d.Install(end, nil))
	pending, err := reserveMatchSlot(routes, 1)
	a.NoError(err)
	_, ok := owner.TakeKick()
	a.False(ok)
	pending.Retire()
	a.NotNil(owner.owner.route.installed)
	latest, err := reserveMatchSlot(routes, 1)
	a.NoError(err)
	for i := range brokerPerIP {
		installFixture(t, l, l.Route(), 2, byte(i+2))
	}
	d, err = l.Match(latest, matchPeer(2), start, end, fixture(3), life)
	a.NoError(err)
	a.True(lostBeforeAccept(owner))
	a.ErrorIs(d.Install(end, nil), ErrBrokerFull)
	a.Nil(owner.owner.route.installed)
	a.ErrorIs(d.Install(end, nil), ErrBrokerMatch)
}

func TestBrokerRegistrationCapacity(t *testing.T) {
	a := require.New(t)
	l := matchListener(t, udptest.New(), Config{})
	routes := NewBrokerRoutes[int](l)
	life, _ := routeLifetime()
	start := time.Now()
	end := start.Add(time.Minute)
	held := make([]BrokerSlot, 256)
	for i := range held {
		slot, err := reserveMatchSlot(routes, i)
		a.NoError(err)
		held[i] = slot
	}
	_, err := reserveMatchSlot(routes, 256)
	a.ErrorIs(err, ErrBrokerFull)
	for _, slot := range held {
		slot.Retire()
	}
	slot, err := reserveMatchSlot(routes, 257)
	a.NoError(err)
	a.Len(routes.entries, 1)
	var deliveries, installs, kicks atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			d, err := l.Match(slot, matchPeer(2), start, end, fixture(2), life)
			if err != nil {
				return
			}
			deliveries.Add(1)
			for range 16 {
				wg.Go(func() {
					if d.Install(end, nil) == nil {
						installs.Add(1)
					}
					if _, ok := slot.TakeKick(); ok {
						kicks.Add(1)
					}
				})
			}
		})
	}
	wg.Wait()
	a.Equal(int32(1), deliveries.Load())
	a.Equal(int32(1), installs.Load())
	a.Equal(int32(1), kicks.Load())
}

func TestBrokerRegistrationLateReserve(t *testing.T) {
	a := require.New(t)
	clk := testClock()
	l := matchListener(t, udptest.New(), Config{Clock: clk})
	routes := NewBrokerRoutes[int](l)
	life, _ := routeLifetime()
	now := clk.Now()
	end := now.Add(time.Second)
	slot, err := reserveMatchSlot(routes, 1)
	a.NoError(err)
	d, err := l.Match(slot, matchPeer(1), now, end, fixture(1), life)
	a.NoError(err)
	other, loss := routeLifetime()
	check := BrokerDecision{Lifetime: other, Checked: now, Cutoff: end}
	clk.Advance(time.Second)
	_, err = routes.Reserve(1, check)
	a.ErrorIs(err, ErrBrokerMatch)
	check.Cutoff = end.Add(time.Second)
	stop := make(chan struct{})
	close(stop)
	check.Lifetime.Canceled = stop
	_, err = routes.Reserve(1, check)
	a.ErrorIs(err, ErrBrokerMatch)
	check.Lifetime.Canceled = nil
	close(loss[3])
	_, err = routes.Reserve(1, check)
	a.ErrorIs(err, ErrBrokerMatch)
	select {
	case <-slot.Superseded():
		t.Fatal("failed reserve displaced an accepted delivery")
	default:
	}
	a.NoError(d.Install(check.Cutoff, nil))
	_, ok := slot.TakeKick()
	a.True(ok)
}

// Measure local registration ownership, delivery and admission with
// 255 other reservations. No network, channel setup or verifier work.
func BenchmarkBrokerRegistration(b *testing.B) {
	l := matchListener(b, udptest.New(), Config{})
	routes := NewBrokerRoutes[int](l)
	life, _ := routeLifetime()
	now := time.Now()
	end := now.Add(time.Hour)
	check := BrokerDecision{Checked: now, Cutoff: end, Lifetime: life}
	for i := range 255 {
		if _, err := routes.Reserve(i, check); err != nil {
			b.Fatal(err)
		}
	}
	peer := matchPeer(1)
	b.ReportAllocs()
	for b.Loop() {
		slot, err := routes.Reserve(255, check)
		if err != nil {
			b.Fatal(err)
		}
		d, err := l.Match(slot, peer, slot.Registered(), end, fixture(1), life)
		if err != nil {
			b.Fatal(err)
		}
		if err = d.Install(end, nil); err != nil {
			b.Fatal(err)
		}
		if _, ok := slot.TakeKick(); !ok {
			b.Fatal("no kick")
		}
		slot.Retire()
	}
}
