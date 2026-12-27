package udppath

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/admit"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

func lostBeforeAccept(slot BrokerSlot) bool {
	select {
	case <-slot.LostBeforeAccept():
		return true
	default:
		return false
	}
}

func TestBrokerClaimCookieScope(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		clk := testClock()
		var blocked atomic.Bool
		var checked atomic.Int32
		l := matchListener(t, n, Config{Clock: clk, Allow: func(netip.AddrPort) bool {
			checked.Add(1)
			return !blocked.Load()
		}})
		s := l.srv
		r := l.Route()
		c := newRawClient(t, n, directIP, listenAddr(s))
		other := newRawClient(t, n, directIP, listenAddr(s))
		a.Empty(c.dropHello(1))
		old := installFixture(t, l, r, 21, 1)
		first := cookieBarrier(t, c, 1)
		current := installFixture(t, l, r, 21, 2)
		old.Retire()
		a.True(lostBeforeAccept(old))
		a.False(lostBeforeAccept(current))
		_, ok := c.initFor(1, first)
		a.False(ok)
		second := cookieBarrier(t, c, 1)
		a.NotEqual(first, second)
		_, ok = other.initFor(1, second)
		a.False(ok, "port changed")
		a.Equal(uint64(2), s.Stats().BadCookie)
		priv := newPrivate(t)
		init := encodeInit(1, second, priv.PublicKey().Bytes(), nil)
		sibling := installFixture(t, l, l.Route(), 21, 3)
		a.Empty(c.dropHello(2))
		c.send(init)
		a.Empty(c.drain(time.Millisecond))
		sibling.Retire()

		// Two valid cookies on one entry. Only the claimed one
		// may be used to retransmit an INIT.
		clk.Advance(time.Second)
		another := cookieBarrier(t, c, 1)
		c.send(init)
		accept, ok := c.accept(1, time.Second)
		a.True(ok)
		m := r.state.installed
		a.NotNil(m.claim)
		_, ok = current.TakeKick()
		a.False(ok)
		sibling = installFixture(t, l, l.Route(), 21, 4)
		a.Empty(other.dropHello(2))
		c.send(encodeInit(1, another, priv.PublicKey().Bytes(), nil))
		c.send(encodeInit(1, second, newPrivate(t).PublicKey().Bytes(), nil))
		a.Empty(c.drain(time.Millisecond))
		before := checked.Load()
		blocked.Store(true)
		c.send(init)
		c.send(encodeHello(3, nil))
		a.Empty(c.drain(time.Millisecond))
		a.Equal(before+2, checked.Load())
		blocked.Store(false)
		c.send(init)
		again, ok := c.accept(1, time.Second)
		a.True(ok)
		a.Equal(accept, again)
		a.Equal(1, s.pathCount())
		a.Equal(before+3, checked.Load())
		a.Zero(s.Stats().RateLimited)

		reply, err := parseAccept(accept)
		a.NoError(err)
		keys, err := clientKeys(priv, second, accept, reply)
		a.NoError(err)
		rp := rawPath{cid: 1, sid: reply.sid, keys: keys}
		pkt := sealPacket(nil, keys.c2s, typeData, rp.sid, 1, []byte{1})
		pkt[len(pkt)-1] ^= 1
		c.send(pkt)
		synctest.Wait()
		a.NotNil(m.claim)
		c.data(rp, 1, []byte{1})
		synctest.Wait()
		a.Zero(m.secret)
		a.Nil(m.claim)
		a.Nil(m.association)
		a.Equal(1, s.queuedCount())
		c.send(init)
		a.Empty(c.drain(time.Millisecond))
		// Sibling is now the only live entry. Its cookie cannot
		// reuse the queued or accepted path's key.
		next := cookieBarrier(t, c, 1)
		_, ok = c.initFor(1, next)
		a.False(ok)
		p, got, err := l.Accept()
		a.NoError(err)
		a.Equal(fixture(2), got)
		a.Equal(c.pc.LocalAddr().String(), p.RemoteAddr().String())
		_, ok = c.initFor(1, next)
		a.False(ok)
		a.NoError(p.Close())
		_, ok = c.initFor(1, next)
		a.False(ok)
		a.Len(s.broker.retired, 1)
		a.Nil(sibling.owner.route.installed.claim)
		c.establish(2)
		a.NotNil(sibling.owner.route.installed.claim)
	})
}

func TestBrokerClaimRetirement(t *testing.T) {
	for _, how := range []string{"superseded", "expired", "cancelled", "evicted", "channel", "grant", "caller"} {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				n := udptest.New()
				clk := testClock()
				l := matchListener(t, n, Config{Clock: clk})
				s := l.srv
				r := l.Route()
				slot := r.Begin()
				caller, channel, grant := make(chan struct{}), make(chan struct{}), make(chan struct{})
				lifetime := BrokerLifetime{Canceled: caller, Channel: channel, Grant: grant}
				a.NoError(l.InstallScoped(slot, matchPeer(21), testEpoch, testEpoch.Add(time.Second), fixture(1), lifetime))
				c := newRawClient(t, n, directIP, listenAddr(s))
				cookie := cookieBarrier(t, c, 7)
				priv := newPrivate(t)
				init := encodeInit(7, cookie, priv.PublicKey().Bytes(), nil)
				c.send(init)
				reply, ok := c.accept(7, time.Second)
				a.True(ok)
				m := r.state.installed
				switch how {
				case "superseded":
					installFixture(t, l, r, 21, 2)
				case "expired":
					clk.Advance(time.Second)
				case "cancelled":
					slot.Retire()
				case "channel":
					close(channel)
				case "grant":
					close(grant)
				case "caller":
					close(caller)
				case "evicted":
					for i := 1; i <= brokerIPs+1; i++ {
						if i != 21 {
							installFixture(t, l, l.Route(), byte(i), byte(i))
						}
					}
				}
				c.send(init)
				a.Empty(c.drain(time.Millisecond))
				synctest.Wait()
				a.Nil(m.claim)
				a.Zero(m.lifetime)
				a.False(lostBeforeAccept(slot))
				a.Zero(m.secret)
				a.Equal(1, s.pathCount())
				parsed, err := parseAccept(reply)
				a.NoError(err)
				keys, err := clientKeys(priv, cookie, reply, parsed)
				a.NoError(err)
				c.data(rawPath{keys: keys, cid: 7, sid: parsed.sid}, 1, []byte{1})
				synctest.Wait()
				a.Equal(1, s.queuedCount())
				installFixture(t, l, r, 22, 3)
				p, snap, err := l.Accept()
				a.NoError(err)
				defer p.Close()
				a.Equal(fixture(1), snap)
				a.NoError(l.Close())
				_, err = p.WriteTo([]byte("after shutdown"), nil)
				a.NoError(err)
				got, ok := c.recv(rawPath{keys: keys, cid: 7})
				a.True(ok)
				a.Equal("after shutdown", string(got))
				a.NoError(p.Close())
				a.False(lostBeforeAccept(slot))
				a.Empty(s.broker.retired)
			})
		})
	}
}

func TestBrokerClaimRejectMissingOrForeignBinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		l := matchListener(t, n, Config{})
		foreign := matchListener(t, n, Config{})
		s := l.srv
		c := newRawClient(t, n, directIP, listenAddr(s))
		for i, bad := range []brokerBinding{nil, &brokerSnapshot[matchFixture]{foreign.srv, fixture(1)}} {
			slot := installFixture(t, l, l.Route(), 21, 1)
			p := c.establish(uint32(i + 1))
			c.data(p, 1, []byte{1})
			synctest.Wait()
			s.mu.Lock()
			s.acceptList[0].entry.association = bad
			s.mu.Unlock()
			got, meta, err := l.Accept()
			a.ErrorIs(err, ErrBrokerMatch)
			a.True(lostBeforeAccept(slot))
			a.Nil(got)
			a.Zero(meta)
			a.Zero(s.pathCount())
		}
	})
}

func TestBrokerClaimRecheckBeforeEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		l := matchListener(t, n, Config{Limits: Limits{MaxPending: 1}})
		s := l.srv
		displaced := installFixture(t, l, l.Route(), 21, 1)
		first := newRawClient(t, n, directIP, listenAddr(s))
		victim := first.establish(1)
		r := l.Route()
		installFixture(t, l, r, 22, 2)
		second := newRawClient(t, n, "198.51.100.22", listenAddr(s))
		c := cookieBarrier(t, second, 2)
		src := netip.MustParseAddrPort(second.pc.LocalAddr().String())
		msg, err := parseInit(encodeInit(2, c, newPrivate(t).PublicKey().Bytes(), nil))
		a.NoError(err)
		match, ok := s.initCookie(initKey{src: src, cid: 2}, msg)
		a.True(ok)
		out, err := responderAccept(msg, 3)
		a.NoError(err)
		p := newPath(roleServer, s.pc, &s.stats, src, 2, 3, out.keys)
		p.entry = &serverEntry{srv: s, state: stateHalfOpen, network: admit.NetworkKeyAddrPort(src)}
		// Replace during preparation. Refusal must precede removal.
		installFixture(t, l, r, 22, 3)
		s.finishInit(p, match, c)
		a.NotNil(s.byID[victim.sid])
		a.Nil(r.state.installed.claim)
		a.Zero(s.Stats().Evicted)
		a.False(s.reply(src, encodeCookie(2, c), nil, nil, match))
		// Retire the successor while closing the displaced path.
		// The new path survives but even its first reply is stale.
		slot := BrokerSlot{r.state.installed.owner}
		n.SetFilter(func(from, to netip.AddrPort, data []byte) int {
			if data[0] == typeClose {
				slot.Retire()
			}
			return 1
		})
		_, ok = second.initFor(3, cookieBarrier(t, second, 3))
		a.False(ok)
		synctest.Wait()
		a.Equal(uint64(1), s.Stats().Evicted)
		a.True(lostBeforeAccept(displaced))
		a.False(lostBeforeAccept(slot))
		a.Nil(r.state.installed)
		a.Equal(1, s.pathCount())
		a.Len(s.broker.retired, 1)
	})
}

func TestBrokerClaimReservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		clk := testClock()
		clk.Advance(750 * time.Millisecond)
		l := matchListener(t, n, Config{Clock: clk, Limits: Limits{MaxPending: 1}})
		s := l.srv
		first := newRawClient(t, n, directIP, listenAddr(s))
		second := newRawClient(t, n, "198.51.100.22", listenAddr(s))
		installFixture(t, l, l.Route(), 21, 1)
		p := first.establish(1)
		slot := installFixture(t, l, l.Route(), 22, 2)
		b := s.broker
		for i := 1; i < brokerKeys; i++ {
			b.retired[initKey{src: matchPeer(1), cid: uint32(i)}] = clk.Now()
		}
		_, ok := second.initFor(2, cookieBarrier(t, second, 2))
		a.False(ok)
		synctest.Wait()
		a.Zero(s.Stats().Evicted)
		a.Equal(uint64(1), s.Stats().PathsFull)
		a.Nil(slot.owner.route.installed.claim)
		a.False(lostBeforeAccept(slot))
		a.NoError(s.byID[p.sid].Close())
		a.Len(b.retired, brokerKeys)
		clk.Advance(-time.Second)
		s.sweep(clk.Now())
		a.Len(b.retired, brokerKeys)
		clk.Advance(13*time.Second - 1)
		s.sweep(clk.Now())
		a.Len(b.retired, brokerKeys)
		clk.Advance(1)
		s.sweep(clk.Now())
		a.Empty(b.retired)
		installFixture(t, l, l.Route(), 22, 3)
		second.establish(3)
	})
}

func TestBrokerClaimRefusedBeforeInsertion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		clk := testClock()
		n := udptest.New()
		l := matchListener(t, n, Config{Clock: clk, Limits: Limits{MaxPathsPerSource: 1}})
		s := l.srv
		c := newRawClient(t, n, directIP, listenAddr(s))
		r := l.Route()
		installFixture(t, l, r, 21, 1)
		cookie := cookieBarrier(t, c, 1)
		c.send(encodeInit(1, cookie, make([]byte, ephLen), nil))
		synctest.Wait()
		a.Nil(r.state.installed.claim)
		a.Zero(s.pathCount())
		_, ok := c.initFor(1, cookie)
		a.True(ok)
		installFixture(t, l, r, 21, 2)
		second := cookieBarrier(t, c, 2)
		_, ok = c.initFor(2, second)
		a.False(ok)
		synctest.Wait()
		a.Nil(r.state.installed.claim)
		a.Equal(uint64(1), s.Stats().PathsFull)
		clk.Advance(HalfOpenTimeout + 1)
		_, ok = c.initFor(2, second)
		a.True(ok)
		a.NotNil(r.state.installed.claim)
		a.Len(s.broker.retired, 1)
	})
}

func BenchmarkBrokerAdmission(b *testing.B) {
	clk := testClock()
	l := matchListener(b, udptest.New(), Config{Clock: clk})
	s := l.srv
	r := l.Route()
	installFixture(b, l, r, 1, 1)
	for i := 1; i < brokerEntries; i++ {
		installFixture(b, l, l.Route(), byte(2+i%63), byte(i))
	}
	s.mu.Lock()
	for i := 1; i <= brokerKeys; i++ {
		s.broker.retired[initKey{src: matchPeer(1), cid: uint32(i)}] = clk.Now()
	}
	s.mu.Unlock()
	b.Run("unique", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, _, ok := s.helloCookie(matchPeer(1), 1); !ok {
				b.Fatal("missing entry")
			}
		}
	})
	b.Run("sweep", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			s.sweep(clk.Now())
		}
	})
	b.Run("replace", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := l.Install(r.Begin(), matchPeer(1), clk.Now(), time.Time{}, fixture(1)); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// RFC011 §14. An unanswered registration can leave either an unused
// cookie or a path the dialer never learned about. Retry the old packet
// at the inclusive end of its cookie lifetime on the same NAT mapping.
func TestBrokerClaimRematchAfterLoss(t *testing.T) {
	for _, tc := range []struct {
		name string
		drop byte
	}{
		{"lost INIT", typeInit},
		{"lost ACCEPT", typeAccept},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				n := udptest.New()
				l := matchListener(t, n, Config{})
				s := l.srv
				r := l.Route()
				h := punchTrace{start: time.Now()}
				old := r.Begin()
				a.NoError(l.Install(old, matchPeer(21), h.start, h.start.Add(punchWindow), fixture(1)))
				_, ok := old.TakeKick()
				a.True(ok)
				n.SetFilter(func(_, _ netip.AddrPort, b []byte) int { return h.packet(b, tc.drop, 0) })
				first := newRawClient(t, n, directIP, listenAddr(s))
				p, err := DialBroker(t.Context(), first.pc, first.server, h.start, time.Time{})
				a.ErrorIs(err, ErrPunchExhausted)
				a.Nil(p)
				synctest.Wait()
				a.Len(h.inits, 3)
				if tc.drop == typeAccept {
					a.Len(h.accepts, 3)
					a.Equal(h.accepts[0], h.accepts[2])
					a.Equal(1, s.pathCount())
				} else {
					a.Empty(h.accepts)
					a.Zero(s.pathCount())
				}
				addr := first.pc.LocalAddr().String()
				a.NoError(first.pc.Close())
				n.SetFilter(nil)
				time.Sleep(time.Until(h.start.Add(punchWindow)))
				synctest.Wait()
				a.Equal(punchWindow, time.Since(h.start))
				a.Zero(s.pathCount())
				pc, err := n.Listen(addr)
				a.NoError(err)
				defer pc.Close()
				next := rawClient{tb: t, pc: pc, server: first.server}
				start := time.Now()
				fresh := r.Begin()
				a.NoError(l.Install(fresh, matchPeer(21), start, start.Add(punchWindow), fixture(2)))
				_, ok = fresh.TakeKick()
				a.True(ok)
				old.Retire()
				a.ErrorIs(l.Install(old, matchPeer(21), h.start, time.Time{}, fixture(1)), ErrBrokerMatch)
				_, ok = old.TakeKick()
				a.False(ok)
				next.send(h.inits[0])
				synctest.Wait()
				a.Zero(s.pathCount())
				a.Nil(r.state.installed.claim)
				prior, err := parseInit(h.inits[0])
				a.NoError(err)
				cid := uint32(1)
				if cid == prior.cid {
					cid++
				}
				rp := next.establish(cid)
				next.send(h.inits[2])
				next.data(rp, 1, []byte{1})
				synctest.Wait()
				a.Equal(1, s.queuedCount())
				accepted, got, err := l.Accept()
				a.NoError(err)
				defer accepted.Close()
				a.Equal(fixture(2), got)
				a.Equal(cid, accepted.Conv())
				a.Less(time.Since(start), punchWindow)
				_, ok = fresh.TakeKick()
				a.False(ok)
			})
		})
	}
}

func TestBrokerClaimSocketLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		l := matchListener(t, n, Config{})
		s := l.srv
		c := newRawClient(t, n, directIP, listenAddr(s))
		r := l.Route()
		installFixture(t, l, r, 21, 1)
		first := c.establish(1)
		c.data(first, 1, []byte{7})
		synctest.Wait()
		p, got, err := l.Accept()
		a.NoError(err)
		a.Equal(fixture(1), got)
		defer p.Close()
		p.Start()
		var buf [1]byte
		_, _, err = p.ReadFrom(buf[:])
		a.NoError(err)

		half := installFixture(t, l, r, 21, 2)
		c.establish(2)
		pending := r.state.installed
		waiting := installFixture(t, l, l.Route(), 22, 3)
		open := waiting.owner.route.installed
		read := make(chan error, 1)
		go func() {
			_, _, err := p.ReadFrom(buf[:])
			read <- err
		}()
		synctest.Wait()
		a.NoError(s.pc.Close())
		synctest.Wait()
		a.ErrorIs(<-read, ErrPathClosed)
		a.Zero(s.pathCount())
		a.Empty(s.broker.retired)
		a.Empty(s.broker.live)
		a.Zero(pending.secret)
		a.True(lostBeforeAccept(half))
		a.True(lostBeforeAccept(waiting))
		a.Zero(open.secret)
		_, ok := waiting.TakeKick()
		a.False(ok)
		_, _, err = l.Accept()
		a.ErrorIs(err, ErrListenerClosed)
		a.Zero(s.Stats().CloseReceived)
	})
}

func TestBrokerClaimChannelLossBeforeInit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		l := matchListener(t, n, Config{Clock: testClock()})
		c := newRawClient(t, n, directIP, listenAddr(l.srv))
		channel := make(chan struct{})
		lifetime := BrokerLifetime{Channel: channel, Grant: make(chan struct{})}
		r := l.Route()
		slot := r.Begin()
		a.NoError(l.InstallScoped(slot, matchPeer(21), testEpoch, testEpoch.Add(time.Second), fixture(1), lifetime))
		cookie := cookieBarrier(t, c, 7)
		close(channel)
		_, ok := c.initFor(7, cookie)
		a.False(ok)
		a.Empty(c.dropHello(8))
		synctest.Wait()
		a.Nil(r.state.installed)
		a.True(lostBeforeAccept(slot))
		a.Zero(l.srv.pathCount())
	})
}

func TestBrokerClaimLossBeforeAccept(t *testing.T) {
	for _, phase := range []string{"unclaimed", "half open", "queued", "accepted"} {
		for _, why := range []string{"sweep", "shutdown", "path close"} {
			t.Run(phase+"/"+why, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := require.New(t)
					clk := testClock()
					n := udptest.New()
					l := matchListener(t, n, Config{Clock: clk})
					s := l.srv
					slot := installFixture(t, l, l.Route(), 21, 1)
					lost := slot.LostBeforeAccept()
					a.NotNil(lost)
					a.Nil((BrokerSlot{}).LostBeforeAccept())
					c := newRawClient(t, n, directIP, listenAddr(s))
					var p *Path
					if phase != "unclaimed" {
						raw := c.establish(1)
						synctest.Wait()
						p = s.byID[raw.sid]
						a.NotNil(p)
						slot.Retire()
						a.False(lostBeforeAccept(slot))
						if phase != "half open" {
							c.data(raw, 1, []byte{7})
							synctest.Wait()
							a.Equal(1, s.queuedCount())
						}
						if phase == "accepted" {
							got, value, err := l.Accept()
							a.NoError(err)
							a.Same(p, got)
							a.Equal(fixture(1), value)
						}
					}
					a.False(lostBeforeAccept(slot))
					switch why {
					case "sweep":
						clk.Advance(brokerWindow + 1)
						s.sweep(clk.Now())
					case "shutdown":
						a.NoError(l.Close())
					case "path close":
						if p == nil {
							slot.Retire()
						} else {
							a.NoError(p.Close())
						}
					}
					synctest.Wait()
					a.Equal(phase != "accepted", lostBeforeAccept(slot))
					if p != nil {
						a.NoError(p.Close())
					}
					slot.Retire()
					a.NoError(l.Close())
					a.True(lost == slot.LostBeforeAccept())
					a.Equal(phase != "accepted", lostBeforeAccept(slot))
				})
			})
		}
	}
}

func TestBrokerClaimAcceptOrLose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		l := matchListener(t, n, Config{})
		slot := installFixture(t, l, l.Route(), 21, 1)
		c := newRawClient(t, n, directIP, listenAddr(l.srv))
		raw := c.establish(1)
		c.data(raw, 1, []byte{1})
		synctest.Wait()
		a.Equal(1, l.srv.queuedCount())
		start := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			<-start
			slot.Retire()
			done <- l.Close()
		}()
		close(start)
		p, got, err := l.Accept()
		a.NoError(<-done)
		if err == nil {
			a.Equal(fixture(1), got)
			a.NoError(p.Close())
			a.False(lostBeforeAccept(slot))
		} else {
			a.ErrorIs(err, ErrListenerClosed)
			a.Nil(p)
			a.True(lostBeforeAccept(slot))
		}
	})
}
