//go:build kamune_v3_integration

package broker

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/udppath"
)

// The service driver retains no peer owner. Supply the peer again
// when spending the exact result of an explicitly selected route.
type newSideV3 struct {
	*registrationSideV3
	local chatLocalV3
	check *chatCheckV3
}

func newContactV3(s *registrationSideV3, local, other chatLocalV3) *newSideV3 {
	return &newSideV3{
		registrationSideV3: s, local: local,
		check: &chatCheckV3{want: peer.V3TestBrokerComparison{
			Contact: [16]byte{1},
			Local:   local.id, Candidate: other.id, Role: pinSideV3(s.owner.role), Pinned: true,
		}},
	}
}

func (p *pinnedV3) pairedContact(t testing.TB, local, other chatLocalV3) *newSideV3 {
	t.Helper()
	s := &registrationSideV3{pinnedV3: p, route: p.routeFor(t, local, other)}
	return newContactV3(s, local, other)
}

func (f pairFixtureV3) newContacts(t testing.TB, reverse bool) (*newSideV3, *newSideV3) {
	t.Helper()
	l, d := f.routes(t, reverse)
	left, right := f.listen, f.dial
	if reverse {
		left, right = right, left
	}
	return newContactV3(l, left, right), newContactV3(d, right, left)
}

func matchNewV3(t testing.TB, ctx context.Context, first, last *newSideV3) {
	t.Helper()
	a := require.New(t)
	first.start(t, ctx)
	a.NoError(first.await(ctx, first.h, true))
	last.start(t, ctx)
	a.NoError(first.await(ctx, first.h, false))
	a.NoError(last.await(ctx, last.h, false))
}

func (s *newSideV3) startNew(ctx context.Context) <-chan chatResultV3 {
	done := make(chan chatResultV3, 1)
	h := s.h
	go func() {
		chat, err := s.pairedNew(ctx, h, s.local.peers, s.check.verify)
		done <- chatResultV3{chat: chat, err: err}
	}()
	return done
}

func newResultV3(t testing.TB, ctx context.Context, done <-chan chatResultV3) chatResultV3 {
	t.Helper()
	select {
	case r := <-done:
		t.Cleanup(r.chat.Interrupt)
		return r
	case <-ctx.Done():
		t.Fatal("paired New did not return")
		return chatResultV3{}
	}
}

func (s *newSideV3) drained(t testing.TB) {
	t.Helper()
	a := require.New(t)
	o := s.owner
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	a.Zero(o.results.launches)
	a.NotContains(o.results.waiting, s.h)
	a.Nil(s.h.pair.path)
	a.Nil(s.h.pair.watch)
	a.Nil(s.h.pair.handle)
}

func (s *newSideV3) attached(t testing.TB, before *peerstate.Ledger) *peerstate.Entry {
	t.Helper()
	a := require.New(t)
	s.drained(t)
	a.Equal(int32(1), s.check.calls.Load())
	id := s.check.want.Candidate
	a.True(s.local.pin(t) == id)
	state := s.local.state(t)
	pair, prev := state.Peers[id], before.Peers[id]
	a.True(pair.Automatic(prev.PairRevision) && pair.Root == prev.Root)
	a.Zero(pair.Markers)
	a.Equal(prev.Attempts+1, pair.Attempts)
	a.Len(state.Sessions, len(before.Sessions)+1)
	var fresh *peerstate.Entry
	for key, entry := range state.Sessions {
		if old := before.Sessions[key]; old != nil {
			a.True(*old == *entry)
		} else {
			a.Nil(fresh)
			fresh = entry
		}
	}
	a.NotNil(fresh)
	a.Equal(peerstate.Active, fresh.State)
	a.True(fresh.DenyFallback && fresh.Owner == 1)
	a.True(fresh.Local == s.local.id && fresh.Remote == id && fresh.Generation == pair.Generation)
	a.True(fresh.Pool != (peerstate.Root{}) && fresh.Pool != pair.Root)
	for _, entry := range before.Sessions {
		a.True(fresh.Pool != entry.Pool)
	}
	return fresh
}

func newTrafficV3(t testing.TB, ctx context.Context, left, right peer.V3TestBrokerChat) {
	t.Helper()
	a := require.New(t)
	a.True(left.SameSession(right))
	for i := range 2 {
		msg := []byte{0, 3, byte(i)}
		a.NoError(left.Send(msg))
		got := make(chan peer.V3TestBrokerEvent, 1)
		readErr := make(chan error, 1)
		go func(c peer.V3TestBrokerChat) {
			ev, err := c.Next()
			if err != nil {
				readErr <- err
				return
			}
			got <- ev
		}(right)
		select {
		case ev := <-got:
			a.Zero(ev.Pair)
			a.Equal(msg, ev.Data)
		case err := <-readErr:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal("missing paired record")
		}
		left, right = right, left
	}
}

func TestV3PinnedNewExchange(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		reverse, dialFirst, loss bool
	}{
		{"listen first", false, false, false},
		{"dial first", false, true, true},
		{"reverse listen", true, false, true},
		{"reverse dial", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			f, prior := pairedFixtureV3(t, true, false)
			l, d := f.newContacts(t, tc.reverse)
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			order, stop := context.WithCancel(ctx)
			defer stop()
			var kicks, data, accepts, acks, notices atomic.Int32
			f.l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
				switch {
				case from == l.channel.Local && to == f.l.service.local && len(b) == v3RecordCost+v3Prefix+32:
					if acks.Add(1) == 1 && tc.loss {
						return 0
					}
				case from == f.l.service.local && to == l.channel.Local && len(b) == v3RecordCost+v3Prefix+45:
					notices.Add(1)
				case from == l.channel.Local && to == d.channel.Local && len(b) == 1 && b[0] == 0:
					kicks.Add(1)
				case from == l.channel.Local && to == d.channel.Local && b[0] == 4:
					if accepts.Add(1) == 1 && tc.loss {
						return 0
					}
				case from == d.channel.Local && to == l.channel.Local && b[0] == 5:
					data.Add(1)
				}
				return 1
			})
			first, last := l, d
			if tc.dialFirst {
				first, last = d, l
			}
			matchNewV3(t, order, first, last)
			leftBefore, rightBefore := l.local.state(t), d.local.state(t)
			a.Zero(kicks.Load())
			a.Zero(data.Load())
			_, err := d.pairedNew(ctx, l.h, d.local.peers, d.check.verify)
			a.ErrorIs(err, errV3Association)
			x, y := l.startNew(ctx), d.startNew(ctx)
			left, right := newResultV3(t, ctx, x), newResultV3(t, ctx, y)
			a.NoError(left.err)
			a.NoError(right.err)
			a.True(left.chat.SameSession(right.chat))
			a.False(left.chat.SameSession(prior.lo.V3TestBrokerChat))
			le, re := l.attached(t, leftBefore), d.attached(t, rightBefore)
			a.True(le.ID == re.ID && le.Pool == re.Pool)
			a.Equal(peerstate.Listener, le.LastRole)
			a.Equal(peerstate.Dialer, re.LastRole)
			if tc.loss {
				a.Eventually(func() bool { return notices.Load() >= 2 && acks.Load() >= 2 }, 3*time.Second, 5*time.Millisecond)
				a.GreaterOrEqual(accepts.Load(), int32(2))
			}
			a.Equal(int32(1), kicks.Load())
			a.Positive(data.Load())
			for _, s := range []*newSideV3{l, d} {
				_, err := s.pairedNew(ctx, s.h, s.local.peers, s.check.verify)
				a.ErrorIs(err, errV3Association)
				s.route.Close()
				s.close()
			}
			stop()
			newTrafficV3(t, ctx, left.chat, right.chat)
			newTrafficV3(t, ctx, prior.lo.V3TestBrokerChat, prior.hi.V3TestBrokerChat)
			for _, c := range []peer.V3TestBrokerChat{left.chat, right.chat} {
				action, err := c.AskToPair()
				a.NoError(err)
				a.Equal(peer.V3TestPairAlready, action.Result())
				a.False(action.HasAttempt() || action.HasWrite())
			}
			a.True(l.attached(t, leftBefore).Pool == le.Pool && d.attached(t, rightBefore).Pool == re.Pool)
			prior.checkPair(t)
			a.Equal(int32(1), kicks.Load())
		})
	}
}

// Two protected Register operations through bilateral attachment on
// the in-memory packet network. Both service channels and the synthetic
// confirmed pair already exist. No user think time or disk I/O.
func BenchmarkV3PinnedNew(b *testing.B) {
	b.Run("parallel", func(b *testing.B) { benchmarkNewV3(b, false) })
	b.Run("admitted", func(b *testing.B) { benchmarkNewV3(b, true) })
}

// Each sample builds two new endpoints and a service. Run their
// fixture cleanups in reverse order per iteration so a long benchmark
// doesn't retain every closed endpoint and its buffers until the end.
type newSampleV3 struct {
	*testing.B
	cleanups []func()
}

func (s *newSampleV3) Cleanup(fn func()) {
	s.cleanups = append(s.cleanups, fn)
}

func (s *newSampleV3) finish() {
	for _, fn := range s.cleanups {
		defer fn()
	}
	s.cleanups = nil
}

func benchmarkNewV3(b *testing.B, admitted bool) {
	t := &newSampleV3{B: b}
	b.Cleanup(t.finish)
	b.ReportAllocs()
	var hellos, packets, largest int
	for b.Loop() {
		b.StopTimer()
		a := require.New(b)
		f, ls, ds := registrationClockV3(t, nil)
		l, d := newContactV3(ls, f.listen, f.dial), newContactV3(ds, f.dial, f.listen)
		ctx, cancel := context.WithTimeout(b.Context(), 10*time.Second)
		t.Cleanup(cancel)
		// The second case only controls ordering in the harness. No
		// packet or live peer decision depends on receiving a kick.
		kick := make(chan struct{}, 1)
		var mu sync.Mutex
		var n, hi, h int
		f.l.n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
			mu.Lock()
			defer mu.Unlock()
			n++
			hi = max(hi, len(raw))
			if from == d.channel.Local && to == l.channel.Local && len(raw) > 0 && raw[0] == 1 {
				h++
			}
			if from == l.channel.Local && to == d.channel.Local && len(raw) == 1 && raw[0] == 0 {
				select {
				case kick <- struct{}{}:
				default:
				}
			}
			return 1
		})
		b.StartTimer()
		matchNewV3(t, ctx, l, d)
		t.Cleanup(func() { a.NoError(l.driver.paths.close(context.WithoutCancel(ctx))) })
		x := l.startNew(ctx)
		if admitted {
			select {
			case <-kick:
			case <-ctx.Done():
				b.Fatal("listener did not install admission")
			}
		}
		y := d.startNew(ctx)
		left, right := newResultV3(t, ctx, x), newResultV3(t, ctx, y)
		b.StopTimer()
		f.l.n.SetFilter(nil)
		mu.Lock()
		hellos += h
		packets += n
		largest = max(largest, hi)
		mu.Unlock()
		a.NoError(left.err)
		a.NoError(right.err)
		a.True(left.chat.SameSession(right.chat))
		t.finish()
		b.StartTimer()
	}
	require.New(b).LessOrEqual(largest, udppath.MaxDatagram)
	b.ReportMetric(float64(hellos)/float64(b.N), "HELLO/op")
	b.ReportMetric(float64(packets)/float64(b.N), "packets/op")
	b.ReportMetric(float64(largest), "max-bytes/packet")
}
