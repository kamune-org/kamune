package relayhub

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/relaywire"
)

func newHub(t testing.TB, capacity, queue int) *Hub {
	t.Helper()
	h, err := New(Limits{
		Sessions: capacity, Queue: queue, TTLSecs: 60, SessionSecs: 120,
	})
	a := require.New(t)
	a.NoError(err)
	t.Cleanup(h.Close)
	return h
}

func requests() (relaywire.Register, relaywire.Register) {
	r := relaywire.Register{Token: relaywire.Token{Value: [32]byte{1}},
		Mode: relaywire.Create, Use: relaywire.Reusable}
	j := r
	j.Mode = relaywire.Join
	return r, j
}

func register(t testing.TB, h *Hub, r relaywire.Register) (*Leg, relaywire.Registered) {
	t.Helper()
	a := require.New(t)
	l, v, err := h.Register(t.Context(), r)
	a.NoError(err)
	a.NotNil(l)
	a.IsType(relaywire.Registered{}, v)
	ack := v.(relaywire.Registered)
	a.NoError(r.Check(ack))
	return l, ack
}

func rejected(t *testing.T, h *Hub, r relaywire.Register, reason relaywire.Reason) {
	t.Helper()
	a := require.New(t)
	l, v, err := h.Register(t.Context(), r)
	a.NoError(err)
	a.Nil(l)
	a.Equal(relaywire.Refused{Reason: reason}, v)
}

func read(t *testing.T, l *Leg) relaywire.Frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	f, err := l.Next(ctx)
	a := require.New(t)
	a.NoError(err)
	return f
}

func send(t *testing.T, from, to *Leg, b byte) {
	t.Helper()
	a := require.New(t)
	input := []byte{b}
	a.NoError(from.Submit(relaywire.Message{Data: input}))
	clear(input)
	a.Equal(relaywire.Message{Data: []byte{b}}, read(t, to))
}

func TestTwoChats(t *testing.T) {
	a := require.New(t)
	h := newHub(t, 2, 2)
	create, join := requests()
	l1, _ := register(t, h, create)
	d1, _ := register(t, h, join)
	a.NoError(d1.Submit(relaywire.Ping{}))
	a.Equal(relaywire.Pong{}, read(t, d1))
	a.NoError(l1.Submit(relaywire.Pong{}))
	rejected(t, h, create, relaywire.InUse)
	rejected(t, h, join, relaywire.InUse)
	a.NoError(d1.Submit(relaywire.Message{Data: []byte{1}}))
	// The slot is already free, before the listener starts reading.
	l2, _ := register(t, h, create)
	d2, _ := register(t, h, join)
	send(t, d2, l2, 2)
	send(t, l2, d2, 3)
	a.Equal(relaywire.Message{Data: []byte{1}}, read(t, l1))
	send(t, l1, d1, 4)
	rejected(t, h, create, relaywire.Full)
	l1.Close()
	a.ErrorIs(d1.Submit(relaywire.Ping{}), ErrClosed)
	l3, _ := register(t, h, create)
	d1.Close()
	l1.Close()
	send(t, d2, l2, 5)
	d3, _ := register(t, h, join)
	send(t, d3, l3, 6)
	h.Close()
	for _, leg := range []*Leg{l1, l2, l3, d1, d2, d3} {
		_, err := leg.Next(t.Context())
		a.ErrorIs(err, ErrClosed)
	}
	_, _, err := h.Register(t.Context(), create)
	a.ErrorIs(err, ErrClosed)
}

func TestOneTimeMatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		h := newHub(t, 3, 4)
		c, j := requests()
		c.Use = relaywire.Once
		c.Created = uint64(time.Now().Unix())
		c.Expiry = c.Created + 86400
		l, ack := register(t, h, c)
		a.Equal(c.Created+60, ack.Expiry)
		a.NotZero(ack.Instance)
		rejected(t, h, j, relaywire.Invalid)
		j = c
		j.Mode, j.Expiry, j.Instance = relaywire.Join, ack.Expiry, ack.Instance
		for _, mut := range []func(*relaywire.Register){
			func(r *relaywire.Register) { r.Instance[7]++ },
			func(r *relaywire.Register) { r.Created++ },
			func(r *relaywire.Register) { r.Expiry-- },
		} {
			bad := j
			mut(&bad)
			rejected(t, h, bad, relaywire.Invalid)
		}
		time.Sleep(59 * time.Second)
		var wg sync.WaitGroup
		var dial [2]*Leg
		var replies [2]relaywire.Frame
		var errs [2]error
		for i := range dial {
			wg.Go(func() { dial[i], replies[i], errs[i] = h.Register(t.Context(), j) })
		}
		wg.Wait()
		a.NoError(errs[0])
		a.NoError(errs[1])
		winner := 0
		if dial[0] == nil {
			winner = 1
		}
		d := dial[winner]
		a.NotNil(d)
		a.Nil(dial[1-winner])
		a.Equal(relaywire.Refused{Reason: relaywire.NotFound}, replies[1-winner])
		joined := replies[winner].(relaywire.Registered)
		a.NoError(j.Check(joined))
		a.EqualValues(1, joined.TTL)
		a.EqualValues(120, joined.SessionTTL)
		a.NoError(d.Submit(relaywire.Message{Data: []byte{3, 1}}))
		m := read(t, l).(relaywire.Matched)
		a.Equal(j.Instance, m.Instance)
		a.Equal(j.Expiry, m.Expiry)
		a.NotZero(m.MatchID)
		a.Equal(relaywire.Message{Data: []byte{3, 1}}, read(t, l))
		time.Sleep(time.Second)
		send(t, l, d, 4)
		d.Close()
		rejected(t, h, j, relaywire.NotFound)
		a.Empty(h.ids)
	})
}

func TestInvitationCommitBoundary(t *testing.T) {
	for _, delta := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		t.Run(delta.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				h := newHub(t, 2, 2)
				create, _ := requests()
				create.Use = relaywire.Once
				create.Created = uint64(time.Now().Unix())
				create.Expiry = create.Created + 86400
				listener, ack := register(t, h, create)
				join := create
				join.Mode, join.Expiry, join.Instance = relaywire.Join, ack.Expiry, ack.Instance
				cutoff := time.Unix(int64(ack.Expiry), 0)
				time.Sleep(time.Until(cutoff.Add(delta)))
				if delta >= 0 {
					dialer, reply, err := h.Register(t.Context(), join)
					a.NoError(err)
					a.Nil(dialer)
					// The timer may already have removed the expired slot.
					a.Contains([]relaywire.Refused{{Reason: relaywire.Expired}, {Reason: relaywire.NotFound}}, reply)
					_, err = listener.Next(t.Context())
					a.ErrorIs(err, ErrClosed)
					return
				}
				dialer, _ := register(t, h, join)
				a.IsType(relaywire.Matched{}, read(t, listener))
				// Silence after the match cannot reopen the invitation.
				rejected(t, h, join, relaywire.NotFound)
				time.Sleep(time.Second)
				send(t, dialer, listener, 1)
				dialer.Close()
				rejected(t, h, join, relaywire.NotFound)
			})
		})
	}
}

func TestReusableGraceAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		h := newHub(t, 2, 2)
		c, j := requests()
		l, _ := register(t, h, c)
		d, _ := register(t, h, j)
		d.Close()
		d, _ = register(t, h, j)
		time.Sleep(dialerGrace - time.Nanosecond)
		a.NoError(d.Submit(relaywire.Ping{}))
		rejected(t, h, j, relaywire.InUse)
		time.Sleep(time.Nanosecond)
		fresh, _ := register(t, h, j)
		d.Close()
		a.ErrorIs(d.Submit(relaywire.Message{Data: []byte{1}}), ErrClosed)
		send(t, fresh, l, 2)
		successor, _ := register(t, h, c)
		time.Sleep(60 * time.Second)
		synctest.Wait()
		a.ErrorIs(successor.Submit(relaywire.Ping{}), ErrClosed)
		send(t, l, fresh, 3)
		time.Sleep(60 * time.Second)
		synctest.Wait()
		a.ErrorIs(l.Submit(relaywire.Ping{}), ErrClosed)
		a.Empty(h.live)
	})
}

func TestFirstForwardRace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHub(t, 2, 1)
		a := require.New(t)
		c, j := requests()
		for i := range 32 {
			l, _ := register(t, h, c)
			d, _ := register(t, h, j)
			time.Sleep(dialerGrace)
			var wg sync.WaitGroup
			var sent, err error
			var next *Leg
			var reply relaywire.Frame
			first := relaywire.Message{Data: []byte{1}}
			wg.Go(func() { sent = d.Submit(first) })
			wg.Go(func() {
				if i%2 == 0 {
					d.Close()
				}
				next, reply, err = h.Register(t.Context(), j)
			})
			wg.Wait()
			a.NoError(err)
			if sent == nil {
				a.Nil(next)
				a.Equal(relaywire.Refused{Reason: relaywire.NotFound}, reply)
				if i%2 != 0 {
					a.Equal(first, read(t, l))
				}
			} else {
				a.ErrorIs(sent, ErrClosed)
				a.NotNil(next)
				send(t, next, l, 2)
			}
			l.Close()
		}
	})
}

func TestFailClosed(t *testing.T) {
	a := require.New(t)
	h := newHub(t, 2, 1)
	c, j := requests()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err := h.Register(ctx, c)
	a.ErrorIs(err, context.Canceled)
	rejected(t, h, relaywire.Register{}, relaywire.BadRegister)
	rejected(t, h, j, relaywire.NotFound)
	l, _ := register(t, h, c)
	d, _ := register(t, h, j)
	a.ErrorIs(d.Submit(j), relaywire.ErrFrame)
	d, _ = register(t, h, j)
	a.NoError(l.Submit(relaywire.Ping{}))
	a.ErrorIs(d.Submit(relaywire.Message{Data: []byte{1}}), ErrQueue)
	a.Empty(h.live)
	rejected(t, h, j, relaywire.NotFound)
	for _, bad := range []relaywire.Frame{j, relaywire.Message{}, relaywire.Registered{}, relaywire.Matched{}} {
		l, _ = register(t, h, c)
		a.ErrorIs(l.Submit(bad), relaywire.ErrFrame)
		rejected(t, h, j, relaywire.NotFound)
	}
}

func BenchmarkMatchAndForward(b *testing.B) {
	h := newHub(b, 1, 8)
	c, j := requests()
	f := relaywire.Message{Data: make([]byte, 4096)}
	b.ReportAllocs()
	b.SetBytes(int64(len(f.Data)))
	for b.Loop() {
		l, _, _ := h.Register(b.Context(), c)
		d, _, _ := h.Register(b.Context(), j)
		if err := d.Submit(f); err != nil {
			b.Fatal(err)
		}
		if _, err := l.Next(b.Context()); err != nil {
			b.Fatal(err)
		}
		d.Close()
	}
}
