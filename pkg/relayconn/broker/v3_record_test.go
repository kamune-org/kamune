package broker

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Transfer for the isolated fixtures only. A paused client must use
// the separately tagged pin owner, even after authenticated Ready.
func takeRecordsV3(a v3Attempt) (v3Records, error) {
	s := a.state
	if s == nil {
		return v3Records{}, errV3Closed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return v3Records{}, err
	}
	if s.approval.pause {
		return v3Records{}, errV3Trust
	}
	if s.expect != v3Complete || s.pending == nil || s.pending.keys == nil || s.pending.ready != nil {
		return v3Records{}, errV3Flight
	}
	var binding *v3ClientBinding
	if len(s.flight) == 0 {
		service, err := s.peer.BrokerServiceID()
		if err != nil {
			s.discard()
			return v3Records{}, err
		}
		binding = &v3ClientBinding{service: service}
	}
	return transferRecordsV3(s, binding), nil
}

// Both test owners transfer the pending keys only after their own
// checks, with the setup locked. No traffic secret is copied.
func transferRecordsV3(s *v3Setup, binding *v3ClientBinding) v3Records {
	c := &v3Channel{
		binding: binding, clock: s.clock, keys: s.pending.keys, route: s.route,
		limits: s.limits, id: s.channel, client: len(s.flight) == 0,
		start: s.timeZero, active: s.timeZero, observed: s.pending.observed,
	}
	s.pending.keys = nil
	s.discard()
	return v3Records{ch: c}
}

func pairRecordsV3(t testing.TB, limits v3Limits) (*clockV3, v3Records, v3Records) {
	t.Helper()
	a := require.New(t)
	x := newSetupV3(t)
	x.s.state.limits = limits
	x.complete(t)
	c, err := takeRecordsV3(x.c)
	a.NoError(err)
	s, err := takeRecordsV3(x.s)
	a.NoError(err)
	t.Cleanup(c.close)
	t.Cleanup(s.close)
	return x.now, c, s
}

func sealV3(t testing.TB, c v3Records, body []byte) []byte {
	t.Helper()
	raw, err := c.seal(c.ch.route, body)
	require.New(t).NoError(err)
	return raw
}

func openedV3(t testing.TB, s v3Records, raw, expected []byte) {
	t.Helper()
	got, err := s.open(s.ch.route, raw)
	a := require.New(t)
	a.NoError(err)
	a.Equal(expected, got)
}

func refusedV3(t testing.TB, s v3Records, route v3Route, raw []byte, want error) {
	t.Helper()
	a := require.New(t)
	state := s.ch
	active, w, rx, tx, keys := state.active, state.window, state.rx, state.tx, *state.keys
	got, err := s.open(route, raw)
	a.ErrorIs(err, want)
	a.Nil(got)
	a.Equal(active, state.active)
	a.Equal(w, state.window)
	a.Equal(rx, state.rx)
	a.Equal(tx, state.tx)
	a.Equal(keys, *state.keys)
}

func TestV3Records(t *testing.T) {
	a := require.New(t)
	now, c, s := pairRecordsV3(t, capsV3())
	for _, size := range []int{0, 1187} {
		w, err := c.seal(clientRouteV3, make([]byte, size))
		a.ErrorIs(err, errV3Wire)
		a.Nil(w)
	}
	_, err := c.seal(serverRouteV3, []byte{1})
	a.ErrorIs(err, errV3Source)
	a.Zero(c.ch.tx)
	body := bytes.Repeat([]byte{0xa1}, 1186)
	w := sealV3(t, c, body)
	a.Len(w, 1232)
	a.Equal([]byte("KBRK\x03\x07"), w[:6])
	a.Equal(c.ch.id[:], w[6:22])
	a.Equal(uint64(1), binary.BigEndian.Uint64(w[22:]))
	a.NotEqual(w[30:1216], body)
	v := sealV3(t, s, body)
	a.Equal(w[:30], v[:30])
	a.NotEqual(w[30:], v[30:])
	now.move(time.Second)
	refusedV3(t, s, clientRouteV3, w, errV3Source)
	other := serverRouteV3
	other.socket++
	refusedV3(t, s, other, w, errV3Source)
	refusedV3(t, s, serverRouteV3, v, errV3Tag)
	refusedV3(t, s, serverRouteV3, append(bytes.Clone(w), 0), errV3Wire)
	for _, tc := range []struct {
		off int
		err error
	}{
		{0, errV3Wire}, {4, errV3Version}, {5, errV3Wire}, {7, errV3Flight}, {22, errV3Replay},
		{29, errV3Wire}, {30, errV3Tag}, {1231, errV3Tag},
	} {
		bad := bytes.Clone(w)
		bad[tc.off] ^= 1
		refusedV3(t, s, serverRouteV3, bad, tc.err)
	}
	s.ch.keys.final[3] ^= 1
	refusedV3(t, s, serverRouteV3, w, errV3Tag)
	s.ch.keys.final[3] ^= 1
	openedV3(t, s, w, body)
	openedV3(t, c, v, body)
	a.Equal(now.Now(), c.ch.active)
	a.Equal(now.Now(), s.ch.active)
	now.move(time.Second)
	refusedV3(t, s, serverRouteV3, w, errV3Replay)
	a.Equal(v3Usage{1, 1186}, s.ch.rx)
}

func TestV3ReceiveWindow(t *testing.T) {
	a := require.New(t)
	limits := capsV3()
	limits.records = 130
	_, c, s := pairRecordsV3(t, limits)
	all := make([][]byte, 131)
	for i := 1; i <= 130; i++ {
		all[i] = sealV3(t, c, []byte{byte(i)})
	}
	a.Nil(c.ch.keys)
	openedV3(t, s, all[1], []byte{1})
	bad := bytes.Clone(all[130])
	bad[len(bad)-1] ^= 1
	refusedV3(t, s, serverRouteV3, bad, errV3Tag)
	openedV3(t, s, all[2], []byte{2})
	openedV3(t, s, all[130], []byte{130})
	a.Equal(v3Window{top: 130, seen: 1}, s.ch.window)
	refusedV3(t, s, serverRouteV3, all[66], errV3Replay)
	openedV3(t, s, all[67], []byte{67})
	refusedV3(t, s, serverRouteV3, all[67], errV3Replay)
	for i := 68; i <= 129; i++ {
		a.NotNil(s.ch.keys)
		openedV3(t, s, all[i], []byte{byte(i)})
	}
	a.Equal(uint64(66), s.ch.rx.records)
	a.Nil(s.ch.keys)
	a.Zero(s.ch.window)
}

func FuzzV3Record(f *testing.F) {
	setup := loadV3[v3SetupVector](f, "setup", nil)[0]
	records := loadV3[v3RecordGroup](f, "records", nil)
	_, server := setup.records(f)
	in := server.ch
	valid := hexV3(f, records[0].Records[0].Expected.Wire)
	body := hexV3(f, records[0].Records[0].Expected.Plain)
	f.Add(valid)
	f.Add(valid[:len(valid)-1])
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0}, 1233))
	f.Fuzz(func(t *testing.T, raw []byte) {
		keys := *in.keys
		c := &v3Channel{clock: in.clock, keys: &keys, route: in.route, limits: in.limits,
			start: in.start, active: in.active, id: in.id}
		r := v3Records{ch: c}
		defer r.close()
		plain, err := r.open(in.route, raw)
		if err != nil {
			if bytes.Equal(raw, valid) || plain != nil || c.keys == nil ||
				c.rx != (v3Usage{}) || c.window != (v3Window{}) {
				t.Fatal("invalid record altered state or valid input rejected")
			}
			return
		}
		if len(plain) < 1 || len(plain) > 1186 || c.rx.records != 1 || c.window.seen != 1 ||
			c.window.top != binary.BigEndian.Uint64(raw[22:]) ||
			bytes.Equal(raw, valid) && !bytes.Equal(body, plain) {
			t.Fatal("record state mismatch")
		}
		refusedV3(t, r, in.route, raw, errV3Replay)
	})
}

func BenchmarkV3BrokerRecords(b *testing.B) {
	for _, size := range []int{59, 94, 1186} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(size))
			_, c, s := pairRecordsV3(b, capsV3())
			body := make([]byte, size)
			for b.Loop() {
				if c.ch.keys == nil {
					_, c, s = pairRecordsV3(b, capsV3())
				}
				raw, err := c.seal(clientRouteV3, body)
				if err != nil {
					b.Fatal(err)
				}
				_, err = s.open(serverRouteV3, raw)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestV3SmallWindowAndLoss(t *testing.T) {
	a := require.New(t)
	_, c, s := pairRecordsV3(t, v3Limits{300, 30, 3, 300})
	body := []byte{2, 3}
	one, two, three := sealV3(t, c, body), sealV3(t, c, body), sealV3(t, c, body)
	a.NotEqual(one, two)
	a.NotEqual(two, three)
	_, err := c.seal(clientRouteV3, body)
	a.ErrorIs(err, errV3Closed)
	for _, n := range []uint64{0, 4, math.MaxUint64} {
		bad := bytes.Clone(three)
		binary.BigEndian.PutUint64(bad[22:], n)
		want := errV3Replay
		if n == 0 {
			want = errV3Wire
		}
		refusedV3(t, s, serverRouteV3, bad, want)
	}
	openedV3(t, s, three, body)
	openedV3(t, s, one, body)
	refusedV3(t, s, serverRouteV3, three, errV3Replay)
	openedV3(t, s, two, body)
	a.Nil(s.ch.keys)
	a.Equal(v3Usage{3, 6}, s.ch.rx)
}

func TestV3RecordByteLimits(t *testing.T) {
	a := require.New(t)
	for _, n := range []int{1, 2} {
		now, c, s := pairRecordsV3(t, capsV3())
		s.ch.limits.bytes = 4
		initial := sealV3(t, c, []byte{1, 2, 3})
		openedV3(t, s, initial, []byte{1, 2, 3})
		now.move(time.Second)
		refusedV3(t, s, serverRouteV3, initial, errV3Replay)
		changed := sealV3(t, c, []byte{1, 2})
		changed[30] ^= 1
		refusedV3(t, s, serverRouteV3, changed, errV3Tag)
		body := make([]byte, n)
		original := s.ch.active
		plain, err := s.open(serverRouteV3, sealV3(t, c, body))
		if n == 1 {
			a.NoError(err)
			a.Equal(body, plain)
			a.Equal(uint64(4), s.ch.rx.bytes)
		} else {
			a.ErrorIs(err, errV3Exhausted)
			a.Nil(plain)
			a.Equal(uint64(3), s.ch.rx.bytes)
			a.Equal(original, s.ch.active)
		}
		a.Nil(s.ch.keys)
	}
	_, c, _ := pairRecordsV3(t, v3Limits{300, 30, 10, 3})
	sealV3(t, c, []byte{1, 2})
	_, err := c.seal(clientRouteV3, []byte{1, 2})
	a.ErrorIs(err, errV3Exhausted)
	a.Equal(v3Usage{1, 2}, c.ch.tx)
	a.Nil(c.ch.keys)
	_, c, _ = pairRecordsV3(t, v3Limits{300, 30, 10, 3})
	sealV3(t, c, []byte{1, 2, 3})
	a.Nil(c.ch.keys)
}

func TestV3RecordTime(t *testing.T) {
	for _, tc := range []struct {
		name      string
		age, idle uint64
	}{
		{"age", 4, 20}, {"idle", 20, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			now, c, s := pairRecordsV3(t, v3Limits{tc.age, tc.idle, 10, 10})
			now.move(3 * time.Second)
			x := sealV3(t, c, []byte{1})
			y := sealV3(t, c, []byte{2})
			openedV3(t, s, x, []byte{1})
			now.move(time.Second - 1)
			refusedV3(t, s, serverRouteV3, x, errV3Replay)
			if tc.name == "idle" {
				now.move(3 * time.Second)
				refusedV3(t, s, serverRouteV3, x, errV3Replay)
			}
			now.move(1)
			got, err := s.open(serverRouteV3, y)
			a.ErrorIs(err, errV3Expired)
			a.Nil(got)
			_, err = c.seal(clientRouteV3, []byte{3})
			a.ErrorIs(err, errV3Expired)
			a.Nil(c.ch.keys)
			a.Nil(s.ch.keys)
		})
	}
	a := require.New(t)
	now, c, s := pairRecordsV3(t, v3Limits{1, 1, 2, 2})
	w := sealV3(t, c, []byte{1})
	c.ch.clock = &advancingV3{now.Now(), time.Second}
	s.ch.clock = &advancingV3{now.Now(), time.Second}
	got, err := s.open(serverRouteV3, w)
	a.ErrorIs(err, errV3Expired)
	a.Nil(got)
	got, err = c.seal(clientRouteV3, []byte{2})
	a.ErrorIs(err, errV3Expired)
	a.Nil(got)
	a.Nil(s.ch.keys)
	a.Nil(c.ch.keys)
}

func TestV3RecordOriginsAndClaim(t *testing.T) {
	a := require.New(t)
	x := newSetupV3(t)
	x.s.state.limits = v3Limits{10, 4, 10, 100}
	x.toConfirm(t)
	first := x.now.Now()
	_, err := takeRecordsV3(x.c)
	a.ErrorIs(err, errV3Flight)
	x.now.move(time.Second)
	x.issueReady(t)
	x.now.move(time.Second)
	_, err = x.c.feed(clientRouteV3, x.ready)
	a.NoError(err)
	results := make(chan v3Records, 16)
	var wg sync.WaitGroup
	for range cap(results) {
		alias := x.c
		wg.Go(func() {
			r, err := takeRecordsV3(alias)
			if err == nil {
				results <- r
			}
		})
	}
	wg.Wait()
	close(results)
	a.Len(results, 1)
	c := <-results
	defer c.close()
	s, err := takeRecordsV3(x.s)
	a.NoError(err)
	defer s.close()
	a.Equal(first, c.ch.start)
	a.Equal(first.Add(time.Second), s.ch.start)
	x.now.move(2 * time.Second)
	_, err = c.seal(clientRouteV3, []byte{1})
	a.ErrorIs(err, errV3Expired)
	sealV3(t, s, []byte{1})
}

func TestV3ConcurrentRecords(t *testing.T) {
	a := require.New(t)
	_, c, s := pairRecordsV3(t, capsV3())
	const n = 48
	results := make(chan []byte, n)
	var wg sync.WaitGroup
	for i := range n {
		alias := c
		wg.Go(func() {
			raw, err := alias.seal(clientRouteV3, []byte{byte(i)})
			if err != nil {
				t.Errorf("send: %v", err)
				return
			}
			results <- raw
		})
	}
	wg.Wait()
	close(results)
	a.Len(results, n)
	got := make(chan byte, 2*n)
	for raw := range results {
		for range 2 {
			alias := s
			wg.Go(func() {
				body, err := alias.open(serverRouteV3, raw)
				if err == nil {
					got <- body[0]
				}
			})
		}
	}
	wg.Wait()
	close(got)
	a.Len(got, n)
	var seen [n]bool
	for index := range got {
		a.False(seen[index])
		seen[index] = true
	}
	a.Equal(v3Usage{n, n}, c.ch.tx)
	a.Equal(c.ch.tx, s.ch.rx)
	a.Equal(v3Window{n, 1<<n - 1}, s.ch.window)
	for range 16 {
		wg.Go(c.close)
		wg.Go(s.close)
		wg.Go(func() { _, _ = c.seal(clientRouteV3, []byte{1}) })
		wg.Go(func() { _, _ = s.open(serverRouteV3, []byte{1}) })
	}
	wg.Wait()
	a.Nil(c.ch.keys)
	a.Nil(s.ch.keys)
	a.Zero(s.ch.window)
}
