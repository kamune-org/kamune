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
func takeRecords(a setupAttempt) (recordState, error) {
	s := a.state
	if s == nil {
		return recordState{}, errClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return recordState{}, err
	}
	if s.approval.pause {
		return recordState{}, errTrust
	}
	if s.expect != complete || s.pending == nil || s.pending.keys == nil || s.pending.ready != nil {
		return recordState{}, errFlight
	}
	var binding *clientBinding
	if len(s.flight) == 0 {
		service, err := s.peer.BrokerServiceID()
		if err != nil {
			s.discard()
			return recordState{}, err
		}
		binding = &clientBinding{service: service}
	}
	return transferRecords(s, binding), nil
}

func pairRecords(t testing.TB, limits channelLimits) (*testClock, recordState, recordState) {
	t.Helper()
	a := require.New(t)
	x := newSetup(t)
	x.s.state.limits = limits
	x.complete(t)
	c, err := takeRecords(x.c)
	a.NoError(err)
	s, err := takeRecords(x.s)
	a.NoError(err)
	t.Cleanup(c.close)
	t.Cleanup(s.close)
	return x.now, c, s
}

func seal(t testing.TB, c recordState, body []byte) []byte {
	t.Helper()
	raw, err := c.seal(c.ch.route, body)
	require.New(t).NoError(err)
	return raw
}

func opened(t testing.TB, s recordState, raw, expected []byte) {
	t.Helper()
	got, err := s.open(s.ch.route, raw)
	a := require.New(t)
	a.NoError(err)
	a.Equal(expected, got)
}

func requireRefusal(t testing.TB, s recordState, route wireRoute, raw []byte, want error) {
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

func TestRecords(t *testing.T) {
	a := require.New(t)
	now, c, s := pairRecords(t, testLimits())
	for _, size := range []int{0, 1187} {
		w, err := c.seal(clientRoute, make([]byte, size))
		a.ErrorIs(err, errWire)
		a.Nil(w)
	}
	_, err := c.seal(serverRoute, []byte{1})
	a.ErrorIs(err, errSource)
	a.Zero(c.ch.tx)
	body := bytes.Repeat([]byte{0xa1}, 1186)
	w := seal(t, c, body)
	a.Len(w, 1232)
	a.Equal([]byte("KBRK\x03\x07"), w[:6])
	a.Equal(c.ch.id[:], w[6:22])
	a.Equal(uint64(1), binary.BigEndian.Uint64(w[22:]))
	a.NotEqual(w[30:1216], body)
	v := seal(t, s, body)
	a.Equal(w[:30], v[:30])
	a.NotEqual(w[30:], v[30:])
	now.move(time.Second)
	requireRefusal(t, s, clientRoute, w, errSource)
	other := serverRoute
	other.socket++
	requireRefusal(t, s, other, w, errSource)
	requireRefusal(t, s, serverRoute, v, errTag)
	requireRefusal(t, s, serverRoute, append(bytes.Clone(w), 0), errWire)
	for _, tc := range []struct {
		off int
		err error
	}{
		{0, errWire}, {4, errVersion}, {5, errWire}, {7, errFlight}, {22, errReplay},
		{29, errWire}, {30, errTag}, {1231, errTag},
	} {
		bad := bytes.Clone(w)
		bad[tc.off] ^= 1
		requireRefusal(t, s, serverRoute, bad, tc.err)
	}
	s.ch.keys.final[3] ^= 1
	requireRefusal(t, s, serverRoute, w, errTag)
	s.ch.keys.final[3] ^= 1
	opened(t, s, w, body)
	opened(t, c, v, body)
	a.Equal(now.Now(), c.ch.active)
	a.Equal(now.Now(), s.ch.active)
	now.move(time.Second)
	requireRefusal(t, s, serverRoute, w, errReplay)
	a.Equal(usage{1, 1186}, s.ch.rx)
}

func TestReceiveWindow(t *testing.T) {
	a := require.New(t)
	limits := testLimits()
	limits.records = 130
	_, c, s := pairRecords(t, limits)
	all := make([][]byte, 131)
	for i := 1; i <= 130; i++ {
		all[i] = seal(t, c, []byte{byte(i)})
	}
	a.Nil(c.ch.keys)
	opened(t, s, all[1], []byte{1})
	bad := bytes.Clone(all[130])
	bad[len(bad)-1] ^= 1
	requireRefusal(t, s, serverRoute, bad, errTag)
	opened(t, s, all[2], []byte{2})
	opened(t, s, all[130], []byte{130})
	a.Equal(replayWindow{top: 130, seen: 1}, s.ch.window)
	requireRefusal(t, s, serverRoute, all[66], errReplay)
	opened(t, s, all[67], []byte{67})
	requireRefusal(t, s, serverRoute, all[67], errReplay)
	for i := 68; i <= 129; i++ {
		a.NotNil(s.ch.keys)
		opened(t, s, all[i], []byte{byte(i)})
	}
	a.Equal(uint64(66), s.ch.rx.records)
	a.Nil(s.ch.keys)
	a.Zero(s.ch.window)
}

func FuzzRecord(f *testing.F) {
	setup := load[setupVector](f, "setup", nil)[0]
	records := load[recordGroup](f, "records", nil)
	_, server := setup.records(f)
	in := server.ch
	valid := decodeHex(f, records[0].Records[0].Expected.Wire)
	body := decodeHex(f, records[0].Records[0].Expected.Plain)
	f.Add(valid)
	f.Add(valid[:len(valid)-1])
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0}, 1233))
	f.Fuzz(func(t *testing.T, raw []byte) {
		keys := *in.keys
		c := &channelState{clock: in.clock, keys: &keys, route: in.route, limits: in.limits,
			start: in.start, active: in.active, id: in.id}
		r := recordState{ch: c}
		defer r.close()
		plain, err := r.open(in.route, raw)
		if err != nil {
			if bytes.Equal(raw, valid) || plain != nil || c.keys == nil ||
				c.rx != (usage{}) || c.window != (replayWindow{}) {
				t.Fatal("invalid record altered state or valid input rejected")
			}
			return
		}
		if len(plain) < 1 || len(plain) > 1186 || c.rx.records != 1 || c.window.seen != 1 ||
			c.window.top != binary.BigEndian.Uint64(raw[22:]) ||
			bytes.Equal(raw, valid) && !bytes.Equal(body, plain) {
			t.Fatal("record state mismatch")
		}
		requireRefusal(t, r, in.route, raw, errReplay)
	})
}

func BenchmarkBrokerRecords(b *testing.B) {
	for _, size := range []int{59, 94, 1186} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(size))
			_, c, s := pairRecords(b, testLimits())
			body := make([]byte, size)
			for b.Loop() {
				if c.ch.keys == nil {
					_, c, s = pairRecords(b, testLimits())
				}
				raw, err := c.seal(clientRoute, body)
				if err != nil {
					b.Fatal(err)
				}
				_, err = s.open(serverRoute, raw)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestSmallWindowAndLoss(t *testing.T) {
	a := require.New(t)
	_, c, s := pairRecords(t, channelLimits{300, 30, 3, 300})
	body := []byte{2, 3}
	one, two, three := seal(t, c, body), seal(t, c, body), seal(t, c, body)
	a.NotEqual(one, two)
	a.NotEqual(two, three)
	_, err := c.seal(clientRoute, body)
	a.ErrorIs(err, errClosed)
	for _, n := range []uint64{0, 4, math.MaxUint64} {
		bad := bytes.Clone(three)
		binary.BigEndian.PutUint64(bad[22:], n)
		want := errReplay
		if n == 0 {
			want = errWire
		}
		requireRefusal(t, s, serverRoute, bad, want)
	}
	opened(t, s, three, body)
	opened(t, s, one, body)
	requireRefusal(t, s, serverRoute, three, errReplay)
	opened(t, s, two, body)
	a.Nil(s.ch.keys)
	a.Equal(usage{3, 6}, s.ch.rx)
}

func TestRecordByteLimits(t *testing.T) {
	a := require.New(t)
	for _, n := range []int{1, 2} {
		now, c, s := pairRecords(t, testLimits())
		s.ch.limits.bytes = 4
		initial := seal(t, c, []byte{1, 2, 3})
		opened(t, s, initial, []byte{1, 2, 3})
		now.move(time.Second)
		requireRefusal(t, s, serverRoute, initial, errReplay)
		changed := seal(t, c, []byte{1, 2})
		changed[30] ^= 1
		requireRefusal(t, s, serverRoute, changed, errTag)
		body := make([]byte, n)
		original := s.ch.active
		plain, err := s.open(serverRoute, seal(t, c, body))
		if n == 1 {
			a.NoError(err)
			a.Equal(body, plain)
			a.Equal(uint64(4), s.ch.rx.bytes)
		} else {
			a.ErrorIs(err, errExhausted)
			a.Nil(plain)
			a.Equal(uint64(3), s.ch.rx.bytes)
			a.Equal(original, s.ch.active)
		}
		a.Nil(s.ch.keys)
	}
	_, c, _ := pairRecords(t, channelLimits{300, 30, 10, 3})
	seal(t, c, []byte{1, 2})
	_, err := c.seal(clientRoute, []byte{1, 2})
	a.ErrorIs(err, errExhausted)
	a.Equal(usage{1, 2}, c.ch.tx)
	a.Nil(c.ch.keys)
	_, c, _ = pairRecords(t, channelLimits{300, 30, 10, 3})
	seal(t, c, []byte{1, 2, 3})
	a.Nil(c.ch.keys)
}

func TestRecordTime(t *testing.T) {
	for _, tc := range []struct {
		name      string
		age, idle uint64
	}{
		{"age", 4, 20}, {"idle", 20, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			now, c, s := pairRecords(t, channelLimits{tc.age, tc.idle, 10, 10})
			now.move(3 * time.Second)
			x := seal(t, c, []byte{1})
			y := seal(t, c, []byte{2})
			opened(t, s, x, []byte{1})
			now.move(time.Second - 1)
			requireRefusal(t, s, serverRoute, x, errReplay)
			if tc.name == "idle" {
				now.move(3 * time.Second)
				requireRefusal(t, s, serverRoute, x, errReplay)
			}
			now.move(1)
			got, err := s.open(serverRoute, y)
			a.ErrorIs(err, errExpired)
			a.Nil(got)
			_, err = c.seal(clientRoute, []byte{3})
			a.ErrorIs(err, errExpired)
			a.Nil(c.ch.keys)
			a.Nil(s.ch.keys)
		})
	}
	a := require.New(t)
	now, c, s := pairRecords(t, channelLimits{1, 1, 2, 2})
	w := seal(t, c, []byte{1})
	c.ch.clock = &advancing{now.Now(), time.Second}
	s.ch.clock = &advancing{now.Now(), time.Second}
	got, err := s.open(serverRoute, w)
	a.ErrorIs(err, errExpired)
	a.Nil(got)
	got, err = c.seal(clientRoute, []byte{2})
	a.ErrorIs(err, errExpired)
	a.Nil(got)
	a.Nil(s.ch.keys)
	a.Nil(c.ch.keys)
}

func TestRecordOriginsAndClaim(t *testing.T) {
	a := require.New(t)
	x := newSetup(t)
	x.s.state.limits = channelLimits{10, 4, 10, 100}
	x.toConfirm(t)
	first := x.now.Now()
	_, err := takeRecords(x.c)
	a.ErrorIs(err, errFlight)
	x.now.move(time.Second)
	x.issueReady(t)
	x.now.move(time.Second)
	_, err = x.c.feed(clientRoute, x.ready)
	a.NoError(err)
	results := make(chan recordState, 16)
	var wg sync.WaitGroup
	for range cap(results) {
		alias := x.c
		wg.Go(func() {
			r, err := takeRecords(alias)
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
	s, err := takeRecords(x.s)
	a.NoError(err)
	defer s.close()
	a.Equal(first, c.ch.start)
	a.Equal(first.Add(time.Second), s.ch.start)
	x.now.move(2 * time.Second)
	_, err = c.seal(clientRoute, []byte{1})
	a.ErrorIs(err, errExpired)
	seal(t, s, []byte{1})
}

func TestConcurrentRecords(t *testing.T) {
	a := require.New(t)
	_, c, s := pairRecords(t, testLimits())
	const n = 48
	results := make(chan []byte, n)
	var wg sync.WaitGroup
	for i := range n {
		alias := c
		wg.Go(func() {
			raw, err := alias.seal(clientRoute, []byte{byte(i)})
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
				body, err := alias.open(serverRoute, raw)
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
	a.Equal(usage{n, n}, c.ch.tx)
	a.Equal(c.ch.tx, s.ch.rx)
	a.Equal(replayWindow{n, 1<<n - 1}, s.ch.window)
	for range 16 {
		wg.Go(c.close)
		wg.Go(s.close)
		wg.Go(func() { _, _ = c.seal(clientRoute, []byte{1}) })
		wg.Go(func() { _, _ = s.open(serverRoute, []byte{1}) })
	}
	wg.Wait()
	a.Nil(c.ch.keys)
	a.Nil(s.ch.keys)
	a.Zero(s.ch.window)
}
