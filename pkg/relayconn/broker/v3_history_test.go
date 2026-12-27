package broker

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func historyV3(t testing.TB, limits v3HistoryLimits) *v3History {
	t.Helper()
	h, err := newHistoryV3(limits)
	require.New(t).NoError(err)
	return h
}

func journalV3(t testing.TB, h *v3History, service v3Records) *v3Journal {
	t.Helper()
	c := service.ch
	c.mu.Lock()
	defer c.mu.Unlock()
	j, err := h.attach(c)
	require.New(t).NoError(err)
	return j
}

func deniedV3(op v3Operation, reason byte) func() (v3Operation, error) {
	return func() (v3Operation, error) {
		return refusalV3(op.v3Tuple, reason), nil
	}
}

func noCommitV3() (v3Operation, error) {
	return v3Operation{}, errors.New("unexpected broker mutation")
}

func TestV3CreateHistory(t *testing.T) {
	a := require.New(t)
	for _, delta := range []uint64{1, 2, 63, 64, 65, 127, 128, 192, 254, 255, 256, 257, math.MaxUint64 - 1} {
		var w v3Creates
		old, ok := w.admit(1)
		a.True(ok)
		high, ok := old.admit(1 + delta)
		a.True(ok)
		again, ok := high.admit(1)
		a.False(ok)
		a.Equal(high, again)
		_, ok = high.admit(0)
		a.False(ok)
		for id := uint64(2); id <= min(257, delta); id++ {
			proposed, ok := high.admit(id)
			a.Equal(1+delta-id < 256, ok, "jump %d, id %d", delta, id)
			_, ok = proposed.admit(id)
			a.False(ok)
		}
	}
	var w v3Creates
	w, _ = w.admit(math.MaxUint64)
	for i := uint64(1); i <= 256; i++ {
		var ok bool
		w, ok = w.admit(math.MaxUint64 - i)
		a.Equal(i < 256, ok)
	}
	for i := uint64(0); i < 257; i++ {
		_, ok := w.admit(math.MaxUint64 - i)
		a.False(ok)
	}
}

func TestV3JournalOrder(t *testing.T) {
	a := require.New(t)
	clock, _, service := pairRecordsV3(t, capsV3())
	now := clock.Now()
	h := historyV3(t, historyCapsV3())
	j := journalV3(t, h, service)
	ops := examplesV3()
	reg, registered, refresh, withdraw := ops[2].op, ops[3].op, ops[5].op, ops[6].op
	reg.operation = 800
	registered.operation = 800
	reply := func() (v3Operation, error) { return registered, nil }
	first, err := j.apply(now, reg, nil, reply)
	a.NoError(err)
	a.Equal(v3Outcome{committed: now, body: registered, use: v3Reuse}, first)
	live := &v3Serial{journal: j, origin: reg, ref: registered.ref, number: 1}
	// Reordering can put a live slot below the creation floor.
	later := reg
	later.create, later.operation = 257, 900
	_, err = j.apply(now, later, nil, deniedV3(later, 3))
	a.NoError(err)
	hit, err := j.apply(now, reg, live, noCommitV3)
	a.NoError(err)
	a.Equal(first, hit)
	for _, field := range []string{"rid", "role", "operation", "create"} {
		bad := reg
		switch field {
		case "rid":
			bad.rid.value[1]++
		case "role":
			bad.role = v3Dial
		case "operation":
			bad.operation++
		case "create":
			bad.create++
		}
		_, err = j.apply(now, bad, nil, noCommitV3)
		a.ErrorIs(err, errV3Conflict, field)
	}
	_, err = j.apply(now, withdraw, live, noCommitV3)
	a.ErrorIs(err, errV3Association)
	bad := refresh
	bad.ref.value[2]++
	_, err = j.apply(now, bad, live, noCommitV3)
	a.ErrorIs(err, errV3Association)
	bad = refresh
	bad.operation = reg.operation
	_, err = j.apply(now, bad, live, noCommitV3)
	a.ErrorIs(err, errV3Conflict)
	_, err = j.apply(now, ops[9].op, live, noCommitV3)
	a.ErrorIs(err, errV3Operation)
	cause := errors.New("no reservation")
	_, err = j.apply(now, refresh, live, func() (v3Operation, error) { return v3Operation{}, cause })
	a.ErrorIs(err, cause)
	a.EqualValues(1, live.number)
	a.Len(j.ids, 2)
	// A valid definitive refusal takes one number. Its retry cannot
	// take another, and the earlier out-of-order Withdraw is now valid.
	out, err := j.apply(now, refresh, live, deniedV3(refresh, 7))
	a.NoError(err)
	a.EqualValues(7, out.body.reason)
	hit, err = j.apply(now.Add(time.Second), refresh, live, noCommitV3)
	a.NoError(err)
	a.Equal(out, hit)
	a.EqualValues(2, live.number)
	now = now.Add(2 * time.Second)
	third, err := j.apply(now, withdraw, live, func() (v3Operation, error) { return ops[11].op, nil })
	a.NoError(err)
	a.EqualValues(3, live.number)
	hit, err = j.apply(now, withdraw, nil, noCommitV3)
	a.NoError(err)
	a.Equal(third, hit)
	hit, err = j.apply(now, reg, nil, noCommitV3)
	a.NoError(err)
	a.Equal(refusalV3(reg.v3Tuple, v3Unknown), hit.body)
	a.Zero(hit.committed)
	a.Equal(4, h.count)
	a.Equal("[redacted]", fmt.Sprintf("%#v", j))
	a.Equal("[redacted]", fmt.Sprintf("%#v", first))
}

func TestV3JournalRetention(t *testing.T) {
	a := require.New(t)
	clock, _, s := pairRecordsV3(t, capsV3())
	now := clock.Now()
	caps := historyCapsV3()
	caps.retention = 3 * time.Second
	h := historyV3(t, caps)
	j := journalV3(t, h, s)
	op := examplesV3()[2].op
	// More than two sweep batches. Check expiry on direct lookup
	// even with enough old results to keep the queue nonempty.
	for n := uint64(1); n <= 3*v3SweepBatch; n++ {
		op.create, op.operation = n, n
		_, err := j.apply(now, op, nil, deniedV3(op, 6))
		a.NoError(err)
	}
	deadline := now.Add(caps.retention)
	got, err := j.apply(deadline.Add(-1), op, nil, noCommitV3)
	a.NoError(err)
	a.Equal(now, got.committed)
	a.EqualValues(6, got.body.reason)
	held := j.ids[op.operation].cached
	got, err = j.apply(deadline, op, nil, noCommitV3)
	a.NoError(err)
	a.Equal(refusalV3(op.v3Tuple, v3Unknown), got.body)
	a.Zero(*held)
	a.Equal(2*v3SweepBatch-1, h.recent.Len())
	a.NoError(h.sweep(deadline))
	a.NoError(h.sweep(deadline))
	a.Zero(h.recent.Len())
	a.Zero(j.recent.Len())
	a.Equal(3*v3SweepBatch, h.count)
	a.ErrorIs(h.sweep(deadline.Add(-1)), errV3Clock)
	_, err = j.apply(deadline.Add(1), op, nil, noCommitV3)
	a.ErrorIs(err, errV3Clock)
	j.retire()
	j.retire()
	a.Zero(h.count)
	a.Empty(h.channels)
	a.Nil(s.ch.keys)
	_, err = j.apply(deadline, op, nil, noCommitV3)
	a.ErrorIs(err, errV3Closed)
}

func TestV3JournalCapacity(t *testing.T) {
	a := require.New(t)
	now, c, s := pairRecordsV3(t, capsV3())
	_, _, other := pairRecordsV3(t, capsV3())
	for _, limit := range []v3HistoryLimits{
		{}, {ids: 1, results: 1, perChannel: 1, retention: 1, bytes: v3ResultCharge - 1, channelBytes: v3ResultCharge},
	} {
		_, err := newHistoryV3(limit)
		a.ErrorIs(err, errV3Limit)
	}
	cfg := historyCapsV3()
	cfg.ids, cfg.bytes, cfg.channelBytes = 4, 2*v3ResultCharge, v3ResultCharge
	h := historyV3(t, cfg)
	left, right := journalV3(t, h, s), journalV3(t, h, other)
	for _, ch := range []*v3Channel{nil, c.ch, s.ch} {
		_, err := h.attach(ch)
		a.ErrorIs(err, errV3Closed)
	}
	reg := examplesV3()[2].op
	for n, j := range []*v3Journal{left, right} {
		_, err := j.apply(now.Now(), reg, nil, deniedV3(reg, byte(n+3)))
		a.NoError(err)
	}
	for n, j := range []*v3Journal{left, right} {
		got, err := j.apply(now.Now(), reg, nil, noCommitV3)
		a.NoError(err)
		a.EqualValues(n+3, got.body.reason)
	}
	second := reg
	second.create, second.operation = 2, 2
	_, err := left.apply(now.Now(), second, nil, deniedV3(second, 4))
	a.NoError(err)
	got, err := left.apply(now.Now(), reg, nil, noCommitV3)
	a.NoError(err)
	a.EqualValues(v3Unknown, got.body.reason)
	a.Equal(2, h.recent.Len())
	// Compete for the last shared ID. One commit, the other silent.
	var owner sync.Mutex
	type attempt struct {
		j   *v3Journal
		op  v3Operation
		err error
	}
	done := make(chan attempt, 2)
	for _, j := range []*v3Journal{left, right} {
		go func() {
			op := reg
			op.create, op.operation = 3, 3
			owner.Lock()
			_, err := j.apply(now.Now(), op, nil, deniedV3(op, 6))
			owner.Unlock()
			done <- attempt{j, op, err}
		}()
	}
	win, lose := <-done, <-done
	if win.err != nil {
		win, lose = lose, win
	}
	a.NoError(win.err)
	a.ErrorIs(lose.err, errV3Limit)
	a.Equal(4, h.count)
	a.NotContains(lose.j.ids, lose.op.operation)
	a.Less(lose.j.creates.top, lose.op.create)
	got, err = win.j.apply(now.Now(), win.op, nil, noCommitV3)
	a.NoError(err)
	a.EqualValues(6, got.body.reason)
	win.j.retire()
	_, err = lose.j.apply(now.Now(), lose.op, nil, deniedV3(lose.op, 6))
	a.NoError(err)
	lose.j.retire()
	a.Zero(h.recent.Len())
	a.Zero(h.count)
}
