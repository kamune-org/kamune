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

func testHistory(t testing.TB, limits historyLimits) *creationHistory {
	t.Helper()
	h, err := newHistory(limits)
	require.New(t).NoError(err)
	return h
}

func testJournal(t testing.TB, h *creationHistory, service recordState) *channelJournal {
	t.Helper()
	c := service.ch
	c.mu.Lock()
	defer c.mu.Unlock()
	j, err := h.attach(c)
	require.New(t).NoError(err)
	return j
}

func denied(op operation, reason byte) func() (operation, error) {
	return func() (operation, error) {
		return refusalFor(op.opTuple, reason), nil
	}
}

func noCommit() (operation, error) {
	return operation{}, errors.New("unexpected broker mutation")
}

func TestCreateHistory(t *testing.T) {
	a := require.New(t)
	for _, delta := range []uint64{1, 2, 63, 64, 65, 127, 128, 192, 254, 255, 256, 257, math.MaxUint64 - 1} {
		var w creates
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
	var w creates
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

func TestJournalOrder(t *testing.T) {
	a := require.New(t)
	clock, _, service := pairRecords(t, testLimits())
	now := clock.Now()
	h := testHistory(t, historyCaps())
	j := testJournal(t, h, service)
	ops := examples()
	reg, registered, refresh, withdraw := ops[2].op, ops[3].op, ops[5].op, ops[6].op
	reg.operation = 800
	registered.operation = 800
	reply := func() (operation, error) { return registered, nil }
	first, err := j.apply(now, reg, nil, reply)
	a.NoError(err)
	a.Equal(outcome{committed: now, body: registered, use: useReusable}, first)
	live := &serial{journal: j, origin: reg, ref: registered.ref, number: 1}
	// Reordering can put a live slot below the creation floor.
	later := reg
	later.create, later.operation = 257, 900
	_, err = j.apply(now, later, nil, denied(later, 3))
	a.NoError(err)
	hit, err := j.apply(now, reg, live, noCommit)
	a.NoError(err)
	a.Equal(first, hit)
	for _, field := range []string{"rid", "role", "operation", "create"} {
		bad := reg
		switch field {
		case "rid":
			bad.rid.value[1]++
		case "role":
			bad.role = roleDial
		case "operation":
			bad.operation++
		case "create":
			bad.create++
		}
		_, err = j.apply(now, bad, nil, noCommit)
		a.ErrorIs(err, errConflict, field)
	}
	_, err = j.apply(now, withdraw, live, noCommit)
	a.ErrorIs(err, errAssociation)
	bad := refresh
	bad.ref.value[2]++
	_, err = j.apply(now, bad, live, noCommit)
	a.ErrorIs(err, errAssociation)
	bad = refresh
	bad.operation = reg.operation
	_, err = j.apply(now, bad, live, noCommit)
	a.ErrorIs(err, errConflict)
	_, err = j.apply(now, ops[9].op, live, noCommit)
	a.ErrorIs(err, errOperation)
	cause := errors.New("no reservation")
	_, err = j.apply(now, refresh, live, func() (operation, error) { return operation{}, cause })
	a.ErrorIs(err, cause)
	a.EqualValues(1, live.number)
	a.Len(j.ids, 2)
	// A valid definitive refusal takes one number. Its retry cannot
	// take another, and the earlier out-of-order Withdraw is now valid.
	out, err := j.apply(now, refresh, live, denied(refresh, 7))
	a.NoError(err)
	a.EqualValues(7, out.body.reason)
	hit, err = j.apply(now.Add(time.Second), refresh, live, noCommit)
	a.NoError(err)
	a.Equal(out, hit)
	a.EqualValues(2, live.number)
	now = now.Add(2 * time.Second)
	third, err := j.apply(now, withdraw, live, func() (operation, error) { return ops[11].op, nil })
	a.NoError(err)
	a.EqualValues(3, live.number)
	hit, err = j.apply(now, withdraw, nil, noCommit)
	a.NoError(err)
	a.Equal(third, hit)
	hit, err = j.apply(now, reg, nil, noCommit)
	a.NoError(err)
	a.Equal(refusalFor(reg.opTuple, unknown), hit.body)
	a.Zero(hit.committed)
	a.Equal(4, h.count)
	a.Equal("[redacted]", fmt.Sprintf("%#v", j))
	a.Equal("[redacted]", fmt.Sprintf("%#v", first))
}

func TestJournalRetention(t *testing.T) {
	a := require.New(t)
	clock, _, s := pairRecords(t, testLimits())
	now := clock.Now()
	caps := historyCaps()
	caps.retention = 3 * time.Second
	h := testHistory(t, caps)
	j := testJournal(t, h, s)
	op := examples()[2].op
	// More than two sweep batches. Check expiry on direct lookup
	// even with enough old results to keep the queue nonempty.
	for n := uint64(1); n <= 3*sweepBatch; n++ {
		op.create, op.operation = n, n
		_, err := j.apply(now, op, nil, denied(op, 6))
		a.NoError(err)
	}
	deadline := now.Add(caps.retention)
	got, err := j.apply(deadline.Add(-1), op, nil, noCommit)
	a.NoError(err)
	a.Equal(now, got.committed)
	a.EqualValues(6, got.body.reason)
	held := j.ids[op.operation].cached
	got, err = j.apply(deadline, op, nil, noCommit)
	a.NoError(err)
	a.Equal(refusalFor(op.opTuple, unknown), got.body)
	a.Zero(*held)
	a.Equal(2*sweepBatch-1, h.recent.Len())
	a.NoError(h.sweep(deadline))
	a.NoError(h.sweep(deadline))
	a.Zero(h.recent.Len())
	a.Zero(j.recent.Len())
	a.Equal(3*sweepBatch, h.count)
	a.ErrorIs(h.sweep(deadline.Add(-1)), errClock)
	_, err = j.apply(deadline.Add(1), op, nil, noCommit)
	a.ErrorIs(err, errClock)
	j.retire()
	j.retire()
	a.Zero(h.count)
	a.Empty(h.channels)
	a.Nil(s.ch.keys)
	_, err = j.apply(deadline, op, nil, noCommit)
	a.ErrorIs(err, errClosed)
}

func TestJournalCapacity(t *testing.T) {
	a := require.New(t)
	now, c, s := pairRecords(t, testLimits())
	_, _, other := pairRecords(t, testLimits())
	for _, limit := range []historyLimits{
		{}, {ids: 1, results: 1, perChannel: 1, retention: 1, bytes: resultCharge - 1, channelBytes: resultCharge},
	} {
		_, err := newHistory(limit)
		a.ErrorIs(err, errLimit)
	}
	cfg := historyCaps()
	cfg.ids, cfg.bytes, cfg.channelBytes = 4, 2*resultCharge, resultCharge
	h := testHistory(t, cfg)
	left, right := testJournal(t, h, s), testJournal(t, h, other)
	for _, ch := range []*channelState{nil, c.ch, s.ch} {
		_, err := h.attach(ch)
		a.ErrorIs(err, errClosed)
	}
	reg := examples()[2].op
	for n, j := range []*channelJournal{left, right} {
		_, err := j.apply(now.Now(), reg, nil, denied(reg, byte(n+3)))
		a.NoError(err)
	}
	for n, j := range []*channelJournal{left, right} {
		got, err := j.apply(now.Now(), reg, nil, noCommit)
		a.NoError(err)
		a.EqualValues(n+3, got.body.reason)
	}
	second := reg
	second.create, second.operation = 2, 2
	_, err := left.apply(now.Now(), second, nil, denied(second, 4))
	a.NoError(err)
	got, err := left.apply(now.Now(), reg, nil, noCommit)
	a.NoError(err)
	a.EqualValues(unknown, got.body.reason)
	a.Equal(2, h.recent.Len())
	// Compete for the last shared ID. One commit, the other silent.
	var owner sync.Mutex
	type attempt struct {
		j   *channelJournal
		op  operation
		err error
	}
	done := make(chan attempt, 2)
	for _, j := range []*channelJournal{left, right} {
		go func() {
			op := reg
			op.create, op.operation = 3, 3
			owner.Lock()
			_, err := j.apply(now.Now(), op, nil, denied(op, 6))
			owner.Unlock()
			done <- attempt{j, op, err}
		}()
	}
	win, lose := <-done, <-done
	if win.err != nil {
		win, lose = lose, win
	}
	a.NoError(win.err)
	a.ErrorIs(lose.err, errLimit)
	a.Equal(4, h.count)
	a.NotContains(lose.j.ids, lose.op.operation)
	a.Less(lose.j.creates.top, lose.op.create)
	got, err = win.j.apply(now.Now(), win.op, nil, noCommit)
	a.NoError(err)
	a.EqualValues(6, got.body.reason)
	win.j.retire()
	_, err = lose.j.apply(now.Now(), lose.op, nil, denied(lose.op, 6))
	a.NoError(err)
	lose.j.retire()
	a.Zero(h.recent.Len())
	a.Zero(h.count)
}
