package broker

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// One synthetic owner with exclusive use of the journal. The channel
// may already have retired when openLocked returns the last plaintext.
func (j *channelJournal) openRequest(
	wire []byte, live *serial, commit func() (operation, error),
) (outcome, error) {
	c := j.channel
	c.mu.Lock()
	defer c.mu.Unlock()
	body, err := c.openLocked(c.route, wire)
	if err != nil {
		return outcome{}, err
	}
	defer clear(body)
	op, err := decodeOperation(body, c2S, 0)
	if err != nil {
		return outcome{}, err
	}
	return j.apply(c.clock.Now(), op, live, commit)
}

func requestWire(t testing.TB, client recordState, op operation) []byte {
	t.Helper()
	b, err := op.encode(c2S, op.use)
	require.New(t).NoError(err)
	return seal(t, client, b)
}

func outcomeWire(t testing.TB, service recordState, out outcome) []byte {
	t.Helper()
	b, err := out.body.encode(s2C, out.use)
	require.New(t).NoError(err)
	return seal(t, service, b)
}

func TestJournalFreshRecord(t *testing.T) {
	a := require.New(t)
	now, client, service := pairRecords(t, testLimits())
	h := testHistory(t, historyCaps())
	j := testJournal(t, h, service)
	ops := examples()
	reg, ack, refresh, withdraw := ops[2].op, ops[3].op, ops[5].op, ops[6].op
	var live *serial
	var commits int
	next := uint64(1)
	exchange := func(request, reply operation) {
		t.Helper()
		req := requestWire(t, client, request)
		start := now.Now()
		priorCommits := commits
		commit := func() (operation, error) {
			commits++
			if reply.kind == opRegistered && request.kind == opRegister {
				live = &serial{journal: j, origin: request, ref: reply.ref, number: 1}
			}
			if reply.kind == opWithdrawn {
				live = nil
			}
			return reply, nil
		}
		first, err := j.openRequest(req, live, commit)
		a.NoError(err)
		a.Equal(reply, first.body)
		a.Equal(start, first.committed)
		lost := outcomeWire(t, service, first)
		for range 64 {
			next++
			other := reg
			other.create, other.operation = next, next+500
			got, err := j.openRequest(requestWire(t, client, other), nil, denied(other, 3))
			a.NoError(err)
			raw := outcomeWire(t, service, got)
			opened(t, client, raw, operationBytes(t, got.body, got.use))
		}
		now.move(time.Second)
		// Both original records have fallen out of their windows.
		requireRefusal(t, client, client.ch.route, lost, errReplay)
		_, err = j.openRequest(req, live, commit)
		a.ErrorIs(err, errReplay)
		fresh := requestWire(t, client, request)
		a.NotEqual(req, fresh)
		got, err := j.openRequest(fresh, live, commit)
		a.NoError(err)
		a.Equal(first, got)
		resealed := outcomeWire(t, service, got)
		a.False(bytes.Equal(lost, resealed))
		opened(t, client, resealed, operationBytes(t, reply, got.use))
		a.Equal(priorCommits+1, commits)
	}
	exchange(reg, ack)
	ack.opTuple = refresh.opTuple
	exchange(refresh, ack)
	exchange(withdraw, ops[11].op)
	a.Nil(live)
	reg.create, reg.operation = next+1, 4
	next++
	exchange(reg, refusalFor(reg.opTuple, 6))
	a.Equal(4, commits)
	a.Equal(260, h.count)
}

func operationBytes(t testing.TB, op operation, use byte) []byte {
	t.Helper()
	b, err := op.encode(s2C, use)
	require.New(t).NoError(err)
	return b
}

func TestJournalRecordBoundary(t *testing.T) {
	a := require.New(t)
	limits := testLimits()
	limits.records = 3
	_, client, service := pairRecords(t, limits)
	h := testHistory(t, historyCaps())
	j := testJournal(t, h, service)
	reg := examples()[2].op
	first := requestWire(t, client, reg)
	bad := bytes.Clone(first)
	bad[len(bad)-1] ^= 1
	_, err := j.openRequest(bad, nil, noCommit)
	a.ErrorIs(err, errTag)
	a.Zero(service.ch.rx)
	_, err = j.openRequest(first, nil, denied(reg, 6))
	a.NoError(err)
	before := j.creates
	invalid := seal(t, client, []byte{opRegister})
	_, err = j.openRequest(invalid, nil, noCommit)
	a.ErrorIs(err, errOperation)
	a.EqualValues(2, service.ch.rx.records)
	a.Equal(before, j.creates)
	reg.create++
	reg.operation++
	_, err = j.openRequest(requestWire(t, client, reg), nil, noCommit)
	a.ErrorIs(err, errClosed)
	a.Nil(service.ch.keys)
	a.Equal(before, j.creates)
	a.Equal(1, h.count)
	j.retire()
	a.Zero(h.count)
}

func TestJournalGlobalEviction(t *testing.T) {
	a := require.New(t)
	limits := testLimits()
	limits.idle = 10
	now, _, service := pairRecords(t, limits)
	_, _, other := pairRecords(t, testLimits())
	cfg := historyCaps()
	cfg.results = 1
	h := testHistory(t, cfg)
	left, right := testJournal(t, h, service), testJournal(t, h, other)
	reg := examples()[2].op
	for _, j := range []*channelJournal{left, right} {
		_, err := j.apply(now.Now(), reg, nil, denied(reg, 4))
		a.NoError(err)
	}
	a.Zero(left.recent.Len())
	a.Equal(1, right.recent.Len())
	got, err := left.apply(now.Now(), reg, nil, noCommit)
	a.NoError(err)
	a.EqualValues(unknown, got.body.reason)
	a.Equal(2, h.count)
	foreign := &serial{journal: left, origin: reg, ref: examples()[3].op.ref, number: 1}
	_, err = right.apply(now.Now(), examples()[5].op, foreign, noCommit)
	a.ErrorIs(err, errAssociation)
	now.move(time.Duration(limits.idle) * time.Second)
	_, err = left.apply(now.Now(), reg, nil, noCommit)
	a.ErrorIs(err, errExpired)
	a.Nil(left.channel.keys)
	left.retire()
	a.Equal(1, h.count)
	a.Equal(1, h.recent.Len())
}

func TestJournalTerminalMatch(t *testing.T) {
	a := require.New(t)
	now, _, service := pairRecords(t, testLimits())
	h := testHistory(t, historyCaps())
	j := testJournal(t, h, service)
	reg, match := examples()[2].op, examples()[7].op
	got, err := j.apply(now.Now(), reg, nil, func() (operation, error) {
		return match, nil
	})
	a.NoError(err)
	a.Equal(match, got.body)
	a.Equal(1, h.count)
	a.Zero(h.recent.Len())
	// The registry handles the match until its own deadline. Once
	// that result is removed even an exact retry cannot reopen it.
	got, err = j.apply(now.Now().Add(matchWait), reg, nil, noCommit)
	a.NoError(err)
	a.Equal(refusalFor(reg.opTuple, unknown), got.body)
}
