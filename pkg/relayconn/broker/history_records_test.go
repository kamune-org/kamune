package broker

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// One synthetic owner with exclusive use of the journal. The channel
// may already have retired when openLocked returns the last plaintext.
func (j *v3Journal) openRequest(
	wire []byte, live *v3Serial, commit func() (v3Operation, error),
) (v3Outcome, error) {
	c := j.channel
	c.mu.Lock()
	defer c.mu.Unlock()
	body, err := c.openLocked(c.route, wire)
	if err != nil {
		return v3Outcome{}, err
	}
	defer clear(body)
	op, err := decodeOperationV3(body, v3C2S, 0)
	if err != nil {
		return v3Outcome{}, err
	}
	return j.apply(c.clock.Now(), op, live, commit)
}

func requestWireV3(t testing.TB, client v3Records, op v3Operation) []byte {
	t.Helper()
	b, err := op.encode(v3C2S, op.use)
	require.New(t).NoError(err)
	return sealV3(t, client, b)
}

func outcomeWireV3(t testing.TB, service v3Records, out v3Outcome) []byte {
	t.Helper()
	b, err := out.body.encode(v3S2C, out.use)
	require.New(t).NoError(err)
	return sealV3(t, service, b)
}

func TestV3JournalFreshRecord(t *testing.T) {
	a := require.New(t)
	now, client, service := pairRecordsV3(t, capsV3())
	h := historyV3(t, historyCapsV3())
	j := journalV3(t, h, service)
	ops := examplesV3()
	reg, ack, refresh, withdraw := ops[2].op, ops[3].op, ops[5].op, ops[6].op
	var live *v3Serial
	var commits int
	next := uint64(1)
	exchange := func(request, reply v3Operation) {
		t.Helper()
		req := requestWireV3(t, client, request)
		start := now.Now()
		priorCommits := commits
		commit := func() (v3Operation, error) {
			commits++
			if reply.kind == v3Registered && request.kind == v3Register {
				live = &v3Serial{journal: j, origin: request, ref: reply.ref, number: 1}
			}
			if reply.kind == v3Withdrawn {
				live = nil
			}
			return reply, nil
		}
		first, err := j.openRequest(req, live, commit)
		a.NoError(err)
		a.Equal(reply, first.body)
		a.Equal(start, first.committed)
		lost := outcomeWireV3(t, service, first)
		for range 64 {
			next++
			other := reg
			other.create, other.operation = next, next+500
			got, err := j.openRequest(requestWireV3(t, client, other), nil, deniedV3(other, 3))
			a.NoError(err)
			raw := outcomeWireV3(t, service, got)
			openedV3(t, client, raw, operationBytesV3(t, got.body, got.use))
		}
		now.move(time.Second)
		// Both original records have fallen out of their windows.
		refusedV3(t, client, client.ch.route, lost, errV3Replay)
		_, err = j.openRequest(req, live, commit)
		a.ErrorIs(err, errV3Replay)
		fresh := requestWireV3(t, client, request)
		a.NotEqual(req, fresh)
		got, err := j.openRequest(fresh, live, commit)
		a.NoError(err)
		a.Equal(first, got)
		resealed := outcomeWireV3(t, service, got)
		a.False(bytes.Equal(lost, resealed))
		openedV3(t, client, resealed, operationBytesV3(t, reply, got.use))
		a.Equal(priorCommits+1, commits)
	}
	exchange(reg, ack)
	ack.v3Tuple = refresh.v3Tuple
	exchange(refresh, ack)
	exchange(withdraw, ops[11].op)
	a.Nil(live)
	reg.create, reg.operation = next+1, 4
	next++
	exchange(reg, refusalV3(reg.v3Tuple, 6))
	a.Equal(4, commits)
	a.Equal(260, h.count)
}

func operationBytesV3(t testing.TB, op v3Operation, use byte) []byte {
	t.Helper()
	b, err := op.encode(v3S2C, use)
	require.New(t).NoError(err)
	return b
}

func TestV3JournalRecordBoundary(t *testing.T) {
	a := require.New(t)
	limits := capsV3()
	limits.records = 3
	_, client, service := pairRecordsV3(t, limits)
	h := historyV3(t, historyCapsV3())
	j := journalV3(t, h, service)
	reg := examplesV3()[2].op
	first := requestWireV3(t, client, reg)
	bad := bytes.Clone(first)
	bad[len(bad)-1] ^= 1
	_, err := j.openRequest(bad, nil, noCommitV3)
	a.ErrorIs(err, errV3Tag)
	a.Zero(service.ch.rx)
	_, err = j.openRequest(first, nil, deniedV3(reg, 6))
	a.NoError(err)
	before := j.creates
	invalid := sealV3(t, client, []byte{v3Register})
	_, err = j.openRequest(invalid, nil, noCommitV3)
	a.ErrorIs(err, errV3Operation)
	a.EqualValues(2, service.ch.rx.records)
	a.Equal(before, j.creates)
	reg.create++
	reg.operation++
	_, err = j.openRequest(requestWireV3(t, client, reg), nil, noCommitV3)
	a.ErrorIs(err, errV3Closed)
	a.Nil(service.ch.keys)
	a.Equal(before, j.creates)
	a.Equal(1, h.count)
	j.retire()
	a.Zero(h.count)
}

func TestV3JournalGlobalEviction(t *testing.T) {
	a := require.New(t)
	limits := capsV3()
	limits.idle = 10
	now, _, service := pairRecordsV3(t, limits)
	_, _, other := pairRecordsV3(t, capsV3())
	cfg := historyCapsV3()
	cfg.results = 1
	h := historyV3(t, cfg)
	left, right := journalV3(t, h, service), journalV3(t, h, other)
	reg := examplesV3()[2].op
	for _, j := range []*v3Journal{left, right} {
		_, err := j.apply(now.Now(), reg, nil, deniedV3(reg, 4))
		a.NoError(err)
	}
	a.Zero(left.recent.Len())
	a.Equal(1, right.recent.Len())
	got, err := left.apply(now.Now(), reg, nil, noCommitV3)
	a.NoError(err)
	a.EqualValues(v3Unknown, got.body.reason)
	a.Equal(2, h.count)
	foreign := &v3Serial{journal: left, origin: reg, ref: examplesV3()[3].op.ref, number: 1}
	_, err = right.apply(now.Now(), examplesV3()[5].op, foreign, noCommitV3)
	a.ErrorIs(err, errV3Association)
	now.move(time.Duration(limits.idle) * time.Second)
	_, err = left.apply(now.Now(), reg, nil, noCommitV3)
	a.ErrorIs(err, errV3Expired)
	a.Nil(left.channel.keys)
	left.retire()
	a.Equal(1, h.count)
	a.Equal(1, h.recent.Len())
}

func TestV3JournalTerminalMatch(t *testing.T) {
	a := require.New(t)
	now, _, service := pairRecordsV3(t, capsV3())
	h := historyV3(t, historyCapsV3())
	j := journalV3(t, h, service)
	reg, match := examplesV3()[2].op, examplesV3()[7].op
	got, err := j.apply(now.Now(), reg, nil, func() (v3Operation, error) {
		return match, nil
	})
	a.NoError(err)
	a.Equal(match, got.body)
	a.Equal(1, h.count)
	a.Zero(h.recent.Len())
	// The registry handles the match until its own deadline. Once
	// that result is removed even an exact retry cannot reopen it.
	got, err = j.apply(now.Now().Add(v3MatchWait), reg, nil, noCommitV3)
	a.NoError(err)
	a.Equal(refusalV3(reg.v3Tuple, v3Unknown), got.body)
}
