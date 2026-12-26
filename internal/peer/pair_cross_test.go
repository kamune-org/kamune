package peer

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func pairWire(t testing.TB, m pairPayload) []byte {
	t.Helper()
	raw, err := m.encode()
	a := require.New(t)
	a.NoError(err)
	return raw
}

func TestPairCrossOneChannel(t *testing.T) {
	for _, proposalFirst := range []bool{true, false} {
		a := require.New(t)
		lo, hi := pairFresh(t)
		proposal := askPair(t, lo, establishPair)
		request := askPair(t, hi, establishPair)
		a.Same(request.attempt, askPair(t, hi, establishPair).attempt)
		a.Nil(askPair(t, hi, establishPair).send)
		if proposalFirst {
			// Relay the already issued request only after the proposal
			// has been processed. A queued local send is stale by then.
			y := transmitPair(t, proposal.send, hi).attempt
			a.ErrorIs(request.send.send(), ErrPairStale)
			operation(t, hi, lo, pairing, request.send.raw, nil)
			a.Same(y, hi.pair.slot.selected)
		} else {
			a.Nil(transmitPair(t, request.send, lo))
			transmitPair(t, proposal.send, hi)
		}
		x, y := lo.pair.slot.selected, hi.pair.slot.selected
		a.Same(proposal.attempt, x)
		a.True(request.attempt.ended)
		a.Equal(request.attempt.deadline, y.deadline)
		xend, yend := x.deadline, y.deadline
		operation(t, hi, lo, pairing, request.send.raw, nil)
		operation(t, lo, hi, pairing, proposal.send.raw, nil)
		a.Same(x, askPair(t, lo, establishPair).attempt)
		a.Same(y, askPair(t, hi, establishPair).attempt)
		a.Equal(xend, x.deadline)
		a.Equal(yend, y.deadline)
		proveBoth(t, x, y)
		operation(t, hi, lo, pairing, y.proofs[1].raw, nil)
		operation(t, lo, hi, pairing, x.proofs[0].raw, nil)
		w := confirmOne(t, y, x)
		operation(t, hi, lo, pairing, w.raw, nil)
		confirmOne(t, x, y)
		a.NoError(x.commit())
		a.NoError(y.commit())
	}
}

func TestPairContendersAcrossCarriers(t *testing.T) {
	for _, relayWins := range []bool{true, false} {
		for _, busyFirst := range []bool{true, false} {
			a := require.New(t)
			left, right := pairTestPeers(t)
			lo, hi := pairConnect(t, left, right, pairingCases()[0], tcpStreams)
			l2, h2 := pairConnect(t, left, right, pairingCases()[1], relayMessages)
			if relayWins {
				lo, hi, l2, h2 = l2, h2, lo, hi
			}
			a.NotEqual(lo.attached.side, l2.attached.side)
			a.NotEqual(lo.exporter, l2.exporter)
			a.Same(lo.pair.slot, l2.pair.slot)
			// Requests are both in flight before the winner is known.
			contender := askPair(t, h2, establishPair)
			request := askPair(t, hi, establishPair)
			proposal := transmitPair(t, request.send, lo)
			x := proposal.attempt
			end := x.deadline
			busy := transmitPair(t, contender.send, l2)
			a.Equal(pairBusy, busy.result)
			a.Nil(busy.attempt)
			deliverBusy := func() {
				outcome := transmitPair(t, busy.send, h2)
				a.Equal(pairBusy, outcome.result)
				a.True(contender.attempt.ended)
				a.ErrorIs(contender.attempt.err, ErrPairRefused)
			}
			if busyFirst {
				deliverBusy()
			}
			y := transmitPair(t, proposal.send, hi).attempt
			if !busyFirst {
				deliverBusy()
			}
			a.Same(x, lo.pair.slot.selected)
			a.Same(y, hi.pair.slot.selected)
			a.Equal(end, x.deadline)
			a.Zero(left.book.revision)
			a.Zero(right.book.revision)
			a.Equal(x.binding.generation, y.binding.generation)
			a.Empty(left.commits)
			a.Empty(right.commits)
			// The same generation on a different session is unrelated.
			cancel := pairPayload{code: pairCancellation, generation: x.binding.generation}
			operation(t, h2, l2, pairing, pairWire(t, cancel), ErrPairStale)
			proveBoth(t, x, y)
			confirmBoth(t, x, y)
			a.NoError(x.commit())
			a.NoError(y.commit())
			a.Equal(lo.attached, left.commits[0].attachment)
			a.Equal(hi.attached, right.commits[0].attachment)
			a.Equal(left.commits[0].root, right.commits[0].root)
			a.EqualValues(1, left.book.revision)
			a.EqualValues(1, right.book.revision)
			_, err := l2.pair.ask(establishPair)
			a.ErrorIs(err, ErrPairStale)
			checkChat(t, lo, hi)
			checkChat(t, l2, h2)
		}
	}
}

func TestPairCancellationCrossesProposal(t *testing.T) {
	for _, before := range []bool{true, false} {
		a := require.New(t)
		lo, hi := pairFresh(t)
		q := askPair(t, hi, establishPair)
		proposal := transmitPair(t, q.send, lo)
		x := proposal.attempt
		zero, err := q.attempt.cancel()
		a.NoError(err)
		a.True(q.attempt.ended)
		a.Equal(pairWire(t, pairPayload{code: pairCancellation}), zero.raw)
		if before {
			// The zero cancellation is too late to affect a generation.
			sent := asyncSend(zero.send)
			rec, err := lo.read(false)
			a.ErrorIs(err, ErrPairStale)
			a.Zero(rec)
			a.NoError(<-sent)
			a.Same(x, lo.pair.slot.selected)
		}
		decline := transmitPair(t, proposal.send, hi)
		a.Equal(pairDeclined, decline.result)
		a.Equal(pairWire(t, pairPayload{code: pairOutcome, generation: x.binding.generation, result: pairDeclined}), decline.send.raw)
		if !before {
			a.ErrorIs(zero.send(), ErrPairStale)
		}
		out := transmitPair(t, decline.send, lo)
		a.Equal(pairDeclined, out.result)
		a.False(out.canceled)
		a.Nil(lo.pair.slot.selected)
		a.Nil(hi.pair.slot.selected)
		a.ErrorIs(x.err, ErrPairRefused)
		a.ErrorIs(q.attempt.err, context.Canceled)
		_, err = hi.pair.ask(establishPair)
		a.ErrorIs(err, ErrPairStale)
		checkChat(t, hi, lo)
	}
}

func TestPairSelectedRejectsStaleAndWrongRole(t *testing.T) {
	a := require.New(t)
	lo, hi := pairFresh(t)
	x, y := selectBoth(t, lo, hi, establishPair, true)
	old := x.binding.generation
	old[1] ^= 1
	for _, tc := range []struct {
		from, to records
		msg      pairPayload
		err      error
	}{
		{hi, lo, pairPayload{code: pairProposal, generation: old, intent: establishPair}, ErrPairState},
		{lo, hi, pairPayload{code: pairRequest, intent: establishPair}, ErrPairState},
		{hi, lo, pairPayload{code: pairRequest, intent: replacePair}, ErrPairState},
		{lo, hi, pairPayload{code: pairProposal, generation: old, intent: establishPair}, ErrPairState},
		{lo, hi, pairPayload{code: pairProposal, generation: x.binding.generation, intent: replacePair}, ErrPairState},
		{lo, hi, pairPayload{code: pairOutcome, result: pairBusy, generation: x.binding.generation}, ErrPairStale},
		{lo, hi, pairPayload{code: pairOutcome, result: pairBusy}, ErrPairStale},
		{hi, lo, pairPayload{code: pairOutcome, result: pairDeclined, generation: old}, ErrPairStale},
		{lo, hi, pairPayload{code: pairCancellation}, ErrPairStale},
		{hi, lo, pairPayload{code: pairCancellation, generation: old}, ErrPairStale},
		{lo, hi, pairPayload{code: pairConfirmation, generation: old, signer: pairLo, body: make([]byte, 64)}, ErrPairStale},
	} {
		operation(t, tc.from, tc.to, pairing, pairWire(t, tc.msg), tc.err)
		a.Same(x, lo.pair.slot.selected)
		a.Same(y, hi.pair.slot.selected)
	}
	for _, raw := range [][]byte{nil, {0xff}, {1, 3}, {2, 0}, append([]byte{3}, old[:]...)} {
		operation(t, hi, lo, pairing, raw, ErrPairPayload)
		a.Same(x, lo.pair.slot.selected)
	}
	proveBoth(t, x, y)
	confirmBoth(t, x, y)
	a.NoError(x.commit())
	a.NoError(y.commit())
}

func TestPairKCP(t *testing.T) {
	a := require.New(t)
	left, right := pairTestPeers(t)
	lo, hi := pairConnect(t, left, right, pairingCases()[1], kcpStreams)
	x, y := selectBoth(t, lo, hi, establishPair, false)
	proveBoth(t, x, y)
	confirmBoth(t, x, y)
	a.NoError(x.commit())
	a.NoError(y.commit())
	a.Equal(left.commits[0].root, right.commits[0].root)
	checkChat(t, lo, hi)
}
