package peer

import (
	"bytes"
	"context"
	"crypto/sha512"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
)

func TestPairInnerProofFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"missing-ed", ErrPairPayload}, {"missing-ml", ErrPairPayload},
		{"bad-ed", peercred.ErrProof}, {"bad-ml", peercred.ErrProof},
		{"wrong-signer", ErrPairPayload}, {"operation", peercred.ErrProof},
		{"version", peercred.ErrProof}, {"identity", peercred.ErrProof},
		{"generation", peercred.ErrProof}, {"connection", peercred.ErrProof},
		{"handshake", peercred.ErrProof}, {"reissued", ErrPairPayload},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, hiFirst := range []bool{true, false} {
				a := require.New(t)
				left, right := pairTestPeers(t)
				lo, hi := pairConnect(t, left, right, pairingCases()[0], pairPipes)
				x, y := selectBoth(t, lo, hi, establishPair, hiFirst)
				if hiFirst {
					x, y = y, x
				}
				from, to := x.link.conn, y.link.conn
				auth := approvePair(t, x)
				raw := bytes.Clone(auth.raw)
				sign := from.local.SignPairLo
				if hiFirst {
					sign = from.local.SignPairHi
				}
				var err error
				switch tc.name {
				case "missing-ed":
					raw = append(raw[:34], raw[98:]...)
				case "missing-ml":
					raw = raw[:98]
				case "bad-ed":
					raw[34] ^= 1
				case "bad-ml":
					raw[98] ^= 1
				case "wrong-signer":
					raw[33] = byte(y.link.position)
				case "handshake":
					sig, err := from.local.SignInitiator(x.binding.commitment)
					a.NoError(err)
					copy(raw[34:], sig)
				case "reissued":
					transmitPair(t, auth, to)
					raw, err = x.binding.authorize(from.local, x.link.position)
					a.NoError(err)
					a.NotEqual(auth.raw, raw)
				default:
					p := bytes.Clone(x.binding.p)
					op := byte(establishPair)
					final := from.attached.final
					switch tc.name {
					case "operation":
						op = byte(replacePair)
					case "version":
						p[0] = 2
					case "identity":
						p[1986] ^= 1
					case "generation":
						p[len(p)-1] ^= 1
					case "connection":
						other, _ := pairConnect(t, left, right, pairingCases()[1], pairPipes)
						final = other.attached.final
						a.NotEqual(from.attached.final, final)
					default:
						t.Fatal("unknown change")
					}
					changed := append(domain.PairCommitment.Prefix(), op)
					changed = append(append(changed, p...), final[:]...)
					sig, err := sign(sha512.Sum512(changed))
					a.NoError(err)
					copy(raw[34:], sig)
				}
				operation(t, from, to, pairing, raw, tc.want)
				a.ErrorIs(y.err, tc.want)
				a.Nil(y.link.slot.selected)
				a.Nil(y.candidate.root)
				a.Empty(left.commits)
				a.Empty(right.commits)
				_, err = y.offerApproval()
				a.ErrorIs(err, tc.want)
				_, err = to.pair.ask(establishPair)
				a.ErrorIs(err, ErrPairStale)
				a.True(to.attached.pin.ValidFor(to.local))
			}
		})
	}
}

func TestPairConfirmationFailure(t *testing.T) {
	for _, name := range []string{"early", "queued-only", "mac", "signer", "truncated", "outcome"} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			lo, hi := pairFresh(t)
			x, y := selectBoth(t, lo, hi, establishPair, false)
			gen := x.binding.generation
			fake := pairWire(t, pairPayload{code: pairConfirmation, signer: pairHi, generation: gen, body: make([]byte, 64)})
			want := ErrPairState
			switch name {
			case "early":
			case "queued-only":
				transmitPair(t, approvePair(t, y), lo)
				approvePair(t, x)
			default:
				proveBoth(t, x, y)
				w, err := y.confirm()
				a.NoError(err)
				fake = bytes.Clone(w.raw)
				want = ErrPairPayload
				switch name {
				case "mac":
					fake[len(fake)-1] ^= 1
					want = ErrPairConfirm
				case "signer":
					fake[33] = byte(pairLo)
				case "truncated":
					fake = fake[:97]
				case "outcome":
					fake = append(append([]byte{5}, gen[:]...), 5)
				}
			}
			root := x.candidate.root
			operation(t, hi, lo, pairing, fake, want)
			a.ErrorIs(x.err, want)
			a.Nil(x.candidate.root)
			if root != nil {
				a.Equal(make([]byte, 64), root)
			}
			a.Nil(lo.pair.slot.selected)
			a.ErrorIs(x.commit(), ErrPairState)
			a.True(lo.attached.pin.ValidFor(lo.local))
		})
	}
}

func TestPairRejectedBeforeSelection(t *testing.T) {
	a := require.New(t)
	from, to := connected(t)
	raw := pairWire(t, pairPayload{code: pairRequest, intent: establishPair})
	a.ErrorIs(from.send(pairing, raw), ErrPairState)
	a.Zero(from.out.count)
	operation(t, from, to, pairing, raw, ErrPairState)

	left, right := pairTestPeers(t)
	lo, hi := pairConnect(t, left, right, pairingCases()[2], pairPipes)
	wrong, err := lo.pair.ask(establishPair)
	a.NoError(err)
	a.Equal(pairDeclined, wrong.result)
	a.Nil(wrong.send)
	old := generation{23}
	// A retained ownership record for the same pair, independent of
	// the current session and its two authenticated generations.
	right.states[attachment{pin: hi.attached.pin, id: exampleID}] = pairStatus{generation: old}
	for _, gen := range []generation{old, lo.attached.req.generation, lo.attached.result.generation} {
		payload := pairPayload{code: pairProposal, intent: replacePair, generation: gen}
		operation(t, lo, hi, pairing, pairWire(t, payload), ErrPairStale)
		a.Nil(hi.pair.slot.selected)
		a.Zero(right.book.revision)
	}
	x, y := selectBoth(t, lo, hi, replacePair, false)
	q, err := y.offerApproval()
	a.NoError(err)
	decline, err := q.decide(false)
	a.NoError(err)
	out := transmitPair(t, decline, lo)
	a.Equal(pairDeclined, out.result)
	a.ErrorIs(x.err, ErrPairRefused)
	a.ErrorIs(y.err, ErrPairRefused)
	a.Empty(left.commits)
	a.Empty(right.commits)
	checkChat(t, lo, hi)
}

func TestPairPreservesMatchingRecord(t *testing.T) {
	a := require.New(t)
	left, right := pairTestPeers(t)
	tc := pairingCases()[0]
	tc.req.generation = generation{33}
	tc.d.generation = tc.req.generation
	lo, hi := pairConnect(t, left, right, tc, pairPipes)
	for _, intent := range []pairIntent{establishPair, replacePair} {
		for _, peer := range []records{lo, hi} {
			step, err := peer.pair.ask(intent)
			a.NoError(err)
			a.Equal(pairAlready, step.result)
			a.Nil(step.attempt)
			a.Nil(step.send)
		}
		for _, msg := range []pairPayload{
			{code: pairRequest, intent: intent},
			{code: pairProposal, intent: intent, generation: generation{44}},
		} {
			sender, receiver := hi, lo
			if msg.code == pairProposal {
				sender, receiver = lo, hi
			}
			// Use a real record but construct the unexpected operation at
			// the sender below its local preflight.
			raw := pairWire(t, msg)
			err := sender.send(pairing, raw)
			a.ErrorIs(err, ErrPairState)
			plain, err := sender.out.prepare(sender.local, pairing, raw, time.Now())
			a.NoError(err)
			wire, err := sender.out.seal(plain)
			a.NoError(err)
			delivered := asyncSend(func() error { return writeFrame(sender.wire, wire) })
			rec, err := receiver.read(true)
			a.NoError(err)
			a.NoError(<-delivered)
			step := rec.pair
			a.NotNil(step)
			a.Equal(pairAlready, step.result)
			a.Equal(pairWire(t, pairPayload{code: pairOutcome, result: pairAlready, generation: msg.generation}), step.send.raw)
			done := asyncSend(step.send.send)
			_, err = sender.read(false)
			a.ErrorIs(err, ErrPairStale)
			a.NoError(<-done)
			a.EqualValues(0, receiver.pair.book.revision)
			a.Nil(receiver.pair.slot.selected)
		}
	}
	a.Nil(lo.pair.slot.selected)
	a.Nil(hi.pair.slot.selected)
	a.Empty(left.commits)
	a.Empty(right.commits)
	checkChat(t, hi, lo)
}

func TestPairInterruptEachStage(t *testing.T) {
	for _, name := range []string{"request", "proposal", "authorization", "both", "one-sent", "one-received", "cancel-after-mutual"} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			left, right := pairTestPeers(t)
			lo, hi := pairConnect(t, left, right, pairingCases()[0], pairPipes)
			if name == "request" {
				req := askPair(t, hi, establishPair)
				hi.interrupt()
				a.ErrorIs(req.attempt.err, ErrRetired)
				a.Zero(right.book.revision)
				return
			}
			x, y := selectBoth(t, lo, hi, establishPair, false)
			switch name {
			case "proposal":
			case "authorization":
				transmitPair(t, approvePair(t, x), hi)
			default:
				proveBoth(t, x, y)
				switch name {
				case "one-sent":
					confirmOne(t, x, y)
				case "one-received":
					confirmOne(t, y, x)
				case "cancel-after-mutual":
					confirmBoth(t, x, y)
				}
			}
			root := x.candidate.root
			if name == "cancel-after-mutual" {
				cancel, err := x.cancel()
				a.NoError(err)
				a.True(transmitPair(t, cancel, hi).canceled)
				a.ErrorIs(x.err, context.Canceled)
				a.ErrorIs(y.err, ErrPairRefused)
				checkChat(t, lo, hi)
			} else {
				lo.interrupt()
				hi.interrupt()
				a.ErrorIs(x.err, ErrRetired)
				a.ErrorIs(y.err, ErrRetired)
			}
			a.Nil(x.candidate.root)
			a.Nil(y.candidate.root)
			if root != nil {
				a.Equal(make([]byte, 64), root)
			}
			a.Error(x.commit())
			a.Error(y.commit())
			a.Empty(left.commits)
			a.Empty(right.commits)
		})
	}
}
