package peer

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func pairSamples() []pairPayload {
	g := generation{1, 2, 3, 31: 4}
	return []pairPayload{
		{code: pairRequest, intent: establishPair},
		{code: pairRequest, intent: replacePair},
		{code: pairProposal, intent: establishPair, generation: g},
		{code: pairProposal, intent: replacePair, generation: g},
		{code: pairAuthorization, generation: g, signer: pairLo, body: bytes.Repeat([]byte{2}, 3373)},
		{code: pairAuthorization, generation: g, signer: pairHi, body: make([]byte, 3373)},
		{code: pairConfirmation, generation: g, signer: pairLo, body: bytes.Repeat([]byte{3}, 64)},
		{code: pairConfirmation, generation: g, signer: pairHi, body: make([]byte, 64)},
		{code: pairOutcome, result: pairDeclined, generation: g},
		{code: pairOutcome, result: pairBusy},
		{code: pairOutcome, result: pairAlready},
		{code: pairOutcome, result: pairStale, generation: g},
		{code: pairCancellation, generation: g},
		{code: pairCancellation},
	}
}

func TestPairPayload(t *testing.T) {
	a := require.New(t)
	sizes := []int{0, 2, 34, 3407, 98, 34, 33}
	bad := func(raw []byte) {
		t.Helper()
		got, err := parsePairPayload(raw)
		a.ErrorIs(err, ErrPairPayload)
		a.Zero(got)
	}
	for _, m := range pairSamples() {
		raw, err := m.encode()
		a.NoError(err)
		a.Len(raw, sizes[m.code])
		got, err := parsePairPayload(raw)
		a.NoError(err)
		a.Equal(m, got)
		for n := range len(raw) {
			bad(raw[:n])
		}
		bad(append(bytes.Clone(raw), 0))
		for _, code := range []byte{0, 7, 255} {
			bad(append([]byte{code}, raw[1:]...))
		}
		if m.code == pairCancellation {
			continue
		}
		offset, maxValue := 33, 2
		if m.intent != 0 {
			offset = 1
		}
		if m.code == pairOutcome {
			maxValue = 4
		}
		for i := range 256 {
			if i == 0 || i > maxValue {
				raw[offset] = byte(i)
				bad(raw)
			}
		}
		if m.code != pairOutcome && m.code != pairRequest {
			raw[offset] = 1
			g := 1
			if m.code == pairProposal {
				g++
			}
			clear(raw[g : g+32])
			bad(raw)
		}
	}
	g := generation{1}
	for _, m := range []pairPayload{
		{}, {code: 7}, {code: pairRequest}, {code: pairProposal, intent: establishPair},
		{code: pairRequest, intent: establishPair, generation: g},
		{code: pairProposal, intent: 3, generation: g},
		{code: pairProposal, intent: replacePair, generation: g, result: pairBusy},
		{code: pairAuthorization, signer: 3, generation: g, body: make([]byte, 3373)},
		{code: pairAuthorization, signer: pairLo, generation: g, body: make([]byte, 64)},
		{code: pairConfirmation, signer: pairHi, generation: g, body: make([]byte, 3373)},
		{code: pairConfirmation, signer: pairHi, body: make([]byte, 64)},
		{code: pairOutcome}, {code: pairOutcome, result: 5}, {code: pairOutcome, result: pairBusy, signer: pairLo},
		{code: pairCancellation, result: pairStale}, {code: pairCancellation, body: []byte{1}},
	} {
		got, err := m.encode()
		a.ErrorIs(err, ErrPairPayload)
		a.Nil(got)
	}
}

func FuzzPairingPayload(f *testing.F) {
	for _, m := range pairSamples() {
		raw, err := m.encode()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte{})
	f.Add([]byte{1, 0})
	f.Add(make([]byte, 3408))
	f.Fuzz(func(t *testing.T, raw []byte) {
		a := require.New(t)
		m, err := parsePairPayload(raw)
		if err != nil {
			a.ErrorIs(err, ErrPairPayload)
			a.Zero(m)
			return
		}
		wire, err := m.encode()
		a.NoError(err)
		a.Equal(raw, wire)
	})
}
