package peer

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
)

type pairingCase struct {
	outcomeCase
	intent pairIntent
	order  pairPosition
}

func pairingCases() []pairingCase {
	fresh := request{mode: wantNew}
	first := decision{outcome: newSession}
	recovering := request{mode: wantRecovery, generation: generation{1}}
	other := decision{outcome: recovery, generation: generation{2}}
	return []pairingCase{
		{outcomeCase{"pair.establish-lo", fresh, first}, establishPair, pairLo},
		{outcomeCase{"pair.establish-hi", fresh, first}, establishPair, pairHi},
		{outcomeCase{"pair.replace-lo", recovering, other}, replacePair, pairLo},
		{outcomeCase{"pair.replace-hi", request{mode: wantRecovery}, other}, replacePair, pairHi},
	}
}

type signerVector struct {
	Input        string `json:"sign_input_hex"`
	Key          string `json:"confirmation_key_hex"`
	MAC          string `json:"mac_hex"`
	Confirmation string `json:"confirmation_hex"`
}

type pairingVector struct {
	ID    string `json:"id"`
	Input struct {
		Handshake  recording  `json:"handshake"`
		Intent     pairIntent `json:"intent,string"`
		Generation string     `json:"generation_hex"`
		Lo         string     `json:"lo_authorization_hex"`
		Hi         string     `json:"hi_authorization_hex"`
	} `json:"input"`
	Expected struct {
		Initiator pairPosition `json:"initiator_position,string"`
		Request   string       `json:"request_hex"`
		Proposal  string       `json:"proposal_hex"`
		P         string       `json:"p_hex"`
		C         string       `json:"c_hex"`
		A         string       `json:"a_hex"`
		Root      string       `json:"prk_pair_hex"`
		Lo        signerVector `json:"lo"`
		Hi        signerVector `json:"hi"`
		Decline   string       `json:"alternative_decline_hex"`
		Cancel    string       `json:"alternative_cancellation_hex"`
		Busy      string       `json:"preproposal_busy_hex"`
		Withdraw  string       `json:"preproposal_cancellation_hex"`
	} `json:"expected"`
}

// Reproduce the RFC007 exchange without passing an expected checkpoint
// to the pairing schedule. Every recording is synthetic and self-contained.
func (v *pairingVector) replay(t testing.TB, tc pairingCase) (*connectionKeys, [2]peercred.Key) {
	t.Helper()
	a := require.New(t)
	h := v.Input.Handshake
	a.Equal(tc.id+".handshake", h.ID)
	a.Len(h.Input, 10)
	req, err := tc.req.encode()
	a.NoError(err)
	a.Equal(fromHex(t, h.Expected.Request), req)
	result, err := tc.d.encode()
	a.NoError(err)
	a.Equal(fromHex(t, h.Expected.Decision), result)
	h.checkHello(t)
	h.checkKeys(t, h.replayAs(t, confirm, tc.req, tc.d))
	keys, err := h.replayAs(t, confirm, tc.req, tc.d).derive()
	a.NoError(err)
	t.Cleanup(keys.discard)
	return keys, [2]peercred.Key{h.key(t, "initiator"), h.key(t, "responder")}
}

func capturePairing(t testing.TB, tc pairingCase) pairingVector {
	t.Helper()
	a := require.New(t)
	v := pairingVector{ID: tc.id}
	in, out := &v.Input, &v.Expected
	handshake := tc.outcomeCase
	handshake.id += ".handshake"
	in.Handshake = captureOrdered(t, handshake, tc.order)
	keys, roles := v.replay(t, tc)
	gen, err := freshGeneration()
	a.NoError(err)
	in.Intent, in.Generation = tc.intent, hex.EncodeToString(gen[:])
	b, pos, err := bindPair(roles[0].Identity(), roles[1].Identity(), tc.intent, gen, keys.final)
	a.NoError(err)
	a.Equal(tc.order, pos)
	out.Initiator = pos
	out.P = hex.EncodeToString(b.p)
	out.C = hex.EncodeToString(b.commitment[:])
	encode := func(m pairPayload) string {
		raw, err := m.encode()
		a.NoError(err)
		return hex.EncodeToString(raw)
	}
	out.Request = encode(pairPayload{code: pairRequest, intent: tc.intent})
	out.Proposal = encode(pairPayload{code: pairProposal, intent: tc.intent, generation: gen})
	out.Decline = encode(pairPayload{code: pairOutcome, result: pairDeclined, generation: gen})
	out.Cancel = encode(pairPayload{code: pairCancellation, generation: gen})
	out.Busy = encode(pairPayload{code: pairOutcome, result: pairBusy})
	out.Withdraw = encode(pairPayload{code: pairCancellation})

	var auth [2]verifiedAuthorization
	for i, key := range roles {
		if i == 1 {
			pos = pos.other()
		}
		raw, err := b.authorize(key, pos)
		a.NoError(err)
		auth[pos-1], err = b.verify(pos, raw)
		a.NoError(err)
	}
	// ML-DSA signing is randomized. Save the complete authorizations as
	// inputs and never regenerate them when constructing A or replaying.
	in.Lo, in.Hi = hex.EncodeToString(auth[0].raw), hex.EncodeToString(auth[1].raw)
	c, err := b.derive(keys.exporter, auth)
	a.NoError(err)
	defer c.discard()
	out.A, out.Root = hex.EncodeToString(c.a[:]), hex.EncodeToString(c.root)
	for i, signer := range []*signerVector{&out.Lo, &out.Hi} {
		p := pairPosition(i + 1)
		label := domain.PairLoSign.Prefix()
		if p == pairHi {
			label = domain.PairHiSign.Prefix()
		}
		signer.Input = hex.EncodeToString(append(label, b.commitment[:]...))
		key, err := c.confirmKey(&b, p)
		a.NoError(err)
		signer.Key = hex.EncodeToString(key)
		clear(key)
		m, err := c.confirmation(&b, p)
		a.NoError(err)
		signer.MAC = hex.EncodeToString(m.body)
		signer.Confirmation = encode(m)
	}
	return v
}

func checkPayload(t testing.TB, encoded string, want pairPayload) []byte {
	t.Helper()
	a := require.New(t)
	frozen := fromHex(t, encoded)
	got, err := parsePairPayload(frozen)
	a.NoError(err)
	a.Equal(want, got)
	wire, err := want.encode()
	a.NoError(err)
	a.Equal(frozen, wire)
	return wire
}

func (v *pairingVector) check(t testing.TB, tc pairingCase) rootExample {
	t.Helper()
	a := require.New(t)
	in, out := v.Input, v.Expected
	a.Equal(tc.id, v.ID)
	a.Equal(tc.intent, in.Intent)
	a.Equal(tc.order, out.Initiator)
	keys, roles := v.replay(t, tc)
	rawGen := fromHex(t, in.Generation)
	a.Len(rawGen, 32)
	gen := generation(rawGen)
	a.NotZero(gen)
	a.NotEqual(tc.req.generation, gen)
	a.NotEqual(tc.d.generation, gen)
	checkPayload(t, out.Request, pairPayload{code: pairRequest, intent: in.Intent})
	checkPayload(t, out.Proposal, pairPayload{code: pairProposal, intent: in.Intent, generation: gen})
	checkPayload(t, out.Decline, pairPayload{code: pairOutcome, result: pairDeclined, generation: gen})
	checkPayload(t, out.Cancel, pairPayload{code: pairCancellation, generation: gen})
	checkPayload(t, out.Busy, pairPayload{code: pairOutcome, result: pairBusy})
	checkPayload(t, out.Withdraw, pairPayload{code: pairCancellation})
	b, pos, err := bindPair(roles[0].Identity(), roles[1].Identity(), in.Intent, gen, keys.final)
	a.NoError(err)
	a.Equal(out.Initiator, pos)
	a.Len(b.p, 4005)
	a.Equal(fromHex(t, out.P), b.p)
	a.Equal(fromHex(t, out.C), b.commitment[:])
	var auth [2]verifiedAuthorization
	signers := [2]signerVector{out.Lo, out.Hi}
	for i, encoded := range []string{in.Lo, in.Hi} {
		pos := pairPosition(i + 1)
		raw := fromHex(t, encoded)
		a.Len(raw, 3407)
		m := pairPayload{code: pairAuthorization, signer: pos, generation: gen, body: raw[34:]}
		checkPayload(t, encoded, m)
		auth[i], err = b.verify(pos, raw)
		a.NoError(err)
		// Independently verify the exact signing input and component order.
		label := []string{"kamune/pair/1/lo-sign", "kamune/pair/1/hi-sign"}[i]
		msg := append(append([]byte{byte(len(label))}, label...), b.commitment[:]...)
		a.Equal(fromHex(t, signers[i].Input), msg)
		id, err := b.identities[i].MarshalBinary()
		a.NoError(err)
		a.True(ed25519.Verify(id[2:34], msg, raw[34:98]))
		ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), id[34:])
		a.NoError(err)
		a.NoError(mldsa.Verify(ml, msg, raw[98:], nil))
	}
	c, err := b.derive(keys.exporter, auth)
	a.NoError(err)
	t.Cleanup(c.discard)
	a.Equal(fromHex(t, out.A), c.a[:])
	a.Equal(fromHex(t, out.Root), c.root)
	for i, signer := range signers {
		pos := pairPosition(i + 1)
		key, err := c.confirmKey(&b, pos)
		a.NoError(err)
		a.Equal(fromHex(t, signer.Key), key)
		clear(key)
		m, err := c.confirmation(&b, pos)
		a.NoError(err)
		a.Equal(fromHex(t, signer.MAC), m.body)
		raw := checkPayload(t, signer.Confirmation, m)
		a.Len(raw, 98)
		inbound, err := parsePairPayload(fromHex(t, signer.Confirmation))
		a.NoError(err)
		a.NoError(c.check(&b, pos, inbound))
	}
	return rootExample{source: tc.id, keys: keys, roles: roles, gen: gen, pair: c.root}
}

func TestPairingVectors(t *testing.T) {
	a := require.New(t)
	cases := pairingCases()
	frozen := readVectors(t, "pairing", func() []pairingVector {
		list := make([]pairingVector, len(cases))
		for i, tc := range cases {
			list[i] = capturePairing(t, tc)
			list[i].check(t, tc)
		}
		return list
	})
	a.Len(frozen, len(cases))
	for i, tc := range cases {
		t.Run(tc.id, func(t *testing.T) { frozen[i].check(t, tc) })
	}
}
