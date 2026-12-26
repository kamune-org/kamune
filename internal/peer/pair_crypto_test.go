package peer

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

func sortedKeys(t testing.TB) (peercred.Key, peercred.Key) {
	t.Helper()
	a := require.New(t)
	x, y := freshKey(t), freshKey(t)
	xb, err := x.Identity().MarshalBinary()
	a.NoError(err)
	yb, err := y.Identity().MarshalBinary()
	a.NoError(err)
	if bytes.Compare(xb, yb) < 0 {
		return x, y
	}
	return y, x
}

func TestPairBindingOrder(t *testing.T) {
	a := require.New(t)
	x, y := sortedKeys(t)
	lo, hi := x.Identity(), y.Identity()
	gen, err := freshGeneration()
	a.NoError(err)
	other, err := freshGeneration()
	a.NoError(err)
	a.NotZero(gen)
	a.NotEqual(gen, other)
	final := sha512.Sum512([]byte("transcript"))
	b, pos, err := bindPair(lo, hi, establishPair, gen, final)
	a.NoError(err)
	a.Equal(pairLo, pos)
	rev, pos, err := bindPair(hi, lo, establishPair, gen, final)
	a.NoError(err)
	a.Equal(pairHi, pos)
	a.Equal(b, rev)
	a.Equal([]byte{3, 1, 1}, b.p[:3])
	a.Equal(gen[:], b.p[3973:])
	for _, tc := range []struct {
		l, r attest.PublicIdentity
		i    pairIntent
		g    generation
	}{
		{lo, lo, establishPair, gen}, {attest.PublicIdentity{}, hi, establishPair, gen},
		{lo, attest.PublicIdentity{}, replacePair, gen}, {lo, hi, 0, gen},
		{lo, hi, 3, gen}, {lo, hi, establishPair, generation{}},
	} {
		got, pos, err := bindPair(tc.l, tc.r, tc.i, tc.g, final)
		a.Error(err)
		a.Zero(got)
		a.Zero(pos)
	}

	// Two synthetic identities with the same Ed25519 key must still
	// sort deterministically by the ML-DSA bytes.
	l, err := lo.MarshalBinary()
	a.NoError(err)
	h, err := hi.MarshalBinary()
	a.NoError(err)
	composite, err := attest.NewPublicIdentity(l[2:34], h[34:])
	a.NoError(err)
	pos, err = pairOrder(lo, composite)
	a.NoError(err)
	a.Equal(bytes.Compare(l[34:], h[34:]) < 0, pos == pairLo)
}

func TestPairProofScope(t *testing.T) {
	a := require.New(t)
	lo, hi := sortedKeys(t)
	keys := [2]peercred.Key{lo, hi}
	gen := generation{1}
	final := [64]byte{1}
	b, _, err := bindPair(lo.Identity(), hi.Identity(), establishPair, gen, final)
	a.NoError(err)
	foreign := freshKey(t)
	wrongVersion := bytes.Clone(b.p)
	wrongVersion[0] = 2
	prefix := append(domain.PairCommitment.Prefix(), byte(establishPair))
	badC := sha512.Sum512(append(append(prefix, wrongVersion...), final[:]...))
	for i, key := range keys {
		pos := pairPosition(i + 1)
		other := 3 - pos
		for _, incorrect := range []pairPosition{0, other, 3} {
			wire, err := b.authorize(key, incorrect)
			a.ErrorIs(err, ErrPairState)
			a.Nil(wire)
		}
		raw, err := b.authorize(key, pos)
		a.NoError(err)
		_, err = b.verify(other, raw)
		a.ErrorIs(err, ErrPairPayload)
		for _, field := range []int{0, 1, 32, 33, 34, 97, 98, 3406} {
			wrong := bytes.Clone(raw)
			wrong[field] ^= 1
			proof, err := b.verify(pos, wrong)
			a.Zero(proof)
			if field < 34 {
				a.ErrorIs(err, ErrPairPayload)
			} else {
				a.ErrorIs(err, peercred.ErrProof)
			}
		}
		for _, tc := range []struct {
			other  attest.PublicIdentity
			intent pairIntent
			final  [64]byte
		}{
			{keys[1-i].Identity(), replacePair, final},
			{keys[1-i].Identity(), establishPair, [64]byte{2}},
			{foreign.Identity(), establishPair, final},
		} {
			wrong, signer, err := bindPair(key.Identity(), tc.other, tc.intent, gen, tc.final)
			a.NoError(err)
			wire, err := wrong.authorize(key, signer)
			a.NoError(err)
			wire[33] = byte(pos)
			_, err = b.verify(pos, wire)
			a.ErrorIs(err, peercred.ErrProof)
		}
		sign := key.SignPairLo
		if pos == pairHi {
			sign = key.SignPairHi
		}
		sig, err := sign(badC)
		a.NoError(err)
		_, err = b.verify(pos, append(raw[:34:34], sig...))
		a.ErrorIs(err, peercred.ErrProof)
		sig, err = key.SignInitiator(b.commitment)
		a.NoError(err)
		_, err = b.verify(pos, append(raw[:34:34], sig...))
		a.ErrorIs(err, peercred.ErrProof)
	}
}

func TestPairCandidateRequiresBothExactAuthorizations(t *testing.T) {
	a := require.New(t)
	lo, hi := sortedKeys(t)
	b, _, err := bindPair(lo.Identity(), hi.Identity(), replacePair, generation{3}, [64]byte{1})
	a.NoError(err)
	var proofs [2]verifiedAuthorization
	var exporter [64]byte
	rand.Read(exporter[:])
	for i, k := range []peercred.Key{lo, hi} {
		pos := pairPosition(i + 1)
		wire, err := b.authorize(k, pos)
		a.NoError(err)
		proofs[i], err = b.verify(pos, wire)
		a.NoError(err)
		clear(wire)
		a.EqualValues(3, proofs[i].raw[0])
	}
	c, err := b.derive(exporter[:], proofs)
	a.NoError(err)
	defer c.discard()
	for _, wrong := range [][2]verifiedAuthorization{
		{}, {proofs[0], {}}, {{}, proofs[1]}, {proofs[1], proofs[0]}, {proofs[0], proofs[0]},
	} {
		bad, err := b.derive(exporter[:], wrong)
		a.ErrorIs(err, ErrPairState)
		a.Zero(bad)
	}
	bad, err := b.derive(exporter[:63], proofs)
	a.ErrorIs(err, ErrPairState)
	a.Zero(bad)
	other := b
	other.commitment[0] ^= 1
	bad, err = other.derive(exporter[:], proofs)
	a.ErrorIs(err, ErrPairState)
	a.Zero(bad)
	for i, k := range []peercred.Key{lo, hi} {
		pos := pairPosition(i + 1)
		again, err := b.authorize(k, pos)
		a.NoError(err)
		a.NotEqual(proofs[i].raw, again)
		changed := proofs
		changed[i], err = b.verify(pos, again)
		a.NoError(err)
		other, err := b.derive(exporter[:], changed)
		a.NoError(err)
		a.NotEqual(c.a, other.a)
		a.NotEqual(c.root, other.root)
		msg, err := c.confirmation(&b, pos)
		a.NoError(err)
		a.NoError(c.check(&b, pos, msg))
		a.ErrorIs(other.check(&b, pos, msg), ErrPairConfirm)
		a.ErrorIs(c.check(&b, 3-pos, msg), ErrPairPayload)
		forged := msg
		forged.signer = 3 - pos
		a.ErrorIs(c.check(&b, forged.signer, forged), ErrPairConfirm)
		forged = msg
		forged.generation[31] ^= 1
		a.ErrorIs(c.check(&b, pos, forged), ErrPairPayload)
		msg.body[63] ^= 1
		a.ErrorIs(c.check(&b, pos, msg), ErrPairConfirm)
		root := other.root
		other.discard()
		a.Zero(other)
		a.Equal(make([]byte, 64), root)
		_, err = other.confirmation(&b, pos)
		a.ErrorIs(err, ErrPairState)
	}
	exporter[0] ^= 1
	different, err := b.derive(exporter[:], proofs)
	a.NoError(err)
	defer different.discard()
	a.Equal(c.a, different.a)
	a.NotEqual(c.root, different.root)
}
