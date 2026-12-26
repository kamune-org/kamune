package peercred

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/attest"
)

func TestSeedValidation(t *testing.T) {
	a := require.New(t)
	ed := bytes.Repeat([]byte{1}, 32)
	ml := bytes.Repeat([]byte{2}, 32)
	for _, tc := range []struct{ ed, ml []byte }{
		{nil, ml}, {ed, nil}, {ed[:31], ml}, {ed, ml[:31]},
		{append(ed, 0), ml}, {ed, append(ml, 0)}, {ed, bytes.Clone(ed)},
	} {
		key, err := FromSeeds(tc.ed, tc.ml)
		a.ErrorIs(err, ErrSeeds)
		a.Zero(key)
	}
	key, err := FromSeeds(ed, ml)
	a.NoError(err)
	defer key.Close()
	id := key.Identity()
	clear(ed)
	clear(ml)
	hash := sha512.Sum512([]byte("example"))
	proof, err := key.SignInitiator(hash)
	a.NoError(err)
	a.NoError(VerifyInitiator(id, hash, proof))
}

func TestBothKeysAndRolesRequired(t *testing.T) {
	a := require.New(t)
	key, err := Generate()
	a.NoError(err)
	defer key.Close()
	other, err := Generate()
	a.NoError(err)
	defer other.Close()
	wire, err := key.Identity().MarshalBinary()
	a.NoError(err)
	second, err := other.Identity().MarshalBinary()
	a.NoError(err)
	a.NotEqual(second[2:34], wire[2:34])
	a.NotEqual(second[34:], wire[34:])
	changedEd, err := attest.NewPublicIdentity(second[2:34], wire[34:])
	a.NoError(err)
	changedML, err := attest.NewPublicIdentity(wire[2:34], second[34:])
	a.NoError(err)
	hash := sha512.Sum512([]byte("transcript"))
	id := key.Identity()
	for _, tc := range []struct {
		name   string
		sign   func([64]byte) ([]byte, error)
		verify func(attest.PublicIdentity, [64]byte, []byte) error
		wrong  func(attest.PublicIdentity, [64]byte, []byte) error
	}{
		{"responder", key.SignResponder, VerifyResponder, VerifyInitiator},
		{"initiator", key.SignInitiator, VerifyInitiator, VerifyResponder},
		{"pair-lo", key.SignPairLo, VerifyPairLo, VerifyPairHi},
		{"pair-hi", key.SignPairHi, VerifyPairHi, VerifyPairLo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			sig, err := tc.sign(hash)
			a.NoError(err)
			a.Len(sig, 3373)
			a.NoError(tc.verify(id, hash, sig))
			a.ErrorIs(tc.wrong(id, hash, sig), ErrProof)
			if tc.name == "pair-lo" || tc.name == "pair-hi" {
				a.ErrorIs(VerifyInitiator(id, hash, sig), ErrProof)
				a.ErrorIs(VerifyResponder(id, hash, sig), ErrProof)
			} else {
				a.ErrorIs(VerifyPairLo(id, hash, sig), ErrProof)
				a.ErrorIs(VerifyPairHi(id, hash, sig), ErrProof)
			}
			a.ErrorIs(tc.verify(id, sha512.Sum512(nil), sig), ErrProof)
			for _, pin := range []attest.PublicIdentity{{}, changedEd, changedML} {
				a.ErrorIs(tc.verify(pin, hash, sig), ErrProof)
			}
			for _, bad := range [][]byte{
				nil, sig[:64], sig[64:], sig[:3372], append(bytes.Clone(sig), 0),
				bytes.Join([][]byte{sig[64:], sig[:64]}, nil),
			} {
				a.ErrorIs(tc.verify(id, hash, bad), ErrProof)
			}
			again, err := tc.sign(hash)
			a.NoError(err)
			a.Equal(sig[:64], again[:64])
			a.NotEqual(sig[64:], again[64:])
			a.NoError(tc.verify(id, hash, again))
		})
	}
}

func TestCloseCopies(t *testing.T) {
	a := require.New(t)
	key, err := Generate()
	a.NoError(err)
	alias := key
	id := key.Identity()
	hash := sha512.Sum512([]byte("test"))
	ed := key.state.ed
	var wg sync.WaitGroup
	start := make(chan struct{})
	type result struct {
		sig []byte
		err error
	}
	const n = 16
	done := make(chan result, n)
	for range n {
		wg.Go(func() {
			<-start
			sig, err := alias.SignResponder(hash)
			done <- result{sig, err}
		})
	}
	wg.Go(func() {
		<-start
		alias.Close()
	})
	close(start)
	key.Close()
	wg.Wait()
	close(done)
	for got := range done {
		if got.err == nil {
			a.NoError(VerifyResponder(id, hash, got.sig))
		} else {
			a.ErrorIs(got.err, ErrClosed)
			a.Nil(got.sig)
		}
	}
	a.Equal(ed25519.PrivateKey(make([]byte, 64)), ed)
	a.Nil(alias.state.ml)
	a.Equal(id, alias.Identity())
	for _, k := range []Key{key, alias, {}} {
		k.Close()
		proof, err := k.SignInitiator(hash)
		a.ErrorIs(err, ErrClosed)
		a.Nil(proof)
		proof, err = k.SignResponder(hash)
		a.ErrorIs(err, ErrClosed)
		a.Nil(proof)
	}
}

func BenchmarkPeerProof(b *testing.B) {
	key, err := Generate()
	if err != nil {
		b.Fatal(err)
	}
	defer key.Close()
	hash := sha512.Sum512([]byte("example"))
	sig, err := key.SignInitiator(hash)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("sign", func(b *testing.B) {
		for b.Loop() {
			if _, err := key.SignInitiator(hash); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("verify", func(b *testing.B) {
		for b.Loop() {
			if err := VerifyInitiator(key.Identity(), hash, sig); err != nil {
				b.Fatal(err)
			}
		}
	})
}
