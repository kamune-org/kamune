package peercred

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/attest"
)

func TestFrameInput(t *testing.T) {
	a := require.New(t)
	seed := bytes.Repeat([]byte{1}, 32)
	key, err := FromSeeds(seed, bytes.Repeat([]byte{2}, 32))
	a.NoError(err)
	defer key.Close()
	id := key.Identity()
	ed := ed25519.NewKeyFromSeed(seed)
	// Check minimal framing at a varint boundary independently of the
	// shorter Metadata accepted by the session layer.
	for _, tc := range []struct {
		n      int
		prefix []byte
	}{
		{34, []byte{34}}, {127, []byte{127}}, {128, []byte{128, 1}},
	} {
		raw, data := bytes.Repeat([]byte{42}, tc.n), []byte{3, 4, 5}
		sig, err := key.SignFrame(raw, data)
		a.NoError(err)
		const label = "kamune/peer/3/frame-sign"
		want := bytes.Join([][]byte{{byte(len(label))}, []byte(label), tc.prefix, raw, data}, nil)
		a.Equal(ed25519.Sign(ed, want), sig)
		a.NoError(VerifyFrame(id, raw, data, sig))
		a.ErrorIs(VerifyFrame(attest.PublicIdentity{}, raw, data, sig), ErrFrameSignature)
		a.ErrorIs(VerifyFrame(id, raw[:tc.n-1], append([]byte{42}, data...), sig), ErrFrameSignature)
		a.ErrorIs(VerifyFrame(id, raw, data[1:], sig), ErrFrameSignature)
		a.ErrorIs(VerifyFrame(id, raw, data, sig[1:]), ErrFrameSignature)
		a.ErrorIs(VerifyFrame(id, raw, data, ed25519.Sign(ed, want[1+len(label):])), ErrFrameSignature)
	}
	key.Close()
	proof, err := key.SignFrame(nil, nil)
	a.ErrorIs(err, ErrClosed)
	a.Nil(proof)
}
