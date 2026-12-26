package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json/v2"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kamune-org/kamune/internal/domain"
)

// Check the codec and signing domains against both encrypted RFC007
// identities. The key, AD and signature checkpoint are fixture inputs
// here. Full transcript and schedule verification belong to the handshake.
func TestRecordedPeerIdentities(t *testing.T) {
	a := require.New(t)
	type checkpoint struct {
		Key  string `json:"key_hex"`
		AD   string `json:"ad_hex"`
		Hash string `json:"signature_hash_hex"`
	}
	var file struct {
		Format string `json:"format"`
		Cases  []struct {
			ID       string            `json:"id"`
			Input    map[string]string `json:"input"`
			Expected struct {
				Responder checkpoint `json:"responder"`
				Initiator checkpoint `json:"initiator"`
			} `json:"expected"`
		} `json:"cases"`
	}
	raw, err := os.ReadFile("../../docs/rfc/testdata/v3/peer-new.json")
	a.NoError(err)
	a.NoError(json.Unmarshal(raw, &file))
	a.Equal("kamune-vectors/1", file.Format)
	a.Len(file.Cases, 1)
	v := file.Cases[0]
	a.Equal("peer.new", v.ID)
	responder := domain.PeerResponderSign.Prefix()
	initiator := domain.PeerInitiatorSign.Prefix()
	for _, tc := range []struct {
		role          string
		frame         byte
		size, offset  int
		check         checkpoint
		prefix, other []byte
	}{
		{"responder", 3, 5465, 1986, v.Expected.Responder, responder, initiator},
		{"initiator", 4, 5620, 2141, v.Expected.Initiator, initiator, responder},
	} {
		t.Run(tc.role, func(t *testing.T) {
			a := require.New(t)
			input := func(key string) []byte { return fromHex(t, v.Input[tc.role+"_"+key+"_hex"]) }
			wire := input("wire")
			a.Len(wire, tc.size)
			a.Equal([]byte{3, tc.frame}, wire[:2])
			cipher, err := chacha20poly1305.NewX(fromHex(t, tc.check.Key))
			a.NoError(err)
			body, err := cipher.Open(nil, wire[2:26], wire[26:], fromHex(t, tc.check.AD))
			a.NoError(err)
			a.Len(body, tc.offset+3373+64)
			ed := ed25519.NewKeyFromSeed(input("ed25519_seed")).Public().(ed25519.PublicKey)
			ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), input("mldsa65_seed"))
			a.NoError(err)
			want, err := NewPublicIdentity(ed, ml.PublicKey().Bytes())
			a.NoError(err)
			got, err := ParsePublicIdentity(body[:1986])
			a.NoError(err)
			a.Equal(want, got)
			pin, err := got.MarshalBinary()
			a.NoError(err)
			a.Equal(pin, body[:1986])

			key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pin[34:])
			a.NoError(err)
			hash := fromHex(t, tc.check.Hash)
			a.Len(hash, 64)
			msg := bytes.Join([][]byte{tc.prefix, hash}, nil)
			wrong := bytes.Join([][]byte{tc.other, hash}, nil)
			sig := body[tc.offset : tc.offset+3373]
			classical, pq := sig[:64], sig[64:]
			a.True(ed25519.Verify(pin[2:34], msg, classical))
			a.NoError(mldsa.Verify(key, msg, pq, nil))
			a.False(ed25519.Verify(pin[2:34], wrong, classical))
			a.Error(mldsa.Verify(key, wrong, pq, nil))
			a.False(ed25519.Verify(pin[2:34], msg, nil))
			a.Error(mldsa.Verify(key, msg, nil, nil))
			classical[0] ^= 1
			a.False(ed25519.Verify(pin[2:34], msg, classical))
			a.NoError(mldsa.Verify(key, msg, pq, nil))
			classical[0] ^= 1
			pq[0] ^= 1
			a.True(ed25519.Verify(pin[2:34], msg, classical))
			a.Error(mldsa.Verify(key, msg, pq, nil))
		})
	}
}
