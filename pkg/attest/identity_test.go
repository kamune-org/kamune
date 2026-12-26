package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/fingerprint"
)

type identityVector struct {
	ID    string `json:"id"`
	Input struct {
		Ed string `json:"ed25519_seed_hex"`
		ML string `json:"mldsa65_seed_hex"`
	} `json:"input"`
	Expected struct {
		Wire       string `json:"identity_hex"`
		Peer       string `json:"peer_hex"`
		Deployment string `json:"deployment_hex"`
		Relay      string `json:"relay_id_hex"`
		Broker     string `json:"broker_id_hex"`
	} `json:"expected"`
}

func coreIdentity(t testing.TB) identityVector {
	t.Helper()
	a := require.New(t)
	raw, err := os.ReadFile("../../docs/rfc/testdata/v3/components.json")
	a.NoError(err)
	var file struct {
		Format string           `json:"format"`
		Cases  []identityVector `json:"cases"`
	}
	a.NoError(json.Unmarshal(raw, &file))
	a.Equal("kamune-vectors/1", file.Format)
	var v identityVector
	for _, c := range file.Cases {
		if c.ID == "core.identity" {
			a.Empty(v.ID)
			v = c
		}
	}
	a.NotEmpty(v.ID)
	return v
}

func fromHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.New(t).NoError(err)
	return b
}

func TestPublicIdentityVector(t *testing.T) {
	a := require.New(t)
	v := coreIdentity(t)
	wire := fromHex(t, v.Expected.Wire)
	a.Len(wire, 1986)
	a.Equal([]byte{1, 1}, wire[:2])
	ed := ed25519.NewKeyFromSeed(fromHex(t, v.Input.Ed)).Public().(ed25519.PublicKey)
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), fromHex(t, v.Input.ML))
	a.NoError(err)
	ml := sk.PublicKey().Bytes()
	a.Equal([]byte(ed), wire[2:34])
	a.Equal(ml, wire[34:])

	encoded, err := NewPublicIdentity(ed, ml)
	a.NoError(err)
	clear(ed)
	clear(ml)
	b, err := encoded.MarshalBinary()
	a.NoError(err)
	a.Equal(wire, b)

	decoded, err := ParsePublicIdentity(wire)
	a.NoError(err)
	clear(wire)
	clear(b)
	a.Equal(encoded, decoded)
	b, err = decoded.MarshalBinary()
	a.NoError(err)
	a.Equal(v.Expected.Wire, hex.EncodeToString(b))

	peer, err := decoded.PeerFingerprint()
	a.NoError(err)
	a.Equal(v.Expected.Peer, hex.EncodeToString(peer[:]))
	deployment, err := decoded.DeploymentFingerprint()
	a.NoError(err)
	a.Equal(v.Expected.Deployment, hex.EncodeToString(deployment[:]))
	relay, err := decoded.RelayServiceID()
	a.NoError(err)
	a.Equal(v.Expected.Relay, hex.EncodeToString(relay[:]))
	broker, err := decoded.BrokerServiceID()
	a.NoError(err)
	a.Equal(v.Expected.Broker, hex.EncodeToString(broker[:]))

	raw, err := os.ReadFile("../../docs/rfc/testdata/v3/english.json")
	a.NoError(err)
	var english struct {
		Cases []struct {
			ID       string `json:"id"`
			Expected struct {
				Text string `json:"text"`
			} `json:"expected"`
		} `json:"cases"`
	}
	a.NoError(json.Unmarshal(raw, &english))
	want := map[string]string{
		"english.peer":       fingerprint.EnglishV1(peer),
		"english.deployment": fingerprint.EnglishV1(deployment),
	}
	for _, c := range english.Cases {
		if got, ok := want[c.ID]; ok {
			a.Equal(c.Expected.Text, got, c.ID)
			delete(want, c.ID)
		}
	}
	a.Empty(want)
}

func TestRejectPublicIdentity(t *testing.T) {
	a := require.New(t)
	wire := fromHex(t, coreIdentity(t).Expected.Wire)
	for n := range len(wire) {
		_, err := ParsePublicIdentity(wire[:n])
		a.ErrorIs(err, ErrInvalidIdentity, n)
	}
	for _, header := range [][2]byte{{0, 0}, {0, 1}, {1, 0}, {2, 1}, {1, 2}, {3, 1}, {1, 255}} {
		b := bytes.Clone(wire)
		copy(b, header[:])
		_, err := ParsePublicIdentity(b)
		a.ErrorIs(err, ErrInvalidIdentity, header)
	}
	for name, b := range map[string][]byte{
		"trailing":     append(bytes.Clone(wire), 0),
		"legacy":       pkixKey(t, wire[2:34]),
		"Ed25519 only": wire[2:34],
		"ML-DSA only":  wire[34:],
		"duplicate":    bytes.Repeat(wire, 2),
	} {
		_, err := ParsePublicIdentity(b)
		a.ErrorIs(err, ErrInvalidIdentity, name)
	}
	for _, size := range []int{0, mldsa.MLDSA44PublicKeySize, mldsa.MLDSA87PublicKeySize} {
		_, err := NewPublicIdentity(wire[2:34], make([]byte, size))
		a.ErrorIs(err, ErrInvalidIdentity)
	}
	_, err := NewPublicIdentity(nil, wire[34:])
	a.ErrorIs(err, ErrInvalidIdentity)

	// RFC007 uses the ML-DSA-65 decoder, with no reserved public-key
	// sentinel. Successful decoding alone grants no trust.
	clear(wire[34:])
	_, err = ParsePublicIdentity(wire)
	a.NoError(err)
	var zero PublicIdentity
	_, err = zero.MarshalBinary()
	a.ErrorIs(err, ErrInvalidIdentity)
	for _, digest := range []func() ([32]byte, error){
		zero.PeerFingerprint, zero.DeploymentFingerprint, zero.RelayServiceID, zero.BrokerServiceID,
	} {
		_, err := digest()
		a.ErrorIs(err, ErrInvalidIdentity)
	}
}

func TestIdentityKeyChange(t *testing.T) {
	a := require.New(t)
	wire := fromHex(t, coreIdentity(t).Expected.Wire)
	id, err := ParsePublicIdentity(wire)
	a.NoError(err)
	ed, _, err := ed25519.GenerateKey(nil)
	a.NoError(err)
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	a.NoError(err)
	for offset, key := range map[int][]byte{2: ed, 34: ml.PublicKey().Bytes()} {
		b := bytes.Clone(wire)
		copy(b[offset:], key)
		other, err := ParsePublicIdentity(b)
		a.NoError(err)
		a.NotEqual(id, other)
		for _, digest := range []func(PublicIdentity) ([32]byte, error){
			PublicIdentity.PeerFingerprint, PublicIdentity.DeploymentFingerprint,
			PublicIdentity.RelayServiceID, PublicIdentity.BrokerServiceID,
		} {
			left, err := digest(id)
			a.NoError(err)
			right, err := digest(other)
			a.NoError(err)
			a.NotEqual(left, right)
		}
	}
}

func FuzzPublicIdentity(f *testing.F) {
	f.Add(fromHex(f, coreIdentity(f).Expected.Wire))
	f.Add([]byte{1, 1})
	f.Fuzz(func(t *testing.T, wire []byte) {
		a := require.New(t)
		id, err := ParsePublicIdentity(wire)
		if err != nil {
			a.ErrorIs(err, ErrInvalidIdentity)
			a.Zero(id)
			return
		}
		b, err := id.MarshalBinary()
		a.NoError(err)
		a.Len(b, 1986)
		a.Equal(wire, b)
	})
}

func BenchmarkPublicIdentity(b *testing.B) {
	wire := fromHex(b, coreIdentity(b).Expected.Wire)
	b.ReportAllocs()
	for b.Loop() {
		id, err := ParsePublicIdentity(wire)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := id.PeerFingerprint(); err != nil {
			b.Fatal(err)
		}
	}
}
