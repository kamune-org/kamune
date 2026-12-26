package relayleg

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
)

const (
	v3VectorDir    = "../../../docs/rfc/testdata/v3/"
	v3VectorFormat = "kamune-vectors/1"
)

var writeV3 = flag.String("write-v3-vectors", "", "create missing relay fixture by group")

type v3Vectors[T any] struct {
	Format string `json:"format"`
	Cases  []T    `json:"cases"`
}

func loadV3[T any](t testing.TB, group string, capture func() []T) []T {
	t.Helper()
	a := require.New(t)
	file := v3VectorDir + "relay-" + group + ".json"
	// RFC006 §9. Only explicit requests may create a missing file.
	if capture != nil && *writeV3 == "relay-"+group {
		data := v3Vectors[T]{v3VectorFormat, capture()}
		b, err := json.Marshal(data, json.Deterministic(true), jsontext.WithIndent("  "))
		a.NoError(err)
		f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0644)
		a.NoError(err)
		_, err = f.Write(append(b, '\n'))
		a.NoError(f.Close())
		a.NoError(err)
	}
	b, err := os.ReadFile(file)
	a.NoError(err)
	var data v3Vectors[T]
	a.NoError(json.Unmarshal(b, &data, json.RejectUnknownMembers(true)))
	a.Equal(v3VectorFormat, data.Format)
	return data.Cases
}

func hexV3(t testing.TB, s string) []byte {
	t.Helper()
	a := require.New(t)
	b, err := hex.DecodeString(s)
	a.NoError(err)
	a.Equal(s, hex.EncodeToString(b))
	return b
}

// Only tests retain ephemeral private bytes and inspect intermediate
// values. Random encapsulations and randomized signatures are recorded
// inputs for replay. No live operation accepts externally chosen coins.
type v3HelloVector struct {
	ID    string `json:"id"`
	Input struct {
		Deployment  string `json:"deployment_source"`
		Access      string `json:"access_mode_hex"`
		Key         string `json:"access_key,omitempty"`
		Private     string `json:"xwing_private_hex"`
		ClientNonce string `json:"client_nonce_hex"`
		ServerNonce string `json:"server_nonce_hex"`
		Response    string `json:"xwing_response_hex"`
		Proof       string `json:"deployment_proof_hex"`
	} `json:"input"`
	Expected map[string]string `json:"expected"`
}

func captureHelloV3(t testing.TB, private bool) v3HelloVector {
	t.Helper()
	a := require.New(t)
	var v v3HelloVector
	d := deploymentV3(t)
	access := publicV3()
	v.ID, v.Input.Access = "relay.public", "01"
	if private {
		v.ID, v.Input.Access = "relay.private", "02"
		access, v.Input.Key = testAccessV3(t)
	}
	attempt, c, err := beginV3(access)
	a.NoError(err)
	sk, err := attempt.pending.key.Bytes()
	a.NoError(err)
	defer clear(sk)
	waiting, s, err := answerV3(access, d.Relay(), c)
	a.NoError(err)
	defer waiting.discard()
	candidate, err := attempt.finish(s)
	a.NoError(err)
	defer candidate.discard()
	a.Equal(waiting.server.keys, candidate.client.keys)

	v.Input.Deployment = "core.identity"
	v.Input.Private = hex.EncodeToString(sk)
	v.Input.ClientNonce = hex.EncodeToString(c[6:38])
	v.Input.ServerNonce = hex.EncodeToString(s[6:38])
	v.Input.Response = hex.EncodeToString(s[38:1158])
	v.Input.Proof = hex.EncodeToString(s[3144:6517])
	v.Expected = map[string]string{}
	v.replay(t, true)
	a.Equal(hex.EncodeToString(c), v.Expected["client_hello_hex"])
	a.Equal(hex.EncodeToString(s), v.Expected["server_hello_hex"])
	return v
}

func (v v3HelloVector) policy(t testing.TB) v3Access {
	t.Helper()
	a := require.New(t)
	if v.ID == "relay.public" {
		a.Equal("01", v.Input.Access)
		a.Empty(v.Input.Key)
		return publicV3()
	}
	a.Equal("relay.private", v.ID)
	a.Equal("02", v.Input.Access)
	access, err := privateV3(v.Input.Key)
	a.NoError(err)
	t.Cleanup(access.discard)
	return access
}

func (v v3HelloVector) attempt(t testing.TB, access v3Access) v3Attempt {
	t.Helper()
	a := require.New(t)
	key, err := hpke.MLKEM768X25519().NewPrivateKey(hexV3(t, v.Input.Private))
	a.NoError(err)
	mode, err := access.mode()
	a.NoError(err)
	h := &v3Hello{key: key}
	copy(h.wire[:], []byte{'K', 'R', 3, 3, 1, mode})
	nonce := hexV3(t, v.Input.ClientNonce)
	a.Len(nonce, 32)
	copy(h.wire[6:38], nonce)
	pub := key.PublicKey().Bytes()
	a.Len(pub, 1216)
	copy(h.wire[38:1254], pub)
	h.mix, err = access.bind(&h.wire, true)
	a.NoError(err)
	return v3Attempt{pending: h}
}

func (v v3HelloVector) replay(t testing.TB, capture bool) {
	t.Helper()
	a := require.New(t)
	n := 0
	check := func(label string, b []byte) {
		t.Helper()
		field := label + "_hex"
		n++
		if capture {
			v.Expected[field] = hex.EncodeToString(b)
		} else {
			a.Contains(v.Expected, field)
			a.Equal(v.Expected[field], hex.EncodeToString(b), field)
		}
	}
	a.Equal("core.identity", v.Input.Deployment)
	d := deploymentV3(t)
	id := d.Identity()
	wire, err := id.MarshalBinary()
	a.NoError(err)
	check("identity", wire)
	fp, err := id.DeploymentFingerprint()
	a.NoError(err)
	check("fingerprint", fp[:])
	service, err := id.RelayServiceID()
	a.NoError(err)
	check("service_id", service[:])
	access := v.policy(t)
	attempt := v.attempt(t, access)
	defer attempt.discard()
	h := attempt.pending
	c := h.wire[:]
	check("binder", c[1254:])
	check("client_hello", c)
	check("mix", h.mix)
	a.EqualValues(0x647a, h.key.KEM().ID())
	a.EqualValues(3, hpke.HKDFSHA512().ID())
	a.EqualValues(0xffff, hpke.ExportOnly().ID())

	s := make([]byte, 6581)
	copy(s, []byte{'K', 'R', 3, 4, 1, c[5]})
	nonce := hexV3(t, v.Input.ServerNonce)
	response := hexV3(t, v.Input.Response)
	a.Len(nonce, 32)
	a.Len(response, 1120)
	copy(s[6:38], nonce)
	copy(s[38:1158], response)
	copy(s[1158:3144], wire)
	rcpt, err := hpke.NewRecipient(response, h.key, hpke.HKDFSHA512(),
		hpke.ExportOnly(), domain.RelayKEXInfo.Prefix())
	a.NoError(err)
	ss, err := rcpt.Export(string(domain.RelayKEXExport.Prefix()), 64)
	a.NoError(err)
	check("ss", ss)
	clear(ss)
	hs, err := extractV3(rcpt, h.mix)
	a.NoError(err)
	defer clear(hs)
	check("hs", hs)
	proofHash := transcriptV3(c, s[:3144])
	check("proof_hash", proofHash[:])
	check("sign_input", append(domain.RelayServerSign.Prefix(), proofHash[:]...))
	proof := hexV3(t, v.Input.Proof)
	a.NoError(peercred.VerifyRelay(id, proofHash, proof))
	a.ErrorIs(peercred.VerifyBroker(id, proofHash, proof), peercred.ErrProof)
	copy(s[3144:6517], proof)
	finishHash := transcriptV3(c, s[:6517])
	check("finished_hash", finishHash[:])
	finished, err := finishedV3(hs, finishHash)
	a.NoError(err)
	check("finished", finished)
	copy(s[6517:], finished)
	check("server_hello", s)
	final := transcriptV3(c, s)
	check("tfinal", final[:])
	traffic, err := expandV3(hs, domain.RelayTrafficSecret.Prefix(), final[:], sha512.Size)
	a.NoError(err)
	check("traffic_secret", traffic)
	clear(traffic)
	candidate, err := attempt.finish(s)
	a.NoError(err)
	defer candidate.discard()
	a.Equal(id, candidate.client.id)
	keys := candidate.client.keys
	a.Equal(final, keys.final)
	for name, dir := range map[string]v3Direction{"c2s": keys.c2s, "s2c": keys.s2c} {
		check(name+"_key", dir.key[:])
		check(name+"_nonce_base", dir.base[:])
		var nonce [24]byte
		nonceAt(&nonce, dir.base, 0)
		check(name+"_nonce_0", nonce[:])
		nonceAt(&nonce, dir.base, 1)
		check(name+"_nonce_1", nonce[:])
	}
	a.Len(v.Expected, n)
	// Independently accept the recorded C with fresh server randomness.
	waiting, fresh, err := answerV3(access, d.Relay(), c)
	a.NoError(err)
	defer waiting.discard()
	a.NotEqual(s, fresh)
	restored := v.attempt(t, access)
	newCandidate, err := restored.finish(fresh)
	a.NoError(err)
	defer newCandidate.discard()
	a.Equal(waiting.server.keys, newCandidate.client.keys)
	a.False(bytes.Equal(keys.final[:], newCandidate.client.keys.final[:]))
}

func TestV3HelloVectors(t *testing.T) {
	cases := loadV3(t, "hellos", func() []v3HelloVector {
		return []v3HelloVector{captureHelloV3(t, false), captureHelloV3(t, true)}
	})
	a := require.New(t)
	a.Len(cases, 2)
	a.Equal("relay.public", cases[0].ID)
	a.Equal("relay.private", cases[1].ID)
	for _, v := range cases {
		t.Run(v.ID, func(t *testing.T) { v.replay(t, false) })
	}
}
