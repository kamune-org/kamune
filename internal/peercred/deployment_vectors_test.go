package peercred

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

const deploymentDir = "../../docs/rfc/testdata/v3/"

var writeProofs = flag.String("write-v3-vectors", "", "create missing deployment proofs")

type deploymentCase struct {
	ID    string `json:"id"`
	Input struct {
		Identity   string `json:"deployment_source"`
		Checkpoint string `json:"checkpoint_hex"`
	} `json:"input"`
	Expected struct {
		Message string `json:"sign_input_hex"`
		Proof   string `json:"proof_hex"`
	} `json:"expected"`
}

type deploymentVectors struct {
	Format string           `json:"format"`
	Cases  []deploymentCase `json:"cases"`
}

func coreDeployment(t *testing.T) Deployment {
	t.Helper()
	a := require.New(t)
	var data struct {
		Format string `json:"format"`
		Cases  []struct {
			ID    string `json:"id"`
			Input struct {
				Ed string `json:"ed25519_seed_hex"`
				ML string `json:"mldsa65_seed_hex"`
			} `json:"input"`
			Expected struct {
				Identity string `json:"identity_hex"`
			} `json:"expected"`
		} `json:"cases"`
	}
	raw, err := os.ReadFile(deploymentDir + "components.json")
	a.NoError(err)
	a.NoError(json.Unmarshal(raw, &data))
	a.Equal("kamune-vectors/1", data.Format)
	var d Deployment
	for _, tc := range data.Cases {
		if tc.ID != "core.identity" {
			continue
		}
		a.Zero(d)
		d = deploymentForTest(t, fromHex(t, tc.Input.Ed), fromHex(t, tc.Input.ML))
		wire, err := d.Identity().MarshalBinary()
		a.NoError(err)
		a.Equal(tc.Expected.Identity, hex.EncodeToString(wire))
	}
	a.NotZero(d)
	return d
}

// Both roles deliberately share the synthetic checkpoint to isolate
// context binding. Full protocol transcripts have their own vectors.
func proofMessage(name string, checkpoint [64]byte) []byte {
	label := "kamune/" + name + "/3/server-sign"
	return bytes.Join([][]byte{{byte(len(label))}, []byte(label), checkpoint[:]}, nil)
}

func TestDeploymentVectors(t *testing.T) {
	a := require.New(t)
	d := coreDeployment(t)
	id := d.Identity()
	wire, err := id.MarshalBinary()
	a.NoError(err)
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), wire[34:])
	a.NoError(err)
	const file = deploymentDir + "deployment-proofs.json"
	const format = "kamune-vectors/1"
	roles := serviceRoles(d)
	var checkpoint [64]byte
	for i := range checkpoint {
		checkpoint[i] = byte(i)
	}
	// RFC006 §9. Only an explicit request may create a missing file.
	if *writeProofs == "deployment-proofs" {
		data := deploymentVectors{Format: format}
		for _, role := range roles {
			v := deploymentCase{ID: "deployment." + role.name}
			v.Input.Identity = "core.identity"
			v.Input.Checkpoint = hex.EncodeToString(checkpoint[:])
			v.Expected.Message = hex.EncodeToString(proofMessage(role.name, checkpoint))
			p, err := role.sign(checkpoint)
			a.NoError(err)
			a.NoError(role.verify(id, checkpoint, p))
			v.Expected.Proof = hex.EncodeToString(p)
			data.Cases = append(data.Cases, v)
		}
		raw, err := json.Marshal(data, json.Deterministic(true), jsontext.WithIndent("  "))
		a.NoError(err)
		f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		a.NoError(err)
		_, err = f.Write(append(raw, '\n'))
		a.NoError(f.Close())
		a.NoError(err)
	}
	raw, err := os.ReadFile(file)
	a.NoError(err)
	var data deploymentVectors
	a.NoError(json.Unmarshal(raw, &data, json.RejectUnknownMembers(true)))
	a.Equal(format, data.Format)
	a.Len(data.Cases, len(roles))
	for i, role := range roles {
		t.Run(role.name, func(t *testing.T) {
			a := require.New(t)
			v := data.Cases[i]
			a.Equal("deployment."+role.name, v.ID)
			a.Equal("core.identity", v.Input.Identity)
			a.Equal(checkpoint[:], fromHex(t, v.Input.Checkpoint))
			msg := proofMessage(role.name, checkpoint)
			a.Equal(msg, fromHex(t, v.Expected.Message))
			proof := fromHex(t, v.Expected.Proof)
			a.Len(proof, 3373)
			a.NoError(role.verify(id, checkpoint, proof))
			a.ErrorIs(roles[1-i].verify(id, checkpoint, proof), ErrProof)
			fresh, err := role.sign(checkpoint)
			a.NoError(err)
			a.Equal(proof[:64], fresh[:64])
			for _, p := range [][]byte{proof, fresh} {
				a.True(ed25519.Verify(wire[2:34], msg, p[:64]))
				a.NoError(mldsa.Verify(pub, msg, p[64:], nil))
			}
		})
	}
}
