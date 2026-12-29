//go:build kamune_v3_integration

package clienttest

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/pkg/fingerprint"
)

// CheckFingerprints exercises the client display boundary with both
// labels populated. It never creates or answers a live prompt.
func CheckFingerprints(t *testing.T, display func(peerprompt.Question)) {
	t.Helper()
	a := require.New(t)
	var fixtures struct {
		Cases []struct {
			Input struct {
				Digest string `json:"digest_hex"`
			}
			Expected struct{ Text string }
		}
	}
	raw, err := os.ReadFile("../../docs/rfc/testdata/v3/english.json")
	a.NoError(err)
	a.NoError(json.Unmarshal(raw, &fixtures))
	a.Len(fixtures.Cases, 5)
	render := func(i int) string {
		tc := fixtures.Cases[i%len(fixtures.Cases)]
		d, err := hex.DecodeString(tc.Input.Digest)
		a.NoError(err)
		a.Len(d, 32)
		text := fingerprint.EnglishV1([32]byte(d))
		a.Equal(tc.Expected.Text, text)
		return text
	}
	for _, locale := range []string{"en_US.UTF-8", "fa_IR.UTF-8"} {
		t.Setenv("LC_ALL", locale)
		for i := range fixtures.Cases {
			q := peerprompt.Question{Own: render(i), Peer: render(i + 1)}
			a.NotEqual(q.Own, q.Peer)
			display(q)
		}
	}
}
