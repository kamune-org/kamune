package peer

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The shared link is evidence of one expected fingerprint only. Check
// the wire field against the proven hybrid identity before giving the
// caller a verifier prompt or a way to construct InitiatorAuth.
func TestInvitationFingerprintBeforeDisclosure(t *testing.T) {
	a := require.New(t)
	data, err := os.ReadFile(vectorDir + "invitations.json")
	a.NoError(err)
	var cases vectors[struct {
		ID       string `json:"id"`
		Expected struct {
			Link string `json:"link"`
		} `json:"expected"`
	}]
	a.NoError(json.Unmarshal(data, &cases))
	a.Equal(vectorFormat, cases.Format)
	a.Len(cases.Cases, 6)
	inviter := recorded(t).key(t, "responder")
	local := freshKey(t)
	wrong := freshKey(t)
	for _, tc := range cases.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			a := require.New(t)
			b, ok := strings.CutPrefix(tc.Expected.Link, "kamune://invite/")
			a.True(ok)
			raw, err := base64.RawURLEncoding.Strict().DecodeString(b)
			a.NoError(err)
			a.Greater(len(raw), 101)
			fingerprint := [32]byte(raw[len(raw)-48 : len(raw)-16])
			clear(raw)
			p := testPolicy(local, inviter.Identity())
			p.path = p.path.withDigest(fingerprint)
			calls := 0
			p.verify = func(_ context.Context, q comparison) error {
				calls++
				a.Equal(inviter.Identity(), q.candidate)
				if calls == 1 {
					return ErrVerification
				}
				return nil
			}
			v, err := pendingApproval(t, t.Context(), p, wrong, dialer)()
			a.Nil(v)
			a.ErrorIs(err, ErrPeerKeyMismatch)
			a.Zero(calls)
			v, err = pendingApproval(t, t.Context(), p, inviter, dialer)()
			a.Nil(v)
			a.ErrorIs(err, ErrVerification)
			a.Equal(1, calls)
			a.Zero(p.pins.(*memoryPins).writes)
			v, err = pendingApproval(t, t.Context(), p, inviter, dialer)()
			a.NoError(err)
			defer v.h.discard()
			a.Equal(2, calls)
			a.Equal(1, p.pins.(*memoryPins).writes)
			_, err = v.initiate(request{mode: wantNew})
			a.NoError(err)
		})
	}
}
