package peer

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPairIntentMatrix(t *testing.T) {
	g, other := generation{1}, generation{2}
	var none generation
	for _, tc := range []struct {
		name         string
		req          request
		result       decision
		first, again pairResult
		err          error
	}{
		{"new", request{mode: wantNew}, decision{outcome: newSession}, 0, pairDeclined, nil},
		{"matching", request{mode: wantNew, generation: g}, decision{outcome: newSession, generation: g}, pairAlready, pairAlready, nil},
		{"continued", request{mode: continueOnly, id: exampleID, generation: g}, decision{outcome: continued, generation: g}, pairAlready, pairAlready, nil},
		{"fallback", request{mode: wantFallback, id: exampleID, generation: g}, decision{outcome: newSession, generation: g}, pairAlready, pairAlready, nil},
		{"recovery", request{mode: wantRecovery, generation: g}, decision{outcome: recovery, generation: other}, pairDeclined, 0, nil},
		{"lost-initiator", request{mode: wantRecovery, generation: none}, decision{outcome: recovery, generation: other}, pairDeclined, 0, nil},
		{"lost-listener", request{mode: wantRecovery, generation: g}, decision{outcome: recovery, generation: none}, pairDeclined, 0, nil},
		{"matching-recovery", request{mode: wantRecovery, generation: g}, decision{outcome: recovery, generation: g}, 0, 0, ErrPairState},
		{"both-absent-recovery", request{mode: wantRecovery}, decision{outcome: recovery}, 0, 0, ErrPairState},
		{"mismatch", request{mode: wantNew, generation: g}, decision{outcome: newSession, generation: other}, 0, 0, ErrPairState},
		{"unrequested", request{mode: wantNew, generation: g}, decision{outcome: recovery, generation: other}, 0, 0, ErrPairState},
		{"declined", request{mode: wantRecovery, generation: g}, decision{outcome: stop, generation: other, reason: recoveryDeclined}, 0, 0, ErrPairState},
		{"busy", request{mode: wantNew}, decision{outcome: busy}, 0, 0, ErrPairState},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			for _, side := range []role{dialer, listener} {
				bound := attachment{side: side, req: tc.req, result: tc.result}
				before := bound
				for intent, expected := range map[pairIntent]pairResult{establishPair: tc.first, replacePair: tc.again} {
					got, err := bound.pairRule(intent)
					a.ErrorIs(err, tc.err)
					a.Equal(expected, got)
					a.Equal(before, bound)
				}
				for _, invalid := range []pairIntent{0, 3, 255} {
					got, err := bound.pairRule(invalid)
					a.ErrorIs(err, ErrPairPayload)
					a.Zero(got)
				}
			}
		})
	}
}
