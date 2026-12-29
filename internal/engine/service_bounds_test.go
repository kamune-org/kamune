//go:build darwin || linux || windows

package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Exercise actual transitions at increasing row lengths. No test-only
// direct installation of the final plaintext or ciphertext.
func fillServices(t testing.TB, s *profileStore) serviceRevision {
	t.Helper()
	a := require.New(t)
	var rev serviceRevision
	for i := range servicepin.EndpointLimit {
		prefix := fmt.Sprintf("wss://d%d:443/", i+1)
		text := prefix + strings.Repeat("x", serviceaddr.MaxAddress-len(prefix))
		ref := servicepin.Installation{byte(i%servicepin.InstallationLimit + 1)}
		before, err := s.servicePin(t.Context(), ref, serviceKey(t, text))
		a.NoError(err)
		op, id := servicepin.Use, before.Identity()
		if i < servicepin.InstallationLimit {
			op, id = servicepin.Enroll, syntheticPeer(t, 70+ref[0])
		}
		rev, err = s.commitService(t.Context(), before, op, id)
		a.NoError(err)
	}
	extra := serviceKey(t, "udp://extra:1")
	before, err := s.servicePin(t.Context(), rev.Installation(), extra)
	a.NoError(err)
	_, err = s.commitService(t.Context(), before, servicepin.Replace, syntheticPeer(t, 180))
	a.ErrorIs(err, servicepin.ErrCapacity)
	a.Equal(rev, serviceRead(t, s, rev.Installation(), rev.Key()))
	return rev
}

func BenchmarkServiceReplacement(b *testing.B) {
	for _, name := range []string{"incognito", "sealed"} {
		b.Run(name, func(b *testing.B) {
			var s *profileStore
			if name == "incognito" {
				s = memoryServices(b)
			} else {
				s, _, _ = testWriter(b)
			}
			rev := fillServices(b, s)
			identities := [2]attest.PublicIdentity{syntheticPeer(b, 181), rev.Identity()}
			i := 0
			b.ReportAllocs()
			for b.Loop() {
				var err error
				rev, err = s.commitService(b.Context(), rev, servicepin.Replace, identities[i])
				if err != nil {
					b.Fatal(err)
				}
				i ^= 1
			}
		})
	}
}
