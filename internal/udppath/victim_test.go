package udppath

import (
	"fmt"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPendingVictimLocked(t *testing.T) {
	type spec struct {
		network string
		state   pathState
	}
	tests := []struct {
		name       string
		paths      []spec
		newNetwork string
		want       []int // eligible indices, or -1 for refusal
	}{
		{
			"one pending per network",
			[]spec{{"A", stateHalfOpen}, {"B", stateQueued}},
			"C", []int{-1},
		},
		{
			"largest network prefers the oldest half open",
			[]spec{
				{"A", stateQueued}, {"B", stateHalfOpen},
				{"A", stateHalfOpen}, {"A", stateHalfOpen},
			},
			"D", []int{2},
		},
		{
			"largest total network has fewer pending",
			[]spec{
				{"A", stateAccepted}, {"A", stateQueued},
				{"A", stateAccepted}, {"B", stateQueued}, {"B", stateQueued},
			},
			"C", []int{3},
		},
		{
			"accepted cannot break the refusal threshold",
			[]spec{
				{"A", stateAccepted}, {"A", stateHalfOpen},
				{"B", stateAccepted}, {"B", stateQueued},
			},
			"C", []int{-1},
		},
		{
			"all accepted",
			[]spec{{"A", stateAccepted}, {"A", stateAccepted}},
			"A", []int{-1},
		},
		{
			"incoming INIT counts",
			[]spec{{"A", stateQueued}, {"B", stateHalfOpen}},
			"A", []int{0},
		},
		{
			"tied largest networks",
			[]spec{
				{"A", stateQueued}, {"A", stateHalfOpen},
				{"B", stateQueued}, {"C", stateHalfOpen},
			},
			"B", []int{1, 2},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			s := &Server{}
			for _, sp := range tc.paths {
				p := &Path{entry: &serverEntry{network: sp.network, state: sp.state}}
				s.paths = append(s.paths, p)
				if sp.state != stateAccepted {
					s.pending++
				}
				if sp.state == stateQueued {
					s.acceptList = append(s.acceptList, p)
				}
			}
			for range 32 {
				p := s.pendingVictimLocked(tc.newNetwork)
				a.Contains(tc.want, slices.Index(s.paths, p))
			}
		})
	}
}

func BenchmarkPendingVictim(b *testing.B) {
	for _, pending := range []int{0, defaultMaxPending} {
		b.Run(fmt.Sprintf("pending=%d", pending), func(b *testing.B) {
			s := &Server{pending: pending}
			for i := range defaultMaxPaths {
				p := &Path{entry: &serverEntry{
					network: strconv.Itoa(i / 2),
					state:   stateAccepted,
				}}
				if i >= defaultMaxPaths-pending {
					p.entry.state = stateQueued
					s.acceptList = append(s.acceptList, p)
				}
				s.paths = append(s.paths, p)
			}
			b.ReportAllocs()
			for b.Loop() {
				if (s.pendingVictimLocked("new") == nil) != (pending == 0) {
					b.Fatal("unexpected admission decision")
				}
			}
		})
	}
}
