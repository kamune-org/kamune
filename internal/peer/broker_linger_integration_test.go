//go:build kamune_v3_integration

package peer

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBrokerRefusalLinger(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		stage                         stage
		limit, caller, cancelAt, want time.Duration
	}{
		{"normal", finishing, time.Minute, time.Minute, 0, 150 * time.Millisecond},
		{"finishing budget", finishing, 20 * time.Millisecond, time.Minute, 0, 20 * time.Millisecond},
		{"caller budget", finishing, time.Minute, 10 * time.Millisecond, 0, 10 * time.Millisecond},
		{"cancel", finishing, time.Minute, time.Minute, time.Millisecond, time.Millisecond},
		{"expired", finishing, 0, time.Minute, 0, 0},
		{"waiting", waiting, time.Minute, time.Minute, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				now := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), tc.caller)
				defer cancel()
				s := slot{pool: newAdmission(initialBudgets()), ctx: ctx, stage: tc.stage, deadline: now.Add(tc.limit)}
				if tc.cancelAt != 0 {
					timer := time.AfterFunc(tc.cancelAt, func() {
						s.pool.mu.Lock()
						defer s.pool.mu.Unlock()
						cancel()
					})
					defer timer.Stop()
				}
				s.lingerRefusal(50)
				a.Equal(tc.want, time.Since(now))
			})
		})
	}
}
