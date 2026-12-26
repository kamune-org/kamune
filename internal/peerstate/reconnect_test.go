package peerstate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestEligibilityEvidence(t *testing.T) {
	c, live, h, access := active(t)
	checkpoint := observe(t, c, time.Hour)
	require.New(t).NoError(live.Refresh(h, checkpoint))
	end := observe(t, c, 2*time.Hour)
	for _, tc := range []struct {
		name                     string
		since                    time.Duration
		crash, missingCheckpoint bool
		want                     Availability
		failure                  error
	}{
		{"idle before", 2*time.Hour + IdleLimit - 1, false, false, Available, nil},
		{"idle equal", 2*time.Hour + IdleLimit, false, false, Expired, nil},
		{"idle after", 2*time.Hour + IdleLimit + 1, false, false, Expired, nil},
		{"crash recent", time.Hour + IdleLimit - 1, true, false, Available, nil},
		{"crash at boundary", time.Hour + IdleLimit, true, false, 0, ErrUnknownEnd},
		{"crash stale", time.Hour + IdleLimit + 1, true, false, 0, ErrUnknownEnd},
		{"crash absent", 2 * time.Hour, true, true, 0, ErrUnknownEnd},
		{"clean absent", 2 * time.Hour, false, true, Available, nil},
		{"crash before age", AgeLimit - 1, true, false, 0, ErrUnknownEnd},
		{"crash at age", AgeLimit, true, false, Expired, nil},
		{"crash absent at age", AgeLimit, true, true, Expired, nil},
		{"crash after age", AgeLimit + 1, true, true, Expired, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			s := live
			if !tc.crash {
				a.NoError(s.Detach(h, end, false))
			}
			if tc.missingCheckpoint {
				s.Checkpoint = Stamp{}
			}
			s.Restart()
			a.False(s.Owns(h))
			if tc.crash {
				a.Equal(Unclean, s.State)
				a.Zero(s.Ended)
			}
			unchanged := s
			for range 3 {
				s.Restart()
				a.Equal(unchanged, s)
				next, err := NewClock(start.Add(tc.since), end.UTC())
				a.NoError(err)
				for _, missing := range []bool{false, true} {
					record := s
					record.Missing = missing
					want := tc.want
					if missing && want == Available {
						want = Missing
					}
					got, err := record.Evaluate(access, next.last)
					a.Equal(want, got)
					a.ErrorIs(err, tc.failure)
					before := record
					if err != nil {
						_, err = record.Request(access, next.last)
						a.ErrorIs(err, tc.failure)
						_, err = record.Respond(access, Fallback, next.last)
						a.ErrorIs(err, tc.failure)
					}
					if want != Available {
						_, err = record.Continue(access, Listener, next.last)
						a.Error(err)
					}
					a.Equal(before, record)
				}
			}
		})
	}
}

func TestReliableAgeSurvivesContinuation(t *testing.T) {
	a := require.New(t)
	c, s, h, access := active(t)
	created := s.Created
	a.NoError(s.Detach(h, observe(t, c, AgeLimit-time.Hour), false))
	h, err := s.Continue(access, Listener, observe(t, c, AgeLimit-time.Minute))
	a.NoError(err)
	a.Equal(created, s.Created)
	a.NoError(s.Detach(h, c.last, false))
	for _, when := range []time.Duration{AgeLimit - 1, AgeLimit, AgeLimit + 1} {
		now := observe(t, c, when)
		state, err := s.Evaluate(access, now)
		a.NoError(err)
		if when < AgeLimit {
			a.Equal(Available, state)
			a.NoError(s.Recheck(access, Dialer, ContinueOrNew, Continued, now))
		} else {
			a.Equal(Expired, state)
			for _, side := range []Role{Dialer, Listener} {
				a.ErrorIs(s.Recheck(access, side, ContinueOrNew, Continued, now), ErrEligibility)
			}
		}
	}
}

func TestIndeterminateTimeCannotFallback(t *testing.T) {
	a := require.New(t)
	c, s, h, access := active(t)
	a.NoError(s.Detach(h, c.last, false))
	s.Missing = true
	now, err := c.sample(start.Add(IdleLimit).UnixNano(), IdleLimit-1)
	a.NoError(err)
	_, err = s.Request(access, now)
	a.ErrorIs(err, ErrTime)
	_, err = s.Respond(access, Fallback, now)
	a.ErrorIs(err, ErrTime)
	crashed := s
	crashed.Restart()
	_, err = crashed.Request(access, now)
	a.ErrorIs(err, ErrTime)
	crashed = s
	crashed.State, crashed.Ended = Unclean, Stamp{}
	_, err = crashed.Request(access, now)
	a.ErrorIs(err, ErrTime)
	now, err = c.sample(start.Add(AgeLimit).UnixNano(), AgeLimit-1)
	a.NoError(err)
	_, err = s.Request(access, now)
	a.ErrorIs(err, ErrTime)
	// Even absolute expiry cannot hide contradictory evidence.
	now = observe(t, c, AgeLimit)
	for _, bad := range []Stamp{
		{wall: now.UTC() + 1},
		{run: now.run, wall: now.UTC(), elapsed: now.elapsed + 1},
		testClock(t).last,
	} {
		wrong := s
		wrong.Ended = bad
		_, err := wrong.Request(access, now)
		a.ErrorIs(err, ErrTime)
	}
	_, err = s.Request(access, FromUTC(now.UTC()))
	a.ErrorIs(err, ErrTime)
}

func TestReconnectConsent(t *testing.T) {
	a := require.New(t)
	c, s, h, access := active(t)
	a.NoError(s.Detach(h, c.last, false))
	started := c.last
	expired := observe(t, c, IdleLimit)
	for _, state := range []Availability{Available, Missing, Expired} {
		now := started
		if state == Expired {
			now = expired
		}
		for _, deniedHere := range []bool{false, true} {
			for _, deniedNow := range []bool{false, true} {
				prior := s
				prior.Missing = state == Missing
				prior.DenyFallback = deniedHere
				x := access
				x.DenyFallback = deniedNow
				allowed := !deniedHere && !deniedNow
				mode, err := prior.Request(x, now)
				switch {
				case allowed && state == Available:
					a.NoError(err)
					a.Equal(ContinueOrNew, mode)
				case allowed:
					a.NoError(err)
					a.Equal(Fallback, mode)
				case state == Available:
					a.NoError(err)
					a.Equal(ContinueOnly, mode)
				default:
					a.ErrorIs(err, ErrEligibility)
					a.Zero(mode)
				}
				for _, request := range []Mode{0, 1, 2, ContinueOrNew, ContinueOnly, Fallback, 6} {
					var expected Outcome
					switch {
					case state == Available && (request == ContinueOrNew || request == ContinueOnly):
						expected = Continued
					case allowed && (request == ContinueOrNew || request == Fallback):
						expected = NewSession
					}
					reply, err := prior.Respond(x, request, now)
					a.Equal(expected, reply)
					if expected == 0 {
						a.ErrorIs(err, ErrEligibility)
					} else {
						a.NoError(err)
					}
					for _, result := range []Outcome{0, NewSession, Continued, 3, 4, 5} {
						err := prior.Recheck(x, Listener, request, result, now)
						a.Equal(expected != 0 && result == expected, err == nil)
						canContinue := state == Available && (request == ContinueOnly || request == ContinueOrNew)
						canReplace := allowed && (request == ContinueOrNew || request == Fallback && state != Available)
						accept := canContinue && result == Continued || canReplace && result == NewSession
						err = prior.Recheck(x, Dialer, request, result, now)
						a.Equal(accept, err == nil)
					}
				}
			}
		}
	}
	a.ErrorIs(s.Recheck(access, 0, ContinueOnly, Continued, started), ErrSession)
}

func TestCrashContinuationRestartsCheckpoint(t *testing.T) {
	a := require.New(t)
	c, s, old, access := active(t)
	s.Restart()
	next, err := NewClock(start.Add(IdleLimit-1), c.last.UTC())
	a.NoError(err)
	fresh, err := s.Continue(access, Listener, next.last)
	a.NoError(err)
	a.True(s.Owns(fresh))
	a.ErrorIs(s.Refresh(old, next.last), ErrOwner)
	a.ErrorIs(s.Detach(old, next.last, true), ErrOwner)
	a.Equal(next.last, s.Checkpoint)
	a.Equal(FromUTC(start.UnixNano()), s.Created)
	a.NoError(s.Validate(next.last.UTC()))
	s.Restart()
	next, err = NewClock(start.Add(2*IdleLimit-1), next.last.UTC())
	a.NoError(err)
	_, err = s.Request(access, next.last)
	a.ErrorIs(err, ErrUnknownEnd)
}
