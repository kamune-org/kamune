package peerstate

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var start = time.Unix(1_800_000_000, 1234).UTC()

func testClock(t *testing.T) *Clock {
	t.Helper()
	c, err := NewClock(start, 0)
	require.New(t).NoError(err)
	return c
}

func observe(t *testing.T, c *Clock, d time.Duration) Stamp {
	t.Helper()
	now, err := c.Observe(start.Add(d))
	require.New(t).NoError(err)
	return now
}

func TestClock(t *testing.T) {
	a := require.New(t)
	for _, at := range []time.Time{{}, time.Unix(0, 0),
		time.Unix(-1, 0), time.Unix(0, math.MaxInt64).Add(1),
		time.Unix(math.MaxInt64, 0)} {
		_, err := NewClock(at, 0)
		a.ErrorIs(err, ErrTime)
	}
	_, err := NewClock(start, -1)
	a.ErrorIs(err, ErrTime)
	_, err = NewClock(start, start.UnixNano()+1)
	a.ErrorIs(err, ErrTime)
	c, err := NewClock(start, start.UnixNano())
	a.NoError(err)
	s := observe(t, c, 0)
	a.Equal(start.UnixNano(), s.UTC())
	a.False(FromUTC(s.UTC()).validNow())
	a.False(s.follows(Stamp{}))
	a.True(s.follows(FromUTC(s.UTC())))
	a.False(s.follows(observe(t, testClock(t), 0)))
	later := observe(t, c, time.Hour)
	a.False(later.follows(FromUTC(later.UTC())))
	a.True(later.follows(s))
	a.False(s.follows(later))
	_, err = s.reached(later, IdleLimit)
	a.ErrorIs(err, ErrTime)
	var zero Clock
	_, err = zero.Observe(start)
	a.ErrorIs(err, ErrTime)
	_, err = zero.Event(start)
	a.ErrorIs(err, ErrTime)
}

func TestClockFaults(t *testing.T) {
	for name, sample := range map[string]func(*Clock) (Stamp, error){
		"UTC rollback": func(c *Clock) (Stamp, error) {
			return c.sample(start.UnixNano(), time.Minute)
		},
		"elapsed rollback": func(c *Clock) (Stamp, error) {
			return c.sample(start.Add(time.Minute).UnixNano(), 0)
		},
		"out of range": func(c *Clock) (Stamp, error) {
			return c.Observe(time.Time{})
		},
		"elapsed overflow": func(c *Clock) (Stamp, error) {
			return c.sample(start.Add(time.Minute).UnixNano(), math.MaxInt64)
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			c := testClock(t)
			anchor := observe(t, c, time.Minute)
			_, err := sample(c)
			a.ErrorIs(err, ErrTime)
			a.False(anchor.validNow())
			a.Equal(anchor, c.last)
			_, err = c.Observe(start.Add(time.Hour))
			a.ErrorIs(err, ErrTime)
			_, err = c.Event(start)
			a.ErrorIs(err, ErrTime)
		})
	}
}

func TestClocksMustAgreeAtCutoff(t *testing.T) {
	a := require.New(t)
	for _, limit := range []time.Duration{IdleLimit, AgeLimit} {
		for _, priorRun := range []bool{false, true} {
			for _, wall := range []time.Duration{limit - 1, limit, limit + 1} {
				for _, elapsed := range []time.Duration{limit - 1, limit, limit + 1} {
					c := testClock(t)
					anchor := c.last
					if priorRun {
						anchor = FromUTC(anchor.UTC())
					}
					now, err := c.sample(start.Add(wall).UnixNano(), elapsed)
					a.NoError(err)
					reached, err := now.reached(anchor, limit)
					if (wall >= limit) != (elapsed >= limit) {
						a.ErrorIs(err, ErrTime)
						a.False(reached)
					} else {
						a.NoError(err)
						a.Equal(wall >= limit, reached)
					}
				}
			}
		}
	}
}

func TestEventDoesNotMoveClock(t *testing.T) {
	a := require.New(t)
	c := testClock(t)
	now := observe(t, c, time.Hour)
	end, err := c.Event(start.Add(time.Second))
	a.NoError(err)
	a.Equal(time.Second, end.elapsed)
	a.Equal(start.Add(time.Second).UnixNano(), end.UTC())
	a.True(now.follows(end))
	a.Equal(now, c.last)
	for _, at := range []time.Time{{}, start.Add(-1), start.Add(time.Hour + 1)} {
		_, err = c.Event(at)
		a.ErrorIs(err, ErrTime)
	}
	a.Equal(now, c.last)
}
