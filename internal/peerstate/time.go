// Package peerstate implements local RFC007 session transitions. The
// owner must verify trust and serialize decisions, reservations and
// durable publication. A session record is never proof of identity.
package peerstate

import (
	"errors"
	"math"
	"time"
)

const (
	IdleLimit     = 24 * time.Hour
	AgeLimit      = 7 * IdleLimit
	CheckInterval = 5 * time.Minute
)

var ErrTime = errors.New("indeterminate peer session time")

// UTC nanoseconds are persisted. Elapsed time and run identity are
// process-local and never reconstructed from a transport end at startup.
type Stamp struct {
	run     *epoch
	wall    int64
	elapsed time.Duration
}

type epoch struct {
	start  int64
	failed bool
}

func FromUTC(n int64) Stamp { return Stamp{wall: n} }

func (s Stamp) UTC() int64 { return s.wall }

// Clock is used under one owner lock. Require a reliable UTC source at
// startup. An unseen rollback between observations cannot be detected
// here. The owner persists the observed floor independently of activity.
type Clock struct {
	origin time.Time
	last   Stamp
}

func NewClock(now time.Time, floor int64) (*Clock, error) {
	wall, ok := utcNanos(now)
	if !ok || floor < 0 || wall < floor {
		return nil, ErrTime
	}
	return &Clock{
		origin: now,
		last:   Stamp{run: &epoch{start: wall}, wall: wall},
	}, nil
}

func utcNanos(t time.Time) (int64, bool) {
	n := t.UnixNano()
	return n, n > 0 && time.Unix(0, n).Equal(t)
}

// Keep the original monotonic anchor, including across failed attempts.
// The owner must retain time uncertainty until explicit resolution.
func (c *Clock) Observe(now time.Time) (Stamp, error) {
	wall, ok := utcNanos(now)
	if !ok {
		return c.sample(0, 0)
	}
	return c.sample(wall, now.Sub(c.origin))
}

func (c *Clock) sample(wall int64, elapsed time.Duration) (Stamp, error) {
	last := c.last
	if last.run == nil {
		return Stamp{}, ErrTime
	}
	if last.run.failed || wall < last.wall || elapsed < last.elapsed ||
		elapsed > time.Duration(math.MaxInt64-last.run.start) {
		last.run.failed = true
		return Stamp{}, ErrTime
	}
	c.last = Stamp{run: last.run, wall: wall, elapsed: elapsed}
	return c.last, nil
}

// Retirement can precede the owner's bookkeeping. Place it within the
// measured run without changing the high-water mark or using cleanup
// time as the end. Observe the current time before calling Event.
func (c *Clock) Event(at time.Time) (Stamp, error) {
	wall, ok := utcNanos(at)
	last := c.last
	elapsed := at.Sub(c.origin)
	if !ok || last.run == nil || last.run.failed ||
		wall < last.run.start || wall > last.wall ||
		elapsed < 0 || elapsed > last.elapsed {
		return Stamp{}, ErrTime
	}
	return Stamp{run: last.run, wall: wall, elapsed: elapsed}, nil
}

// Compare retained evidence without allowing persisted events from
// this run to lose their monotonic anchors during an in-process reload.
func (s Stamp) follows(prior Stamp) bool {
	if prior.wall <= 0 || s.wall < prior.wall {
		return false
	}
	switch {
	case prior.run == nil && s.run == nil:
		return true
	case prior.run == nil:
		return prior.wall <= s.run.start
	default:
		return prior.run == s.run && s.elapsed >= prior.elapsed
	}
}

func (s Stamp) validNow() bool {
	return s.run != nil && !s.run.failed && s.wall >= s.run.start &&
		s.run.start > 0 && s.elapsed >= 0
}

// The two clocks need not agree to the nanosecond. Require agreement on
// which side of the limit we are on. A jump alone must not enable either
// a longer continuation or an early fallback.
func (s Stamp) reached(prior Stamp, limit time.Duration) (bool, error) {
	if !s.validNow() || !s.follows(prior) {
		return false, ErrTime
	}
	wall := time.Duration(s.wall - prior.wall)
	var elapsed time.Duration
	if prior.run == s.run {
		elapsed = s.elapsed - prior.elapsed
	} else {
		// Observe bounded elapsed against MaxInt64 - start.
		elapsed = time.Duration(s.run.start-prior.wall) + s.elapsed
	}
	if (wall >= limit) != (elapsed >= limit) {
		return false, ErrTime
	}
	return wall >= limit, nil
}
