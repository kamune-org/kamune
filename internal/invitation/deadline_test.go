package invitation

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const epoch = 1_800_000_000

func testTime() *timeline { return &timeline{time.Unix(epoch, 0).UTC()} }

func (c *timeline) sample(wall, elapsed time.Duration) instant {
	return instant{c, c.start.Add(wall), elapsed}
}

func TestWireTimeRanges(t *testing.T) {
	a := require.New(t)
	source := testTime()
	for _, l := range []lifetime{
		{}, {0, 1}, {epoch, 0}, {epoch, epoch}, {epoch, epoch - 1},
		{epoch, epoch + 86401}, {math.MaxUint64 - 1, math.MaxUint64},
		{math.MaxInt64, math.MaxInt64 + 1},
	} {
		d, err := startDeadline(l, source.sample(0, 0))
		a.ErrorIs(err, ErrLifetime)
		a.Nil(d)
	}
	full := lifetime{epoch, epoch + 86400}
	for _, at := range []instant{{}, {source: new(timeline)}, source.sample(-1, 0), source.sample(0, -1)} {
		_, err := startDeadline(full, at)
		a.ErrorIs(err, ErrClock)
	}
	for _, seconds := range []int64{1, epoch, 20_000_000_000} {
		l := lifetime{uint64(seconds), uint64(seconds + 86400)}
		now := time.Unix(seconds, 0)
		a.True(l.valid())
		d, err := l.left(now)
		a.NoError(err)
		a.Equal(maximum, d)
		d, err = l.left(now.Add(maximum - 1))
		a.NoError(err)
		a.Equal(time.Nanosecond, d)
		for _, delta := range []time.Duration{0, 1} {
			_, err = l.left(now.Add(maximum + delta))
			a.ErrorIs(err, ErrExpired)
		}
	}
	_, err := full.left(time.Unix(-1, 0))
	a.ErrorIs(err, ErrClock)
}

func TestIndependentServiceLimits(t *testing.T) {
	a := require.New(t)
	source := testTime()
	start := source.start
	request := lifetime{epoch, epoch + 86400}
	for _, tc := range []struct {
		name                  string
		receipt, policy, hard time.Duration
		seconds               uint64
	}{
		{"whole day", 0, maximum, maximum, 86400},
		{"request bounds receipt", time.Hour, maximum, 2 * maximum, 86400},
		{"relay offer", 0, maximum, 10 * time.Minute, 600},
		{"relay fractional", 3 * time.Second, maximum, 5*time.Second - 1, 4},
		{"broker hard channel", 0, maximum, 2 * time.Hour, 7200},
		{"policy from receipt", 1800 * time.Millisecond, 1500 * time.Millisecond, time.Hour, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			got, err := request.capAt(start.Add(tc.receipt), tc.policy, start.Add(tc.hard))
			a.NoError(err)
			a.Equal(lifetime{epoch, epoch + tc.seconds}, got)
		})
	}
	// A renewable lease may end and renew many times within the
	// original invitation. It is never an input to the absolute cap.
	limit, err := request.capAt(start, maximum, start.Add(time.Hour))
	a.NoError(err)
	d, err := startDeadline(limit, source.sample(0, 0))
	a.NoError(err)
	for _, lease := range []time.Duration{time.Minute, 2 * time.Minute, 59 * time.Minute} {
		a.NoError(d.bind(source.sample(lease, lease), [16]byte{7}, epoch+3600))
		a.Equal(limit, d.window)
	}
	a.ErrorIs(d.check(source.sample(time.Hour, time.Hour)), ErrExpired)
	for _, hard := range []time.Duration{-1, 0, time.Second - 1} {
		_, err := request.capAt(start, maximum, start.Add(hard))
		a.ErrorIs(err, ErrExpired)
	}
	_, err = request.capAt(start, 0, start.Add(maximum))
	a.ErrorIs(err, ErrLifetime)
	_, err = request.capAt(start, maximum, time.Time{})
	a.ErrorIs(err, ErrLifetime)
	_, err = request.capAt(start.Add(maximum), maximum, start.Add(2*maximum))
	a.ErrorIs(err, ErrExpired)
	_, err = request.capAt(start.Add(-1), maximum, start.Add(maximum))
	a.ErrorIs(err, ErrClock)
}

func TestDeadlineUsesBothClocks(t *testing.T) {
	a := require.New(t)
	source := testTime()
	window := lifetime{epoch, epoch + 60}
	const fraction = 700 * time.Millisecond
	const remaining = time.Minute - fraction
	for _, wallFirst := range []bool{false, true} {
		for _, delta := range []time.Duration{-1, 0, 1} {
			start := source.sample(fraction, time.Second)
			d, err := startDeadline(window, start)
			a.NoError(err)
			a.Equal(remaining, d.remaining)
			at := source.sample(fraction, time.Second)
			if wallFirst {
				at.wall = at.wall.Add(remaining + delta)
			} else {
				at.elapsed += remaining + delta
			}
			err = d.check(at)
			if delta < 0 {
				a.NoError(err)
				a.Equal(time.Nanosecond, d.remaining)
				continue
			}
			a.ErrorIs(err, ErrExpired)
			a.Zero(d.remaining)
			a.ErrorIs(d.check(start), ErrExpired)
		}
	}
	for _, at := range []instant{
		{}, testTime().sample(time.Second, time.Second),
		source.sample(time.Second-1, time.Second), source.sample(time.Second, time.Second-1),
	} {
		d, err := startDeadline(window, source.sample(time.Second, time.Second))
		a.NoError(err)
		a.ErrorIs(d.check(at), ErrClock)
		a.ErrorIs(d.check(source.sample(2*time.Second, 2*time.Second)), ErrClock)
	}
}

func TestDelayedAcceptanceCannotExtend(t *testing.T) {
	a := require.New(t)
	source := testTime()
	l := lifetime{epoch, epoch + 3600}
	id := [16]byte{1}
	const half = 500 * time.Millisecond
	for _, delta := range []time.Duration{-1, 0, 1} {
		d, err := startDeadline(l, source.sample(half, 0))
		a.NoError(err)
		// Wall time advances only slightly. The original elapsed
		// budget must still expire before a late first response.
		at := source.sample(time.Second, time.Minute-half+delta)
		err = d.bind(at, id, epoch+60)
		if delta < 0 {
			a.NoError(err)
			a.Equal(time.Nanosecond, d.remaining)
			at.elapsed++
			a.ErrorIs(d.check(at), ErrExpired)
		} else {
			a.ErrorIs(err, ErrExpired)
			a.Zero(d.instance)
		}
	}
	at := source.sample(0, 0)
	for _, ack := range []struct {
		instance [16]byte
		expiry   uint64
	}{
		{[16]byte{}, epoch + 60}, {id, epoch}, {id, epoch - 1},
		{id, epoch + 3601}, {id, math.MaxUint64},
	} {
		d, err := startDeadline(l, at)
		a.NoError(err)
		a.ErrorIs(d.bind(at, ack.instance, ack.expiry), ErrAcceptance)
		a.Zero(d.instance)
		a.ErrorIs(d.bind(at, id, epoch+60), ErrAcceptance)
	}
	for _, delta := range []int64{-1, 0, 1} {
		d, err := startDeadline(l, at)
		a.NoError(err)
		a.NoError(d.bind(at, id, epoch+60))
		a.NoError(d.bind(at, id, epoch+60))
		next := id
		if delta == 0 {
			next[15]++
		}
		a.ErrorIs(d.bind(at, next, uint64(epoch+60+delta)), ErrAcceptance)
		a.Equal(id, d.instance)
		a.Equal(uint64(epoch+60), d.window.expiry)
	}
}

func TestLocalTimeline(t *testing.T) {
	a := require.New(t)
	c := &timeline{start: time.Now()}
	now := c.now()
	created := uint64(now.wall.Unix())
	d, err := startDeadline(lifetime{created, created + 300}, now)
	a.NoError(err)
	a.NoError(d.check(c.now()))
	a.Positive(d.remaining)
	a.LessOrEqual(d.remaining, 5*time.Minute)
}
