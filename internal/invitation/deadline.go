// Package invitation checks RFC010 link bytes and local time limits.
// An invitation constrains the two identities. It authorizes neither
// an enrollment nor a match. No registration path is enabled here.
package invitation

import (
	"errors"
	"math"
	"time"
)

const maximum = 24 * time.Hour

var (
	ErrLifetime   = errors.New("invalid invitation lifetime")
	ErrExpired    = errors.New("invitation expired")
	ErrClock      = errors.New("indeterminate invitation time")
	ErrAcceptance = errors.New("inconsistent invitation acceptance")
)

type lifetime struct {
	created uint64
	expiry  uint64
}

func (l lifetime) valid() bool {
	return l.created > 0 && l.expiry > l.created &&
		l.expiry <= math.MaxInt64 &&
		l.expiry-l.created <= uint64(maximum/time.Second)
}

// Compare whole UTC seconds before converting the bounded difference
// to a duration. Never add the maximum lifetime to a wire value.
func (l lifetime) left(wall time.Time) (time.Duration, error) {
	if !l.valid() {
		return 0, ErrLifetime
	}
	now := wall.Unix()
	if now < 0 || uint64(now) < l.created {
		return 0, ErrClock
	}
	if uint64(now) >= l.expiry {
		return 0, ErrExpired
	}
	diff := time.Duration(l.expiry-uint64(now)) * time.Second
	return diff - time.Duration(wall.Nanosecond()), nil
}

// The service supplies its actual nonrenewable offer or channel
// cutoff. A broker's renewable registration lease is independent.
// Honor the tighter of the remaining elapsed and UTC limits and
// round down to a whole second, including for a fractional receipt.
func (l lifetime) capAt(
	receipt time.Time, policy time.Duration, hard time.Time,
) (lifetime, error) {
	left, err := l.left(receipt)
	if err != nil {
		return lifetime{}, err
	}
	if policy <= 0 || hard.IsZero() {
		return lifetime{}, ErrLifetime
	}
	budget := min(left, policy, hard.Sub(receipt))
	if budget <= 0 {
		return lifetime{}, ErrExpired
	}
	until := min(receipt.Add(budget).Unix(), hard.Unix())
	if until <= receipt.Unix() {
		return lifetime{}, ErrExpired
	}
	return lifetime{l.created, uint64(until)}, nil
}

// Use one source per open scope. Keep monotonic elapsed time separate
// from UTC for controlled tests and for deadlines across wall changes.
type timeline struct{ start time.Time }

type instant struct {
	source  *timeline
	wall    time.Time
	elapsed time.Duration
}

func (c *timeline) now() instant {
	return c.at(time.Now())
}

func (c *timeline) at(t time.Time) instant {
	return instant{c, t.UTC(), t.Sub(c.start)}
}

// Only the serialized owner may update a timer. Its aliases must
// share the same pointer. The service and each client have independent
// timers. A policy cap or delayed acceptance can never reset one.
type deadline struct {
	failed    error
	last      instant
	window    lifetime
	remaining time.Duration
	instance  [16]byte
}

func startDeadline(l lifetime, at instant) (*deadline, error) {
	if at.source == nil || at.source.start.IsZero() || at.elapsed < 0 {
		return nil, ErrClock
	}
	left, err := l.left(at.wall)
	if err != nil {
		return nil, err
	}
	return &deadline{last: at, window: l, remaining: left}, nil
}

func (d *deadline) fail(err error) error {
	d.failed = err
	d.remaining = 0
	return err
}

func (d *deadline) check(at instant) error {
	if d.failed != nil {
		return d.failed
	}
	last := d.last
	if at.source == nil || at.source != last.source ||
		at.elapsed < last.elapsed || at.wall.UTC().Before(last.wall.UTC()) {
		return d.fail(ErrClock)
	}
	left, err := d.window.left(at.wall)
	if err != nil {
		return d.fail(err)
	}
	d.remaining = min(left, d.remaining-(at.elapsed-last.elapsed))
	if d.remaining <= 0 {
		return d.fail(ErrExpired)
	}
	d.last = at
	return nil
}

// Call after validating an authenticated response. Only the first
// acceptance can shorten a request. An imported link binds its
// instance and deadline immediately, before any attempt to redeem it.
func (d *deadline) bind(at instant, id [16]byte, expiry uint64) error {
	if err := d.check(at); err != nil {
		return err
	}
	if id == ([16]byte{}) || expiry <= d.window.created ||
		expiry > d.window.expiry {
		return d.fail(ErrAcceptance)
	}
	if d.instance != ([16]byte{}) {
		if id != d.instance || expiry != d.window.expiry {
			return d.fail(ErrAcceptance)
		}
		return nil
	}
	d.remaining -= time.Duration(d.window.expiry-expiry) * time.Second
	if d.remaining <= 0 {
		return d.fail(ErrExpired)
	}
	d.window.expiry = expiry
	d.instance = id
	return nil
}
