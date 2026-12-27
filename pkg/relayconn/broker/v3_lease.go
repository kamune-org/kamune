package broker

import (
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
)

// RFC011 §§8 and 12. The configured interval is independent of the
// service policy for an invitation and of the duration actually granted.
type v3LeasePolicy struct {
	interval, invitation time.Duration
}

func (p v3LeasePolicy) valid() bool {
	return p.interval >= 20*time.Second && p.interval <= time.Hour &&
		p.invitation > 0
}

// One serialized broker slot. A one-time dial never has a waiting slot.
// The owner supplies the age limit from first issuance of Ready and
// separately checks channel ownership, idle time and traffic budgets.
type v3Lease struct {
	v3Redacted
	offer           invitation.Offer
	hard, last, end time.Time
	interval        time.Duration
}

// Prepare only a fresh, decoded Register after retry and quota checks.
// The caller rechecks the channel and calls grant at the atomic commit.
func (p v3LeasePolicy) prepare(
	receipt, hard time.Time, reg v3Operation,
) (*v3Lease, error) {
	if !p.valid() || reg.kind != v3Register {
		return nil, errV3Operation
	}
	if receipt.IsZero() || !receipt.Before(hard) {
		return nil, errV3Expired
	}
	l := &v3Lease{hard: hard, last: receipt, interval: p.interval}
	switch reg.use {
	case v3Once:
		if reg.role != v3Listen || reg.instance != (v3Instance{}) {
			return nil, errV3Operation
		}
		offer, err := invitation.Issue(receipt, reg.created, reg.expiry,
			p.invitation, hard)
		if err != nil {
			return nil, err
		}
		l.offer = offer
	case v3Reuse:
		if reg.role != v3Listen && reg.role != v3Dial {
			return nil, errV3Operation
		}
	default:
		return nil, errV3Operation
	}
	return l, nil
}

// Check the prior lease before renewing. A bad clock, owner retirement
// or expiry is terminal. An uncommitted slot has no end yet.
func (l *v3Lease) check(now time.Time) (invitation.Acceptance, error) {
	if l.hard.IsZero() {
		return invitation.Acceptance{}, errV3Closed
	}
	if now.IsZero() || now.Before(l.last) {
		l.retire()
		return invitation.Acceptance{}, errV3Clock
	}
	l.last = now
	var accepted invitation.Acceptance
	if l.offer != (invitation.Offer{}) {
		var err error
		accepted, err = l.offer.At(now)
		if err != nil {
			l.retire()
			return invitation.Acceptance{}, err
		}
	}
	if !now.Before(l.hard) || !l.end.IsZero() && !now.Before(l.end) {
		l.retire()
		return invitation.Acceptance{}, errV3Expired
	}
	return accepted, nil
}

func (l *v3Lease) live(now time.Time) error {
	if l.end.IsZero() {
		return errV3Lease
	}
	_, err := l.check(now)
	return err
}

// These fields are copied into Registered once. A cached response
// never calls grant and cannot advance a deadline.
type v3Grant struct {
	v3Redacted
	instance v3Instance
	expiry   uint64
	seconds  uint32
}

func (l *v3Lease) grant(now time.Time) (v3Grant, error) {
	accepted, err := l.check(now)
	if err != nil {
		return v3Grant{}, err
	}
	left := min(l.interval, l.hard.Sub(now))
	if !accepted.Until.IsZero() {
		left = min(left, accepted.Until.Sub(now))
	}
	grant := left.Truncate(time.Second)
	if grant <= 0 {
		// An unsuccessful refresh leaves the old lease intact.
		return v3Grant{}, errV3Lease
	}
	l.end = now.Add(grant)
	return v3Grant{
		seconds: uint32(grant / time.Second), expiry: accepted.Expiry,
		instance: v3Instance{value: accepted.Instance},
	}, nil
}

func (l *v3Lease) retire() {
	l.offer.Retire()
	l.hard, l.end = time.Time{}, time.Time{}
}
