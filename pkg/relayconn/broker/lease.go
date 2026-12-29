package broker

import (
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
)

// RFC011 §§8 and 12. The configured interval is independent of the
// service policy for an invitation and of the duration actually granted.
type leasePolicy struct {
	interval, invitation time.Duration
}

func (p leasePolicy) valid() bool {
	return p.interval >= 20*time.Second && p.interval <= time.Hour &&
		p.invitation > 0
}

// One serialized broker slot. A one-time dial never has a waiting slot.
// The owner supplies the age limit from first issuance of Ready and
// separately checks channel ownership, idle time and traffic budgets.
type registrationLease struct {
	redacted
	offer           invitation.Offer
	hard, last, end time.Time
	interval        time.Duration
}

// Prepare only a fresh, decoded Register after retry and quota checks.
// The caller rechecks the channel and calls grant at the atomic commit.
func (p leasePolicy) prepare(
	receipt, hard time.Time, reg operation,
) (*registrationLease, error) {
	if !p.valid() || reg.kind != opRegister {
		return nil, errOperation
	}
	if receipt.IsZero() || !receipt.Before(hard) {
		return nil, errExpired
	}
	l := &registrationLease{hard: hard, last: receipt, interval: p.interval}
	switch reg.use {
	case useOnce:
		if reg.role != roleListen || reg.instance != (instanceID{}) {
			return nil, errOperation
		}
		offer, err := invitation.Issue(receipt, reg.created, reg.expiry,
			p.invitation, hard)
		if err != nil {
			return nil, err
		}
		l.offer = offer
	case useReusable:
		if reg.role != roleListen && reg.role != roleDial {
			return nil, errOperation
		}
	default:
		return nil, errOperation
	}
	return l, nil
}

// Check the prior lease before renewing. A bad clock, owner retirement
// or expiry is terminal. An uncommitted slot has no end yet.
func (l *registrationLease) check(
	now time.Time,
) (invitation.Acceptance, error) {
	if l.hard.IsZero() {
		return invitation.Acceptance{}, errClosed
	}
	if now.IsZero() || now.Before(l.last) {
		l.retire()
		return invitation.Acceptance{}, errClock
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
		return invitation.Acceptance{}, errExpired
	}
	return accepted, nil
}

func (l *registrationLease) live(now time.Time) error {
	if l.end.IsZero() {
		return errLease
	}
	_, err := l.check(now)
	return err
}

// These fields are copied into Registered once. A cached response
// never calls grant and cannot advance a deadline.
type leaseGrant struct {
	redacted
	instance instanceID
	expiry   uint64
	seconds  uint32
}

func (l *registrationLease) grant(now time.Time) (leaseGrant, error) {
	accepted, err := l.check(now)
	if err != nil {
		return leaseGrant{}, err
	}
	left := min(l.interval, l.hard.Sub(now))
	if !accepted.Until.IsZero() {
		left = min(left, accepted.Until.Sub(now))
	}
	grant := left.Truncate(time.Second)
	if grant <= 0 {
		// An unsuccessful refresh leaves the old lease intact.
		return leaseGrant{}, errLease
	}
	l.end = now.Add(grant)
	return leaseGrant{
		seconds: uint32(grant / time.Second), expiry: accepted.Expiry,
		instance: instanceID{value: accepted.Instance},
	}, nil
}

func (l *registrationLease) retire() {
	l.offer.Retire()
	l.hard, l.end = time.Time{}, time.Time{}
}
