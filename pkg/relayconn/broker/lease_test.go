package broker

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/invitation"
)

func testLeasePolicy() leasePolicy {
	return leasePolicy{interval: time.Minute, invitation: 24 * time.Hour}
}

func TestServiceLeaseCommit(t *testing.T) {
	start := newTestClock().Now()
	reg := examples()[2].op
	for _, tc := range []struct {
		name                    string
		configured, hard, delay time.Duration
		seconds                 uint32
	}{
		{"minimum", 20 * time.Second, time.Hour, 2 * time.Second, 20},
		{"maximum", time.Hour, time.Hour, 0, 3600},
		{"age from ready", time.Hour, time.Hour, 1, 3599},
		{"service cap", time.Minute, 20 * time.Second, 1, 19},
		{"last second", time.Minute, 3 * time.Second, 2 * time.Second, 1},
		{"fraction left", time.Minute, 3 * time.Second, 2*time.Second + 1, 0},
		{"whole seconds", 20500 * time.Millisecond, time.Minute, 0, 20},
	} {
		for _, role := range []byte{roleListen, roleDial} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, role), func(t *testing.T) {
				a := require.New(t)
				p := testLeasePolicy()
				p.interval = tc.configured
				reg.role = role
				lease, err := p.prepare(start, start.Add(tc.hard), reg)
				a.NoError(err)
				a.ErrorIs(lease.live(start), errLease)
				commit := start.Add(tc.delay)
				grant, err := lease.grant(commit)
				if tc.seconds == 0 {
					a.ErrorIs(err, errLease)
					a.Zero(grant)
					a.Zero(lease.end)
					return
				}
				a.NoError(err)
				a.Equal(leaseGrant{seconds: tc.seconds}, grant)
				end := commit.Add(time.Duration(tc.seconds) * time.Second)
				a.Equal(end, lease.end)
				a.NoError(lease.live(end.Add(-1)))
				a.ErrorIs(lease.live(end), errExpired)
				_, err = lease.grant(commit)
				a.ErrorIs(err, errClosed)
			})
		}
	}
}

func TestServiceLeaseShortening(t *testing.T) {
	a := require.New(t)
	start := newTestClock().Now()
	reg := examples()[0].op
	p := testLeasePolicy()
	p.invitation = 91 * time.Second
	receipt := start.Add(900 * time.Millisecond)
	lease, err := p.prepare(receipt, start.Add(time.Hour), reg)
	a.NoError(err)
	offer := lease.offer
	first, err := lease.grant(start.Add(time.Second))
	a.NoError(err)
	a.NotZero(first.instance)
	a.Equal(uint64(start.Unix()+91), first.expiry)
	a.Equal(uint32(60), first.seconds)
	a.Equal(start.Add(61*time.Second), lease.end)
	renewed, err := lease.grant(start.Add(40 * time.Second))
	a.NoError(err)
	a.Equal(first.instance, renewed.instance)
	a.Equal(first.expiry, renewed.expiry)
	a.Equal(uint32(51), renewed.seconds)
	end := start.Add(91 * time.Second)
	a.Equal(end, lease.end)
	// Positive time remains for a match but not another whole second.
	failed, err := lease.grant(end.Add(-1))
	a.ErrorIs(err, errLease)
	a.Zero(failed)
	a.Equal(end, lease.end)
	a.NoError(lease.live(end.Add(-1)))
	a.NoError(offer.CheckDial(end.Add(-1), reg.created, first.expiry, first.instance.value))
	a.ErrorIs(lease.live(end), invitation.ErrExpired)
	_, err = lease.grant(end.Add(1))
	a.ErrorIs(err, errClosed)
	a.Equal("[redacted]", fmt.Sprintf("%#v", first))

	// Original effective deadline is also enforced before first grant.
	for _, delay := range []time.Duration{91*time.Second - 1, 91 * time.Second} {
		l, err := p.prepare(receipt, start.Add(time.Hour), reg)
		a.NoError(err)
		g, err := l.grant(start.Add(delay))
		if delay < 91*time.Second {
			a.ErrorIs(err, errLease)
		} else {
			a.ErrorIs(err, invitation.ErrExpired)
		}
		a.Zero(g)
	}
}

func TestServiceLeaseTerminal(t *testing.T) {
	start := newTestClock().Now()
	reg := examples()[0].op
	for _, event := range []string{"retirement", "rollback", "expiry"} {
		t.Run(event, func(t *testing.T) {
			a := require.New(t)
			l, err := testLeasePolicy().prepare(start, start.Add(2*time.Minute), reg)
			a.NoError(err)
			grant, err := l.grant(start)
			a.NoError(err)
			alias := l.offer
			a.Equal(uint64(start.Unix()+120), grant.expiry)
			at, cause := start, errClosed
			switch event {
			case "retirement":
				l.retire()
			case "rollback":
				a.NoError(l.live(start.Add(1)))
				cause = errClock
			case "expiry":
				at, cause = l.end, errExpired
			}
			_, err = l.grant(at)
			a.ErrorIs(err, cause)
			a.Zero(l.end)
			a.ErrorIs(alias.CheckDial(start, reg.created, grant.expiry, grant.instance.value), invitation.ErrUnavailable)
			_, err = l.grant(start.Add(time.Minute))
			a.ErrorIs(err, errClosed)
		})
	}
}

func TestServiceLeaseInvalid(t *testing.T) {
	a := require.New(t)
	start := newTestClock().Now()
	hard := start.Add(time.Hour)
	ops := examples()
	reg := ops[2].op
	for _, duration := range []time.Duration{0, 20*time.Second - 1, time.Hour + 1} {
		p := testLeasePolicy()
		p.interval = duration
		_, err := p.prepare(start, hard, reg)
		a.ErrorIs(err, errOperation)
	}
	p := testLeasePolicy()
	_, err := p.prepare(start, start, reg)
	a.ErrorIs(err, errExpired)
	for _, op := range []operation{
		ops[1].op, ops[5].op, {kind: opRegister}, {kind: opRegister, use: useReusable},
		{kind: opRegister, use: useOnce, role: roleListen, instance: ops[1].op.instance},
	} {
		_, err = p.prepare(start, hard, op)
		a.ErrorIs(err, errOperation)
	}
	invalid := ops[0].op
	invalid.created = uint64(start.Unix() + 1)
	_, err = p.prepare(start, hard, invalid)
	a.ErrorIs(err, invitation.ErrClock)
}
