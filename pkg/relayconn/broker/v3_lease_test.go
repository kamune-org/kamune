package broker

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/invitation"
)

func leasePolicyV3() v3LeasePolicy {
	return v3LeasePolicy{interval: time.Minute, invitation: 24 * time.Hour}
}

func TestV3ServiceLeaseCommit(t *testing.T) {
	start := timeV3().Now()
	reg := examplesV3()[2].op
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
		for _, role := range []byte{v3Listen, v3Dial} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, role), func(t *testing.T) {
				a := require.New(t)
				p := leasePolicyV3()
				p.interval = tc.configured
				reg.role = role
				lease, err := p.prepare(start, start.Add(tc.hard), reg)
				a.NoError(err)
				a.ErrorIs(lease.live(start), errV3Lease)
				commit := start.Add(tc.delay)
				grant, err := lease.grant(commit)
				if tc.seconds == 0 {
					a.ErrorIs(err, errV3Lease)
					a.Zero(grant)
					a.Zero(lease.end)
					return
				}
				a.NoError(err)
				a.Equal(v3Grant{seconds: tc.seconds}, grant)
				end := commit.Add(time.Duration(tc.seconds) * time.Second)
				a.Equal(end, lease.end)
				a.NoError(lease.live(end.Add(-1)))
				a.ErrorIs(lease.live(end), errV3Expired)
				_, err = lease.grant(commit)
				a.ErrorIs(err, errV3Closed)
			})
		}
	}
}

func TestV3ServiceLeaseShortening(t *testing.T) {
	a := require.New(t)
	start := timeV3().Now()
	reg := examplesV3()[0].op
	p := leasePolicyV3()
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
	a.ErrorIs(err, errV3Lease)
	a.Zero(failed)
	a.Equal(end, lease.end)
	a.NoError(lease.live(end.Add(-1)))
	a.NoError(offer.CheckDial(end.Add(-1), reg.created, first.expiry, first.instance.value))
	a.ErrorIs(lease.live(end), invitation.ErrExpired)
	_, err = lease.grant(end.Add(1))
	a.ErrorIs(err, errV3Closed)
	a.Equal("[redacted]", fmt.Sprintf("%#v", first))

	// Original effective deadline is also enforced before first grant.
	for _, delay := range []time.Duration{91*time.Second - 1, 91 * time.Second} {
		l, err := p.prepare(receipt, start.Add(time.Hour), reg)
		a.NoError(err)
		g, err := l.grant(start.Add(delay))
		if delay < 91*time.Second {
			a.ErrorIs(err, errV3Lease)
		} else {
			a.ErrorIs(err, invitation.ErrExpired)
		}
		a.Zero(g)
	}
}

func TestV3ServiceLeaseTerminal(t *testing.T) {
	start := timeV3().Now()
	reg := examplesV3()[0].op
	for _, event := range []string{"retirement", "rollback", "expiry"} {
		t.Run(event, func(t *testing.T) {
			a := require.New(t)
			l, err := leasePolicyV3().prepare(start, start.Add(2*time.Minute), reg)
			a.NoError(err)
			grant, err := l.grant(start)
			a.NoError(err)
			alias := l.offer
			a.Equal(uint64(start.Unix()+120), grant.expiry)
			at, cause := start, errV3Closed
			switch event {
			case "retirement":
				l.retire()
			case "rollback":
				a.NoError(l.live(start.Add(1)))
				cause = errV3Clock
			case "expiry":
				at, cause = l.end, errV3Expired
			}
			_, err = l.grant(at)
			a.ErrorIs(err, cause)
			a.Zero(l.end)
			a.ErrorIs(alias.CheckDial(start, reg.created, grant.expiry, grant.instance.value), invitation.ErrUnavailable)
			_, err = l.grant(start.Add(time.Minute))
			a.ErrorIs(err, errV3Closed)
		})
	}
}

func TestV3ServiceLeaseInvalid(t *testing.T) {
	a := require.New(t)
	start := timeV3().Now()
	hard := start.Add(time.Hour)
	ops := examplesV3()
	reg := ops[2].op
	for _, duration := range []time.Duration{0, 20*time.Second - 1, time.Hour + 1} {
		p := leasePolicyV3()
		p.interval = duration
		_, err := p.prepare(start, hard, reg)
		a.ErrorIs(err, errV3Operation)
	}
	p := leasePolicyV3()
	_, err := p.prepare(start, start, reg)
	a.ErrorIs(err, errV3Expired)
	for _, op := range []v3Operation{
		ops[1].op, ops[5].op, {kind: v3Register}, {kind: v3Register, use: v3Reuse},
		{kind: v3Register, use: v3Once, role: v3Listen, instance: ops[1].op.instance},
	} {
		_, err = p.prepare(start, hard, op)
		a.ErrorIs(err, errV3Operation)
	}
	invalid := ops[0].op
	invalid.created = uint64(start.Unix() + 1)
	_, err = p.prepare(start, hard, invalid)
	a.ErrorIs(err, invitation.ErrClock)
}
