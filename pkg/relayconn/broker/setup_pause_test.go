package broker

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSetupPause(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	s := service(t, now, setupCaps())
	r := reserve(now, clientRoute)
	only := setupApproval{route: r.route, pause: true}
	a.ErrorIs(only.check(r.route, s.signer.Identity()), errTrust)
	for _, edit := range []func(*setupApproval){
		func(v *setupApproval) { v.pin = s.signer.Identity() },
		func(v *setupApproval) { v.constrained = true },
		func(v *setupApproval) { v.constraint[0] = 1 },
	} {
		mixed := only
		edit(&mixed)
		_, out, err := begin(r, mixed)
		a.ErrorIs(err, errTrust)
		a.Empty(out)
	}
	x, probe, err := startSetup(r, only, 0)
	a.NoError(err)
	t.Cleanup(x.attempt.close)
	p := &servicePeer{s: s, route: serverRoute}
	a.NoError(x.written())
	client, _, err := x.accept(r.route, p.send(t, probe[0], 1)[0])
	a.NoError(err)
	a.NoError(x.written())
	a.False(x.retryAt.IsZero())
	p.send(t, client.wire[0], 0)
	answer := p.send(t, client.wire[1], 7)
	for i, part := range answer {
		out, ready, err := x.accept(r.route, part)
		a.NoError(err)
		a.False(ready)
		a.Zero(out)
		a.Equal(i == len(answer)-1, x.paused)
	}
	state := x.attempt.state
	a.True(x.gated)
	a.Equal(paused, state.expect)
	a.Empty(state.flight)
	a.Zero(state.sends)
	a.Zero(state.timeZero)
	a.Zero(x.retryAt)
	a.Nil(state.clientKey)
	a.Equal(s.signer.Identity(), state.peer)
	a.NotNil(state.pending.keys)
	raw, err := x.attempt.retry()
	a.ErrorIs(err, errFlight)
	a.Empty(raw)
	raw, _, err = x.poll()
	a.ErrorIs(err, errFlight)
	a.Empty(raw)
	out, _, err := x.accept(r.route, answer[0])
	a.ErrorIs(err, errFlight)
	a.Zero(out)
	out, err = x.attempt.feed(r.route, answer[0])
	a.ErrorIs(err, errFlight)
	a.Zero(out)
	records, err := takeRecords(x.attempt)
	a.ErrorIs(err, errTrust)
	a.Zero(records)
	now.move(10 * time.Second)
	_, err = x.deadline()
	a.ErrorIs(err, errExpired)
	a.Nil(state.pending)
	a.Zero(state.peer)
}
