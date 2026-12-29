package broker

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestV3SetupPause(t *testing.T) {
	a := require.New(t)
	now := timeV3()
	s := serviceV3(t, now, setupCapsV3())
	r := reserveV3(now, clientRouteV3)
	only := v3Approval{route: r.route, pause: true}
	a.ErrorIs(only.check(r.route, s.signer.Identity()), errV3Trust)
	for _, edit := range []func(*v3Approval){
		func(v *v3Approval) { v.pin = s.signer.Identity() },
		func(v *v3Approval) { v.constrained = true },
		func(v *v3Approval) { v.constraint[0] = 1 },
	} {
		mixed := only
		edit(&mixed)
		_, out, err := beginV3(r, mixed)
		a.ErrorIs(err, errV3Trust)
		a.Empty(out)
	}
	x, probe, err := startSetupV3(r, only, 0)
	a.NoError(err)
	t.Cleanup(x.attempt.close)
	p := &servicePeerV3{s: s, route: serverRouteV3}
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
	a.Equal(v3Paused, state.expect)
	a.Empty(state.flight)
	a.Zero(state.sends)
	a.Zero(state.timeZero)
	a.Zero(x.retryAt)
	a.Nil(state.clientKey)
	a.Equal(s.signer.Identity(), state.peer)
	a.NotNil(state.pending.keys)
	raw, err := x.attempt.retry()
	a.ErrorIs(err, errV3Flight)
	a.Empty(raw)
	raw, _, err = x.poll()
	a.ErrorIs(err, errV3Flight)
	a.Empty(raw)
	out, _, err := x.accept(r.route, answer[0])
	a.ErrorIs(err, errV3Flight)
	a.Zero(out)
	out, err = x.attempt.feed(r.route, answer[0])
	a.ErrorIs(err, errV3Flight)
	a.Zero(out)
	records, err := takeRecordsV3(x.attempt)
	a.ErrorIs(err, errV3Trust)
	a.Zero(records)
	now.move(10 * time.Second)
	_, err = x.deadline()
	a.ErrorIs(err, errV3Expired)
	a.Nil(state.pending)
	a.Zero(state.peer)
}
