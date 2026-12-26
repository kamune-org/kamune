package peer

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
)

func TestFreshConnectionMaterial(t *testing.T) {
	g := generation{4}
	for _, tc := range []struct {
		name string
		r    request
		d    decision
	}{
		{"new", request{mode: wantNew}, decision{outcome: newSession}},
		{"recovery", request{mode: wantRecovery}, decision{outcome: recovery, generation: g}},
		{"continue", request{mode: continueOnly, id: exampleID, generation: g}, decision{outcome: continued, generation: g}},
		{"continue-or-new", request{mode: continueOrNew, id: exampleID, generation: g}, decision{outcome: newSession, generation: g}},
		{"fallback", request{mode: wantFallback, id: exampleID, generation: g}, decision{outcome: newSession, generation: g}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			alice, bob := freshKey(t), freshKey(t)
			c, s, _ := liveFramesWithKeys(t, alice, bob, tc.r, tc.d, true)
			left, err := c.derive()
			a.NoError(err)
			right, err := s.derive()
			a.NoError(err)
			defer right.discard()
			a.Equal(left, right)
			a.NotEqual(left.c2s, left.s2c)
			a.Len(left.c2s, 32)
			a.Len(left.s2c, 32)
			a.Len(left.exporter, 64)
			a.True(left.id.valid())
			a.Zero(*c)
			a.Zero(*s)
			_, err = c.derive()
			a.ErrorIs(err, ErrState)

			c2, _, _ := liveFramesWithKeys(t, alice, bob, tc.r, tc.d, false)
			next, err := c2.derive()
			a.NoError(err)
			defer next.discard()
			a.NotEqual(left.c2s, next.c2s)
			a.NotEqual(left.s2c, next.s2c)
			a.NotEqual(left.exporter, next.exporter)
			a.NotEqual(left.final, next.final)
			if tc.d.outcome == continued {
				a.Equal(tc.r.id, left.id)
				a.Equal(tc.r.id, next.id)
			} else {
				a.NotEqual(tc.r.id, left.id)
				a.NotEqual(left.id, next.id)
			}
			c2s, s2c, exp := left.c2s, left.s2c, left.exporter
			left.discard()
			a.Zero(*left)
			a.Zero([32]byte(c2s))
			a.Zero([32]byte(s2c))
			a.Zero([64]byte(exp))
		})
	}
}

func TestNoKeysAfterRefusal(t *testing.T) {
	a := require.New(t)
	for _, d := range []decision{
		{outcome: stop, reason: genericRejection},
		{outcome: stop, reason: pairingMismatch, generation: generation{4}},
		{outcome: busy, generation: generation{3}},
	} {
		c, s, _ := liveFrames(t, request{mode: wantNew}, d, false)
		for _, h := range []*handshake{c, s} {
			id, err := h.tentativeID()
			a.ErrorIs(err, ErrOutcome)
			a.Empty(id)
			a.Equal(d.generation, h.result.generation)
			keys, err := h.derive()
			a.ErrorIs(err, ErrOutcome)
			a.Nil(keys)
			a.Zero(*h)
		}
	}
}

func TestListenerRequiresReservationAndCompleteWrite(t *testing.T) {
	v := recorded(t)
	refused := errors.New("reservation conflict")
	d := decision{outcome: newSession}
	for _, tc := range []struct {
		name      string
		n         int
		err, want error
	}{
		{"reserve", -1, refused, refused},
		{"failed", 0, io.ErrClosedPipe, io.ErrClosedPipe},
		{"short", 237, nil, io.ErrShortWrite},
		{"uncertain", 238, io.ErrClosedPipe, io.ErrClosedPipe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			h := v.replay(t, initiatorAuth)
			var reserved sessionID
			writes := 0
			err := h.reply(d, func(id sessionID) error {
				a.True(id.valid())
				reserved = id
				tentative, err := h.tentativeID()
				a.NoError(err)
				a.Equal(id, tentative)
				if tc.n < 0 {
					return refused
				}
				return nil
			}, func(wire []byte) (int, error) {
				a.True(reserved.valid())
				a.Len(wire, 238)
				writes++
				return tc.n, tc.err
			})
			a.ErrorIs(err, tc.want)
			a.Equal(tc.n >= 0, writes == 1)
			a.Zero(*h)
			keys, err := h.derive()
			a.ErrorIs(err, ErrState)
			a.Nil(keys)
		})
	}
	a := require.New(t)
	s := v.replay(t, initiatorAuth)
	wire, err := s.seal(confirm, peercred.Key{}, request{}, d)
	a.NoError(err)
	a.NotEmpty(wire)
	keys, err := s.derive()
	a.ErrorIs(err, ErrState)
	a.Nil(keys)
	s = v.replay(t, initiatorAuth)
	var out bytes.Buffer
	a.ErrorIs(s.reply(d, nil, out.Write), ErrState)
	a.Zero(out.Len())
}

func TestAuthenticatedIncompatibleSuccess(t *testing.T) {
	a := require.New(t)
	v := recorded(t)
	for _, d := range []decision{
		{outcome: continued}, {outcome: recovery},
		{outcome: newSession, generation: generation{1}},
	} {
		s := v.replay(t, initiatorAuth)
		var out bytes.Buffer
		a.ErrorIs(s.reply(d, func(sessionID) error {
			t.Fatal("reserved an incompatible result")
			return nil
		}, out.Write), ErrOutcome)
		a.Zero(out.Len())
		a.Zero(*s)

		// Simulate a remote peer that authenticated an incompatible result.
		s = v.replay(t, initiatorAuth)
		wire, err := s.seal(confirm, peercred.Key{}, request{}, d)
		a.NoError(err)
		c := beforeFrame(t, v, confirm)
		got, err := c.open(confirm, wire)
		a.NoError(err)
		a.Equal(d, got.decision)
		keys, err := c.derive()
		a.ErrorIs(err, ErrOutcome)
		a.Nil(keys)
	}
}
