package peerprompt

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/fingerprint"
)

func identity(t *testing.T) attest.PublicIdentity {
	t.Helper()
	k, err := peercred.Generate()
	require.New(t).NoError(err)
	defer k.Close()
	return k.Identity()
}

func TestPeerComparison(t *testing.T) {
	local, other := identity(t), identity(t)
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		s, err := New(t.Context(), local)
		a.NoError(err)
		defer s.Close()
		a.ErrorIs(s.Verify(t.Context(), peerpin.Contact{}, local, other, true, false), ErrRefused)
		a.ErrorIs(s.Verify(t.Context(), peerpin.Contact{1}, other, local, true, false), ErrRefused)
		a.ErrorIs(s.Verify(t.Context(), peerpin.Contact{1}, local, local, true, false), ErrRefused)
		done := make(chan error, 1)
		var previous string
		for i := range 6 {
			go func() { done <- s.Verify(t.Context(), peerpin.Contact{1}, local, other, true, false) }()
			p, err := s.Next(t.Context())
			a.NoError(err)
			a.NotEqual(previous, p.ID)
			a.Equal(peerpin.Contact{1}, p.Contact)
			full, err := other.PeerFingerprint()
			a.NoError(err)
			a.Equal(fingerprint.EnglishV1(full), p.Peer)
			a.ErrorIs(s.Verify(t.Context(), peerpin.Contact{1}, local, other, false, true), ErrBusy)
			a.ErrorIs(s.Answer(previous, true), ErrStale)
			a.NoError(s.Answer(p.ID, i == 0))
			a.ErrorIs(s.Answer(p.ID, true), ErrStale)
			if i == 0 {
				a.NoError(<-done)
			} else {
				a.ErrorIs(<-done, ErrRefused)
			}
			previous = p.ID
		}
		a.ErrorIs(s.Verify(t.Context(), peerpin.Contact{1}, local, other, true, false), ErrLimit)
		time.Sleep(time.Minute)
		go func() { done <- s.Verify(t.Context(), peerpin.Contact{1}, local, other, true, true) }()
		p, err := s.Next(t.Context())
		a.NoError(err)
		time.Sleep(2 * time.Minute)
		a.ErrorIs(s.Answer(p.ID, true), ErrStale)
		a.ErrorIs(<-done, context.DeadlineExceeded)
		// A frontend that never takes the event consumes the same budget.
		a.ErrorIs(s.Verify(t.Context(), peerpin.Contact{1}, local, other, true, false), context.DeadlineExceeded)
	})
}

func TestPeerPromptLifetime(t *testing.T) {
	local, other := identity(t), identity(t)
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		var old string
		for i := range 3 {
			s, err := New(t.Context(), local)
			a.NoError(err)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- s.Verify(ctx, peerpin.Contact{1}, local, other, true, false) }()
			p, err := s.Next(t.Context())
			a.NoError(err)
			a.ErrorIs(s.Answer(old, true), ErrStale)
			switch i {
			case 0:
				cancel()
			case 1:
				s.Close()
			case 2:
				a.NoError(s.Answer(p.ID, true))
			}
			a.ErrorIs(s.Answer(p.ID, true), ErrStale)
			if i == 2 {
				a.NoError(<-done)
			} else {
				a.ErrorIs(<-done, context.Canceled)
			}
			cancel()
			s.Close()
			old = p.ID
		}
	})
}

func TestComparisonStaysWithSelectedChat(t *testing.T) {
	local, other := identity(t), identity(t)
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		s, err := New(t.Context(), local)
		a.NoError(err)
		defer s.Close()
		first := WithChat(t.Context(), "one")
		ctx, cancel := context.WithTimeout(WithChat(t.Context(), "two"), time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.Verify(first, peerpin.Contact{1}, local, other, false, true) }()
		_, err = s.Next(ctx)
		a.ErrorIs(err, context.DeadlineExceeded)
		q, err := s.Next(first)
		a.NoError(err)
		a.Equal("one", q.ChatID)
		a.NoError(s.Answer(q.ID, true))
		a.NoError(<-done)
	})
}
