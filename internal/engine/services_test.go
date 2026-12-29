package engine

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

func serviceKey(t testing.TB, text string) serviceaddr.Key {
	t.Helper()
	key, err := serviceaddr.ParseKey(text)
	require.New(t).NoError(err)
	return key
}

func serviceRead(t testing.TB, s *profileStore, ref servicepin.Installation, key serviceaddr.Key) serviceRevision {
	t.Helper()
	v, err := s.servicePin(t.Context(), ref, key)
	a := require.New(t)
	a.NoError(err)
	a.Equal(ref, v.Installation())
	a.Equal(key, v.Key())
	got, err := s.lookupService(t.Context(), key)
	a.NoError(err)
	if v.Associated() {
		a.Equal(ref, got)
	} else {
		a.Zero(got)
	}
	return v
}

func serviceEdit(t testing.TB, s *profileStore, before serviceRevision, op servicepin.Action, id attest.PublicIdentity) serviceRevision {
	t.Helper()
	v, err := s.commitService(t.Context(), before, op, id)
	a := require.New(t)
	a.NoError(err)
	a.True(v.Associated())
	a.Equal(id, v.Identity())
	a.Equal(v, serviceRead(t, s, before.Installation(), before.Key()))
	return v
}

func memoryServices(t testing.TB) *profileStore {
	t.Helper()
	s, err := newMemory()
	require.New(t).NoError(err)
	t.Cleanup(func() { require.New(t).NoError(s.Close()) })
	return s
}

func TestIncognitoServices(t *testing.T) {
	a := require.New(t)
	s := memoryServices(t)
	alias := *s
	separate := memoryServices(t)
	key := serviceKey(t, "wss://example:443")
	ref := servicepin.Installation{3}
	before := serviceRead(t, s, ref, key)
	id := syntheticPeer(t, 20)
	unknown := serviceRead(t, separate, ref, key)
	a.Equal(before.Snapshot, unknown.Snapshot)
	a.NotSame(before.scope, unknown.scope)
	got, err := separate.commitService(t.Context(), before, servicepin.Enroll, id)
	a.ErrorIs(err, servicepin.ErrChanged)
	a.Zero(got)
	was := serviceEdit(t, s, before, servicepin.Enroll, id)
	a.Equal(was, serviceRead(t, &alias, ref, key))
	a.Equal(unknown, serviceRead(t, separate, ref, key))
	// Matching public pins in two contexts still supply no shared scope.
	serviceEdit(t, separate, unknown, servicepin.Enroll, id)
	_, err = separate.commitService(t.Context(), was, servicepin.Replace, syntheticPeer(t, 21))
	a.ErrorIs(err, servicepin.ErrChanged)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now())
	defer cancel()
	view, err := alias.servicePin(ctx, ref, key)
	a.ErrorIs(err, context.DeadlineExceeded)
	a.Zero(view)
	_, err = s.commitService(ctx, was, servicepin.Use, id)
	a.ErrorIs(err, context.DeadlineExceeded)
	a.NoError(alias.Close())
	got, err = s.commitService(t.Context(), was, servicepin.Use, id)
	a.ErrorIs(err, ErrClosed)
	a.Zero(got)
	owner, err := s.lookupService(t.Context(), key)
	a.ErrorIs(err, ErrClosed)
	a.Zero(owner)
	a.Zero(s.services)
	a.Equal(id, serviceRead(t, separate, ref, key).Identity())
	separate.key.Close()
	_, err = separate.servicePin(t.Context(), ref, key)
	a.ErrorIs(err, ErrClosed)
}

// Try both another installation's enrollment and the same installation's
// ordinary use. Each races a replacement that also needs the new key.
func raceService(t *testing.T, s *profileStore, other bool) {
	t.Helper()
	a := require.New(t)
	ref := servicepin.Installation{1}
	oldKey := serviceKey(t, "wss://original:443")
	key := serviceKey(t, "udp://alternate:3000")
	old, replacement := syntheticPeer(t, 61), syntheticPeer(t, 62)
	saved := serviceEdit(t, s, serviceRead(t, s, ref, oldKey), servicepin.Enroll, old)
	candidate := serviceRead(t, s, ref, key)
	second, op, identity := candidate, servicepin.Use, old
	if other {
		second = serviceRead(t, s, servicepin.Installation{2}, key)
		op, identity = servicepin.Enroll, syntheticPeer(t, 63)
	}
	alias := *s
	type result struct {
		view serviceRevision
		err  error
	}
	var wg sync.WaitGroup
	results := make(chan result, 2)
	start := make(chan struct{})
	submit := func(db *profileStore, before serviceRevision, change servicepin.Action, id attest.PublicIdentity) {
		wg.Go(func() {
			<-start
			v, err := db.commitService(t.Context(), before, change, id)
			results <- result{v, err}
		})
	}
	submit(s, candidate, servicepin.Replace, replacement)
	submit(&alias, second, op, identity)
	close(start)
	wg.Wait()
	first, last := <-results, <-results
	if first.err != nil {
		first, last = last, first
	}
	a.NoError(first.err)
	a.ErrorIs(last.err, servicepin.ErrChanged)
	a.Zero(last.view)
	now := serviceRead(t, s, ref, oldKey)
	if first.view.Identity() == replacement {
		a.EqualValues(2, now.Number())
		a.Equal(replacement, now.Identity())
		a.Equal(ref, first.view.Installation())
	} else {
		a.Equal(saved, now)
		a.Equal(identity, first.view.Identity())
		a.Equal(second.Installation(), first.view.Installation())
	}
	a.Equal(first.view, serviceRead(t, s, first.view.Installation(), key))
}

func TestIncognitoServiceRace(t *testing.T) {
	for _, other := range []bool{true, false} {
		raceService(t, memoryServices(t), other)
	}
}
