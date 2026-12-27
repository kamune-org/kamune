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

func serviceKeyV3(t testing.TB, text string) serviceaddr.Key {
	t.Helper()
	key, err := serviceaddr.ParseKey(text)
	require.New(t).NoError(err)
	return key
}

func serviceReadV3(t testing.TB, s *v3Store, ref servicepin.Installation, key serviceaddr.Key) v3ServiceRevision {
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

func serviceEditV3(t testing.TB, s *v3Store, before v3ServiceRevision, op servicepin.Action, id attest.PublicIdentity) v3ServiceRevision {
	t.Helper()
	v, err := s.commitService(t.Context(), before, op, id)
	a := require.New(t)
	a.NoError(err)
	a.True(v.Associated())
	a.Equal(id, v.Identity())
	a.Equal(v, serviceReadV3(t, s, before.Installation(), before.Key()))
	return v
}

func memoryServicesV3(t testing.TB) *v3Store {
	t.Helper()
	s, err := newV3Memory()
	require.New(t).NoError(err)
	t.Cleanup(func() { require.New(t).NoError(s.Close()) })
	return s
}

func TestV3IncognitoServices(t *testing.T) {
	a := require.New(t)
	s := memoryServicesV3(t)
	alias := *s
	separate := memoryServicesV3(t)
	key := serviceKeyV3(t, "wss://example:443")
	ref := servicepin.Installation{3}
	before := serviceReadV3(t, s, ref, key)
	id := syntheticV3Peer(t, 20)
	unknown := serviceReadV3(t, separate, ref, key)
	a.Equal(before.Snapshot, unknown.Snapshot)
	a.NotSame(before.scope, unknown.scope)
	got, err := separate.commitService(t.Context(), before, servicepin.Enroll, id)
	a.ErrorIs(err, servicepin.ErrChanged)
	a.Zero(got)
	was := serviceEditV3(t, s, before, servicepin.Enroll, id)
	a.Equal(was, serviceReadV3(t, &alias, ref, key))
	a.Equal(unknown, serviceReadV3(t, separate, ref, key))
	// Matching public pins in two contexts still supply no shared scope.
	serviceEditV3(t, separate, unknown, servicepin.Enroll, id)
	_, err = separate.commitService(t.Context(), was, servicepin.Replace, syntheticV3Peer(t, 21))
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
	a.ErrorIs(err, ErrV3Closed)
	a.Zero(got)
	owner, err := s.lookupService(t.Context(), key)
	a.ErrorIs(err, ErrV3Closed)
	a.Zero(owner)
	a.Zero(s.services)
	a.Equal(id, serviceReadV3(t, separate, ref, key).Identity())
	separate.key.Close()
	_, err = separate.servicePin(t.Context(), ref, key)
	a.ErrorIs(err, ErrV3Closed)
}

// Try both another installation's enrollment and the same installation's
// ordinary use. Each races a replacement that also needs the new key.
func raceServiceV3(t *testing.T, s *v3Store, other bool) {
	t.Helper()
	a := require.New(t)
	ref := servicepin.Installation{1}
	oldKey := serviceKeyV3(t, "wss://original:443")
	key := serviceKeyV3(t, "udp://alternate:3000")
	old, replacement := syntheticV3Peer(t, 61), syntheticV3Peer(t, 62)
	saved := serviceEditV3(t, s, serviceReadV3(t, s, ref, oldKey), servicepin.Enroll, old)
	candidate := serviceReadV3(t, s, ref, key)
	second, op, identity := candidate, servicepin.Use, old
	if other {
		second = serviceReadV3(t, s, servicepin.Installation{2}, key)
		op, identity = servicepin.Enroll, syntheticV3Peer(t, 63)
	}
	alias := *s
	type result struct {
		view v3ServiceRevision
		err  error
	}
	var wg sync.WaitGroup
	results := make(chan result, 2)
	start := make(chan struct{})
	submit := func(db *v3Store, before v3ServiceRevision, change servicepin.Action, id attest.PublicIdentity) {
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
	now := serviceReadV3(t, s, ref, oldKey)
	if first.view.Identity() == replacement {
		a.EqualValues(2, now.Number())
		a.Equal(replacement, now.Identity())
		a.Equal(ref, first.view.Installation())
	} else {
		a.Equal(saved, now)
		a.Equal(identity, first.view.Identity())
		a.Equal(second.Installation(), first.view.Installation())
	}
	a.Equal(first.view, serviceReadV3(t, s, first.view.Installation(), key))
}

func TestV3IncognitoServiceRace(t *testing.T) {
	for _, other := range []bool{true, false} {
		raceServiceV3(t, memoryServicesV3(t), other)
	}
}
