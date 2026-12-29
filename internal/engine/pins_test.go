package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

func pinSnapshot(t testing.TB, p peerpin.Owner) peerpin.Revision {
	t.Helper()
	a := require.New(t)
	r, err := p.Snapshot(t.Context())
	a.NoError(err)
	return r
}

func testV3PinTransactions(t *testing.T, s *v3Store) {
	t.Helper()
	a := require.New(t)
	ref := peerpin.Contact{1}
	candidate, other := syntheticV3Peer(t, 1), syntheticV3Peer(t, 2)
	p := s.pinsFor(ref)
	before := pinSnapshot(t, p)
	a.True(before.ValidFor(s.key))
	a.Equal(ref, before.Contact)
	a.Zero(before.Identity)
	a.Zero(before.Number)
	empty, err := s.pinsFor(peerpin.Contact{}).Snapshot(t.Context())
	a.ErrorIs(err, peerpin.ErrChanged)
	a.Zero(empty)
	for _, bad := range []peerpin.Revision{
		{}, {Scope: s.scope}, {Contact: ref}, {Scope: s.scope, Contact: ref, Number: 1},
		{Scope: peerpin.NewScope(s.key), Contact: ref},
		{Scope: s.scope, Contact: peerpin.Contact{2}},
		{Scope: s.scope, Contact: ref, Number: 1, Identity: candidate},
	} {
		got, err := p.Commit(t.Context(), bad, candidate)
		a.ErrorIs(err, peerpin.ErrChanged)
		a.Zero(got)
	}
	for _, bad := range []attest.PublicIdentity{{}, s.key.Identity()} {
		got, err := p.Commit(t.Context(), before, bad)
		a.ErrorIs(err, peerpin.ErrChanged)
		a.Zero(got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := p.Snapshot(ctx)
	a.ErrorIs(err, context.Canceled)
	a.Zero(got)
	got, err = p.Commit(ctx, before, candidate)
	a.ErrorIs(err, context.Canceled)
	a.Zero(got)
	a.Equal(before, pinSnapshot(t, p))

	after, err := p.Commit(t.Context(), before, candidate)
	a.NoError(err)
	a.Equal(candidate, after.Identity)
	a.EqualValues(1, after.Number)
	a.True(after.ValidFor(s.key))
	a.Same(before.Scope, after.Scope)
	a.Equal(after, pinSnapshot(t, s.pinsFor(ref)))
	for _, id := range []attest.PublicIdentity{candidate, other} {
		late, err := p.Commit(t.Context(), before, id)
		a.ErrorIs(err, peerpin.ErrChanged)
		a.Zero(late)
	}
	got, err = p.Commit(t.Context(), after, other)
	a.ErrorIs(err, peerpin.ErrChanged)
	a.Zero(got)
	got, err = p.Commit(t.Context(), after, candidate)
	a.NoError(err)
	a.Equal(after, got)

	// Same and conflicting concurrent approvals must both recheck absence.
	for _, same := range []bool{false, true} {
		ref[0]++
		p := s.pinsFor(ref)
		rev := pinSnapshot(t, p)
		left := syntheticV3Peer(t, ref[0]+10)
		right := syntheticV3Peer(t, ref[0]+20)
		if same {
			right = left
		}
		start := make(chan struct{})
		type result struct {
			r   peerpin.Revision
			err error
		}
		done := make(chan result, 2)
		for _, id := range []attest.PublicIdentity{left, right} {
			go func() {
				<-start
				r, err := p.Commit(t.Context(), rev, id)
				done <- result{r, err}
			}()
		}
		close(start)
		winner, loser := <-done, <-done
		if winner.err != nil {
			winner, loser = loser, winner
		}
		a.NoError(winner.err)
		a.ErrorIs(loser.err, peerpin.ErrChanged)
		a.Zero(loser.r)
		a.Equal(winner.r, pinSnapshot(t, p))
		a.True(winner.r.Identity == left || winner.r.Identity == right)
	}
}

func TestV3IncognitoOwner(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy")
	a.NoError(os.WriteFile(path, []byte("do not consult"), 0600))
	t.Setenv("KAMUNE_DB_PATH", path)
	t.Chdir(dir)
	first, err := newV3Memory()
	a.NoError(err)
	alias := *first
	second, err := newV3Memory()
	a.NoError(err)
	defer func() { a.NoError(second.Close()) }()
	a.Nil(first.db)
	a.Nil(first.pins.cipher)
	a.NotEqual(first.key.Identity(), second.key.Identity())
	testV3PinTransactions(t, first)
	ref := peerpin.Contact{1}
	p := alias.pinsFor(ref)
	present := pinSnapshot(t, p)
	another := second.pinsFor(ref)
	empty := pinSnapshot(t, another)
	a.NotSame(empty.Scope, present.Scope)
	a.Zero(empty.Identity)
	other, err := another.Commit(t.Context(), present, present.Identity)
	a.ErrorIs(err, peerpin.ErrChanged)
	a.Zero(other)
	before := first.memory
	key := first.key
	a.NoError(alias.Close())
	a.NoError(first.Close())
	a.Nil(first.memory)
	for _, entry := range before {
		a.Zero(entry)
	}
	a.False(present.ValidFor(key))
	got, err := p.Snapshot(t.Context())
	a.ErrorIs(err, ErrV3Closed)
	a.Zero(got)
	got, err = p.Commit(t.Context(), present, present.Identity)
	a.ErrorIs(err, ErrV3Closed)
	a.Zero(got)
	_, err = key.SignInitiator([64]byte{})
	a.ErrorIs(err, peercred.ErrClosed)
	a.Equal(empty, pinSnapshot(t, another))
	data, err := os.ReadFile(path)
	a.NoError(err)
	a.Equal("do not consult", string(data))
	entries, err := os.ReadDir(dir)
	a.NoError(err)
	a.Len(entries, 1)
}

func TestV3IncognitoPinLimit(t *testing.T) {
	a := require.New(t)
	s, err := newV3Memory()
	a.NoError(err)
	defer func() { a.NoError(s.Close()) }()
	for i := range 33 {
		id := syntheticV3Peer(t, byte(i+1))
		p := s.pinsFor(peerpin.Contact{byte(i + 1)})
		before := pinSnapshot(t, p)
		after, err := p.Commit(t.Context(), before, id)
		if i == 32 {
			a.ErrorIs(err, ErrV3PinLimit)
			a.Zero(after)
			a.Equal(before, pinSnapshot(t, p))
		} else {
			a.NoError(err)
			a.Equal(id, after.Identity)
		}
	}
}

func testV3IdentityRace(t *testing.T, s *v3Store) {
	t.Helper()
	a := require.New(t)
	id := syntheticV3Peer(t, 71)
	one, two := s.pinsFor(peerpin.Contact{1}), s.pinsFor(peerpin.Contact{2})
	first, second := pinSnapshot(t, one), pinSnapshot(t, two)
	start, done := make(chan struct{}), make(chan error, 2)
	for p, before := range map[peerpin.Owner]peerpin.Revision{one: first, two: second} {
		go func() {
			<-start
			_, err := p.Commit(t.Context(), before, id)
			done <- err
		}()
	}
	close(start)
	won, lost := <-done, <-done
	if won != nil {
		won, lost = lost, won
	}
	a.NoError(won)
	a.ErrorIs(lost, peerpin.ErrChanged)
	if pinSnapshot(t, one).Number == 0 {
		one, two, second = two, one, first
	}
	a.Equal(id, pinSnapshot(t, one).Identity)
	a.Equal(second, pinSnapshot(t, two))
}

func TestV3IncognitoIdentityRace(t *testing.T) {
	a := require.New(t)
	s, err := newV3Memory()
	a.NoError(err)
	defer func() { a.NoError(s.Close()) }()
	testV3IdentityRace(t, s)
}
