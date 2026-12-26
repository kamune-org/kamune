package peerstate

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

const (
	firstID ID = "ABCDEFGHIJKLMNOPQRSTUVWX"
	nextID  ID = "234567ABCDEFGHIJKLMNOPQR"
)

func testIdentity(t *testing.T) attest.PublicIdentity {
	t.Helper()
	k, err := peercred.Generate()
	require.New(t).NoError(err)
	defer k.Close()
	return k.Identity()
}

func testBinding(t *testing.T) Binding {
	t.Helper()
	return Binding{
		Local: testIdentity(t), Remote: testIdentity(t),
		ID: firstID, Generation: Generation{1}, Version: Version,
	}
}

func active(t *testing.T) (*Clock, Session, Handle, Access) {
	t.Helper()
	c := testClock(t)
	b := testBinding(t)
	s, h, err := New(b, Dialer, false, c.last)
	require.New(t).NoError(err)
	return c, s, h, Access{Binding: b}
}

func TestSessionIDs(t *testing.T) {
	a := require.New(t)
	a.True(firstID.Valid())
	a.True(nextID.Valid())
	a.True(ID("AAAAAAAAAAAAAAAAAAAAAAAA").Valid())
	for _, id := range []ID{"", firstID[1:], firstID + "A", "a" + firstID[1:],
		"0" + firstID[1:], "1" + firstID[1:], "8" + firstID[1:], firstID[:23] + "=",
		firstID[:23] + "\x00", firstID[:23] + " ", firstID[:22] + "é"} {
		a.False(id.Valid(), string(id))
	}
}

func TestSessionOwnership(t *testing.T) {
	a := require.New(t)
	c, s, h, access := active(t)
	a.True(s.Owns(h))
	a.NoError(s.Validate(c.last.UTC()))
	a.Equal(s.Created, s.Attached)
	a.Equal(s.Attached, s.Checkpoint)
	a.Equal(uint64(1), s.Owner)
	_, h2, err := New(s.Binding, s.LastRole, false, c.last)
	a.NoError(err)
	a.False(s.Owns(h2))
	a.ErrorIs(s.Refresh(h2, c.last), ErrOwner)
	a.ErrorIs(s.Detach(h2, c.last, true), ErrOwner)
	a.ErrorIs(s.Refresh(h, observe(t, testClock(t), 0)), ErrTime)
	initial := s.Created
	for i := 1; i <= 15; i++ {
		now := observe(t, c, time.Duration(i)*CheckInterval)
		a.NoError(s.Refresh(h, now))
		a.Equal(now, s.Checkpoint)
	}
	a.ErrorIs(s.Refresh(h, initial), ErrTime)
	a.Equal(c.last, s.Checkpoint)
	// Activity on an open connection is independent of the idle limit.
	end := observe(t, c, 2*IdleLimit)
	a.NoError(s.Refresh(h, end))
	before := s
	_, err = s.Continue(access, Listener, end)
	a.ErrorIs(err, ErrBusy)
	a.Equal(before, s)
	a.NoError(s.Detach(h, end, false))
	a.False(s.Owns(h))
	a.Equal(Detached, s.State)
	a.Equal(end, s.Ended)
	a.NoError(s.Validate(end.UTC()))
	a.ErrorIs(s.Detach(h, end, true), ErrOwner)
	a.ErrorIs(s.Refresh(h, end), ErrOwner)
	attach := observe(t, c, 2*IdleLimit+time.Hour)
	next, err := s.Continue(access, Listener, attach)
	a.NoError(err)
	a.True(s.Owns(next))
	a.Equal(uint64(2), s.Owner)
	a.Equal(Listener, s.LastRole)
	a.Equal(initial, s.Created)
	a.Equal(attach, s.Checkpoint)
	a.Equal(attach, s.Attached)
	a.Zero(s.Ended)
	before = s
	a.ErrorIs(s.Detach(h, attach, true), ErrOwner)
	a.ErrorIs(s.Refresh(h, attach), ErrOwner)
	a.Equal(before, s)
	// The absolute limit does not terminate a live chat either.
	late := observe(t, c, AgeLimit+1)
	a.NoError(s.Refresh(next, late))
	a.NoError(s.Detach(next, late, true))
	a.Equal(Closed, s.State)
	a.NoError(s.Validate(late.UTC()))
	_, err = s.Request(access, late)
	a.ErrorIs(err, ErrEligibility)
}

func TestConservativeDetach(t *testing.T) {
	a := require.New(t)
	c, live, h, access := active(t)
	a.NoError(live.Refresh(h, observe(t, c, time.Hour)))
	for _, end := range []Stamp{{}, live.Created, testClock(t).last} {
		for _, closing := range []bool{false, true} {
			s := live
			a.ErrorIs(s.Detach(h, end, closing), ErrTime)
			a.False(s.Owns(h))
			a.Zero(s.Ended)
			a.NoError(s.Validate(c.last.UTC()))
			if closing {
				a.Equal(Closed, s.State)
				_, err := s.Request(access, c.last)
				a.ErrorIs(err, ErrEligibility)
			} else {
				a.Equal(Unclean, s.State)
			}
		}
	}
}

func TestSessionInvalidEvidence(t *testing.T) {
	a := require.New(t)
	c, live, h, access := active(t)
	other := testIdentity(t)
	for name, mutate := range map[string]func(*Binding){
		"self":    func(b *Binding) { b.Remote = b.Local },
		"local":   func(b *Binding) { b.Local = attest.PublicIdentity{} },
		"remote":  func(b *Binding) { b.Remote = attest.PublicIdentity{} },
		"version": func(b *Binding) { b.Version = 2 },
		"id":      func(b *Binding) { b.ID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			b := live.Binding
			mutate(&b)
			_, _, err := New(b, Dialer, false, c.last)
			require.New(t).ErrorIs(err, ErrSession)
		})
	}
	_, _, err := New(live.Binding, 0, false, c.last)
	a.ErrorIs(err, ErrSession)
	_, _, err = New(live.Binding, Listener, false, Stamp{})
	a.ErrorIs(err, ErrTime)
	for _, change := range []func(*Session){
		func(s *Session) { s.Missing = true },
		func(s *Session) { s.Ended = c.last },
		func(s *Session) { s.ReplacedBy = nextID },
		func(s *Session) { s.State = 0 },
		func(s *Session) { s.Owner = 0 },
		func(s *Session) { s.Owner = 2; s.Generation = Generation{} },
		func(s *Session) { s.LastRole = 3 },
		func(s *Session) { s.Created = Stamp{} },
		func(s *Session) { s.Created.wall-- },
		func(s *Session) { s.Attached.wall++ },
		func(s *Session) { s.Checkpoint.wall-- },
		func(s *Session) { s.State = Detached },
		func(s *Session) { s.State = Unclean; s.Ended = c.last },
	} {
		s := live
		change(&s)
		a.Error(s.Validate(c.last.UTC()))
	}
	s := live
	a.NoError(s.Detach(h, c.last, false))
	a.ErrorIs(s.Validate(c.last.UTC()-1), ErrTime)
	for _, id := range []ID{"?", s.ID} {
		replaced := s
		replaced.ReplacedBy = id
		a.ErrorIs(replaced.Validate(c.last.UTC()), ErrSession)
	}
	for _, change := range []func(*Access){
		func(x *Access) { x.Local = other },
		func(x *Access) { x.Remote = other },
		func(x *Access) { x.ID = nextID },
		func(x *Access) { x.Version = 2 },
		func(x *Access) { x.Generation[31]++ },
		func(x *Access) { x.Blocked = true },
	} {
		x := access
		change(&x)
		_, err := s.Request(x, c.last)
		a.ErrorIs(err, ErrEligibility)
	}
	s.Owner = math.MaxUint64
	before := s
	_, err = s.Continue(access, Listener, c.last)
	a.ErrorIs(err, ErrEligibility)
	a.Equal(before, s)
	s.Invalidated = true
	_, err = s.Request(access, c.last)
	a.ErrorIs(err, ErrEligibility)
}

func TestAssociateSelectedSession(t *testing.T) {
	a := require.New(t)
	c := testClock(t)
	b := testBinding(t)
	gen := b.Generation
	b.Generation = Generation{}
	live, h, err := New(b, Listener, true, c.last)
	a.NoError(err)
	_, wrong, err := New(b, Listener, false, c.last)
	a.NoError(err)
	ok, err := live.Associate(h, Generation{}, c.last)
	a.ErrorIs(err, ErrEligibility)
	a.False(ok)
	ok, err = live.Associate(h, gen, Stamp{})
	a.ErrorIs(err, ErrTime)
	a.False(ok)
	ok, err = live.Associate(wrong, gen, c.last)
	a.ErrorIs(err, ErrOwner)
	a.False(ok)
	bad := live
	bad.Checkpoint.wall++
	_, err = bad.Associate(h, gen, c.last)
	a.ErrorIs(err, ErrTime)
	bad.Checkpoint = Stamp{}
	_, err = bad.Associate(h, gen, c.last)
	a.ErrorIs(err, ErrTime)
	dropped := live
	a.NoError(dropped.Detach(h, c.last, false))
	_, err = dropped.Request(Access{Binding: b}, c.last)
	a.ErrorIs(err, ErrEligibility)
	ok, err = dropped.Associate(h, gen, c.last)
	a.NoError(err)
	a.False(ok)
	a.Zero(dropped.Generation)
	associated := live
	ok, err = associated.Associate(h, gen, observe(t, c, AgeLimit-1))
	a.NoError(err)
	a.True(ok)
	a.True(associated.Owns(h))
	want := live
	want.Generation = gen
	a.Equal(want, associated)
	_, err = associated.Associate(h, Generation{2}, c.last)
	a.ErrorIs(err, ErrEligibility)
	ok, err = live.Associate(h, gen, observe(t, c, AgeLimit))
	a.NoError(err)
	a.False(ok)
	a.Zero(live.Generation)
	live.Invalidated = true
	_, err = live.Associate(h, gen, c.last)
	a.ErrorIs(err, ErrEligibility)
}
