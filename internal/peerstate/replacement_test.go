package peerstate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func replacing(t *testing.T, side Role) (*Clock, Session, Access, Replacement) {
	t.Helper()
	a := require.New(t)
	c, old, h, x := active(t)
	a.NoError(old.Detach(h, c.last, false))
	mode := Fallback
	if side == Dialer {
		mode = ContinueOrNew
	}
	w, err := old.Replace(x, side, mode, nextID, c.last)
	a.NoError(err)
	a.Equal(nextID, old.ReplacedBy)
	a.NoError(old.Validate(c.last.UTC()))
	return c, old, x, w
}

func TestReplacementReservation(t *testing.T) {
	a := require.New(t)
	c, s, h, x := active(t)
	_, err := s.Replace(x, Dialer, ContinueOrNew, nextID, c.last)
	a.ErrorIs(err, ErrBusy)
	a.NoError(s.Detach(h, c.last, false))
	before := s
	for _, id := range []ID{"", s.ID, "X"} {
		_, err = s.Replace(x, Dialer, ContinueOrNew, id, c.last)
		a.ErrorIs(err, ErrSession)
	}
	_, err = s.Replace(x, Listener, ContinueOrNew, nextID, c.last)
	a.ErrorIs(err, ErrEligibility)
	_, err = s.Replace(x, Dialer, Fallback, nextID, c.last)
	a.ErrorIs(err, ErrEligibility)
	_, err = s.Replace(x, Dialer, ContinueOnly, nextID, c.last)
	a.ErrorIs(err, ErrEligibility)
	a.Equal(before, s)
	// The pre-send decision must not leak from a transaction that fails.
	staged := s
	now := observe(t, c, IdleLimit)
	w, err := staged.Replace(x, Listener, ContinueOrNew, nextID, now)
	a.NoError(err)
	a.Equal(before, s)
	w.Release()
	_, _, err = w.Attach(staged, x, now)
	a.ErrorIs(err, ErrReplaced)
}

func TestLostFallbackConfirm(t *testing.T) {
	a := require.New(t)
	c, old, x, w := replacing(t, Listener)
	copy := w
	a.ErrorIs(w.Retry(old, x, nil, c.last), ErrBusy)
	_, err := old.Request(x, c.last)
	a.ErrorIs(err, ErrReplaced)
	_, err = old.Continue(x, Dialer, c.last)
	a.ErrorIs(err, ErrReplaced)
	_, err = old.Replace(x, Dialer, ContinueOrNew, "ZZZZZZZZZZZZZZZZZZZZZZZZ", c.last)
	a.ErrorIs(err, ErrReplaced)
	saved := old
	w.Release()
	a.ErrorIs(copy.Retry(old, x, nil, c.last), ErrReplaced)
	_, _, err = copy.Attach(old, x, c.last)
	a.ErrorIs(err, ErrReplaced)
	a.Equal(saved, old)
	old.Restart()
	resumed, err := NewClock(start.Add(time.Hour), c.last.UTC())
	a.NoError(err)
	a.NoError(old.Validate(resumed.last.UTC()))
	a.ErrorIs(Replacement{}.Retry(old, x, nil, resumed.last), ErrReplaced)
	_, err = old.Respond(x, Fallback, resumed.last)
	a.ErrorIs(err, ErrReplaced)
}

func TestFirstDestinationOnly(t *testing.T) {
	a := require.New(t)
	for _, side := range []Role{Listener, Dialer} {
		c, old, x, w := replacing(t, side)
		now := observe(t, c, time.Second)
		dest, h, err := w.Attach(old, x, now)
		a.NoError(err)
		a.True(dest.Owns(h))
		a.Equal(now, dest.Created)
		a.Equal(side, dest.LastRole)
		a.Equal(nextID, dest.ID)
		a.Equal(old.Generation, dest.Generation)
		a.Equal(old.Remote, dest.Remote)
		a.Zero(dest.ReplacedBy)
		a.ErrorIs(w.Retry(old, x, &dest, now), ErrBusy)
		_, _, err = w.Attach(old, x, now)
		a.ErrorIs(err, ErrReplaced)
		y := Access{Binding: dest.Binding}
		a.ErrorIs(w.Retry(old, y, &dest, now), ErrEligibility)
		a.NoError(dest.Detach(h, now, false))
		// Even without an explicit release callback, a later live B
		// cannot restore the original A -> B busy exception.
		_, err = dest.Continue(y, side, now)
		a.NoError(err)
		a.ErrorIs(w.Retry(old, x, &dest, now), ErrReplaced)
		a.ErrorIs(w.Retry(old, x, nil, now), ErrReplaced)
	}
}

func TestReplacementAttachmentRecheck(t *testing.T) {
	for name, change := range map[string]func(*Session, *Access, *Stamp){
		"new pin":     func(_ *Session, x *Access, _ *Stamp) { x.Remote = x.Local },
		"policy":      func(_ *Session, x *Access, _ *Stamp) { x.DenyFallback = true },
		"blocked":     func(_ *Session, x *Access, _ *Stamp) { x.Blocked = true },
		"closed":      func(s *Session, _ *Access, _ *Stamp) { s.State = Closed },
		"destination": func(s *Session, _ *Access, _ *Stamp) { s.ReplacedBy = "" },
		"counter":     func(s *Session, _ *Access, _ *Stamp) { s.Owner++ },
		"restart":     func(_ *Session, _ *Access, now *Stamp) { *now = testClock(t).last },
	} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			c, old, x, w := replacing(t, Listener)
			modified, access, when := old, x, c.last
			change(&modified, &access, &when)
			dest, h, err := w.Attach(modified, access, when)
			a.Error(err)
			a.Zero(dest)
			a.Zero(h)
			a.ErrorIs(w.Retry(old, x, nil, c.last), ErrReplaced)
			_, _, err = w.Attach(old, x, c.last)
			a.ErrorIs(err, ErrReplaced)
		})
	}
}
