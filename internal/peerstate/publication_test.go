package peerstate

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func offer(tag byte) Lend {
	return func(stage func([]byte) error) error {
		raw := makeRoot(tag)
		defer clear(raw)
		return stage(raw)
	}
}

func attach(l *Ledger, c *Clock, when time.Duration, a Attachment, lend Lend) (Attached, error) {
	var attached Attached
	err := l.Decide(c, at(when), func(d *Decision) error {
		var err error
		attached, err = d.Attach(a, lend)
		return err
	})
	if err != nil {
		return Attached{}, err
	}
	return attached, nil
}

func firstChat(t *testing.T) (*Ledger, *Clock, Confirmation) {
	t.Helper()
	a := require.New(t)
	c := testClock(t)
	b := testBinding(t)
	r := PairRevision{PairID: b.Pair()}
	l := NewLedger(b.Local)
	t.Cleanup(l.Discard)
	connected, err := attach(l, c, 0, Attachment{
		Prior: Prior{Before: r}, ID: firstID, Role: Listener, Mode: Fresh, Result: NewSession,
	}, nil)
	a.NoError(err)
	a.True(l.Sessions[firstID].Owns(connected.Handle))
	a.Zero(l.Sessions[firstID].Generation)
	a.False(l.Peers[b.Remote].Automatic(r))
	return l, c, Confirmation{Before: r, Secret: makeRoot(3), Selected: connected.Handle, Next: Generation{5}}
}

func confirm(l *Ledger, c *Clock, when time.Duration, p Confirmation, lend Lend) (bool, error) {
	var associated bool
	err := l.Decide(c, at(when), func(d *Decision) error {
		var err error
		associated, err = d.Confirm(p, lend)
		return err
	})
	return associated && err == nil, err
}

func TestPairPublicationAtDecision(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		when                              time.Duration
		detach, close, retired, associate bool
	}{
		{"before age", AgeLimit - 1, false, false, false, true},
		{"age", AgeLimit, false, false, false, false},
		{"after age", AgeLimit + 1, false, false, false, false},
		{"quiet live", 3 * IdleLimit, false, false, false, true},
		{"drop", time.Minute, true, false, true, false},
		{"close", time.Minute, true, true, true, false},
		{"retired before callback", time.Minute, false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			l, c, p := firstChat(t)
			second, err := attach(l, c, 0, Attachment{
				Prior: Prior{Before: p.Before}, ID: nextID, Role: Dialer, Mode: Fresh, Result: NewSession,
			}, nil)
			a.NoError(err)
			if tc.detach {
				a.NoError(l.End(c, at(0), p.Selected, start, tc.close))
			}
			p.Retired = tc.retired
			before := l.Sessions[firstID].Session
			calls := 0
			got, err := confirm(l, c, tc.when, p, func(stage func([]byte) error) error {
				calls++
				return offer(9)(stage)
			})
			a.NoError(err)
			a.Equal(tc.associate, got)
			r := l.Peers[p.Before.Remote]
			a.Equal(p.Next, r.Generation)
			a.True(r.Root == (Root{3}))
			a.True(r.Automatic(r.PairRevision))
			s := l.Sessions[firstID]
			if tc.associate {
				a.Equal(1, calls)
				a.True(s.Pool == (Root{9}))
				before.Generation = p.Next
			} else {
				a.Zero(calls)
				a.True(s.Pool == (Root{}))
			}
			a.Equal(before, s.Session)
			other := l.Sessions[nextID]
			a.True(other.Owns(second.Handle))
			a.Zero(other.Generation)
			a.True(other.Pool == (Root{}))
			a.NoError(l.Validate())
		})
	}
}

func TestNoPartialPairOrRoot(t *testing.T) {
	fault := errors.New("derivation failed")
	for name, lend := range map[string]Lend{
		"nil":           nil,
		"did not stage": func(func([]byte) error) error { return nil },
		"failed":        func(func([]byte) error) error { return fault },
		"malformed":     func(stage func([]byte) error) error { return stage([]byte{1}) },
		"zero":          offer(0),
		"swallowed":     func(stage func([]byte) error) error { _ = stage(nil); return nil },
		"repeated": func(stage func([]byte) error) error {
			_ = stage(makeRoot(2))
			_ = stage(makeRoot(3))
			return nil
		},
		"failed after staging": func(stage func([]byte) error) error {
			_ = stage(makeRoot(2))
			return fault
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			l, c, p := firstChat(t)
			ok, err := confirm(l, c, time.Hour, p, lend)
			a.Error(err)
			a.False(ok)
			a.Equal(start.Add(time.Hour).UnixNano(), l.Floor)
			a.Zero(l.Peers[p.Before.Remote].Generation)
			a.Zero(l.Sessions[firstID].Generation)
			a.True(l.Sessions[firstID].Pool == (Root{}))
			a.True(l.Sessions[firstID].Owns(p.Selected))
			a.NoError(l.Validate())
		})
	}
}

func TestExpiredBorrowAndMismatchedSelection(t *testing.T) {
	a := require.New(t)
	l, c, p := firstChat(t)
	wrong := p
	wrong.Selected.lease = new(lease)
	wrong.Retired = true
	_, err := confirm(l, c, 0, wrong, nil)
	a.ErrorIs(err, ErrOwner)
	a.Zero(l.Peers[p.Before.Remote].Generation)
	wrong = p
	wrong.Next = Generation{}
	_, err = confirm(l, c, 0, wrong, offer(3))
	a.ErrorIs(err, ErrGeneration)
	wrong = p
	wrong.Secret = nil
	_, err = confirm(l, c, AgeLimit-1, wrong, offer(3))
	a.ErrorIs(err, ErrPair)
	a.False(l.Uncertain)
	var expired func([]byte) error
	ok, err := confirm(l, c, AgeLimit-1, p, func(stage func([]byte) error) error {
		expired = stage
		return offer(7)(stage)
	})
	a.NoError(err)
	a.True(ok)
	a.ErrorIs(expired(makeRoot(9)), ErrLoan)
	a.True(l.Sessions[firstID].Pool == (Root{7}))
	_, err = confirm(l, c, AgeLimit-1, p, offer(9))
	a.ErrorIs(err, ErrStale)
}
