//go:build kamune_v3_integration && (darwin || linux || windows)

package peer

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

func owners(t testing.TB, persistent bool) func() engine.Owner {
	t.Helper()
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "store")
	pass := []byte("synthetic test passphrase")
	if persistent {
		a.NoError(engine.TestCreate(path, pass))
	}
	return func() engine.Owner {
		t.Helper()
		var o engine.Owner
		var err error
		if persistent {
			o, err = engine.TestReopen(path, pass)
		} else {
			o, err = engine.TestMemory()
		}
		a.NoError(err)
		t.Cleanup(func() { a.NoError(o.Close()) })
		return o
	}
}

func ownerPolicy(o engine.Owner, expected attest.PublicIdentity) policy {
	p := testPolicy(o.Key, expected)
	p.pins = o.Pins
	return p
}

func currentRevision(t testing.TB, o engine.Owner) peerpin.Revision {
	t.Helper()
	a := require.New(t)
	r, err := o.Pins.Snapshot(t.Context())
	a.NoError(err)
	a.True(r.ValidFor(o.Key))
	return r
}

func TestBothOwnersPreserveTrust(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		a := require.New(t)
		openLeft, openRight := owners(t, persistent), owners(t, persistent)
		one, two := openLeft(), openRight()
		alice, bob := one.Key.Identity(), two.Key.Identity()
		dial, listen, second, proof := flights(t, t.Context(), ownerPolicy(one, bob), ownerPolicy(two, alice))
		client, err := dial.acceptResponder(second, proof)
		a.NoError(err)
		t.Cleanup(client.h.discard)
		a.Equal(bob, currentRevision(t, one).Identity)
		a.Zero(currentRevision(t, two).Identity)
		wire, err := client.initiate(request{mode: wantNew})
		a.NoError(err)
		server, err := listen.acceptInitiator(wire)
		a.NoError(err)
		a.Equal(alice, currentRevision(t, two).Identity)
		err = server.reply(decision{outcome: newSession}, func(sessionID) error { return nil }, func(b []byte) (int, error) {
			return len(b), io.ErrUnexpectedEOF
		})
		a.ErrorIs(err, io.ErrUnexpectedEOF)
		client.h.discard()
		if persistent {
			a.NoError(one.Close())
			a.NoError(two.Close())
			one, two = openLeft(), openRight()
		}
		// Reverse roles. A remote refusal cannot undo an earlier pin.
		left, right := currentRevision(t, one), currentRevision(t, two)
		a.Equal(bob, left.Identity)
		a.Equal(alice, right.Identity)
		c, s := confirmed(t, t.Context(), ownerPolicy(two, alice), ownerPolicy(one, bob),
			request{mode: wantNew}, decision{outcome: stop, reason: genericRejection})
		for _, v := range []*verified{c, s} {
			keys, err := v.h.derive()
			a.ErrorIs(err, ErrOutcome)
			a.Nil(keys)
		}
		a.Equal(left, currentRevision(t, one))
		a.Equal(right, currentRevision(t, two))
		c, s = confirmed(t, t.Context(), ownerPolicy(two, alice), ownerPolicy(one, bob),
			request{mode: wantNew}, decision{outcome: newSession})
		l, r := pipe(t)
		sender, _ := install(t, c, stream{l})
		receiver, _ := install(t, s, stream{r})
		sent := asyncSend(func() error { return sender.send(chat, []byte("approved")) })
		msg, err := receiver.read(true)
		a.NoError(err)
		a.NoError(<-sent)
		a.Equal(bob, msg.signed.Signer)
		a.Equal([]byte("approved"), msg.data)
		sender.interrupt()
		receiver.interrupt()
		a.Equal(left, currentRevision(t, one))
		a.Equal(right, currentRevision(t, two))
	}
}

func TestPinChecksBeforeVerifier(t *testing.T) {
	a := require.New(t)
	key := func(ed, ml byte) peercred.Key {
		k, err := peercred.FromSeeds(bytes.Repeat([]byte{ed}, 32), bytes.Repeat([]byte{ml}, 32))
		a.NoError(err)
		t.Cleanup(k.Close)
		return k
	}
	first, changedEd, changedML := key(1, 2), key(3, 2), key(1, 3)
	for _, persistent := range []bool{false, true} {
		o := owners(t, persistent)()
		p := ownerPolicy(o, first.Identity())
		v, err := pendingApproval(t, t.Context(), p, first, dialer)()
		a.NoError(err)
		v.h.discard()
		before := currentRevision(t, o)
		for _, side := range []role{dialer, listener} {
			calls := 0
			p.verify = func(_ context.Context, q comparison) error {
				a.True(q.pinned)
				a.Equal(first.Identity(), q.candidate)
				calls++
				return nil
			}
			for _, other := range []peercred.Key{changedEd, changedML} {
				v, err := pendingApproval(t, t.Context(), p, other, side)()
				a.ErrorIs(err, ErrPeerKeyMismatch)
				a.Nil(v)
				a.Zero(calls)
			}
			v, err := pendingApproval(t, t.Context(), p, first, side)()
			a.NoError(err)
			v.h.discard()
			a.Equal(1, calls)
			a.Equal(before, currentRevision(t, o))
		}
	}
}

func TestStaleVerification(t *testing.T) {
	a := require.New(t)
	for _, side := range []role{dialer, listener} {
		open := owners(t, true)
		o := open()
		remote := freshKey(t)
		p := ownerPolicy(o, remote.Identity())
		ctx, cancel := context.WithCancel(t.Context())
		p.verify = func(context.Context, comparison) error { cancel(); return nil }
		v, err := pendingApproval(t, ctx, p, remote, side)()
		a.ErrorIs(err, context.Canceled)
		a.Nil(v)
		a.Zero(currentRevision(t, o).Identity)
		var reopened engine.Owner
		p.verify = func(context.Context, comparison) error {
			// This must not run under an engine lock.
			a.NoError(o.Close())
			reopened = open()
			return nil
		}
		v, err = pendingApproval(t, t.Context(), p, remote, side)()
		a.ErrorIs(err, engine.ErrClosed)
		a.Nil(v)
		a.Equal(o.Key.Identity(), reopened.Key.Identity())
		a.Zero(currentRevision(t, reopened).Identity)
	}
}

func TestCompetingApprovals(t *testing.T) {
	a := require.New(t)
	for _, persistent := range []bool{false, true} {
		for _, same := range []bool{false, true} {
			o := owners(t, persistent)()
			start := make(chan struct{})
			ready := make(chan struct{}, 2)
			type outcome struct {
				v   *verified
				err error
			}
			done := make(chan outcome, 2)
			remote := freshKey(t)
			for _, side := range []role{dialer, listener} {
				if !same && side == listener {
					remote = freshKey(t)
				}
				p := ownerPolicy(o, remote.Identity())
				approve := p.verify
				p.verify = func(ctx context.Context, q comparison) error {
					ready <- struct{}{}
					<-start
					return approve(ctx, q)
				}
				accept := pendingApproval(t, t.Context(), p, remote, side)
				go func() { v, err := accept(); done <- outcome{v, err} }()
			}
			<-ready
			<-ready
			close(start)
			winner, loser := <-done, <-done
			if winner.err != nil {
				winner, loser = loser, winner
			}
			a.NoError(winner.err)
			a.Equal(winner.v.pin, currentRevision(t, o))
			winner.v.h.discard()
			a.ErrorIs(loser.err, ErrPinChanged)
			a.Nil(loser.v)
		}
	}
}
