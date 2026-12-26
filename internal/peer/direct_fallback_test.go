package peer

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func pairedDrop(t *testing.T, dial, listen *localOwner) sessionID {
	t.Helper()
	x, y := directChat(t, dial, listen, "")
	id := x.attached.id
	pairDirect(t, x, y, establishPair)
	x.interrupt()
	y.interrupt()
	return id
}

func loseData(t *testing.T, o *localOwner, id sessionID) {
	t.Helper()
	require.New(t).NoError(o.port.Apply(nil, func(l *peerstate.Ledger) error {
		s := l.Sessions[peerstate.ID(id)]
		s.Missing, s.Pool = true, peerstate.Root{}
		return nil
	}))
}

func TestDirectFallback(t *testing.T) {
	for _, dialerLost := range []bool{false, true} {
		a := require.New(t)
		dial, listen := testLocalOwner(t), testLocalOwner(t)
		id := pairedDrop(t, dial, listen)
		old := peerstate.ID(id)
		mode := continueOrNew
		if dialerLost {
			loseData(t, dial, id)
			mode = wantFallback
		} else {
			loseData(t, listen, id)
		}
		p, q := directPolicy(listen), directPolicy(dial)
		p.prior = id
		// A refusal by either endpoint leaves the old owner intact.
		for _, outgoing := range []bool{false, true} {
			p.denyFallback, q.denyFallback = outgoing, !outgoing
			l, r := directExchange(t, dial, listen, p, q)
			a.Error(l.err)
			a.Error(r.err)
			for _, o := range []*localOwner{dial, listen} {
				a.Empty(o.held)
				state := localState(t, o)
				a.Len(state.Sessions, 1)
				a.Empty(state.Sessions[old].ReplacedBy)
			}
		}
		p.denyFallback, q.denyFallback = false, false
		x, y := directExchange(t, dial, listen, p, q)
		a.NoError(x.err)
		a.NoError(y.err)
		a.Equal(newSession, x.outcome)
		a.Equal(x.id, y.id)
		a.NotEqual(id, x.id)
		a.Equal(mode, x.attached.req.mode)
		fresh := peerstate.ID(x.id)
		for _, o := range []*localOwner{dial, listen} {
			state := localState(t, o)
			a.Equal(fresh, state.Sessions[old].ReplacedBy)
			a.True(state.Sessions[old].Pool == (peerstate.Root{}))
			a.True(state.Sessions[fresh].Pool != (peerstate.Root{}))
			a.Equal(state.Sessions[old].Generation, state.Sessions[fresh].Generation)
			a.Equal(uint64(1), state.Sessions[fresh].Owner)
			_, err := o.begin(t.Context(), dialer, id, false)
			a.ErrorIs(err, peerstate.ErrBusy)
		}
		x.interrupt()
		y.interrupt()
		directChat(t, listen, dial, x.id)
		for _, o := range []*localOwner{dial, listen} {
			_, err := o.begin(t.Context(), dialer, id, false)
			a.ErrorIs(err, peerstate.ErrReplaced)
			a.Empty(o.held)
			a.Empty(o.replaced)
		}
	}
}

func TestDirectBusyAndRelease(t *testing.T) {
	a := require.New(t)
	dial, listen := testLocalOwner(t), testLocalOwner(t)
	id := pairedDrop(t, dial, listen)
	reserved, err := listen.begin(t.Context(), dialer, id, false)
	a.NoError(err)
	before := localState(t, listen)
	_, err = listen.begin(t.Context(), dialer, id, false)
	a.ErrorIs(err, peerstate.ErrBusy)
	p := directPolicy(listen)
	p.prior = id
	x, y := directExchange(t, dial, listen, p, directPolicy(dial))
	for _, out := range []connectedResult{x, y} {
		a.ErrorIs(out.err, peerstate.ErrBusy)
		a.Equal(busy, out.outcome)
		a.Empty(out.id)
		a.Nil(out.recordState)
	}
	a.Same(reserved, listen.held[id])
	a.Empty(dial.held)
	after := localState(t, listen)
	a.True(*before.Sessions[peerstate.ID(id)] == *after.Sessions[peerstate.ID(id)])
	for _, pair := range after.Peers {
		a.Zero(pair.Markers)
		a.False(pair.Blocked())
	}
	a.NoError(reserved.abandon())
	directChat(t, dial, listen, id)
}

func TestDirectFailedFallbackPublication(t *testing.T) {
	for _, preSend := range []bool{false, true} {
		a := require.New(t)
		dial, listen := testLocalOwner(t), testLocalOwner(t)
		id := pairedDrop(t, dial, listen)
		old := peerstate.ID(id)
		loseData(t, dial, id)
		failure := errors.New("replacement write failed")
		port := listen.port.(*testStatePort)
		port.after = func(l *peerstate.Ledger) error {
			replaced := l.Sessions[old].ReplacedBy
			if replaced != "" && preSend == (l.Sessions[replaced] == nil) {
				return failure
			}
			return nil
		}
		p := directPolicy(listen)
		p.prior = id
		x, y := directExchange(t, dial, listen, p, directPolicy(dial))
		a.ErrorIs(y.err, failure)
		a.ErrorIs(y.err, ErrOwnerUnavailable)
		a.Nil(y.recordState)
		a.Empty(listen.held)
		a.Empty(listen.replaced)
		state := localState(t, listen)
		a.Len(state.Sessions, 1)
		before := state.Sessions[old]
		if preSend {
			a.Error(x.err)
			a.Nil(x.recordState)
			a.Empty(before.ReplacedBy)
			a.True(before.Pool != (peerstate.Root{}))
			a.Empty(localState(t, dial).Sessions[old].ReplacedBy)
		} else {
			a.NoError(x.err)
			a.Equal(peerstate.ID(x.id), before.ReplacedBy)
			a.True(before.Pool == (peerstate.Root{}))
			_, err := x.read(false)
			a.Error(err)
			a.False(errors.Is(err, ErrPeerClose))
		}
	}
}

// Simulate a complete successful write but no bytes reaching the
// dialer's Confirm decoder. The listener uses its ordinary TCP driver.
type dropConfirm struct{ stream }

func (w dropConfirm) readFrame(accept func(int) bool) ([]byte, error) {
	if _, err := w.stream.readFrame(accept); err != nil {
		return nil, err
	}
	return nil, io.ErrUnexpectedEOF
}

func lostReply(t *testing.T, dial, listen *localOwner, id sessionID) directResult {
	t.Helper()
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	a.NoError(err)
	defer func() { _ = ln.Close() }()
	pool := newAdmission(initialBudgets())
	defer pool.shutdown()
	wait, err := listen.waitDirect(ctx, pool, directPolicy(dial))
	a.NoError(err)
	p := directPolicy(listen)
	p.prior = id
	x, err := dial.begin(ctx, dialer, id, false)
	a.NoError(err)
	defer func() { a.NoError(x.abandon()) }()
	pending, first, err := p.policy(x).start(ctx)
	a.NoError(err)
	defer pending.discard()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", ln.Addr().String())
	a.NoError(err)
	defer func() { _ = conn.Close() }()
	remote, err := ln.(*net.TCPListener).AcceptTCP()
	a.NoError(err)
	answer := make(chan connectedResult, 1)
	go func() {
		r, err := wait.accept(remote, time.Now())
		answer <- connectedResult{r, err}
	}()
	end, _ := ctx.Deadline()
	v, err := directResponder(pending, conn.(*net.TCPConn), first, time.Now(), end)
	a.NoError(err)
	defer v.h.discard()
	missing, err := x.dialVerified(v, dropConfirm{stream{conn}}, p)
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Nil(missing.recordState)
	reply := <-answer
	a.NoError(reply.err)
	t.Cleanup(reply.interrupt)
	return reply.directResult
}

func TestDirectLostConfirmAfterRolesReverse(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		a := require.New(t)
		dial, listen := testLocalOwner(t), testLocalOwner(t)
		id := pairedDrop(t, listen, dial)
		old := peerstate.ID(id)
		if fallback {
			loseData(t, listen, id)
		}
		before := localState(t, dial)
		only := lostReply(t, dial, listen, id)
		a.Equal(fallback, only.id != id)
		p := directPolicy(listen)
		p.prior = id
		x, y := directExchange(t, dial, listen, p, directPolicy(dial))
		a.ErrorIs(x.err, peerstate.ErrBusy)
		a.ErrorIs(y.err, peerstate.ErrBusy)
		a.Empty(x.id)
		after := localState(t, dial)
		a.Len(after.Sessions, 1)
		a.True(*before.Sessions[old] == *after.Sessions[old])
		a.Zero(after.Peers[listen.book.key.Identity()].Markers)
		_, err := only.read(false)
		a.Error(err)
		a.False(errors.Is(err, ErrPeerClose))
		if !fallback {
			directChat(t, dial, listen, id)
			continue
		}
		x, y = directExchange(t, dial, listen, p, directPolicy(dial))
		for _, result := range []connectedResult{x, y} {
			a.ErrorIs(result.err, ErrOutcome)
			a.Equal(continuationUnavailable, result.reason)
			a.Empty(result.id)
		}
		final := localState(t, listen)
		a.Len(final.Sessions, 2)
		a.Equal(peerstate.ID(only.id), final.Sessions[old].ReplacedBy)
		a.True(final.Sessions[old].Pool == (peerstate.Root{}))
		a.Equal(peerstate.Detached, final.Sessions[peerstate.ID(only.id)].State)
	}
}
