//go:build kamune_v3_integration

package broker

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Keep registration settlement separate from local match expiry.
func (s v3HandleState) terminalError() error {
	switch {
	case s.canceled:
		return context.Canceled
	case s.expired:
		return errV3Expired
	case !s.end.complete || s.available:
		return nil
	case s.end.cause != nil:
		return s.end.cause
	default:
		return errV3Association
	}
}

// Wait only on this registration. Canceling the wait itself grants no
// rights and never changes another registration's result or deadline.
func (p *pinnedV3) await(ctx context.Context, h *v3Handle, lease bool) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		state, err := p.owner.status(h)
		if err != nil {
			return err
		}
		if err := state.terminalError(); err != nil {
			return err
		}
		if lease && state.lease.After(time.Now()) || !lease && state.available {
			return nil
		}
		if state.end.complete {
			return errV3Association
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-state.changed:
		}
	}
}

type pinMatchSetV3 struct {
	v3Redacted
	l, d   *pinnedV3
	lh, dh *v3Handle
	remote engine.V3TestOwner
	addr   netip.AddrPort
}

func (l invitingV3) matchInvitation(t testing.TB, ctx context.Context, addr netip.AddrPort) pinMatchSetV3 {
	t.Helper()
	a := require.New(t)
	h, err := l.invite(ctx, uint64(time.Now().Unix()+600))
	a.NoError(err)
	a.NoError(l.await(ctx, h, true))
	text, _, err := l.share(h)
	a.NoError(err)
	remote, err := engine.V3TestMemory()
	a.NoError(err)
	t.Cleanup(func() { a.NoError(remote.Close()) })
	goal := pinTargetV3(t, l.service.local, engine.V3TestDial)
	driver := pinEndpointV3(t, socketV3(t, l.n, addr), l.service.local, goal.Role)
	d, dh, err := driver.redeemOn(ctx, remote.Brokers, goal, l.service.signer.Identity(), l.local.Key.Identity(), text, true)
	a.NoError(err)
	t.Cleanup(d.close)
	a.NoError(d.await(ctx, dh, false))
	a.NoError(l.await(ctx, h, false))
	return pinMatchSetV3{l: l.pinnedV3, d: d, lh: h, dh: dh, remote: remote, addr: addr}
}

// Observe the authenticated association before transferring it.
// The assertion compares the actual KCP handoff to the decoded reply.
func pinWantedV3(t testing.TB, p *pinnedV3, h *v3Handle, role peer.V3TestBrokerRole, expected attest.PublicIdentity) peer.V3TestBrokerMatch {
	t.Helper()
	a := require.New(t)
	o := p.owner
	o.c.mu.Lock()
	v, ok := o.results.waiting[h]
	o.c.mu.Unlock()
	a.True(ok)
	a.EqualValues(v3Once, v.use)
	m := v.response
	want := peer.V3TestBrokerMatch{
		Create: h.create, Channel: p.channel.Channel, Role: role,
		Reference: m.ref.value, Match: m.match.value, Instance: m.instance.value,
	}
	if role == peer.V3TestBrokerDial {
		digest, err := expected.PeerFingerprint()
		a.NoError(err)
		want.HasInviter, want.Inviter, want.Expected = true, digest, expected
	}
	return want
}

type pinStreamsV3 struct {
	v3Redacted
	left, right peer.V3TestBrokerStream
}

func (s pinStreamsV3) exchange(t testing.TB, ctx context.Context) {
	t.Helper()
	a := require.New(t)
	end, ok := ctx.Deadline()
	a.True(ok)
	a.NoError(s.right.Probe(true, end))
	a.NoError(s.left.Probe(false, end))
	a.NoError(s.left.Probe(true, end))
	a.NoError(s.right.Probe(false, end))
}

func (q pinMatchSetV3) open(t testing.TB, ctx context.Context, paths *pinPathsV3, identity attest.PublicIdentity) pinStreamsV3 {
	t.Helper()
	a := require.New(t)
	wantL := pinWantedV3(t, q.l, q.lh, peer.V3TestBrokerListen, attest.PublicIdentity{})
	wantD := pinWantedV3(t, q.d, q.dh, peer.V3TestBrokerDial, identity)
	a.True(wantL.Match == wantD.Match && wantL.Instance == wantD.Instance)
	a.True(wantL.Channel != wantD.Channel && wantL.Reference != wantD.Reference)
	slot, err := paths.admit(ctx, q.l, q.lh)
	a.NoError(err)
	t.Cleanup(slot.Retire)
	_, ok := slot.TakeKick()
	a.False(ok)
	right, err := q.d.dialPath(ctx, q.dh)
	a.NoError(err)
	t.Cleanup(func() { _ = right.Close() })
	end, ok := ctx.Deadline()
	a.True(ok)
	a.NoError(right.Probe(true, end))
	stop := context.AfterFunc(ctx, func() { _ = paths.close(ctx) })
	defer stop()
	left, err := paths.listener.Accept()
	a.NoError(err)
	t.Cleanup(func() { _ = left.Close() })
	a.NoError(left.Probe(false, end))
	a.True(left.Captured(wantL, q.addr))
	a.True(right.Captured(wantD, q.l.channel.Observed))
	slot.Retire()
	return pinStreamsV3{left: left, right: right}
}

func TestV3PinnedPathExchange(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	l := runningListenerV3(t)
	paths := l.paths(t)
	var kicks, wrong atomic.Int32
	l.n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
		if len(raw) != 0 && raw[0] == 0 {
			if from != clientAddrV3 || to != otherAddrV3 || len(raw) != 1 {
				wrong.Add(1)
			}
			kicks.Add(1)
		}
		return 1
	})
	q := l.matchInvitation(t, ctx, otherAddrV3)
	_, err := q.d.listenPaths()
	a.ErrorIs(err, errV3Association)
	_, err = paths.admit(ctx, q.d, q.dh)
	a.ErrorIs(err, errV3Association)
	copyOf := *q.lh
	for _, bad := range []*v3Handle{nil, q.dh, &copyOf} {
		_, err = paths.admit(ctx, q.l, bad)
		a.ErrorIs(err, errV3Association)
	}
	_, err = q.d.dialPath(ctx, q.lh)
	a.ErrorIs(err, errV3Association)
	_, err = q.l.dialPath(ctx, q.lh)
	a.ErrorIs(err, errV3Association)
	a.Zero(kicks.Load())
	pair := q.open(t, ctx, paths, l.local.Key.Identity())
	pair.exchange(t, ctx)
	_, err = paths.admit(ctx, q.l, q.lh)
	a.ErrorIs(err, errV3Association)
	_, err = q.d.dialPath(ctx, q.dh)
	a.ErrorIs(err, errV3Association)
	a.EqualValues(1, kicks.Load())
	a.Zero(wrong.Load())
	q.d.close()
	l.close()
	pair.exchange(t, ctx)
	goal := pinTargetV3(t, serverAddrV3, l.driver.role)
	goal.Automatic = true
	next := pinOpenV3(t, l.driver, pinBeginV3(t, l.local.Brokers, goal, attest.PublicIdentity{}))
	a.NoError(next.automate())
	same, err := next.listenPaths()
	a.NoError(err)
	a.Same(paths, same)
	pair.exchange(t, ctx)
	h, err := next.invite(ctx, uint64(time.Now().Unix()+600))
	a.NoError(err)
	a.NoError(next.await(ctx, h, true))
	a.NoError(paths.close(ctx))
	a.NoError(<-h.settled)
	pair.exchange(t, ctx)
	a.NoError(pair.left.Close())
	select {
	case <-l.driver.endpoint.done:
	case <-ctx.Done():
		t.Fatal("last path retained the listener socket")
	}
	_ = pair.right.Close()
	select {
	case <-q.d.driver.endpoint.done:
	case <-ctx.Done():
		t.Fatal("dial socket retained")
	}
}

func TestV3PinnedPathIndependentSockets(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	l := runningListenerV3(t)
	paths := l.paths(t)
	var kicks atomic.Int32
	l.n.SetFilter(func(_, _ netip.AddrPort, b []byte) int {
		if len(b) == 1 && b[0] == 0 {
			kicks.Add(1)
		}
		return 1
	})
	first := l.matchInvitation(t, ctx, otherAddrV3)
	second := l.matchInvitation(t, ctx, netip.AddrPortFrom(otherAddrV3.Addr(), 2003))
	a.True(first.d.channel.Socket != second.d.channel.Socket &&
		l.channel.Socket != first.d.channel.Socket && l.channel.Socket != second.d.channel.Socket)
	both := first.open(t, ctx, paths, l.local.Key.Identity())
	next := second.open(t, ctx, paths, l.local.Key.Identity())
	both.exchange(t, ctx)
	next.exchange(t, ctx)
	a.EqualValues(2, kicks.Load())
	a.NoError(both.right.Close())
	select {
	case <-first.d.done:
	case <-ctx.Done():
		t.Fatal("first dial did not release its own endpoint")
	}
	next.exchange(t, ctx)
	_, err := l.serviceID()
	a.NoError(err)
	_, err = second.d.serviceID()
	a.NoError(err)
	l.replaceGrant(t, l.local.Brokers, l.driver.role)
	<-l.done
	next.exchange(t, ctx)
	a.NoError(l.driver.endpoint.Close())
	err = next.left.Probe(false, time.Now().Add(2*time.Second))
	a.Error(err)
	a.NotErrorIs(err, peer.ErrPeerClose)
	a.NotErrorIs(err, peer.ErrIdle)
	_, err = second.d.serviceID()
	a.NoError(err)
}

// Recheck a captured result on an active protected channel. Include
// the optional full expectation and digest comparison on the dialer.
// Connection, issuance, redemption and socket work are outside the loop.
func BenchmarkV3PinnedPathCheck(b *testing.B) {
	for _, what := range []string{"listener", "dialer"} {
		b.Run(what, func(b *testing.B) {
			a := require.New(b)
			l := runningListenerV3(b)
			q := l.matchInvitation(b, b.Context(), otherAddrV3)
			p, h, side := q.l, q.lh, byte(v3Listen)
			if what == "dialer" {
				p, h, side = q.d, q.dh, v3Dial
			}
			attempt, err := p.launch(b.Context(), h, side)
			a.NoError(err)
			defer attempt.done()
			b.ReportAllocs()
			for b.Loop() {
				if _, err := attempt.check(); err != nil {
					b.Fatal(err)
				}
				if _, err := attempt.invitation(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
