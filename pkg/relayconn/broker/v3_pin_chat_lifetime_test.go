//go:build kamune_v3_integration

package broker

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/pkg/attest"
)

func chatFixtureV3(t testing.TB) *chatPairV3 {
	t.Helper()
	l := runningListenerV3(t)
	return newChatPairV3(t, l, chatOwnerV3(t, l.local), chatMemoryV3(t))
}

func TestV3PinnedChatRefusal(t *testing.T) {
	for _, what := range []string{"listener expects another", "listener refuses", "dialer refuses", "changed at prompt", "cancel dial", "cancel listen"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			c := chatFixtureV3(t)
			expect := c.dial.id
			refuse := func(context.Context) error { return peer.ErrVerification }
			switch what {
			case "listener expects another":
				expect = chatMemoryV3(t).id
			case "listener refuses":
				c.left.prompt = refuse
			case "dialer refuses":
				c.right.prompt = refuse
			case "changed at prompt":
				c.right.prompt = func(ctx context.Context) error {
					s := c.dial.store
					pin, err := s.Pins.Snapshot(ctx)
					if err != nil {
						return err
					}
					_, err = s.Pins.Commit(ctx, pin, c.listen.id)
					return err
				}
			case "cancel dial":
				c.right.prompt = func(ctx context.Context) error {
					c.redeemer.cancel()
					<-ctx.Done()
					return ctx.Err()
				}
			case "cancel listen":
				c.left.prompt = func(ctx context.Context) error {
					c.issuer.cancel()
					<-ctx.Done()
					return ctx.Err()
				}
			}
			link, _ := c.offer(t, ctx, expect, time.Now().Add(time.Minute))
			// The inviter digest alone never approves the listener.
			c.join(t, ctx, otherAddrV3, link, attest.PublicIdentity{})
			left, right := c.exchange(t, ctx)
			a.Error(left.err)
			a.Error(right.err)
			a.Zero(left.chat)
			a.Zero(right.chat)
			a.Equal(int32(1), c.right.calls.Load())
			a.Zero(c.listen.pin(t))
			a.Empty(c.listen.state(t).Sessions)
			a.Empty(c.dial.state(t).Sessions)
			switch what {
			case "listener expects another":
				a.ErrorIs(left.err, peer.ErrPeerKeyMismatch)
				a.Zero(c.left.calls.Load())
				a.Equal(c.listen.id, c.dial.pin(t))
			case "listener refuses", "cancel listen":
				a.ErrorIs(left.err, peer.ErrVerification)
				a.Equal(int32(1), c.left.calls.Load())
				a.Equal(c.listen.id, c.dial.pin(t))
			case "changed at prompt":
				a.ErrorIs(right.err, peer.ErrPinChanged)
				a.Zero(c.left.calls.Load())
				a.Equal(c.listen.id, c.dial.pin(t))
			default:
				a.ErrorIs(right.err, peer.ErrVerification)
				a.Zero(c.left.calls.Load())
				a.Zero(c.dial.pin(t))
			}
			// A peer refusal cannot undo redemption or issue another kick.
			_, err := c.issuer.accept(c.paths)
			a.ErrorIs(err, errV3Association)
			_, err = c.redeemer.dial()
			a.ErrorIs(err, errV3Association)
			a.Zero(c.l.service.counts().waiting)
			a.NoError(ctx.Err())
		})
	}
}

func TestV3PinnedChatPreflight(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	c := chatFixtureV3(t)
	other := chatMemoryV3(t)
	l := c.l
	until := time.Now().Add(2 * time.Minute)
	_, err := l.issueChat(ctx, other.peers, uint64(until.Unix()), c.dial.id, c.left.verify)
	a.ErrorIs(err, engine.ErrV3Grant)
	_, err = l.issueChat(ctx, c.listen.peers, uint64(until.Unix()), c.listen.id, c.left.verify)
	a.ErrorIs(err, peer.ErrSelfConnection)
	a.Zero(l.service.counts().waiting)
	link, _ := c.offer(t, ctx, c.dial.id, until)
	var probes atomic.Int32
	l.n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
		if from == otherAddrV3 && len(raw) >= v3Header && raw[5] == v3Probe {
			probes.Add(1)
		}
		return 1
	})
	goal := pinTargetV3(t, l.service.local, engine.V3TestDial)
	driver := pinEndpointV3(t, socketV3(t, l.n, otherAddrV3), l.service.local, goal.Role)
	redeem := func(want attest.PublicIdentity) error {
		k, err := driver.redeemChat(ctx, c.dial.peers, goal, l.service.signer.Identity(), want, link, c.right.verify)
		if k != nil {
			k.cancel()
		}
		return err
	}
	a.ErrorIs(redeem(other.id), engine.ErrV3ServiceTrust)
	a.ErrorIs(redeem(c.dial.id), peer.ErrSelfConnection)
	pin, err := c.dial.store.Pins.Snapshot(ctx)
	a.NoError(err)
	_, err = c.dial.store.Pins.Commit(ctx, pin, other.id)
	a.NoError(err)
	a.ErrorIs(redeem(c.listen.id), peer.ErrPeerKeyMismatch)
	a.ErrorIs(redeem(attest.PublicIdentity{}), engine.ErrV3ServiceTrust)
	a.Zero(probes.Load())
	a.Zero(c.right.calls.Load())
	a.Equal(1, l.service.counts().waiting)
	c.issuer.cancel()
	a.NoError(<-c.issuer.h.settled)
	a.Zero(l.service.counts().waiting)
}

func TestV3PinnedChatWaitCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		c := chatFixtureV3(t)
		next := newChatPairV3(t, c.l, c.listen, c.dial)
		until := time.Now().Add(2 * time.Minute)
		firstCtx, stop := context.WithCancel(ctx)
		_, _ = c.offer(t, firstCtx, c.dial.id, until)
		text, _ := next.offer(t, ctx, c.dial.id, until)
		a.Equal(2, c.l.service.counts().waiting)
		stop()
		synctest.Wait()
		<-c.issuer.watched
		a.NoError(<-c.issuer.h.settled)
		a.Equal(1, c.l.service.counts().waiting)
		_, _, err := c.issuer.share()
		a.Error(err)
		link, _, err := next.issuer.share()
		a.NoError(err)
		a.True(link == text)
		wait := next.start()
		synctest.Wait()
		a.NoError(c.listen.peers.Close())
		synctest.Wait()
		a.Error((<-wait).err)
		a.NoError(<-next.issuer.h.settled)
		a.Zero(c.l.service.counts().waiting)
		a.Zero(c.left.calls.Load())
		a.Zero(next.left.calls.Load())
	})
}

func TestV3PinnedChatUnusedMatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		c := chatFixtureV3(t)
		spare := newChatPairV3(t, c.l, c.listen, c.dial)
		until := time.Now().Add(2 * time.Minute)
		link, _ := c.offer(t, ctx, c.dial.id, until)
		other, _ := spare.offer(t, ctx, c.dial.id, until)
		c.join(t, ctx, otherAddrV3, link, c.listen.id)
		time.Sleep(10*time.Second - time.Nanosecond)
		synctest.Wait()
		for _, k := range []*pinChatV3{c.issuer, c.redeemer} {
			a.True(statusV3(t, k.p.owner, k.h).available)
			a.NoError(k.ctx.Err())
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		for _, k := range []*pinChatV3{c.issuer, c.redeemer} {
			<-k.watched
			a.ErrorIs(k.ctx.Err(), context.Canceled)
			state := statusV3(t, k.p.owner, k.h)
			a.True(state.expired)
			a.False(state.available)
			a.NoError(state.end.cause)
			a.Equal(v3Matched, state.end.response)
		}
		_, err := c.issuer.accept(c.paths)
		a.ErrorIs(err, errV3Expired)
		_, err = c.redeemer.dial()
		a.ErrorIs(err, errV3Expired)
		text, _, err := spare.issuer.share()
		a.NoError(err)
		a.True(other == text)
		a.Zero(c.left.calls.Load())
		a.Zero(c.right.calls.Load())
	})
}

func TestV3PinnedChatSpentInvitation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		c := chatFixtureV3(t)
		link, _ := c.offer(t, ctx, c.dial.id, time.Now().Add(time.Minute))
		c.join(t, ctx, otherAddrV3, link, c.listen.id)
		// A second redemption can receive a refusal before the caller
		// even asks for a path. Preserve the authenticated outcome.
		goal := pinTargetV3(t, c.l.service.local, engine.V3TestDial)
		addr := netip.MustParseAddrPort("192.0.2.90:4509")
		d := pinEndpointV3(t, socketV3(t, c.l.n, addr), c.l.service.local, goal.Role)
		k, err := d.redeemChat(ctx, c.dial.peers, goal, c.l.service.signer.Identity(), c.listen.id, link, c.right.verify)
		a.NoError(err)
		t.Cleanup(k.p.close)
		t.Cleanup(k.cancel)
		synctest.Wait()
		<-k.watched
		_, err = k.dial()
		a.ErrorIs(err, errV3Denied)
		a.EqualValues(v3Unavailable, statusV3(t, k.p.owner, k.h).end.reason)
		a.True(statusV3(t, c.l.owner, c.issuer.h).available)
		a.True(statusV3(t, c.redeemer.p.owner, c.redeemer.h).available)
		a.Zero(c.left.calls.Load())
		a.Zero(c.right.calls.Load())
		a.Equal(1, c.l.service.counts().matches)
	})
}
