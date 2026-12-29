//go:build kamune_v3_integration

package broker

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

func (c *chatPairV3) dialAsync() <-chan chatResultV3 {
	done := make(chan chatResultV3, 1)
	go func() {
		r, err := c.redeemer.dial()
		done <- chatResultV3{chat: r, err: err}
	}()
	return done
}

func (c *chatPairV3) pauseVerifier(t testing.TB, ctx context.Context, until time.Time) (uint64, chan struct{}, <-chan chatResultV3, <-chan chatResultV3) {
	t.Helper()
	entered, resume := make(chan struct{}), make(chan struct{})
	c.left.prompt = func(ctx context.Context) error {
		close(entered)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-resume:
			return nil
		}
	}
	var empty attest.PublicIdentity
	text, expiry := c.offer(t, ctx, empty, until)
	c.join(t, ctx, otherAddrV3, text, empty)
	left := c.start()
	right := c.dialAsync()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("no verifier prompt")
	}
	return expiry, resume, left, right
}

func TestV3PinnedChatAfterExpiry(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	c := chatFixtureV3(t)
	expiry, resume, left, right := c.pauseVerifier(t, ctx, time.Now().Add(3*time.Second))
	// Neither owner can hold a broker job, record lock or store lock
	// while waiting for the human. Acceptance already ended link timing.
	a.Equal(c.listen.id, c.dial.pin(t))
	a.Zero(c.listen.pin(t))
	c.redeemer.p.close()
	a.NoError(c.paths.close(ctx))
	timer := time.NewTimer(time.Until(time.Unix(int64(expiry), 0)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("broker shutdown stalled on verifier")
	}
	a.GreaterOrEqual(uint64(time.Now().Unix()), expiry)
	close(resume)
	x, y := <-left, <-right
	defer x.chat.Interrupt()
	defer y.chat.Interrupt()
	a.NoError(x.err)
	a.NoError(y.err)
	a.Equal(c.dial.id, c.listen.pin(t))
	chatTrafficV3(t, ctx, x.chat, y.chat)
}

func TestV3PinnedChatParallel(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	c := chatFixtureV3(t)
	// Two already verified contacts, neither paired. Opening a chat
	// must still call both verifiers and use the same original pin.
	for _, pair := range [][2]chatLocalV3{{c.listen, c.dial}, {c.dial, c.listen}} {
		pin, err := pair[0].store.Pins.Snapshot(ctx)
		a.NoError(err)
		_, err = pair[0].store.Pins.Commit(ctx, pin, pair[1].id)
		a.NoError(err)
	}
	first := newChatPairV3(t, c.l, c.listen, c.dial)
	next := newChatPairV3(t, c.l, c.listen, c.dial)
	until := time.Now().Add(time.Minute)
	_, _, left, right := first.pauseVerifier(t, ctx, until)
	link, _ := next.offer(t, ctx, attest.PublicIdentity{}, until)
	next.join(t, ctx, netip.MustParseAddrPort("192.0.2.77:7171"), link, attest.PublicIdentity{})
	x, y := next.exchange(t, ctx)
	a.NoError(x.err)
	a.NoError(y.err)
	a.Equal(int32(1), next.left.calls.Load())
	a.Equal(int32(1), next.right.calls.Load())
	chatTrafficV3(t, ctx, x.chat, y.chat)
	first.issuer.cancel()
	a.ErrorIs((<-left).err, peer.ErrVerification)
	a.Error((<-right).err)
	a.NoError(ctx.Err())
	a.Len(c.listen.state(t).Sessions, 1)
	a.Len(c.dial.state(t).Sessions, 1)
	chatTrafficV3(t, ctx, x.chat, y.chat)
	// Actual socket loss interrupts the affected records. No peer
	// close was sent. Detachment cannot infer delivery or consent.
	done := make(chan error, 1)
	go func() {
		_, err := y.chat.Receive()
		done <- err
	}()
	a.NoError(next.redeemer.p.driver.endpoint.Close())
	select {
	case err := <-done:
		a.Error(err)
		a.NotErrorIs(err, peer.ErrPeerClose)
	case <-ctx.Done():
		t.Fatal("local read survived socket loss")
	}
	for _, s := range c.dial.state(t).Sessions {
		a.Equal(peerstate.Detached, s.State)
	}
}

func TestV3PinnedChatObsoleteMatch(t *testing.T) {
	for _, side := range []string{"listen", "dial"} {
		t.Run(side, func(t *testing.T) {
			a := require.New(t)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			c := chatFixtureV3(t)
			link, _ := c.offer(t, ctx, c.dial.id, time.Now().Add(time.Minute))
			c.join(t, ctx, otherAddrV3, link, c.listen.id)
			var pathPackets atomic.Int32
			c.l.n.SetFilter(func(from, to netip.AddrPort, data []byte) int {
				if from != serverAddrV3 && to != serverAddrV3 {
					pathPackets.Add(1)
				}
				return 1
			})
			local, remote := c.listen, c.dial
			if side == "dial" {
				local, remote = remote, local
			}
			pin, err := local.store.Pins.Snapshot(ctx)
			a.NoError(err)
			_, err = local.store.Pins.Commit(ctx, pin, remote.id)
			a.NoError(err)
			if side == "dial" {
				_, err = c.redeemer.dial()
			} else {
				_, err = c.issuer.accept(c.paths)
			}
			a.ErrorIs(err, peer.ErrPinChanged)
			c.issuer.cancel()
			c.redeemer.cancel()
			a.Zero(pathPackets.Load())
			a.Zero(c.left.calls.Load())
			a.Zero(c.right.calls.Load())
			a.Empty(local.state(t).Sessions)
			a.Equal(remote.id, local.pin(t))
		})
	}
}
