//go:build kamune_v3_integration

package broker

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
	"github.com/kamune-org/kamune/pkg/attest"
)

func (l invitingV3) paths(t testing.TB) *pinPathsV3 {
	t.Helper()
	paths, err := l.listenPaths()
	require.New(t).NoError(err)
	t.Cleanup(func() { _ = paths.close(context.Background()) })
	return paths
}

func TestV3PinnedPathStop(t *testing.T) {
	for _, what := range []string{"withdrawn", "lost replies", "lost withdrawals", "contended", "canceled"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				l := runningListenerV3(t)
				paths := l.paths(t)
				a.Same(paths, l.paths(t))
				h1, _ := l.offer(t, 10*time.Minute)
				h2, _ := l.offer(t, 10*time.Minute)
				e := l.driver.endpoint
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				switch what {
				case "lost replies", "lost withdrawals":
					l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
						if what == "lost replies" && to == clientAddrV3 || what == "lost withdrawals" && from == clientAddrV3 {
							return 0
						}
						return 1
					})
				case "contended":
					a.NoError(e.acquire(t.Context(), true, time.Time{}))
					defer e.release()
				case "canceled":
					cancel()
				}
				start := time.Now()
				err := paths.close(ctx)
				a.LessOrEqual(time.Since(start), time.Second)
				if what == "withdrawn" {
					a.NoError(err)
				} else {
					a.ErrorIs(err, errV3Uncertain)
					if what == "canceled" {
						a.ErrorIs(err, context.Canceled)
					} else {
						a.ErrorIs(err, context.DeadlineExceeded)
					}
				}
				a.Equal(err, paths.close(t.Context()))
				for _, h := range []*v3Handle{h1, h2} {
					<-h.done
					state := statusV3(t, l.owner, h)
					a.True(state.canceled)
					a.False(state.available)
					a.True(state.end.complete)
					a.Zero(state.lease)
					if what == "withdrawn" {
						a.NoError(<-h.settled)
						a.Equal(v3Withdrawn, state.end.response)
					} else if what != "canceled" {
						a.ErrorIs(<-h.settled, errV3Uncertain)
					}
				}
				if what == "withdrawn" || what == "lost replies" {
					a.Zero(l.service.counts().waiting)
				}
				if what == "lost withdrawals" || what == "contended" {
					a.Equal(2, l.service.counts().waiting)
				}
				<-l.done
				<-e.done
				a.Nil(l.driver.active)
				a.Nil(l.owner.c.keys)
				_, err = paths.listener.Accept()
				a.ErrorIs(err, udppath.ErrListenerClosed)
				_, err = l.invite(t.Context(), uint64(time.Now().Unix()+60))
				a.ErrorIs(err, errV3Closed)
			})
		})
	}
}

func TestV3PinnedPathStopSetup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListenerV3(t)
		paths := l.paths(t)
		d := l.driver
		l.close()
		goal := pinTargetV3(t, serverAddrV3, d.role)
		goal.Automatic = true
		setup := pinBeginV3(t, l.local.Brokers, goal, attest.PublicIdentity{})
		defer setup.Cancel()
		l.n.SetFilter(func(_, _ netip.AddrPort, _ []byte) int { return 0 })
		result := make(chan error, 1)
		go func() {
			_, _, err := d.connect(t.Context(), setup)
			result <- err
		}()
		synctest.Wait()
		a.Empty(result)
		a.NotNil(d.starting)
		a.NoError(paths.close(t.Context()))
		a.Error(<-result)
		a.Nil(d.starting)
		a.Nil(d.active)
		_, _, err := d.connect(t.Context(), setup)
		a.ErrorIs(err, errV3Flight)
	})
}

func TestV3PinnedPathStopPublication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serveV3(t, socketV3(t, n, serverAddrV3))
		release := make(chan error, 1)
		defer close(release)
		pc := &earlyReplyV3{socketV3(t, n, clientAddrV3), release}
		p := pinClientV3(t, pc, s.local, engine.V3TestListen)
		a.NoError(p.automate())
		paths, err := p.listenPaths()
		a.NoError(err)
		sent, closed := make(chan error, 1), make(chan error, 1)
		go func() {
			_, err := p.invite(t.Context(), uint64(time.Now().Unix()+60))
			sent <- err
		}()
		synctest.Wait()
		a.Empty(sent)
		a.Equal(1, s.counts().waiting)
		go func() { closed <- paths.close(t.Context()) }()
		synctest.Wait()
		a.Empty(closed)
		_, err = p.invite(t.Context(), uint64(time.Now().Unix()+60))
		a.ErrorIs(err, errV3Closed)
		release <- nil
		a.ErrorIs(<-sent, errV3Uncertain)
		a.ErrorIs(<-closed, errV3Uncertain)
		a.Empty(p.owner.live)
		a.Nil(p.owner.c.keys)
		<-p.driver.endpoint.done
	})
}

func TestV3PinnedSetupCancellationSources(t *testing.T) {
	for _, how := range []string{"ticket", "caller deadline"} {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				l := runningListenerV3(t)
				l.close()
				d := l.driver
				goal := pinTargetV3(t, serverAddrV3, d.role)
				goal.Automatic = true
				setup := pinBeginV3(t, l.local.Brokers, goal, attest.PublicIdentity{})
				defer setup.Cancel()
				l.n.SetFilter(func(_, _ netip.AddrPort, _ []byte) int { return 0 })
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
				defer cancel()
				result := make(chan error, 1)
				go func() { _, _, err := d.connect(ctx, setup); result <- err }()
				synctest.Wait()
				a.Empty(result)
				if how == "ticket" {
					setup.Cancel()
				} else {
					time.Sleep(20 * time.Millisecond)
				}
				synctest.Wait()
				select {
				case err := <-result:
					a.Error(err)
				default:
					t.Fatal("setup did not stop at the earlier cutoff")
				}
				a.Nil(d.starting)
				a.Nil(d.active)
				l.n.SetFilter(nil)
				pinOpenV3(t, d, pinBeginV3(t, l.local.Brokers, goal, attest.PublicIdentity{}))
			})
		})
	}
}
