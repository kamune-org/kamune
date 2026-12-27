//go:build kamune_v3_integration

package broker

import (
	"context"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/pkg/attest"
)

func TestV3PinnedReconnectAbandonedLaunch(t *testing.T) {
	a := require.New(t)
	f, prior := pairedFixtureV3(t, true, false)
	ctx := timedPairCtxV3(t)
	loseChatV3(t, ctx, prior)
	l, d := f.newContacts(t, false)
	l.start(t, ctx)
	a.NoError(l.await(ctx, l.h, true))
	attempt, cancel := context.WithCancel(ctx)
	defer cancel()
	trial := &pinReconnectDialV3{p: d.pinnedV3}
	var opened bool
	result := func() error {
		defer func() { a.NoError(trial.release(attempt)) }()
		_, _, err := d.route.DialInterrupted(attempt, d.local.peers,
			prior.hi.V3TestBrokerChat, true, d.check.verify,
			func(ctx context.Context, order peer.V3TestBrokerRouteOrder) (peer.V3TestBrokerPairPath, peer.V3TestBrokerOpen, error) {
				path, open, err := trial.register(ctx, order)
				if err != nil {
					return path, nil, err
				}
				cancel()
				return path, func(ctx context.Context) (peer.V3TestBrokerStream, error) {
					opened = true
					return open(ctx)
				}, nil
			})
		return err
	}()
	a.ErrorIs(result, context.Canceled)
	a.NotNil(trial.launch)
	a.False(opened)
	a.Zero(d.check.calls.Load())
	a.NoError(l.await(ctx, l.h, false))
	a.NoError(l.owner.cancel(l.h))
	select {
	case <-d.done:
	case <-ctx.Done():
		t.Fatal("a rejected launch held channel retirement open")
	}
	select {
	case <-d.driver.endpoint.stop:
	default:
		t.Fatal("unused dial socket survived launch cleanup")
	}
	d.h = trial.h
	d.drained(t)
}

// A paused first-generation verifier can outlive two signaling
// channels. Losing the second channel ends new work without
// destroying the first generation's eligible peer candidate.
func TestV3PinnedReconnectTransfer(t *testing.T) {
	a := require.New(t)
	f, prior := pairedFixtureV3(t, true, false)
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	loseChatV3(t, ctx, prior)
	l, d := f.newContacts(t, false)
	entered, resume := l.pauseNew()
	s := standingStartV3(t, ctx, l, l.check.verify)
	standingLeaseV3(t, ctx, l, 1)
	wait, err := s.wait(ctx, prior.lo.V3TestBrokerChat, false)
	a.NoError(err)
	client := d.startReconnect(ctx, prior.hi.V3TestBrokerChat)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("missing prior-ID verification")
	}
	standingLeaseV3(t, ctx, l, 2)
	loss, err := l.signalLoss()
	a.NoError(err)
	a.ErrorIs(endStandingV3(t, s), errV3Uncertain)
	f.resetBroker(t)
	p, reports, err := loss.restore(ctx, s)
	a.NoError(err)
	next := reports[0].listener
	trackRestoreV3(t, p, next)
	a.Same(s.origin.peer, next.origin.peer)
	s.stop()
	other := &newSideV3{registrationSideV3: &registrationSideV3{pinnedV3: p, route: next.origin.route}}
	standingLeaseV3(t, ctx, other, 1)
	second, err := p.signalLoss()
	a.NoError(err)
	a.ErrorIs(endStandingV3(t, next), errV3Uncertain)
	// An unused replacement is an explicit local decision. It must
	// spend the one-shot loss and stop accepting additional waits.
	second.discard()
	_, _, err = second.restore(ctx, next)
	a.ErrorIs(err, errV3Association)
	_, err = next.wait(ctx, prior.lo.V3TestBrokerChat, false)
	a.Error(err)
	a.Eventually(func() bool {
		state := next.origin.peer
		state.mu.Lock()
		defer state.mu.Unlock()
		return state.draining && state.workers == 1
	}, time.Second, time.Millisecond)
	a.Empty(client)
	resume()
	x := reconnectResultV3(t, ctx, client)
	a.NoError(x.err)
	y := standingResultV3(t, ctx, s)
	a.NoError(y.err)
	ok, err := wait.Attached(ctx)
	a.NoError(err)
	a.True(ok)
	a.True(x.chat.SameSession(prior.lo.V3TestBrokerChat))
	a.Empty(s.total)
	newTrafficV3(t, ctx, x.chat, y.chat)
}

func TestV3PinnedReconnectDormant(t *testing.T) {
	for _, what := range []string{"retired", "discard", "paths", "socket", "superseded", "omitted", "canceled", "restored", "stop"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			f, prior := pairedFixtureV3(t, true, false)
			ctx := timedPairCtxV3(t)
			loseChatV3(t, ctx, prior)
			l, _ := f.newContacts(t, false)
			s := standingStartV3(t, ctx, l, l.check.verify)
			standingLeaseV3(t, ctx, l, 1)
			wait, err := s.wait(ctx, prior.lo.V3TestBrokerChat, false)
			a.NoError(err)
			switch what {
			case "retired":
				l.close()
			case "stop":
				s.stop()
			default:
				loss, err := l.signalLoss()
				a.NoError(err)
				a.ErrorIs(endStandingV3(t, s), errV3Uncertain)
				<-l.done
				switch what {
				case "discard":
					loss.discard()
				case "socket":
					a.NoError(l.driver.endpoint.Close())
				case "paths":
					a.NoError(l.driver.paths.close(ctx))
				case "superseded":
					goal := pinTargetV3(t, serverAddrV3, engine.V3TestListen)
					goal.Automatic = true
					setup := pinBeginV3(t, l.local.store.Brokers, goal, attest.PublicIdentity{})
					setup.Cancel()
					_, _, err := l.driver.connect(ctx, setup)
					a.Error(err)
				case "omitted":
					_, _, err := loss.restore(ctx)
					a.ErrorIs(err, errV3Association)
				case "canceled":
					batch, cancel := context.WithCancel(ctx)
					cancel()
					_, _, err := loss.restore(batch, s)
					a.ErrorIs(err, context.Canceled)
				case "restored":
					f.resetBroker(t)
					p, reports, err := loss.restore(ctx, s)
					a.NoError(err)
					active := reports[0].listener
					trackRestoreV3(t, p, active)
					s.stop()
					left := &newSideV3{registrationSideV3: &registrationSideV3{pinnedV3: p, route: active.origin.route}}
					standingLeaseV3(t, ctx, left, 1)
					d := newContactV3(f.freshDial(t, "192.0.2.81:7477"), f.dial, f.listen)
					x := reconnectResultV3(t, ctx, d.startReconnect(ctx, prior.hi.V3TestBrokerChat))
					a.NoError(x.err)
					y := standingResultV3(t, ctx, active)
					a.NoError(y.err)
					a.True(x.chat.SameSession(prior.hi.V3TestBrokerChat))
					newTrafficV3(t, ctx, x.chat, y.chat)
				}
				if what == "socket" || what == "paths" || what == "superseded" {
					// No restore or discard is needed to end this wait.
					limit, cancel := context.WithTimeout(ctx, time.Second)
					defer cancel()
					ok, err := wait.Attached(limit)
					a.NoError(err)
					a.False(ok)
					loss.discard()
				}
				a.Empty(loss.request.eligible)
				_, _, err = loss.restore(ctx, s)
				a.ErrorIs(err, errV3Association)
			}
			limit, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			ok, err := wait.Attached(limit)
			a.NoError(err)
			a.Equal(what == "restored", ok)
			if !ok {
				a.Zero(l.check.calls.Load())
			}
		})
	}
}

func TestV3PinnedReconnectSpentDial(t *testing.T) {
	for _, what := range []string{"canceled lease", "write error", "lost withdrawal", "unspent", "foreign"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			f, prior := pairedFixtureV3(t, true, false)
			ctx := timedPairCtxV3(t)
			loseChatV3(t, ctx, prior)
			pc := &standingWriteV3{PacketConn: socketV3(t, f.l.n, netip.MustParseAddrPort("192.0.2.93:7490")), release: make(chan error, 1)}
			defer close(pc.release)
			if what == "write error" {
				pc.count = 1
				pc.release <- io.ErrClosedPipe
			}
			goal := pinTargetV3(t, serverAddrV3, engine.V3TestDial)
			goal.Automatic = true
			driver := pinEndpointV3(t, pc, serverAddrV3, goal.Role)
			p := pinOpenV3(t, driver, pinBeginV3(t, f.dial.store.Brokers, goal, attest.PublicIdentity{}))
			a.NoError(p.automate())
			d := p.pairedContact(t, f.dial, f.listen)
			caller, cancel := context.WithCancel(ctx)
			defer cancel()
			dropReplies := func() {
				f.l.n.SetFilter(func(from, to netip.AddrPort, _ []byte) int {
					if from == serverAddrV3 && to == d.channel.Local {
						return 0
					}
					return 1
				})
				t.Cleanup(func() { f.l.n.SetFilter(nil) })
			}
			switch what {
			case "write error":
				// The service gets the datagram but the client has
				// neither a successful write nor a lease acknowledgment.
				dropReplies()
			case "unspent":
				cancel()
			case "foreign":
				d.route = f.freshDial(t, "192.0.2.98:7491").route
			}
			client := d.startReconnect(caller, prior.hi.V3TestBrokerChat)
			var h *v3Handle
			if what == "canceled lease" || what == "lost withdrawal" {
				h = standingLeaseV3(t, ctx, d, 1)
				if what == "lost withdrawal" {
					dropReplies()
				}
				cancel()
			}
			x := reconnectResultV3(t, ctx, client)
			a.Error(x.err)
			a.Zero(x.chat)
			a.Zero(d.check.calls.Load())
			a.Same(h, x.handle)
			switch what {
			case "foreign", "unspent":
				select {
				case <-driver.endpoint.stop:
					t.Fatal("a preflight refusal closed an unspent socket")
				default:
				}
				a.Zero(standingCreatesV3(p))
				_, err := p.serviceID()
				a.NoError(err)
				return
			case "write error":
				a.ErrorIs(x.err, errV3Uncertain)
				a.ErrorIs(x.err, io.ErrClosedPipe)
			case "canceled lease", "lost withdrawal":
				a.ErrorIs(x.err, context.Canceled)
				select {
				case err := <-h.settled:
					if what == "lost withdrawal" {
						a.ErrorIs(err, errV3Uncertain)
						a.ErrorIs(x.err, errV3Uncertain)
					} else {
						a.NoError(err)
						a.NotErrorIs(x.err, errV3Uncertain)
					}
				case <-ctx.Done():
					t.Fatal("lost withdrawal settlement")
				}
			}
			select {
			case <-driver.endpoint.stop:
			default:
				t.Fatal("spent dial socket still running")
			}
			select {
			case <-p.done:
			case <-ctx.Done():
				t.Fatal("spent dial channel still running")
			}
			if what == "write error" {
				// Without an acknowledged lease, the server may
				// retain the slot until expiry (RFC011 §§7–9).
				a.Eventually(func() bool { return f.l.service.counts().waiting == 1 }, time.Second, time.Millisecond)
			} else {
				a.Zero(f.l.service.counts().waiting)
			}
		})
	}
}
