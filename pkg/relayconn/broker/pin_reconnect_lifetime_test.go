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

func TestPinnedReconnectAbandonedLaunch(t *testing.T) {
	a := require.New(t)
	f, prior := pairedFixture(t, true, false)
	ctx := timedPairCtx(t)
	loseChat(t, ctx, prior)
	l, d := f.newContacts(t, false)
	l.start(t, ctx)
	a.NoError(l.await(ctx, l.h, true))
	attempt, cancel := context.WithCancel(ctx)
	defer cancel()
	trial := &pinReconnectDial{p: d.pinned}
	var opened bool
	result := func() error {
		defer func() { a.NoError(trial.release(attempt)) }()
		_, _, err := d.route.DialInterrupted(attempt, d.local.peers,
			prior.hi.V3BrokerChat, true, d.check.verify,
			func(ctx context.Context, order peer.V3BrokerRouteOrder) (peer.V3BrokerPairPath, peer.V3BrokerOpen, error) {
				path, open, err := trial.register(ctx, order)
				if err != nil {
					return path, nil, err
				}
				cancel()
				return path, func(ctx context.Context) (peer.V3BrokerStream, error) {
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
func TestPinnedReconnectTransfer(t *testing.T) {
	a := require.New(t)
	f, prior := pairedFixture(t, true, false)
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	loseChat(t, ctx, prior)
	l, d := f.newContacts(t, false)
	entered, resume := l.pauseNew()
	s := standingStart(t, ctx, l, l.check.verify)
	standingLease(t, ctx, l, 1)
	wait, err := s.wait(ctx, prior.lo.V3BrokerChat, false)
	a.NoError(err)
	client := d.startReconnect(ctx, prior.hi.V3BrokerChat)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("missing prior-ID verification")
	}
	standingLease(t, ctx, l, 2)
	loss, err := l.signalLoss()
	a.NoError(err)
	a.ErrorIs(endStanding(t, s), errUncertain)
	f.resetBroker(t)
	p, reports, err := loss.restore(ctx, s)
	a.NoError(err)
	next := reports[0].listener
	trackRestore(t, p, next)
	a.Same(s.origin.peer, next.origin.peer)
	s.stop()
	other := &newSide{registrationSide: &registrationSide{pinned: p, route: next.origin.route}}
	standingLease(t, ctx, other, 1)
	second, err := p.signalLoss()
	a.NoError(err)
	a.ErrorIs(endStanding(t, next), errUncertain)
	// An unused replacement is an explicit local decision. It must
	// spend the one-shot loss and stop accepting additional waits.
	second.discard()
	_, _, err = second.restore(ctx, next)
	a.ErrorIs(err, errAssociation)
	_, err = next.wait(ctx, prior.lo.V3BrokerChat, false)
	a.Error(err)
	a.Eventually(func() bool {
		state := next.origin.peer
		state.mu.Lock()
		defer state.mu.Unlock()
		return state.draining && state.workers == 1
	}, time.Second, time.Millisecond)
	a.Empty(client)
	resume()
	x := reconnectResult(t, ctx, client)
	a.NoError(x.err)
	y := standingResult(t, ctx, s)
	a.NoError(y.err)
	ok, err := wait.Attached(ctx)
	a.NoError(err)
	a.True(ok)
	a.True(x.chat.SameSession(prior.lo.V3BrokerChat))
	a.Empty(s.total)
	newTraffic(t, ctx, x.chat, y.chat)
}

func TestPinnedReconnectDormant(t *testing.T) {
	for _, what := range []string{"retired", "discard", "paths", "socket", "superseded", "omitted", "canceled", "restored", "stop"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			f, prior := pairedFixture(t, true, false)
			ctx := timedPairCtx(t)
			loseChat(t, ctx, prior)
			l, _ := f.newContacts(t, false)
			s := standingStart(t, ctx, l, l.check.verify)
			standingLease(t, ctx, l, 1)
			wait, err := s.wait(ctx, prior.lo.V3BrokerChat, false)
			a.NoError(err)
			switch what {
			case "retired":
				l.close()
			case "stop":
				s.stop()
			default:
				loss, err := l.signalLoss()
				a.NoError(err)
				a.ErrorIs(endStanding(t, s), errUncertain)
				<-l.done
				switch what {
				case "discard":
					loss.discard()
				case "socket":
					a.NoError(l.driver.endpoint.Close())
				case "paths":
					a.NoError(l.driver.paths.close(ctx))
				case "superseded":
					goal := pinTarget(t, serverAddr, engine.V3Listen)
					goal.Automatic = true
					setup := pinBegin(t, l.local.store.Brokers, goal, attest.PublicIdentity{})
					setup.Cancel()
					_, _, err := l.driver.connect(ctx, setup)
					a.Error(err)
				case "omitted":
					_, _, err := loss.restore(ctx)
					a.ErrorIs(err, errAssociation)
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
					trackRestore(t, p, active)
					s.stop()
					left := &newSide{registrationSide: &registrationSide{pinned: p, route: active.origin.route}}
					standingLease(t, ctx, left, 1)
					d := newContact(f.freshDial(t, "192.0.2.81:7477"), f.dial, f.listen)
					x := reconnectResult(t, ctx, d.startReconnect(ctx, prior.hi.V3BrokerChat))
					a.NoError(x.err)
					y := standingResult(t, ctx, active)
					a.NoError(y.err)
					a.True(x.chat.SameSession(prior.hi.V3BrokerChat))
					newTraffic(t, ctx, x.chat, y.chat)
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
				a.ErrorIs(err, errAssociation)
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

func TestPinnedReconnectSpentDial(t *testing.T) {
	for _, what := range []string{"canceled lease", "write error", "lost withdrawal", "unspent", "foreign"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			f, prior := pairedFixture(t, true, false)
			ctx := timedPairCtx(t)
			loseChat(t, ctx, prior)
			pc := &standingWrite{PacketConn: testSocket(t, f.l.n, netip.MustParseAddrPort("192.0.2.93:7490")), release: make(chan error, 1)}
			defer close(pc.release)
			if what == "write error" {
				pc.count = 1
				pc.release <- io.ErrClosedPipe
			}
			goal := pinTarget(t, serverAddr, engine.V3Dial)
			goal.Automatic = true
			driver := pinEndpoint(t, pc, serverAddr, goal.Role)
			p := pinOpen(t, driver, pinBegin(t, f.dial.store.Brokers, goal, attest.PublicIdentity{}))
			a.NoError(p.automate())
			d := p.pairedContact(t, f.dial, f.listen)
			caller, cancel := context.WithCancel(ctx)
			defer cancel()
			dropReplies := func() {
				f.l.n.SetFilter(func(from, to netip.AddrPort, _ []byte) int {
					if from == serverAddr && to == d.channel.Local {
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
			client := d.startReconnect(caller, prior.hi.V3BrokerChat)
			var h *registrationHandle
			if what == "canceled lease" || what == "lost withdrawal" {
				h = standingLease(t, ctx, d, 1)
				if what == "lost withdrawal" {
					dropReplies()
				}
				cancel()
			}
			x := reconnectResult(t, ctx, client)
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
				a.Zero(standingCreates(p))
				_, err := p.serviceID()
				a.NoError(err)
				return
			case "write error":
				a.ErrorIs(x.err, errUncertain)
				a.ErrorIs(x.err, io.ErrClosedPipe)
			case "canceled lease", "lost withdrawal":
				a.ErrorIs(x.err, context.Canceled)
				select {
				case err := <-h.settled:
					if what == "lost withdrawal" {
						a.ErrorIs(err, errUncertain)
						a.ErrorIs(x.err, errUncertain)
					} else {
						a.NoError(err)
						a.NotErrorIs(x.err, errUncertain)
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
