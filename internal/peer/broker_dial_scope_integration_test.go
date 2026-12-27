//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"io"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestBrokerFreshDialScope(t *testing.T) {
	for _, what := range []string{
		"empty", "consume first", "wrong grant", "second bind", "missing path",
		"other order", "false retry", "opened and error", "cleanup failed",
		"double open", "reenter", "overlap", "abandoned open", "canceled",
	} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			b := losingBrokerChat(t)
			d := b.d
			c := b.freshDial(t)
			wrong := d.binding
			ctx, cancel := context.WithCancel(d.ctx)
			defer cancel()
			a.NoError(b.l.wire.SetReadDeadline(time.Now().Add(5 * time.Second)))
			cleanup := errors.New("cleanup failed")
			var lateBind V3TestBrokerBind
			var lateOpen V3TestBrokerConsume
			var issued V3TestBrokerRouteOrder
			var trial engine.V3TestBrokerSetup
			var started bool
			finished := make(chan error, 1)
			attempts := 0
			chat, report, err := c.Dial(ctx, b.dial, false, d.verify, func(s context.Context, setup engine.V3TestBrokerSetup, bind V3TestBrokerBind, consume V3TestBrokerConsume) error {
				attempts++
				if attempts != 1 {
					return ErrState
				}
				trial, lateBind, lateOpen = setup, bind, consume
				switch what {
				case "empty":
					return nil
				case "consume first":
					a.ErrorIs(consume(d.path, d.open), ErrAssociation)
					return ErrBrokerTransient
				case "wrong grant":
					_, err := bind(wrong.a, wrong.ch, wrong.id)
					a.ErrorIs(err, engine.ErrV3Grant)
					return ErrBrokerTransient
				}
				issued = b.trial(t, s, setup, bind, 20)
				g := d.binding
				defer g.grant.Close()
				switch what {
				case "second bind":
					_, err := bind(g.a, g.ch, g.id)
					a.ErrorIs(err, ErrAssociation)
					a.ErrorIs(s.Err(), context.Canceled)
					_, err = issued.Prepare(g.a, g.ch, g.id)
					a.Error(err)
					return ErrBrokerTransient
				case "missing path":
					return nil
				case "other order":
					order, err := d.route.Order(s)
					a.NoError(err)
					d.binding = wrong
					d.matchOrder(t, order)
					return consume(d.path, d.open)
				}
				d.matchOrder(t, issued)
				switch what {
				case "false retry":
					a.ErrorIs(consume(d.path, nil), ErrAssociation)
					return ErrBrokerTransient
				case "opened and error":
					return consume(d.path, func(ctx context.Context) (V3TestBrokerStream, error) {
						stream, err := d.open(ctx)
						a.NoError(err)
						return stream, ErrBrokerTransient
					})
				case "reenter":
					return consume(d.path, func(ctx context.Context) (V3TestBrokerStream, error) {
						a.ErrorIs(consume(d.path, d.open), ErrAssociation)
						a.ErrorIs(ctx.Err(), context.Canceled)
						return V3TestBrokerStream{}, ErrBrokerTransient
					})
				case "overlap", "abandoned open":
					entered := make(chan struct{})
					started = true
					go func() {
						finished <- consume(d.path, func(ctx context.Context) (V3TestBrokerStream, error) {
							close(entered)
							<-ctx.Done()
							return V3TestBrokerStream{}, ErrBrokerTransient
						})
					}()
					<-entered
					if what == "overlap" {
						a.ErrorIs(consume(d.path, d.open), ErrAssociation)
					}
					return ErrBrokerTransient
				case "canceled":
					cancel()
					return errors.Join(s.Err(), cleanup)
				}
				a.NoError(consume(d.path, d.open))
				if what == "double open" {
					a.ErrorIs(consume(d.path, d.open), ErrAssociation)
					return nil
				}
				return cleanup
			})
			a.Error(err)
			a.Zero(chat)
			a.Equal(1, attempts)
			a.Equal(V3TestBrokerDialReport{Attempts: 1}, report)
			if started {
				a.ErrorIs(<-finished, ErrBrokerTransient)
			}
			if what == "wrong grant" {
				a.ErrorIs(err, engine.ErrV3Grant)
			}
			if what == "cleanup failed" || what == "canceled" {
				a.ErrorIs(err, cleanup)
			}
			if what == "cleanup failed" || what == "double open" || what == "opened and error" {
				_, err = b.l.wire.Read(make([]byte, 1))
				a.ErrorIs(err, io.EOF)
			}
			_, err = trial.Claim(wrong.ch.V3TestBrokerAttempt, wrong.lost)
			a.ErrorIs(err, engine.ErrV3Request)
			_, err = lateBind(wrong.a, wrong.ch, wrong.id)
			a.ErrorIs(err, ErrAssociation)
			a.ErrorIs(lateOpen(d.path, d.open), ErrAssociation)
			if issued.order != nil {
				a.True(issued.order.spent.Load())
			}
			a.Zero(d.calls.Load())
			a.Zero(d.wire.writes.Load())
			d.idle(t)
		})
	}
}

func TestBrokerFreshDialStop(t *testing.T) {
	for _, phase := range []string{"retirement", "setup", "backoff"} {
		for _, signal := range []string{"caller", "owner", "policy", "epoch"} {
			t.Run(phase+"/"+signal, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := require.New(t)
					b := losingBrokerChat(t)
					c := b.freshDial(t)
					d := b.d
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
					defer cancel()
					prior := b.dial
					if phase == "retirement" {
						// A foreign record has announced termination but its
						// owner has yet to publish the final disposition.
						prior.r = records{&recordState{
							done: make(chan struct{}), settled: make(chan struct{}), transportLost: true,
						}}
						close(prior.r.done)
					}
					calls := 0
					start := time.Now()
					done := make(chan error, 1)
					go func() {
						_, _, err := c.Dial(ctx, prior, false, d.verify, func(service context.Context, _ engine.V3TestBrokerSetup, _ V3TestBrokerBind, _ V3TestBrokerConsume) error {
							calls++
							if phase == "setup" {
								<-service.Done()
							}
							return ErrBrokerTransient
						})
						done <- err
					}()
					synctest.Wait()
					a.Len(d.local.peers.pending, 1)
					if phase == "retirement" {
						a.Zero(calls)
					} else {
						a.Equal(1, calls)
					}
					if phase == "backoff" {
						o := d.local.peers.owner
						o.book.mu.Lock()
						a.Empty(o.pending)
						a.Empty(o.held)
						o.book.mu.Unlock()
					}
					switch signal {
					case "caller":
						cancel()
					case "owner":
						a.NoError(d.local.Close())
					case "policy":
						c.Close()
					case "epoch":
						a.NoError(d.changeEpoch(ctx, b.l.local.id))
					}
					a.Error(<-done)
					a.Equal(start, time.Now())
					a.LessOrEqual(calls, 1)
					d.idle(t)
				})
			})
		}
	}
}

func TestBrokerFreshDialBudget(t *testing.T) {
	for _, what := range []string{"phase equality", "backoff", "caller", "bind", "blocked", "owner busy"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				b := losingBrokerChat(t)
				d := b.d
				r := b.freshDial(t)
				budget := 5 * time.Minute
				if what == "caller" {
					budget = 100 * time.Millisecond
				}
				ctx, cancel := context.WithTimeout(t.Context(), budget)
				defer cancel()
				if what == "owner busy" {
					x, err := d.local.peers.owner.begin(ctx, dialer, b.dial.id, false)
					a.NoError(err)
					time.AfterFunc(125*time.Millisecond, func() { _ = x.abandon() })
				}
				start := time.Now()
				deadline := start.Add(min(budget, stableBudget))
				entered := 0
				_, report, err := r.Dial(ctx, b.dial, true, d.verify, func(s context.Context, setup engine.V3TestBrokerSetup, bind V3TestBrokerBind, consume V3TestBrokerConsume) error {
					entered++
					end, ok := s.Deadline()
					a.True(ok)
					a.Equal(deadline, end)
					switch what {
					case "phase equality":
						time.Sleep(time.Until(end))
					case "backoff":
						time.Sleep(time.Until(end) - 100*time.Millisecond)
					case "bind":
						g := d.freshGrant(t, s, setup, 90)
						defer g.grant.Close()
						time.Sleep(time.Until(end))
						_, err := bind(g.a, g.ch, g.id)
						a.ErrorIs(err, context.DeadlineExceeded)
					case "blocked":
						<-s.Done()
					case "owner busy":
						a.GreaterOrEqual(time.Since(start), 250*time.Millisecond)
						a.LessOrEqual(time.Since(start), 300*time.Millisecond)
						return peerstate.ErrBusy
					}
					return ErrBrokerTransient
				})
				a.Error(err)
				a.Equal(1, entered)
				a.Equal(1, report.Attempts)
				a.False(report.Attached)
				if what == "owner busy" {
					a.Equal(1, report.Busy)
					a.ErrorIs(err, peerstate.ErrBusy)
				} else {
					a.Equal(deadline, time.Now())
				}
				a.Zero(d.calls.Load())
				d.idle(t)
			})
		})
	}
}

// Hold the store while the peer owns the book in BindBrokerTrial.
// The policy watcher cannot acquire that book until the read completes.
// Disable must therefore win synchronously before returning an order.
func TestBrokerFreshDialDisableDuringBind(t *testing.T) {
	a := require.New(t)
	b := losingBrokerChat(t)
	d := b.d
	r := b.freshDial(t)
	_, report, err := r.Dial(d.ctx, b.dial, false, d.verify, func(ctx context.Context, setup engine.V3TestBrokerSetup, bind V3TestBrokerBind, _ V3TestBrokerConsume) error {
		g := d.freshGrant(t, ctx, setup, 30)
		defer g.grant.Close()
		p := d.local.peers
		var issued V3TestBrokerRouteOrder
		var done <-chan error
		err := p.ledger.Read(&r.choice.route.pin, func(*peerstate.Ledger) error {
			done = asyncSend(func() error {
				var err error
				issued, err = bind(g.a, g.ch, g.id)
				return err
			})
			for p.owner.book.mu.TryLock() {
				p.owner.book.mu.Unlock()
				if err := ctx.Err(); err != nil {
					return err
				}
				runtime.Gosched()
			}
			r.Close()
			return nil
		})
		a.NoError(err)
		a.ErrorIs(<-done, ErrRouting)
		a.Nil(issued.order)
		return ErrBrokerTransient
	})
	a.ErrorIs(err, ErrRouting)
	a.Equal(V3TestBrokerDialReport{Attempts: 1}, report)
	d.idle(t)
}
