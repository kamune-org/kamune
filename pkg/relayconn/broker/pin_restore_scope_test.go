//go:build kamune_v3_integration

package broker

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
)

func TestPinnedRestoreScope(t *testing.T) {
	for _, what := range []string{"unacknowledged", "refresh pending", "expired lease", "withdraw pending", "refusal", "settled", "single", "fresh standing", "revoked grant"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, ls, _ := registrationClock(t, nil)
				l := newContact(ls, f.listen, f.dial)
				ctx := registrationCtx(t)
				if what == "unacknowledged" {
					watchRestore(f, l, true)
				}
				if what == "refusal" {
					ls.start(t, ctx)
					a.NoError(ls.await(ctx, ls.h, true))
					other := f.l.openRoute(t, f.listen, engine.V3Listen, "192.0.2.41:7571")
					l = other.pairedContact(t, f.listen, f.dial)
				}
				s := standingStart(t, ctx, l, l.check.verify)
				synctest.Wait()
				var next *pinStanding
				switch what {
				case "refresh pending", "expired lease":
					watchRestore(f, l, true)
					time.Sleep(30 * time.Second)
					synctest.Wait()
					a.EqualValues(2, l.sentCount())
					if what == "expired lease" {
						time.Sleep(30 * time.Second)
						synctest.Wait()
						select {
						case <-s.done:
							t.Fatal("missing retained delivery window")
						default:
						}
					}
				case "refusal":
					a.EqualValues(1, l.sentCount())
					a.Equal(1, f.l.service.counts().waiting)
				case "withdraw pending":
					watchRestore(f, l, true)
					s.stop()
					a.ErrorIs(endStanding(t, s), context.Canceled)
					synctest.Wait()
					a.EqualValues(2, l.sentCount())
				case "settled", "single", "fresh standing":
					s.stop()
					a.ErrorIs(endStanding(t, s), context.Canceled)
					a.NoError(<-s.published.settled)
					if what == "single" {
						l.start(t, ctx)
					}
					if what == "fresh standing" {
						next = standingStart(t, ctx, l, l.check.verify)
					}
					synctest.Wait()
				case "revoked grant":
					f.l.replaceGrant(t, l.local.store.Brokers, engine.V3Listen)
					_, err := l.signalLoss()
					a.Error(err)
					return
				}
				loss, err := l.signalLoss()
				a.NoError(err)
				<-l.done
				f.resetBroker(t)
				count := watchRestore(f, l, false)
				if next == nil {
					a.Empty(loss.request.eligible)
					_, _, err = loss.restore(ctx, s)
					a.ErrorIs(err, errAssociation)
					a.Zero(count.probe.Load())
					a.Zero(count.register.Load())
					return
				}
				a.Len(loss.request.eligible, 1)
				p, results, err := loss.restore(ctx, s, next)
				a.NoError(err)
				a.ErrorIs(results[0].err, errAssociation)
				a.NoError(results[1].err)
				active := results[1].listener
				trackRestore(t, p, active)
				synctest.Wait()
				a.Equal(int32(1), count.probe.Load())
				a.Equal(int32(1), count.register.Load())
				a.Equal(1, f.l.service.counts().waiting)
			})
		})
	}
}

func TestPinnedRestoreNotInvitation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, ls, _ := registrationClock(t, nil)
		l := newContact(ls, f.listen, f.dial)
		ctx := registrationCtx(t)
		invite, err := l.invite(ctx, uint64(time.Now().Unix()+600))
		a.NoError(err)
		a.NoError(l.await(ctx, invite, true))
		s := standingStart(t, ctx, l, l.check.verify)
		synctest.Wait()
		a.Equal(2, f.l.service.counts().waiting)
		loss, err := l.signalLoss()
		a.NoError(err)
		<-l.done
		a.Len(loss.request.eligible, 1)
		a.ErrorIs(<-invite.settled, errUncertain)
		f.resetBroker(t)
		count := watchRestore(f, l, false)
		p, results, err := loss.restore(ctx, s)
		a.NoError(err)
		fresh := results[0].listener
		trackRestore(t, p, fresh)
		synctest.Wait()
		a.EqualValues(2, s.published.create)
		a.EqualValues(1, standingCreates(p))
		a.Equal(int32(1), count.register.Load())
		a.ErrorIs(p.owner.cancel(invite), errAssociation)
		a.Equal(1, f.l.service.counts().waiting)
		fresh.stop()
		a.ErrorIs(endStanding(t, fresh), context.Canceled)
		a.NoError(<-fresh.published.settled)
		a.Zero(f.l.service.counts().waiting)
	})
}
