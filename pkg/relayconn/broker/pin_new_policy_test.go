//go:build kamune_v3_integration

package broker

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// Give the local fixtures a matching routing credential but vary an
// independent peer constraint. The broker still delivers a real match.
func TestV3PinnedNewConstraints(t *testing.T) {
	for _, what := range []string{"wrong listener", "wrong dialer", "generation", "lost stop", "dial refusal", "listener refusal"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			var contacts []chatLocalV3
			for range 3 {
				contacts = append(contacts, pairingOwnerV3(t, newChatStoreV3(t)))
			}
			slices.SortFunc(contacts, func(x, y chatLocalV3) int {
				left, err := x.id.MarshalBinary()
				a.NoError(err)
				right, err := y.id.MarshalBinary()
				a.NoError(err)
				return bytes.Compare(left, right)
			})
			f := pairOwnersV3(t, true, contacts[0], contacts[2])
			lp, dp := f.dial, f.listen
			if what == "wrong listener" {
				dp = contacts[1]
			}
			if what == "wrong dialer" {
				lp = contacts[1]
			}
			clash := what == "generation" || what == "lost stop"
			ls, ds := fixtureRegistrationV3(t, f, lp, dp, clash, nil)
			l, d := newContactV3(ls, f.listen, lp), newContactV3(ds, f.dial, dp)
			var approved time.Time
			var drop atomic.Bool
			var lost atomic.Int32
			if clash {
				l.check.prompt = func(ctx context.Context) error {
					approved = time.Now()
					drop.Store(what == "lost stop")
					return ctx.Err()
				}
			}
			if what == "lost stop" {
				f.l.n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
					if drop.Load() && from == l.channel.Local && to == d.channel.Local && raw[0] == 5 {
						lost.Add(1)
						return 0
					}
					return 1
				})
			}
			deny := func(context.Context) error { return peer.ErrVerification }
			if what == "dial refusal" {
				d.check.prompt = deny
			}
			if what == "listener refusal" {
				l.check.prompt = deny
			}
			ctx := timedPairCtxV3(t)
			matchNewV3(t, ctx, l, d)
			x, y := l.startNew(ctx), d.startNew(ctx)
			left := newResultV3(t, ctx, x)
			if clash {
				a.False(approved.IsZero())
				a.GreaterOrEqual(time.Since(approved), 50*time.Millisecond)
			}
			right := newResultV3(t, ctx, y)
			a.Error(left.err)
			a.Error(right.err)
			a.Zero(left.chat)
			a.Zero(right.chat)
			wantL, wantD := int32(1), int32(1)
			switch what {
			case "wrong listener":
				a.ErrorIs(right.err, peer.ErrPeerKeyMismatch)
				wantL, wantD = 0, 0
			case "wrong dialer":
				a.ErrorIs(left.err, peer.ErrPeerKeyMismatch)
				wantL = 0
			case "dial refusal":
				a.ErrorIs(right.err, peer.ErrVerification)
				wantL = 0
			case "listener refusal":
				a.ErrorIs(left.err, peer.ErrVerification)
			case "lost stop":
				a.Positive(lost.Load())
				a.ErrorIs(left.err, peer.ErrOutcome)
				a.ErrorIs(right.err, net.ErrClosed)
				a.NotErrorIs(right.err, peer.ErrOutcome)
			case "generation":
				a.ErrorIs(left.err, peer.ErrOutcome)
				a.ErrorIs(right.err, peer.ErrOutcome)
			}
			a.Equal(wantL, l.check.calls.Load())
			a.Equal(wantD, d.check.calls.Load())
			for _, s := range []*newSideV3{l, d} {
				s.drained(t)
				book := s.local.state(t)
				a.Empty(book.Sessions)
				a.True(s.local.pin(t) == s.check.want.Candidate)
				r := book.Peers[s.check.want.Candidate]
				a.Zero(r.Markers)
				suspended := clash && (what != "lost stop" || s == l)
				a.Equal(suspended, r.Suspended)
				if suspended {
					_, err := s.route.Order(ctx)
					a.Error(err)
				} else if what == "wrong listener" || what == "dial refusal" {
					a.Zero(r.Attempts)
				}
			}
		})
	}
}

func TestV3PinnedNewPending(t *testing.T) {
	for _, side := range []string{"listener", "dialer"} {
		for _, loss := range []string{"order", "launch", "selection", "owner", "suspension"} {
			t.Run(side+"/"+loss, func(t *testing.T) {
				a := require.New(t)
				f, ls, ds := registrationClockV3(t, nil)
				l, d := newContactV3(ls, f.listen, f.dial), newContactV3(ds, f.dial, f.listen)
				s, other := l, d
				if side == "dialer" {
					s, other = d, l
				}
				ctx := timedPairCtxV3(t)
				order, cancelOrder := context.WithCancel(ctx)
				defer cancelOrder()
				launch, cancelLaunch := context.WithCancel(ctx)
				defer cancelLaunch()
				remote, stopOther := context.WithCancel(ctx)
				defer stopOther()
				other.start(t, ctx)
				s.start(t, order)
				a.NoError(s.await(ctx, s.h, false))
				a.NoError(other.await(ctx, other.h, false))
				entered, _ := s.pauseNew()
				localResult, remoteResult := s.startNew(launch), other.startNew(remote)
				select {
				case <-entered:
				case <-ctx.Done():
					t.Fatal("no pending verifier")
				}
				s.drained(t)
				other.drained(t)
				switch loss {
				case "order":
					cancelOrder()
					a.NoError(launch.Err())
				case "launch":
					cancelLaunch()
				case "selection":
					s.route.Close()
				case "owner":
					a.NoError(s.local.peers.Close())
				case "suspension":
					a.NoError(s.local.store.Ledger.Apply(nil, func(book *peerstate.Ledger) error {
						r := book.Peers[other.local.id]
						c, err := r.Arm(r.PairRevision)
						if err != nil {
							return err
						}
						_, _, err = r.Compare(c, peerstate.Generation{}, false)
						return err
					}))
				}
				result := newResultV3(t, ctx, localResult)
				a.Error(result.err)
				a.Zero(result.chat)
				stopOther()
				remoteEnd := newResultV3(t, ctx, remoteResult)
				a.Error(remoteEnd.err)
				a.Zero(remoteEnd.chat)
				if s == d {
					a.Zero(l.check.calls.Load())
				}
				for _, who := range []*newSideV3{s, other} {
					book := who.local.state(t)
					a.Empty(book.Sessions)
					r := book.Peers[who.check.want.Candidate]
					a.Zero(r.Markers)
					a.Equal(loss == "suspension" && who == s, r.Suspended)
				}
			})
		}
	}
}
