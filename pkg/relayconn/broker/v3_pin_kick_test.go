//go:build kamune_v3_integration

package broker

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

type pinKickSocketV3 struct{ *blockedV3 }

func (s pinKickSocketV3) WriteTo(raw []byte, to net.Addr) (int, error) {
	if len(raw) == 1 && raw[0] == 0 {
		return s.blockedV3.WriteTo(raw, to)
	}
	return s.PacketConn.WriteTo(raw, to)
}

func pinKickListenerV3(t testing.TB) (invitingV3, *blockedV3) {
	t.Helper()
	a := require.New(t)
	n := udptest.New()
	s := serveV3(t, socketV3(t, n, serverAddrV3))
	pc := &blockedV3{PacketConn: socketV3(t, n, clientAddrV3), allow: make(chan struct{}, 1), closed: make(chan struct{}), wake: make(chan struct{})}
	owner, err := engine.V3TestMemory()
	a.NoError(err)
	t.Cleanup(func() { a.NoError(owner.Close()) })
	goal := pinTargetV3(t, s.local, engine.V3TestListen)
	d := pinEndpointV3(t, pinKickSocketV3{pc}, s.local, goal.Role)
	p := pinOpenV3(t, d, pinBeginV3(t, owner.Brokers, goal, s.signer.Identity()))
	a.NoError(p.automate())
	return invitingV3{pinnedV3: p, local: owner, service: s, n: n}, pc
}

func TestV3PinnedPathBlockedKick(t *testing.T) {
	for _, what := range []string{"short", "timeout", "cancel", "grant", "shutdown", "punch cutoff"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				l, pc := pinKickListenerV3(t)
				paths := l.paths(t)
				q := l.matchInvitation(t, t.Context(), otherAddrV3)
				synctest.Wait()
				if what == "punch cutoff" {
					time.Sleep(9900 * time.Millisecond)
				}
				var kicks, cookies atomic.Int32
				l.n.SetFilter(func(_, _ netip.AddrPort, raw []byte) int {
					switch raw[0] {
					case 0:
						kicks.Add(1)
					case 2:
						cookies.Add(1)
						return 0
					}
					return 1
				})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				pc.short = what == "short"
				result := make(chan error, 1)
				go func() { result <- q.dispatch(ctx, paths, false) }()
				synctest.Wait()
				a.Empty(result)
				a.Equal(1, pc.calls)
				wait := time.Second
				if what == "punch cutoff" {
					wait = 100 * time.Millisecond
				}
				a.Equal(wait, time.Until(pc.deadline))
				// A concurrent path deadline change must not touch this write.
				a.NoError(l.driver.endpoint.PacketConn().SetWriteDeadline(time.Time{}))
				a.Equal(wait, time.Until(pc.deadline))
				switch what {
				case "short":
					pc.allow <- struct{}{}
				case "cancel":
					cancel()
				case "grant":
					l.grant.Close()
				case "shutdown":
					a.NoError(paths.close(t.Context()))
				default:
					time.Sleep(wait)
				}
				err := <-result
				switch what {
				case "short":
					a.ErrorIs(err, io.ErrShortWrite)
				case "timeout", "punch cutoff":
					a.ErrorIs(err, os.ErrDeadlineExceeded)
				default:
					a.Error(err)
				}
				a.Error(q.dispatch(t.Context(), paths, false))
				a.Equal(1, pc.calls)
				a.Zero(kicks.Load())
				if what != "punch cutoff" {
					_, err = q.d.dialPath(t.Context(), q.dh)
					a.ErrorIs(err, udppath.ErrPunchExhausted)
					a.Zero(cookies.Load())
				}
				if what == "short" || what == "cancel" || what == "timeout" {
					l.offer(t, time.Minute)
				}
			})
		})
	}
}

// Lose a valid acknowledgment, let the service notify again and
// observe only a replacement ACK. The caller has kept this same
// attempt alive after the invitation's effective expiry.
func TestV3PinnedPathDuplicate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListenerV3(t)
		paths := l.paths(t)
		h, text := l.offer(t, time.Second)
		var acks, kicks atomic.Int32
		l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
			if len(b) == 1 && b[0] == 0 {
				kicks.Add(1)
			}
			if from == clientAddrV3 && to == serverAddrV3 && len(b) == v3RecordCost+57 && b[5] == v3Record && acks.Add(1) == 1 {
				return 0
			}
			return 1
		})
		d, dh := l.connectDial(t, text)
		a.EqualValues(1, acks.Load())
		a.Equal(1, l.service.counts().retries)
		time.Sleep(1100 * time.Millisecond)
		synctest.Wait()
		a.EqualValues(2, acks.Load())
		a.Zero(l.service.counts().retries)
		slot, err := paths.admit(t.Context(), l.pinnedV3, h)
		a.NoError(err)
		defer slot.Retire()
		_, err = paths.admit(t.Context(), l.pinnedV3, h)
		a.ErrorIs(err, errV3Association)
		a.EqualValues(1, kicks.Load())
		// Only the original acceptance sets the punch deadline.
		time.Sleep(8900 * time.Millisecond)
		synctest.Wait()
		_, err = d.dialPath(t.Context(), dh)
		a.Error(err)
		_, ok := slot.TakeKick()
		a.False(ok)
		a.Zero(l.service.counts().waiting)
	})
}
