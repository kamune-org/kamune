//go:build kamune_v3_integration

package broker

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xtaci/kcp-go/v5"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/udppath"
)

func (s *registrationSideV3) takePair(t testing.TB, ctx context.Context) *pinLaunchV3 {
	t.Helper()
	a := require.New(t)
	o, h := s.owner, s.h
	a.NoError(s.await(ctx, h, false))
	launch, err := s.launchPair(ctx, h, o.role)
	a.NoError(err)
	a.NotNil(launch.pair)
	a.True(launch.pair.matches(s.pinnedV3, h, launch.v))
	a.False(statusV3(t, o, h).available)
	_, err = s.launchPair(ctx, h, o.role)
	a.ErrorIs(err, errV3Association)
	_, err = launch.invitation()
	a.ErrorIs(err, errV3Association)
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	a.Nil(h.pair.path)
	a.Nil(h.pair.watch)
	a.Equal(1, o.results.launches)
	return launch
}

type pairedStreamV3 struct {
	v3Redacted
	stream peer.V3TestBrokerStream
	err    error
}

func (a *pinLaunchV3) listenPair() <-chan pairedStreamV3 {
	done := make(chan pairedStreamV3, 1)
	go func() {
		s, err := a.acceptPair()
		done <- pairedStreamV3{stream: s, err: err}
	}()
	return done
}

// Test transport alone, with a data-free KCP window report in RFC008
// DATA. The live driver has no such preface. The first actual stream
// bytes in an integrated exchange must be the peer ClientHello.
func openTransportPairV3(t testing.TB, a *pinLaunchV3) (peer.V3TestBrokerStream, *udppath.Path) {
	t.Helper()
	check := require.New(t)
	defer a.done()
	defer a.pair.retire()
	check.True(a.pair.claimed.CompareAndSwap(false, true))
	d, err := a.pair.path.Dialer()
	check.NoError(err)
	h, err := a.dialWith(a.ctx, d)
	check.NoError(err)
	s, err := h.open()
	check.NoError(err)
	t.Cleanup(func() { _ = s.Close() })
	_, err = h.open()
	check.ErrorIs(err, errV3Association)
	return s, h.path
}

func TestV3PinnedPairedPath(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		reverse, dialFirst, loss bool
	}{
		{"listen first", false, false, false},
		{"dial first", false, true, true},
		{"reverse listen", true, false, true},
		{"reverse dial", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			f, _ := pairedFixtureV3(t, true, true)
			l, d := f.routes(t, tc.reverse)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			first, last := l, d
			if tc.dialFirst {
				first, last = d, l
			}
			first.start(t, ctx)
			a.NoError(first.await(ctx, first.h, true))
			last.start(t, ctx)
			a.NoError(l.await(ctx, l.h, false))
			a.NoError(d.await(ctx, d.h, false))
			_, err := l.launchPair(ctx, d.h, v3Listen)
			a.ErrorIs(err, errV3Association)
			_, err = d.launchPair(ctx, l.h, v3Dial)
			a.ErrorIs(err, errV3Association)
			left, right := l.takePair(t, ctx), d.takePair(t, ctx)
			_, err = left.dialPair()
			a.ErrorIs(err, errV3Association)
			_, err = right.acceptPair()
			a.ErrorIs(err, errV3Association)
			var mu sync.Mutex
			var kicks, accepts, data int
			var inits, hellos [][]byte
			kick := make(chan struct{}, 1)
			f.l.n.SetFilter(func(from, to netip.AddrPort, wire []byte) int {
				if from != l.channel.Local && from != d.channel.Local ||
					to != l.channel.Local && to != d.channel.Local {
					return 1
				}
				mu.Lock()
				defer mu.Unlock()
				switch wire[0] {
				case 0:
					kicks++
					if len(wire) == 1 && from == l.channel.Local && to == d.channel.Local && kicks == 1 {
						kick <- struct{}{}
					}
				case 1:
					hellos = append(hellos, bytes.Clone(wire))
				case 3:
					inits = append(inits, bytes.Clone(wire))
				case 4:
					accepts++
					if tc.loss && accepts == 1 {
						return 0
					}
				case 5:
					data++
				}
				return 1
			})
			got := left.listenPair()
			select {
			case <-kick:
			case err := <-got:
				t.Fatalf("listener failed before kick: %v", err.err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			_, err = left.acceptPair()
			a.ErrorIs(err, errV3Association)
			stream, path := openTransportPairV3(t, right)
			a.True(right.pair.path.Captured(stream, l.channel.Observed))
			_, err = right.dialPair()
			a.ErrorIs(err, errV3Association)
			end, _ := ctx.Deadline()
			a.ErrorIs(stream.Probe(true, end), peer.ErrAssociation)
			// The listener claim is already inserted. Signaling loss
			// must end INIT retry only. No handshake or chat has run.
			l.close()
			d.close()
			mu.Lock()
			before := data
			mu.Unlock()
			a.Zero(before)
			var report [kcp.IKCP_OVERHEAD]byte
			binary.LittleEndian.PutUint32(report[:], path.Conv())
			report[4] = kcp.IKCP_CMD_WINS
			binary.LittleEndian.PutUint16(report[6:], 128)
			_, err = path.WriteTo(report[:], path.RemoteUDPAddr())
			a.NoError(err)
			incoming := <-got
			a.NoError(incoming.err)
			defer incoming.stream.Close()
			a.True(left.pair.path.Captured(incoming.stream, d.channel.Observed))
			a.False(right.pair.path.Captured(incoming.stream, d.channel.Observed))
			a.ErrorIs(incoming.stream.Probe(false, end), peer.ErrAssociation)
			for _, s := range []*registrationSideV3{l, d} {
				a.Zero(s.owner.results.launches)
				a.Empty(s.run.watches)
				a.Empty(s.owner.results.waiting)
			}
			mu.Lock()
			defer mu.Unlock()
			a.Equal(1, kicks)
			a.Equal(1, data)
			a.NotEmpty(hellos)
			a.NotEmpty(inits)
			a.Equal(len(inits), accepts)
			if tc.loss {
				a.GreaterOrEqual(accepts, 2)
			}
			for _, init := range inits {
				a.True(bytes.Equal(init, inits[0]))
			}
			for _, msg := range append(hellos, inits...) {
				a.Len(msg, udppath.HelloSize)
				start := 8
				if msg[0] == 3 {
					start += 20 + 32 // cookie and ephemeral
				}
				a.True(bytes.Equal(msg[start:], make([]byte, len(msg)-start)))
				a.Equal(path.Conv(), binary.BigEndian.Uint32(msg[4:8]))
			}
		})
	}
}
