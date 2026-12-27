//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBrokerNewCapturedStream(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*brokerStream)
	}{
		{"broker", func(w *brokerStream) { w.path.broker = false }},
		{"routability", func(w *brokerStream) { w.path.returnRoutable = false }},
		{"missing", func(w *brokerStream) { w.path.match = nil }},
		{"owner", func(w *brokerStream) { w.path.match.origin.owner = new(byte) }},
		{"order", func(w *brokerStream) { w.path.match.origin.pair.order = new(byte) }},
		{"service", func(w *brokerStream) { w.path.match.origin.pair.service[1]++ }},
		{"channel", func(w *brokerStream) { w.path.match.origin.channel[1]++ }},
		{"create", func(w *brokerStream) { w.path.match.origin.create++ }},
		{"registration", func(w *brokerStream) { w.path.match.registration[1]++ }},
		{"match", func(w *brokerStream) { w.path.match.match[1]++ }},
		{"role", func(w *brokerStream) { w.path.match.side = listener }},
		{"authority", func(w *brokerStream) { w.path.match.origin.pair.before.Authority++ }},
		{"contact", func(w *brokerStream) { w.path.match.origin.pair.contact[0]++ }},
		{"pin", func(w *brokerStream) { w.path.match.origin.pair.pin++ }},
		{"generation", func(w *brokerStream) { w.path.match.required[1]++ }},
		{"constraints", func(w *brokerStream) { w.path.expected = expectations{} }},
		{"source", func(w *brokerStream) { w.path.remote = netip.MustParseAddrPort("192.0.2.11:8540") }},
		{"port", func(w *brokerStream) { w.path.remote = netip.MustParseAddrPort("192.0.2.10:8541") }},
		{"zero port", func(w *brokerStream) { w.path.remote = netip.MustParseAddrPort("192.0.2.10:0") }},
		{"late handoff", func(w *brokerStream) { w.start = time.Now().Add(time.Hour) }},
		{"pre-match", func(w *brokerStream) { w.start = w.start.Add(-time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			left, right := brokerPeerWithPairing(t, true), brokerPeerWithPairing(t, true)
			installPairs(t, left, right, true)
			d, l := newPairedWire(t, left, right)
			a.NoError(l.wire.Close())
			var returned V3TestBrokerStream
			_, err := d.path.New(d.ctx, left.V3TestBrokerPeers, d.verify, func(ctx context.Context) (V3TestBrokerStream, error) {
				s, err := d.open(ctx)
				if err == nil {
					tc.edit(s.stream)
				}
				returned = s
				return s, err
			})
			a.ErrorIs(err, ErrAssociation)
			a.True(returned.spent.Load())
			a.ErrorIs(returned.Close(), ErrAssociation)
			a.Zero(d.wire.writes.Load())
			a.Zero(d.calls.Load())
			a.Zero(d.state(t).Peers[right.id].Attempts)
			d.idle(t)
		})
	}
}

func TestBrokerNewAdmission(t *testing.T) {
	for _, what := range []string{"capacity", "stale pin", "stale pair", "path spent", "wrong owner", "duplicate", "different source port", "zero listener port"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			left, right := brokerPeerWithPairing(t, true), brokerPeerWithPairing(t, true)
			installPairs(t, left, right, true)
			d, l := newPairedWire(t, left, right)
			p := d.path.bound
			want := ErrAssociation
			switch what {
			case "capacity":
				for range maxBrokerSetups {
					left.peers.pending <- struct{}{}
				}
				want = ErrAdmission
			case "stale pin":
				p.ticket.origin.pair.pin++
				p.match.origin = p.ticket.origin
				want = ErrPeerKeyMismatch
			case "stale pair":
				p.ticket.origin.pair.before.Authority++
				p.match.origin = p.ticket.origin
				want = ErrPairStale
			case "path spent":
				_, err := d.path.Dialer()
				a.NoError(err)
			case "wrong owner":
				p.ticket.origin.owner = new(byte)
				p.match.origin = p.ticket.origin
			case "duplicate":
				orig := d.open
				d.open = func(ctx context.Context) (V3TestBrokerStream, error) {
					_, err := d.path.New(ctx, left.V3TestBrokerPeers, d.verify, orig)
					if !errors.Is(err, ErrAssociation) {
						return V3TestBrokerStream{}, ErrState
					}
					return orig(ctx)
				}
			case "different source port", "zero listener port":
				orig := l.open
				l.open = func(ctx context.Context) (V3TestBrokerStream, error) {
					s, err := orig(ctx)
					if err == nil {
						port := uint16(47590)
						if what == "zero listener port" {
							port = 0
						}
						s.stream.path.remote = netip.AddrPortFrom(s.stream.path.remote.Addr(), port)
					}
					return s, err
				}
			}
			x, y := exchangeNew(t, d, l)
			if what == "capacity" {
				for range maxBrokerSetups {
					<-left.peers.pending
				}
			}
			d.idle(t)
			l.idle(t)
			switch what {
			case "duplicate", "different source port":
				a.NoError(x.err)
				a.NoError(y.err)
				brokerPairMessage(t, x.chat, y.chat)
			case "zero listener port":
				a.ErrorIs(y.err, ErrAssociation)
				a.Zero(l.wire.writes.Load())
				a.Zero(l.calls.Load())
			default:
				a.ErrorIs(x.err, want)
				a.Zero(d.calls.Load())
				a.Zero(d.wire.writes.Load())
				a.Zero(d.state(t).Peers[right.id].Attempts)
			}
		})
	}
}

func TestBrokerNewOriginalDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		left, right := brokerPeerWithPairing(t, true), brokerPeerWithPairing(t, true)
		installPairs(t, left, right, true)
		d, l := newPairedWire(t, left, right)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		d.ctx, l.ctx = ctx, ctx
		orig := l.verify
		l.verify = func(ctx context.Context, c V3TestBrokerComparison) error {
			if err := orig(ctx, c); err != nil {
				return err
			}
			<-ctx.Done()
			return ctx.Err()
		}
		dial, listen := d.start(), l.start()
		synctest.Wait()
		a.Equal(int32(1), l.calls.Load())
		pair := d.state(t).Peers[right.id]
		a.NotZero(pair.Markers)
		a.True(pair.Automatic(pair.PairRevision))
		time.Sleep(10 * time.Second)
		synctest.Wait()
		a.Error((<-listen).err)
		a.Error((<-dial).err)
		a.NoError(ctx.Err())
		for _, s := range []*pairedSide{d, l} {
			s.idle(t)
			state := s.state(t)
			a.Empty(state.Sessions)
			for _, r := range state.Peers {
				a.Zero(r.Markers)
				a.True(r.Automatic(r.PairRevision))
			}
		}
	})
}
