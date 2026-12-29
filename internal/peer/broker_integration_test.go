//go:build kamune_v3_integration

package peer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
	"github.com/kamune-org/kamune/pkg/attest"
)

func brokerMatchExample(side BrokerRole) BrokerMatch {
	return BrokerMatch{
		Role: side, HasInviter: side == BrokerDial, Create: 7,
		Channel: [16]byte{8}, Reference: [16]byte{9}, Match: [16]byte{10}, Instance: [16]byte{11},
	}
}

func TestBrokerInvitationAssociation(t *testing.T) {
	a := require.New(t)
	remote := netip.MustParseAddrPort("192.0.2.11:9200")
	good := brokerMatchExample(BrokerDial)
	x, err := good.association(dialer)
	a.NoError(err)
	a.True(x.expected.hasDigest)
	a.Zero(x.expected.fingerprint)
	a.Nil(x.expected.allowed)
	a.False(x.expected.accepts(freshKey(t).Identity()))
	_, err = good.association(listener)
	a.ErrorIs(err, ErrAssociation)
	good.Expected = freshKey(t).Identity()
	_, err = good.Dialer(remote)
	a.ErrorIs(err, ErrPeerKeyMismatch)
	good.Inviter, err = good.Expected.PeerFingerprint()
	a.NoError(err)
	d, err := good.Dialer(remote)
	a.NoError(err)
	a.True(d.dial.match.expected.accepts(good.Expected))
	a.False(d.dial.match.expected.accepts(freshKey(t).Identity()))
	_, err = good.Dialer(netip.AddrPort{})
	a.ErrorIs(err, ErrAssociation)
	for _, edit := range []func(*BrokerMatch){
		func(m *BrokerMatch) { m.Channel = [16]byte{} },
		func(m *BrokerMatch) { m.Create = 0 },
		func(m *BrokerMatch) { m.Reference = [16]byte{} },
		func(m *BrokerMatch) { m.Match = [16]byte{} },
		func(m *BrokerMatch) { m.Instance = [16]byte{} },
		func(m *BrokerMatch) { m.Role = 0 },
		func(m *BrokerMatch) { m.Role = BrokerListen },
		func(m *BrokerMatch) { m.HasInviter = false },
	} {
		bad := good
		edit(&bad)
		_, err = bad.Dialer(remote)
		a.ErrorIs(err, ErrAssociation)
	}
	for _, edit := range []func(*BrokerMatch){
		func(m *BrokerMatch) { m.HasInviter = true },
		func(m *BrokerMatch) { m.Inviter[0] = 1 },
		func(m *BrokerMatch) { m.Expected = good.Expected },
		func(m *BrokerMatch) { m.Role = BrokerDial },
	} {
		bad := brokerMatchExample(BrokerListen)
		edit(&bad)
		_, err = bad.association(listener)
		a.ErrorIs(err, ErrAssociation)
	}
	for _, v := range []any{good, d, BrokerListener{}, BrokerStream{}} {
		a.True(fmt.Sprintf("%#v", v) == "[redacted]")
		raw, err := json.Marshal(v)
		a.NoError(err)
		a.True(string(raw) == "\"[redacted]\"")
	}
}

func TestBrokerInvitationKCP(t *testing.T) {
	for _, what := range []string{"round trip", "wrong path"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			end, _ := ctx.Deadline()
			n := udptest.New()
			server := netip.MustParseAddrPort("192.0.2.11:9100")
			client := netip.MustParseAddrPort("198.51.100.31:9101")
			pc, err := n.Listen(server.String())
			a.NoError(err)
			l, err := ListenBroker(pc)
			a.NoError(err)
			defer l.Close()
			stop := context.AfterFunc(ctx, func() { _ = l.Close() })
			defer stop()
			dc, err := n.Listen(client.String())
			a.NoError(err)
			defer dc.Close()
			channel := make(chan struct{})
			grant := make(chan struct{})
			listen := brokerMatchExample(BrokerListen)
			dial := brokerMatchExample(BrokerDial)
			dial.Channel[0]++
			dial.Reference[0]++
			dial.Expected = freshKey(t).Identity()
			dial.Inviter, err = dial.Expected.PeerFingerprint()
			a.NoError(err)
			reported := netip.AddrPortFrom(client.Addr(), 9202)
			start := time.Now()
			lifetime := udppath.BrokerLifetime{Channel: channel, Grant: grant}
			_, err = l.Install(dial, reported, start, end, lifetime)
			a.ErrorIs(err, ErrAssociation)
			slot, err := l.Install(listen, reported, start, end, lifetime)
			a.NoError(err)
			defer slot.Retire()
			target := server
			if what == "wrong path" {
				target = reported
			}
			d, err := dial.Dialer(target)
			a.NoError(err)
			copyOfDial := d
			p, err := udppath.DialBroker(ctx, dc, server, start, time.Time{})
			a.NoError(err)
			stream, err := d.Open(p)
			if what == "wrong path" {
				a.ErrorIs(err, ErrAssociation)
				a.Zero(stream)
				return
			}
			a.NoError(err)
			defer stream.Close()
			_, err = copyOfDial.Open(p)
			a.ErrorIs(err, ErrAssociation)
			close(channel)
			close(grant)
			slot.Retire()
			a.NoError(stream.Probe(true, end))
			accepted, err := l.Accept()
			a.NoError(err)
			defer accepted.Close()
			a.NoError(l.Close())
			a.True(accepted.Captured(listen, client))
			a.False(accepted.Captured(listen, reported))
			a.True(stream.Captured(dial, server))
			a.False(stream.Captured(listen, server))
			noPin := dial
			noPin.Expected = attest.PublicIdentity{}
			a.False(stream.Captured(noPin, server))
			for _, edit := range []func(*BrokerMatch){
				func(m *BrokerMatch) { m.Create++ },
				func(m *BrokerMatch) { m.Channel[1]++ },
				func(m *BrokerMatch) { m.Reference[1]++ },
				func(m *BrokerMatch) { m.Instance[1]++ },
				func(m *BrokerMatch) { m.Match[1]++ },
			} {
				changed := listen
				edit(&changed)
				a.False(accepted.Captured(changed, client))
			}
			a.NoError(accepted.Probe(false, end))
			a.NoError(accepted.Probe(true, end))
			a.NoError(stream.Probe(false, end))
		})
	}
}
