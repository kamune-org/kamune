//go:build kamune_v3_integration

package client_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/client"
)

func pairedClients(t *testing.T) (managedChat, managedChat) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	b, bus := endpoint(t, ctx, client.Bus)
	d, daemon := endpoint(t, ctx, client.Daemon)
	x, y := managedChat{c: b, ui: bus}, managedChat{c: d, ui: daemon}
	pairTCP(t, &x, &y)
	return x, y
}

func pairTCP(t testing.TB, x, y *managedChat) string {
	t.Helper()
	a := require.New(t)
	x.open("127.0.0.1:0", true, false)
	y.open(x.h.Address, false, false)
	y.ui.Verify()
	x.ui.Verify()
	id := x.next(t, "new").SessionID
	a.NotEmpty(id)
	a.Equal(id, y.next(t, "new").SessionID)
	a.NoError(x.command("pair", ""))
	a.NoError(x.command("approve_pair", x.next(t, "pair_request").RequestID))
	a.NoError(y.command("approve_pair", y.next(t, "pair_request").RequestID))
	x.next(t, "paired")
	y.next(t, "paired")
	a.NoError(x.command("close", ""))
	y.next(t, "closed")
	return id
}

func (m managedChat) udpRequest() client.V3DirectUDPRequest {
	return client.V3DirectUDPRequest{ProfileID: m.h.ProfileID, ContactID: m.h.ContactID,
		Local: "127.0.0.1:0", Peer: "127.0.0.1:9", Listen: true}
}

func TestV3UDPSelection(t *testing.T) {
	for _, listener := range []bool{false, true} {
		a := require.New(t)
		x, y := pairedClients(t)
		open := func(l, r client.V3DirectUDPRequest) {
			var err error
			x.h, err = x.c.OpenDirectUDP(l)
			a.NoError(err)
			r.Listen, r.Peer = false, x.h.Address
			y.h, err = y.c.OpenDirectUDP(r)
			a.NoError(err)
		}
		open(x.udpRequest(), y.udpRequest())
		x.next(t, "new")
		y.next(t, "new")
		a.NoError(x.c.V3TestDropDirect(x.h.ProfileID, x.h.ChatID))
		a.NoError(y.c.V3TestDropDirect(y.h.ProfileID, y.h.ChatID))
		x.next(t, "interrupted")
		y.next(t, "interrupted")
		l, r := x.udpRequest(), y.udpRequest()
		if listener {
			l.Previous = x.h.ChatID
		} else {
			r.Previous = y.h.ChatID
		}
		open(l, r)
		x.next(t, "handshake_rejected")
		y.next(t, "handshake_rejected")
	}
}

func TestV3UDPAdmission(t *testing.T) {
	a := require.New(t)
	x, _ := pairedClients(t)
	r := x.udpRequest()
	for _, target := range []string{"", "host:42", "127.0.0.1:0", "0.0.0.0:7", "[::1]:7", "224.0.0.1:8", "255.255.255.255:7"} {
		bad := r
		bad.Peer = target
		_, err := x.c.OpenDirectUDP(bad)
		a.Error(err, target)
	}
	peer, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	a.NoError(err)
	defer peer.Close()
	r.Peer = peer.LocalAddr().String()
	h, err := x.c.OpenDirectUDP(r)
	a.NoError(err)
	a.NoError(peer.SetReadDeadline(time.Now().Add(2 * time.Second)))
	var b [8]byte
	n, from, err := peer.ReadFrom(b[:])
	a.NoError(err)
	a.Equal(h.Address, from.String())
	a.Equal([]byte{0}, b[:n])
	q, err := x.c.BeginRevoke(r.ProfileID, r.ContactID)
	a.NoError(err)
	a.NoError(x.c.ConfirmRevoke(r.ProfileID, q.ID, true))
	_, err = x.c.OpenDirectUDP(r)
	a.Error(err)
	_, err = x.c.NextChat(t.Context(), h.ProfileID, h.ChatID)
	a.ErrorIs(err, client.ErrV3Chat)
	a.NoError(x.c.Close())
	free, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp4", h.Address)
	a.NoError(err)
	a.NoError(free.Close())
}
