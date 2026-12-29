//go:build kamune_v3_integration

package clienttest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn/broker"
)

func onboard(
	t *testing.T, l, r Adapter, addr string, id attest.PublicIdentity,
) (endpoint, endpoint, string) {
	t.Helper()
	a := require.New(t)
	dep, err := id.MarshalBinary()
	a.NoError(err)
	req := client.V3InvitationRequest{ProfileID: l.Ready.ProfileID,
		ContactID: l.Contact, Address: addr, Issue: true,
		Installation: "44000000000000000000000000000000",
		Deployment:   base64.StdEncoding.EncodeToString(dep),
		Expires:      time.Now().Unix() + 7200}
	q, err := l.Client.BeginInvitation(req, "")
	a.NoError(err)
	a.True(q.Enrolling)
	a.Equal(l.Ready.OwnFingerprint, q.Inviter)
	_, err = l.Client.ConfirmInvitation(req.ProfileID, q.ID, false)
	a.NoError(err)
	_, err = l.Client.ConfirmInvitation(req.ProfileID, q.ID, true)
	a.Error(err)
	left := endpoint{Adapter: l, handle: l.Invite(req, "")}
	e := left.next(t, "invitation_ready")
	a.Greater(e.Expires, uint64(time.Now().Unix()))
	a.Less(e.Expires, uint64(req.Expires))
	link := l.Share(left.handle)
	a.NotEmpty(link)
	data, err := json.Marshal(e)
	a.NoError(err)
	a.False(bytes.Contains(data, []byte(link)))
	req.ProfileID, req.ContactID = r.Ready.ProfileID, r.Contact
	req.Issue, req.Address, req.Expires = false, "", 0
	_, err = r.Client.BeginInvitation(req, link+" ")
	a.Error(err)
	bad := req
	bad.Deployment = ""
	_, err = r.Client.BeginInvitation(bad, link)
	a.Error(err)
	_, err = l.Client.BeginInvitation(client.V3InvitationRequest{
		ProfileID: l.Ready.ProfileID, ContactID: l.Contact,
		Installation: req.Installation}, link)
	a.Error(err)
	q, err = r.Client.BeginInvitation(req, link)
	a.NoError(err)
	a.Equal(l.Ready.OwnFingerprint, q.Inviter)
	a.NotEmpty(q.Deployment)
	a.Equal(e.Expires, uint64(q.Expires))
	right := endpoint{Adapter: r, handle: r.Invite(req, link)}
	_, err = r.Client.ConfirmInvitation(req.ProfileID, q.ID, true)
	a.Error(err)
	right.Verify()
	left.Verify()
	first := left.next(t, "new")
	a.False(first.Paired)
	a.Equal(first.SessionID, right.next(t, "new").SessionID)
	_, err = l.Client.ShareInvitation(l.Ready.ProfileID, left.handle.ChatID)
	a.Error(err)
	left.command("send", "", "before pairing")
	a.Equal("before pairing", string(right.next(t, "message").Data))
	return left, right, first.SessionID
}

func (s *Relay) Invitations(t *testing.T, l, r Adapter) {
	t.Helper()
	left, right, _ := onboard(t, l, r, s.target.Address.String(), s.id)
	left.command("close", "", "")
	right.next(t, "closed")
}

// Withhold the first listener setup flight on a fresh socket.
// Only a new attempt within the original wait can reach the broker.
type silentSocket struct{ net.PacketConn }

func (s silentSocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}

// Simulate a NAT with a different external mapping for each socket.
// Every datagram, including KCP after signaling ends, uses kernel UDP.
func BrokerInvitations(t *testing.T, one, two Adapter) {
	t.Helper()
	a := require.New(t)
	d, err := peercred.DeploymentFromSeeds(
		bytes.Repeat([]byte{31}, 32), bytes.Repeat([]byte{32}, 32))
	a.NoError(err)
	t.Cleanup(d.Close)
	var addrs []netip.AddrPort
	ip := netip.MustParseAddr("192.0.2.4")
	for i := uint16(0); i < 17; i++ {
		addrs = append(addrs, netip.AddrPortFrom(ip, 7500+i))
	}
	// Preserve the hostname in the invitation and across resumed setups.
	addrs[0] = netip.MustParseAddrPort("127.0.0.1:7500")
	sockets := broker.V3TestSockets(t, addrs...)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- broker.V3TestServe(ctx, sockets[addrs[0]], d.Broker()) }()
	shutdown := sync.OnceFunc(func() {
		cancel()
		a.ErrorIs(<-done, context.Canceled)
	})
	t.Cleanup(shutdown)
	// Start from the reverse of the stable pair direction.
	aID, _ := one.Client.Active().Identity().MarshalBinary()
	bID, _ := two.Client.Active().Identity().MarshalBinary()
	if bytes.Compare(aID, bID) < 0 {
		one, two = two, one
	}
	var active [2]chan net.PacketConn
	for n, v := range []Adapter{one, two} {
		active[n] = make(chan net.PacketConn, 8)
		next := n + 1
		v.Client.V3TestBrokerSocket(func(context.Context) (net.PacketConn, error) {
			if next >= len(addrs) {
				return nil, errors.New("socket budget")
			}
			pc := sockets[addrs[next]]
			if n == 1 && next == 4 {
				next += 2
				return silentSocket{pc}, nil
			}
			next += 2
			active[n] <- pc
			return pc, nil
		})
	}
	addr := "udp://localhost:7500"
	left, right, id := onboard(t, one, two, addr, d.Identity())
	right.command("pair", "", "")
	x, y := left.next(t, "pair_request"), right.next(t, "pair_request")
	left.command("approve_pair", x.RequestID, "")
	right.command("approve_pair", y.RequestID, "")
	left.next(t, "paired")
	right.next(t, "paired")
	for range 2 {
		for n, h := range []endpoint{left, right} {
			_, err := h.Client.ResumeBroker(h.Ready.ProfileID, h.handle.ChatID, true)
			a.ErrorIs(err, client.ErrV3Chat)
			a.Len(active[n], 1)
			a.NoError((<-active[n]).Close())
		}
		left.next(t, "interrupted")
		right.next(t, "interrupted")
		_, err = left.Client.StartChat(client.V3ChatRequest{
			ProfileID: left.Ready.ProfileID, ContactID: left.Contact,
			Previous: left.handle.ChatID, Address: "127.0.0.1:1"})
		a.ErrorIs(err, client.ErrV3Chat)
		previous := right.handle
		right.handle = right.Resume(previous)
		left.handle = left.Resume(left.handle)
		_, err = right.Client.ResumeBroker(previous.ProfileID, previous.ChatID, true)
		a.ErrorIs(err, client.ErrV3Chat)
		for _, h := range []endpoint{left, right} {
			e := h.next(t, "continued")
			a.Equal(id, e.SessionID)
			a.True(e.Paired)
		}
		right.command("send", "", "after resume")
		a.Equal("after resume", string(left.next(t, "message").Data))
	}
	shutdown()
	left.command("send", "", "after broker shutdown")
	a.Equal("after broker shutdown", string(right.next(t, "message").Data))
	for _, h := range []endpoint{left, right} {
		history := h.History()
		a.Len(history.Conversations, 1)
		a.Equal(id, history.Conversations[0].SessionID)
		a.Len(history.Conversations[0].Messages, 4)
	}
	left.command("close", "", "")
	right.next(t, "closed")
	_, err = right.Client.ResumeBroker(
		right.Ready.ProfileID, right.handle.ChatID, true,
	)
	a.ErrorIs(err, client.ErrV3Chat)
}
