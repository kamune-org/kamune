//go:build kamune_v3_integration && (darwin || linux || windows)

package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/broker"
)

func TestV3InvitationApprovalScope(t *testing.T) {
	a := require.New(t)
	d, err := peercred.DeploymentFromSeeds(bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{5}, 32))
	a.NoError(err)
	defer d.Close()
	raw, err := d.Identity().MarshalBinary()
	a.NoError(err)
	c, err := NewV3(t.Context(), Daemon, relayconn.PublicV3Relay(), V3Keychain{})
	a.NoError(err)
	defer func() { a.NoError(c.Close()) }()
	open := func() *V3Profile {
		s, err := c.Select(V3StorageRequest{Mode: V3Incognito})
		a.NoError(err)
		p, err := s.Unlock(nil)
		a.NoError(err)
		return p
	}
	p := open()
	var sockets atomic.Int32
	c.V3TestBrokerSocket(func(context.Context) (net.PacketConn, error) {
		sockets.Add(1)
		return nil, net.ErrClosed
	})
	r := V3InvitationRequest{ProfileID: p.id, ContactID: "01000000000000000000000000000000",
		Installation: "02000000000000000000000000000000",
		Issue:        true, Expires: time.Now().Unix() + 60, Address: "udp://192.0.2.10:1234",
		Deployment: base64.StdEncoding.EncodeToString(raw)}
	for _, change := range []func(*V3InvitationRequest){
		func(r *V3InvitationRequest) { r.Issue = false },
		func(r *V3InvitationRequest) { r.Address = "udp://[::1]:1234" },
		func(r *V3InvitationRequest) { r.Address = "udp://192.0.2.10:0" },
		func(r *V3InvitationRequest) {
			r.Address += "?dp=d1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		},
		func(r *V3InvitationRequest) { r.Deployment = "" },
		func(r *V3InvitationRequest) { r.Deployment += "=" },
		func(r *V3InvitationRequest) { r.Expires = time.Now().Unix() },
		func(r *V3InvitationRequest) { r.Expires += 86400 },
		func(r *V3InvitationRequest) { r.Installation = "" },
		func(r *V3InvitationRequest) { r.Address = "tcp://192.0.2.10:1234"; r.AllowPrivatePeers = true },
	} {
		bad := r
		change(&bad)
		_, err := c.BeginInvitation(bad, "")
		a.Error(err)
	}
	first, err := c.BeginInvitation(r, "")
	a.NoError(err)
	a.False(first.AllowPrivatePeers)
	r.AllowPrivatePeers = true
	second, err := c.BeginInvitation(r, "")
	a.NoError(err)
	a.True(second.AllowPrivatePeers)
	_, err = c.ConfirmInvitation(p.id, first.ID, true)
	a.ErrorIs(err, ErrV3Selection)
	_, err = c.ConfirmInvitation("other", second.ID, true)
	a.ErrorIs(err, ErrV3Selection)
	fresh := open()
	for _, id := range []string{p.id, fresh.id} {
		_, err = c.ConfirmInvitation(id, second.ID, true)
		a.ErrorIs(err, ErrV3Selection)
	}
	a.Zero(sockets.Load())
}

func TestV3BrokerEventPrecedence(t *testing.T) {
	a := require.New(t)
	for _, tc := range []struct {
		err  error
		kind string
	}{
		{broker.ErrV3Busy, "broker_busy"},
		{broker.ErrV3Quota, "broker_quota"},
		{broker.ErrV3Match, "broker_match_failed"},
		{broker.ErrV3Path, "broker_path_failed"},
		{broker.ErrV3Setup, "broker_setup_failed"},
		{errors.Join(broker.ErrV3Match, broker.ErrV3Uncertain), "broker_uncertain"},
		{errors.Join(broker.ErrV3Path, peer.ErrVerification), "verification_failed"},
		{errors.Join(broker.ErrV3Path, peer.ErrOutcome), "handshake_rejected"},
	} {
		a.Equal(tc.kind, failureKind(tc.err))
		a.True((V3ChatEvent{Kind: tc.kind}).Terminal())
	}
}
