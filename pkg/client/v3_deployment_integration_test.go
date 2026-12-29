//go:build kamune_v3_integration && (darwin || linux || windows)

package client_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn/broker"
)

// Hold the first one-time listener Register until the client reports the
// pin change. No invitation can be live during that interval.
type heldRegistration struct {
	net.PacketConn
	release <-chan struct{}
}

func (s heldRegistration) WriteTo(p []byte, dst net.Addr) (int, error) {
	if len(p) == 121 {
		<-s.release
	}
	return s.PacketConn.WriteTo(p, dst)
}

func TestV3DeploymentAcrossRoles(t *testing.T) {
	a := require.New(t)
	ctx, stop := context.WithTimeout(t.Context(), 45*time.Second)
	defer stop()
	r := clienttest.NewWorkflowRelay(t)
	address, id := r.Deployment()
	d, err := peercred.DeploymentFromSeeds(bytes.Repeat([]byte{31}, 32), bytes.Repeat([]byte{32}, 32))
	a.NoError(err)
	t.Cleanup(d.Close)
	pool := clienttest.NewPool(t, true)
	hold, release := context.WithCancel(ctx)
	defer release()
	for addr, socket := range pool.Sockets {
		if addr != clienttest.BrokerAddress {
			pool.Sockets[addr] = heldRegistration{socket, hold.Done()}
		}
	}
	done := make(chan error, 1)
	go func() { done <- broker.V3TestServe(ctx, pool.Sockets[clienttest.BrokerAddress], d.Broker()) }()
	defer func() { stop(); a.ErrorIs(<-done, context.Canceled) }()
	const udp = "udp://localhost:7500"
	encoded := func(id attest.PublicIdentity) string {
		raw, err := id.MarshalBinary()
		a.NoError(err)
		return base64.StdEncoding.EncodeToString(raw)
	}
	old, fresh := encoded(id), encoded(d.Identity())
	open := func(mode client.V3Mode, path string) (*client.V3Client, clienttest.Adapter) {
		c, err := client.NewV3(ctx, client.Bus, r.Client, client.V3Keychain{})
		a.NoError(err)
		t.Cleanup(func() { a.NoError(c.Close()) })
		ui := selectProfile(t, ctx, c, client.V3StorageRequest{Mode: mode, Path: path})
		pool.Install(c)
		return c, ui
	}
	path := filepath.Join(t.TempDir(), "profile")
	c, ui := open(client.V3Create, path)
	req := client.V3InvitationRequest{ProfileID: ui.Ready.ProfileID, ContactID: ui.Contact, Issue: true, Address: address,
		Installation: strings.Repeat("01", 16), Deployment: old, Expires: time.Now().Unix() + 300}
	rotate := func(addr, identity string) client.V3DeploymentRequest {
		return client.V3DeploymentRequest{ProfileID: req.ProfileID, ContactID: req.ContactID, Installation: req.Installation,
			Address: addr, Deployment: identity, Expires: req.Expires}
	}
	q, err := c.BeginInvitation(req, "")
	a.NoError(err)
	a.True(q.Enrolling)
	a.Empty(q.Previous)
	begin := func(addr, identity string) client.V3InvitationQuestion {
		t.Helper()
		v, err := c.BeginDeploymentReplacement(rotate(addr, identity))
		a.NoError(err)
		a.False(v.Enrolling)
		a.NotEmpty(v.Previous)
		a.NotEqual(v.Deployment, v.Previous)
		a.Equal(req.Installation, v.Installation)
		return v
	}
	_, err = c.ConfirmDeploymentReplacement(req.ProfileID, q.ID, true)
	a.ErrorIs(err, client.ErrV3Selection)
	_, err = c.BeginDeploymentReplacement(rotate(address, fresh))
	a.Error(err)
	q, err = c.BeginInvitation(req, "")
	a.NoError(err)
	first, err := c.ConfirmInvitation(req.ProfileID, q.ID, true)
	a.NoError(err)
	a.Equal("invitation_ready", ui.Next(first).Kind)
	_, err = c.ShareInvitation(req.ProfileID, first.ChatID)
	a.NoError(err)
	_, err = c.BeginDeploymentReplacement(rotate(address, old))
	a.Error(err)
	_, err = c.BeginDeploymentReplacement(rotate(address, ""))
	a.Error(err)
	changed := req
	changed.Address, changed.Deployment = udp, fresh
	_, err = c.BeginInvitation(changed, "")
	a.Error(err)
	v := begin(udp, fresh)
	a.Equal("broker", v.Service)
	a.Equal(q.Deployment, v.Previous)
	_, err = c.ConfirmInvitation(req.ProfileID, v.ID, true)
	a.ErrorIs(err, client.ErrV3Selection)
	_, err = c.ConfirmDeploymentReplacement(req.ProfileID, v.ID, true)
	a.ErrorIs(err, client.ErrV3Selection)
	v = begin(udp, fresh)
	_, err = c.ConfirmDeploymentReplacement(req.ProfileID, v.ID, false)
	a.NoError(err)
	_, err = c.ConfirmDeploymentReplacement(req.ProfileID, v.ID, true)
	a.ErrorIs(err, client.ErrV3Selection)

	// A different candidate cannot pass the actual relay proof.
	bad := begin(address, fresh)
	failed, err := c.ConfirmDeploymentReplacement(req.ProfileID, bad.ID, true)
	a.NoError(err)
	a.Equal("service_untrusted", ui.Next(failed).Kind)
	_, err = c.ShareInvitation(req.ProfileID, first.ChatID)
	a.NoError(err)
	replace := func(v client.V3InvitationQuestion) client.V3ChatHandle {
		t.Helper()
		h, err := c.ConfirmDeploymentReplacement(req.ProfileID, v.ID, true)
		a.NoError(err)
		a.Equal("deployment_replaced", ui.Next(h).Kind)
		if v.Service == "broker" {
			_, err = c.ShareInvitation(req.ProfileID, h.ChatID)
			a.Error(err)
			release()
		}
		a.Equal("invitation_ready", ui.Next(h).Kind)
		_, err = c.ShareInvitation(req.ProfileID, h.ChatID)
		a.NoError(err)
		return h
	}
	v = begin(udp, fresh)
	second := replace(v)
	_, err = c.ShareInvitation(req.ProfileID, first.ChatID)
	a.Error(err)
	_, err = c.BeginInvitation(req, "")
	a.Error(err)
	other := changed
	other.Installation = strings.Repeat("02", 16)
	_, err = c.BeginInvitation(other, "")
	a.Error(err)
	back := begin(address, old)
	a.Equal("relay", back.Service)
	a.Equal(v.Deployment, back.Previous)
	replace(back)
	_, err = c.ShareInvitation(req.ProfileID, second.ChatID)
	a.Error(err)
	a.NoError(c.Close())
	c, ui = open(client.V3Reopen, path)
	req.ProfileID = ui.Ready.ProfileID
	req.Address, req.Deployment = udp, ""
	saved, err := c.BeginInvitation(req, "")
	a.NoError(err)
	a.False(saved.Enrolling)
	a.Equal(q.Deployment, saved.Deployment)
	other.ProfileID = req.ProfileID
	_, err = c.BeginInvitation(other, "")
	a.Error(err)
}
