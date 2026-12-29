//go:build kamune_v3_integration

package client_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/pkg/client"
)

func (m *managedChat) revoke(t *testing.T) {
	t.Helper()
	a := require.New(t)
	q, err := m.c.BeginRevoke(m.h.ProfileID, m.h.ContactID)
	a.NoError(err)
	a.NoError(m.c.ConfirmRevoke(m.h.ProfileID, q.ID, true))
}

func openCheck(t *testing.T, x, y *managedChat, left, right string) {
	t.Helper()
	request := func(m *managedChat, purpose, addr string, listen bool) {
		m.h = m.ui.Open(client.V3ChatRequest{ProfileID: m.h.ProfileID, ContactID: m.h.ContactID,
			Listen: listen, Address: addr, Pairing: purpose})
	}
	request(x, left, "127.0.0.1:0", true)
	request(y, right, x.h.Address, false)
	y.ui.Verify()
}

func (m *managedChat) approveRecovery(t *testing.T) {
	t.Helper()
	a := require.New(t)
	q := m.next(t, "recovery_request")
	a.NotEmpty(q.Peer)
	a.ErrorIs(m.command("approve_pair", q.RequestID), client.ErrV3Chat)
	a.ErrorIs(m.command("approve_recheck", q.RequestID), client.ErrV3Selection)
	a.NoError(m.command("approve_recovery", q.RequestID))
	a.ErrorIs(m.command("approve_recovery", q.RequestID), client.ErrV3Selection)
}

func TestV3Recovery(t *testing.T) {
	for _, reverse := range []bool{true, false} {
		a := require.New(t)
		x, y := pairedClients(t)
		x.revoke(t)
		if reverse {
			x, y = y, x
		}
		openCheck(t, &x, &y, "recovery", "recovery")
		y.approveRecovery(t)
		x.ui.Verify()
		x.approveRecovery(t)
		l, r := x.next(t, "recovery"), y.next(t, "recovery")
		a.Equal(l.SessionID, r.SessionID)
		a.False(l.Paired || r.Paired)
		a.Error(x.command("pair", ""))
		a.NoError(x.command("replace_pair", ""))
		for _, m := range []managedChat{x, y} {
			q := m.next(t, "replace_request")
			a.ErrorIs(m.command("approve_pair", q.RequestID), client.ErrV3Selection)
			a.NoError(m.command("approve_replace", q.RequestID))
		}
		x.next(t, "paired")
		y.next(t, "paired")
		a.NoError(y.command("send", ""))
		x.next(t, "message")
		a.NoError(x.command("close", ""))
		y.next(t, "closed")
		x.open("127.0.0.1:0", true, false)
		y.open(x.h.Address, false, false)
		y.ui.Verify()
		x.ui.Verify()
		a.True(x.next(t, "new").Paired)
		a.True(y.next(t, "new").Paired)
	}
}

func TestV3RecoveryRestrictions(t *testing.T) {
	t.Run("wrong request", func(t *testing.T) {
		x, y := pairedClients(t)
		openCheck(t, &x, &y, "recovery", "")
		x.ui.Verify()
		x.next(t, "handshake_rejected")
		y.next(t, "handshake_rejected")
	})
	t.Run("equal pair", func(t *testing.T) {
		x, y := pairedClients(t)
		openCheck(t, &x, &y, "recovery", "recovery")
		y.approveRecovery(t)
		x.ui.Verify()
		x.approveRecovery(t)
		x.next(t, "handshake_rejected")
		y.next(t, "handshake_rejected")
		openCheck(t, &x, &y, "recheck", "recheck")
		x.ui.Verify()
		require.New(t).True(x.next(t, "new").Paired)
		require.New(t).True(y.next(t, "new").Paired)
	})
	t.Run("declined mismatch", func(t *testing.T) {
		a := require.New(t)
		x, y := pairedClients(t)
		y.revoke(t)
		openCheck(t, &x, &y, "recovery", "recovery")
		y.approveRecovery(t)
		x.ui.Verify()
		q := x.next(t, "recovery_request")
		a.NoError(x.command("decline_recovery", q.RequestID))
		x.next(t, "handshake_rejected")
		y.next(t, "handshake_rejected")
		contacts, err := x.c.Contacts(x.h.ProfileID)
		a.NoError(err)
		a.True(contacts.Contacts[0].Paired)
		a.False(contacts.Contacts[0].Eligible)
		_, err = x.c.OpenDirectUDP(x.udpRequest())
		a.Error(err)
		openCheck(t, &x, &y, "recovery", "recovery")
		y.approveRecovery(t)
		x.ui.Verify()
		fresh := x.next(t, "recovery_request")
		a.ErrorIs(x.command("approve_recovery", q.RequestID), client.ErrV3Selection)
		x.revoke(t)
		a.ErrorIs(x.command("approve_recovery", fresh.RequestID), client.ErrV3Chat)
	})
	t.Run("no prior or discovery", func(t *testing.T) {
		a := require.New(t)
		x, _ := pairedClients(t)
		r := client.V3ChatRequest{ProfileID: x.h.ProfileID, ContactID: x.h.ContactID, Pairing: "recovery", Listen: true, Address: "127.0.0.1:0"}
		r.Previous = x.h.ChatID
		_, err := x.c.StartChat(r)
		a.ErrorIs(err, client.ErrV3Request)
		r.Previous, r.RelayInstallation = "", x.h.ContactID
		_, err = x.c.StartChat(r)
		a.ErrorIs(err, client.ErrV3Request)
		r.RelayInstallation, r.Pairing = "", "automatic"
		_, err = x.c.StartChat(r)
		a.ErrorIs(err, client.ErrV3Request)
		r.Pairing, r.ContactID = "recovery", "10101010101010101010101010101010"
		_, err = x.c.StartChat(r)
		a.Error(err)
	})
}

func TestV3RecoveryInterruptedBeforeReplacement(t *testing.T) {
	a := require.New(t)
	x, y := pairedClients(t)
	x.revoke(t)
	r := client.V3ChatRequest{ProfileID: x.h.ProfileID, ContactID: x.h.ContactID, Pairing: "recovery", Listen: true, Address: "127.0.0.1:0"}
	x.h = x.ui.Open(r)
	addr, cut := clienttest.Forward(t, t.Context(), x.h.Address)
	r.ProfileID, r.ContactID, r.Address, r.Listen = y.h.ProfileID, y.h.ContactID, addr, false
	y.h = y.ui.Open(r)
	y.ui.Verify()
	y.approveRecovery(t)
	x.ui.Verify()
	x.approveRecovery(t)
	x.next(t, "recovery")
	y.next(t, "recovery")
	a.NoError(x.command("replace_pair", ""))
	q := x.next(t, "replace_request")
	w := y.next(t, "replace_request")
	a.NoError(x.command("decline_replace", q.RequestID))
	x.next(t, "pair_canceled")
	y.next(t, "pair_failed")
	a.Error(y.command("approve_replace", w.RequestID))
	a.Error(x.command("replace_pair", ""))
	a.NoError(x.command("send", ""))
	y.next(t, "message")
	cut()
	x.next(t, "closed")
	y.next(t, "closed")
	for _, m := range []managedChat{x, y} {
		_, err := m.c.StartChat(client.V3ChatRequest{ProfileID: m.h.ProfileID, ContactID: m.h.ContactID,
			Previous: m.h.ChatID, Address: "127.0.0.1:0", Listen: true})
		a.ErrorIs(err, client.ErrV3Chat)
	}
}

func TestV3MatchingRecheck(t *testing.T) {
	a := require.New(t)
	x, y := pairedClients(t)
	client.LosePairCheck(t, x.c.Active(), x.h.ContactID)
	for _, approve := range []bool{false, true} {
		openCheck(t, &x, &y, "recheck", "recheck")
		x.ui.Verify()
		q := x.next(t, "recheck_request")
		a.ErrorIs(x.command("approve_recovery", q.RequestID), client.ErrV3Selection)
		if approve {
			a.NoError(x.command("approve_recheck", q.RequestID))
			a.True(x.next(t, "new").Paired)
			a.True(y.next(t, "new").Paired)
		} else {
			a.NoError(x.command("decline_recheck", q.RequestID))
			x.next(t, "handshake_rejected")
			y.next(t, "handshake_rejected")
		}
		contacts, err := x.c.Contacts(x.h.ProfileID)
		a.NoError(err)
		a.Equal(approve, contacts.Contacts[0].Eligible)
	}
}
