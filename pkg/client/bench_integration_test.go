//go:build kamune_v3_integration && (darwin || linux || windows)

package client_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

// One pair of fresh encrypted stores per sample. Exclude store creation,
// unlocking, setup for the selected operation and final teardown. Timing
// includes both client owners, their durable writes and event delivery.
// Test approvals are immediate. No user decision time is measured.
func BenchmarkV3Clients(b *testing.B) {
	for _, operation := range []string{"PairTCP", "ContinueUDP", "RecoverTCP"} {
		b.Run(operation, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				measureClients(b, operation)
				b.StartTimer()
			}
		})
	}
}

func measureClients(b *testing.B, operation string) {
	a := require.New(b)
	ctx, cancel := context.WithTimeout(b.Context(), time.Minute)
	defer cancel()
	dir := b.TempDir()
	open := func(app uint8, name string) managedChat {
		c, err := client.NewV3(ctx, app, relayconn.PublicV3Relay(), client.V3Keychain{})
		a.NoError(err)
		ui := selectProfile(b, ctx, c, client.V3StorageRequest{
			Mode: client.V3Create, Path: filepath.Join(dir, name),
		})
		return managedChat{c: c, ui: ui}
	}
	x := open(client.Bus, "bus")
	defer func() { a.NoError(x.c.Close()) }()
	y := open(client.Daemon, "daemon")
	defer func() { a.NoError(y.c.Close()) }()
	if operation == "PairTCP" {
		b.StartTimer()
		pairTCP(b, &x, &y)
		b.StopTimer()
		return
	}
	id := pairTCP(b, &x, &y)
	if operation == "ContinueUDP" {
		measureContinuation(b, &x, &y)
		return
	}

	x.revoke(b)
	b.StartTimer()
	openCheck(b, &x, &y, "recovery", "recovery")
	approve := func(m *managedChat, kind, action string) {
		q := m.next(b, kind)
		a.NoError(m.command(action, q.RequestID))
	}
	approve(&y, "recovery_request", "approve_recovery")
	x.ui.Verify()
	approve(&x, "recovery_request", "approve_recovery")
	left, right := x.next(b, "recovery"), y.next(b, "recovery")
	a.NotEmpty(left.SessionID)
	a.NotEqual(id, left.SessionID)
	a.Equal(left.SessionID, right.SessionID)
	a.False(left.Paired || right.Paired)
	a.NoError(x.command("replace_pair", ""))
	approve(&x, "replace_request", "approve_replace")
	approve(&y, "replace_request", "approve_replace")
	x.next(b, "paired")
	y.next(b, "paired")
	measuredMessage(b, &y, &x)
	b.StopTimer()
}

func measureContinuation(b *testing.B, x, y *managedChat) {
	a := require.New(b)
	attach := func(listener, dialer *managedChat, kind string) string {
		l, r := listener.udpRequest(), dialer.udpRequest()
		if kind == "continued" {
			l.Previous, r.Previous = listener.h.ChatID, dialer.h.ChatID
		}
		var err error
		listener.h, err = listener.c.OpenDirectUDP(l)
		a.NoError(err)
		r.Listen, r.Peer = false, listener.h.Address
		dialer.h, err = dialer.c.OpenDirectUDP(r)
		a.NoError(err)
		left, right := listener.next(b, kind), dialer.next(b, kind)
		a.True(left.Paired && right.Paired)
		a.NotEmpty(left.SessionID)
		a.Equal(left.SessionID, right.SessionID)
		return left.SessionID
	}
	before := attach(x, y, "new")
	measuredMessage(b, x, y)
	for _, m := range []*managedChat{x, y} {
		a.NoError(m.c.V3TestDropDirect(m.h.ProfileID, m.h.ChatID))
	}
	x.next(b, "interrupted")
	y.next(b, "interrupted")
	b.StartTimer()
	a.Equal(before, attach(y, x, "continued"))
	measuredMessage(b, y, x)
	b.StopTimer()
}

func measuredMessage(b *testing.B, from, to *managedChat) {
	a := require.New(b)
	err := from.c.ChatCommand(client.V3ChatCommand{
		ProfileID: from.h.ProfileID, ChatID: from.h.ChatID,
		Action: "send", Text: "client benchmark",
	})
	a.NoError(err)
	a.Equal("client benchmark", string(to.next(b, "message").Data))
}
