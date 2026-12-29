//go:build kamune_v3_integration && (darwin || linux || windows)

package client

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/relayconn"
)

// Exercise the real handle table and queues before launch, independently
// of platform file descriptor limits or carrier setup deadlines.
func fillChatTable(t testing.TB, c *V3Client, profile string) *v3Chat {
	t.Helper()
	a := require.New(t)
	c.mu.Lock()
	defer c.mu.Unlock()
	var first *v3Chat
	for i := 1; i <= 256; i++ {
		r := V3ChatRequest{ProfileID: profile, ContactID: fmt.Sprintf("%032x", i)}
		x, _, err := c.prepareChat(r, ordinaryChat)
		a.NoError(err)
		c.registerChat(x, "")
		a.Equal(8, cap(x.events))
		for range 8 {
			x.emit(V3ChatEvent{Kind: "relay_listening"})
		}
		if first == nil {
			first = x
		}
	}
	a.Len(c.active.chats, 256)
	return first
}

func TestV3ChatCapacity(t *testing.T) {
	a := require.New(t)
	c := newClient(t, V3Keychain{})
	s, err := c.Select(V3StorageRequest{Mode: V3Incognito})
	a.NoError(err)
	p, err := c.Submit(s.ID(), nil, false, false)
	a.NoError(err)
	first := fillChatTable(t, c, p.ProfileID)
	r := V3ChatRequest{ProfileID: p.ProfileID, ContactID: first.handle.ContactID,
		Listen: true, Address: "127.0.0.1:0"}
	_, err = c.StartChat(r)
	a.ErrorIs(err, ErrV3Busy)
	e, err := c.NextChat(t.Context(), p.ProfileID, first.handle.ChatID)
	a.NoError(err)
	a.Equal(first.handle.ChatID, e.ChatID)
	a.Equal("relay_listening", e.Kind)
	// Reading a queued event does not free a handle.
	_, err = c.StartChat(r)
	a.ErrorIs(err, ErrV3Busy)
	closeChat := func(id string) error {
		return c.ChatCommand(V3ChatCommand{
			ProfileID: p.ProfileID, ChatID: id, Action: "close",
		})
	}
	a.NoError(closeChat(first.handle.ChatID))
	h, err := c.StartChat(r)
	a.NoError(err)
	a.NotEqual(first.handle.ChatID, h.ChatID)
	a.ErrorIs(closeChat(first.handle.ChatID), ErrV3Chat)
	_, err = c.NextChat(t.Context(), p.ProfileID, first.handle.ChatID)
	a.ErrorIs(err, ErrV3Chat)
	a.NoError(closeChat(h.ChatID))
}

// Report aggregate allocations for filling the table, excluding the
// initial profile and transport, cryptographic and payload buffers.
func BenchmarkV3ChatCapacity(b *testing.B) {
	a := require.New(b)
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		c, err := NewV3(b.Context(), Bus, relayconn.PublicV3Relay(), V3Keychain{})
		a.NoError(err)
		s, err := c.Select(V3StorageRequest{Mode: V3Incognito})
		a.NoError(err)
		p, err := c.Submit(s.ID(), nil, false, false)
		a.NoError(err)
		b.StartTimer()
		fillChatTable(b, c, p.ProfileID)
		b.StopTimer()
		a.NoError(c.Close())
		b.StartTimer()
	}
	b.ReportMetric(256, "handles/op")
	b.ReportMetric(2048, "events/op")
}
