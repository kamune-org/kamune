//go:build !kamune_v3_profile || kamune_v3_integration

package client

import (
	"bytes"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

// SetSignedMessages requests signed copies of incoming messages for chats
// started after this call. The setting defaults to false on every profile
// open. An existing handle keeps its choice across automatic reconnects.
// It changes neither the wire protocol nor the contents of history.
func (c *Client) SetSignedMessages(profile string, enabled bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil || c.active.id != profile || c.ctx.Err() != nil {
		return ErrSelection
	}
	c.active.signatures = enabled
	return nil
}

// SignedMessage holds the original RFC007 bytes and the public identity
// used on receipt. Only the Ed25519 component signs the frame. Context
// includes the domain length. The signed input is Context followed by
// the unsigned varint byte length of Metadata, then Metadata and Data.
type SignedMessage struct {
	Signer    attest.PublicIdentity
	Context   []byte
	Metadata  []byte
	Data      []byte
	Signature []byte
}

// SignedMessage returns an independent copy for an accepted incoming
// message, or nil for other events and chats without SetSignedMessages.
// Event JSON never includes this material.
func (e ChatEvent) SignedMessage() *SignedMessage {
	s := e.signed
	if s == nil {
		return nil
	}
	return &SignedMessage{
		Signer: s.Signer, Context: bytes.Clone(s.Context),
		Metadata: bytes.Clone(s.Metadata), Data: bytes.Clone(s.Data),
		Signature: bytes.Clone(s.Signature),
	}
}

var ErrFrameSignature = peercred.ErrFrameSignature

// Verify checks the RFC007 signing context and Ed25519 signature only.
// It establishes neither trust in Signer nor a hybrid identity proof,
// delivery, time of sending or completeness of a conversation.
func (m *SignedMessage) Verify() error {
	if m == nil || !bytes.Equal(m.Context, domain.PeerFrameSign.Prefix()) {
		return ErrFrameSignature
	}
	return peercred.VerifyFrame(m.Signer, m.Metadata, m.Data, m.Signature)
}

// Capability names a protocol by its exact Identifier and lists its
// strictly increasing Versions, including any gaps.
type Capability = peer.Capability

// Capabilities is a caller-owned snapshot. Local and Remote are ordered
// offers. A nil list is absent, an empty list explicitly offers nothing.
// RemoteSpent with nil Remote means the first attempt was rejected.
// Selected is nil until both lists are installed, then maps each shared
// identifier to its highest common version. Selection grants no consent
// and says nothing about current availability.
type Capabilities = peer.Capabilities

// connection selects one physical attachment, never a logical session.
func (c *Client) connection(
	profile, id, attachment string,
) (*peer.BrokerChat, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	x, err := c.lookupLocked(profile, id)
	if err != nil {
		return nil, err
	}
	var current string
	if x.saved != nil {
		current = x.saved.attachment
		if current == "" {
			return nil, ErrChat
		}
	}
	wire := x.wire.Load()
	if wire == nil || current != attachment {
		return nil, ErrChat
	}
	select {
	case <-wire.Done():
		return nil, ErrChat
	default:
		return wire, nil
	}
}

// Capabilities reads the current connection without sending a frame.
// For StartPaired supply the RequestID of the current new or continued
// event as attachment. For all other handles supply an empty string.
func (c *Client) Capabilities(
	profile, id, attachment string,
) (Capabilities, error) {
	wire, err := c.connection(profile, id, attachment)
	if err != nil {
		return Capabilities{}, err
	}
	// Keep the client lock out of the record layer. A profile switch or
	// reconnect during the copy invalidates the original selection.
	v, err := wire.Capabilities()
	if err != nil {
		return Capabilities{}, ErrChat
	}
	if current, err := c.connection(profile, id, attachment); err != nil ||
		current != wire {
		return Capabilities{}, ErrChat
	}
	return v, nil
}
