//go:build !kamune_v3_profile || kamune_v3_integration

package client

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/fingerprint"
)

// This is an explicit local import of a complete candidate, never a
// retry of a mismatched connection or a fingerprint-only enrollment.
type V3ReplacementRequest struct {
	ProfileID string `json:"profile_id"`
	ContactID string `json:"contact_id"`
	Identity  string `json:"identity"`
}

type V3ReplacementQuestion struct {
	ID        string `json:"request_id"`
	ContactID string `json:"contact_id"`
	Own       string `json:"own_fingerprint"`
	Previous  string `json:"previous_fingerprint"`
	Candidate string `json:"candidate_fingerprint"`
}

type replacement struct {
	profile *V3Profile
	contact string
	action  peer.V3Replacement
	until   time.Time
	id      string
}

func contactRef(value string) (peerpin.Contact, error) {
	var ref peerpin.Contact
	if len(value) != 2*len(ref) {
		return ref, ErrV3Request
	}
	if _, err := hex.Decode(ref[:], []byte(value)); err != nil ||
		ref == (peerpin.Contact{}) || hex.EncodeToString(ref[:]) != value {
		return peerpin.Contact{}, ErrV3Request
	}
	return ref, nil
}

func display(id attest.PublicIdentity) string {
	digest, err := id.PeerFingerprint()
	if err != nil {
		return ""
	}
	return fingerprint.EnglishV1(digest)
}

func (c *V3Client) BeginReplacement(
	r V3ReplacementRequest,
) (V3ReplacementQuestion, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero V3ReplacementQuestion
	p := c.active
	if p == nil || p.id != r.ProfileID {
		return zero, ErrV3Selection
	}
	c.replace = nil
	ref, err := contactRef(r.ContactID)
	if err != nil || len(r.Identity) != base64.StdEncoding.EncodedLen(
		attest.PublicIdentitySize) {
		return zero, ErrV3Request
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(r.Identity)
	if err != nil {
		return zero, ErrV3Request
	}
	next, err := attest.ParsePublicIdentity(raw)
	if err != nil {
		return zero, ErrV3Request
	}
	old, err := p.Pinned(c.ctx, ref)
	if err != nil {
		return zero, err
	}
	app, err := p.app.ForContact(ref)
	if err != nil {
		return zero, err
	}
	action, err := app.SelectReplacement(c.ctx, old, next)
	if err != nil {
		return zero, err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return zero, err
	}
	q := V3ReplacementQuestion{
		ID: hex.EncodeToString(nonce[:]), ContactID: r.ContactID,
		Own: display(p.Identity()), Previous: display(old), Candidate: display(next),
	}
	if q.Own == "" || q.Previous == "" || q.Candidate == "" {
		return zero, ErrV3Request
	}
	c.replace = &replacement{profile: p, contact: r.ContactID, action: action,
		until: time.Now().Add(2 * time.Minute), id: q.ID}
	return q, nil
}

// Refusal consumes this ticket. A stale answer cannot consume a newer
// one, approve a regular handshake or silently enroll a different key.
func (c *V3Client) ConfirmReplacement(
	ctx context.Context, id string, accept bool,
) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	q := c.replace
	if q == nil || q.profile != c.active || q.id != id {
		return ErrV3Selection
	}
	c.replace = nil
	if !accept {
		return nil
	}
	//nolint:contextcheck // The profile lifetime also bounds this answer.
	if err := peerpin.CheckContext(c.ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, q.until)
	defer cancel()
	//nolint:contextcheck // Cancel on either independent lifetime.
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	if err := q.action.Approve(ctx); err != nil {
		if errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, peerpin.ErrChanged) {
			return ErrV3Selection
		}
		return err
	}
	q.profile.stopChats(q.contact)
	return nil
}
