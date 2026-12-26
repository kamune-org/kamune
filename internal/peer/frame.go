package peer

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

var (
	ErrAuthentication = errors.New("peer handshake authentication failed")
	ErrFinished       = errors.New("invalid peer Finished")
)

// Only the fields appropriate for the current frame are populated.
// The received identity proves key possession. Policy must still run.
type received struct {
	identity attest.PublicIdentity
	request  request
	decision decision
}

func (h *handshake) step(kind byte, sending bool) (layout, error) {
	if h.events == nil || h.next != kind {
		return layout{}, ErrState
	}
	writer := listener
	if kind == initiatorAuth {
		writer = dialer
	}
	if (h.side == writer) != sending {
		return layout{}, ErrState
	}
	return frameLayout(kind)
}

// seal constructs one frame. Only the wire bytes leave the handshake.
// Any failure, including a later write failure, ends this attempt.
func (h *handshake) seal(
	kind byte, key peercred.Key, req request, result decision,
) (_ []byte, err error) {
	defer func() {
		if err != nil {
			h.discard()
		}
	}()
	l, err := h.step(kind, true)
	if err != nil {
		return nil, err
	}
	header := make([]byte, headerSize, l.wireSize())
	header[0], header[1] = version, kind
	if _, err := io.ReadFull(rand.Reader, header[2:]); err != nil {
		return nil, err
	}
	body, err := h.plaintext(l, header, key, req, result)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	k, ad, err := h.protection(l, header)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	cipher, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, err
	}
	wire := cipher.Seal(header, header[2:], body, ad)
	h.advance(header, body, req, result)
	return wire, nil
}

func (h *handshake) plaintext(
	l layout, header []byte, key peercred.Key, req request, result decision,
) ([]byte, error) {
	body := make([]byte, l.finishAt+sha512.Size)
	if h.next == confirm {
		fields, err := result.encode()
		if err != nil {
			return nil, err
		}
		copy(body, fields)
	} else {
		id, err := key.Identity().MarshalBinary()
		if err != nil {
			return nil, err
		}
		copy(body, id)
		sign := key.SignResponder
		if h.next == initiatorAuth {
			fields, err := req.encode()
			if err != nil {
				return nil, err
			}
			copy(body[len(id):], fields)
			sign = key.SignInitiator
		}
		t, err := h.checkpoint(header, body[:l.fieldEnd])
		if err != nil {
			return nil, err
		}
		proof, err := sign(t)
		if err != nil {
			return nil, err
		}
		copy(body[l.fieldEnd:l.finishAt], proof)
	}
	tag, err := h.finished(l, header, body[:l.finishAt])
	if err != nil {
		return nil, err
	}
	copy(body[l.finishAt:], tag)
	return body, nil
}

func (h *handshake) open(
	kind byte, wire []byte,
) (_ received, err error) {
	defer func() {
		if err != nil {
			h.discard()
		}
	}()
	l, err := h.step(kind, false)
	if err != nil {
		return received{}, err
	}
	if !validHeader(wire, kind, l.wireSize()) {
		return received{}, ErrFrame
	}
	header := wire[:headerSize]
	k, ad, err := h.protection(l, header)
	if err != nil {
		return received{}, err
	}
	defer clear(k)
	cipher, err := chacha20poly1305.NewX(k)
	if err != nil {
		return received{}, err
	}
	body, err := cipher.Open(nil, header[2:], wire[headerSize:], ad)
	if err != nil {
		return received{}, ErrAuthentication
	}
	defer clear(body)
	got, err := h.verify(l, header, body)
	if err != nil {
		return received{}, err
	}
	h.advance(header, body, got.request, got.decision)
	return got, nil
}

func (h *handshake) verify(
	l layout, header, body []byte,
) (received, error) {
	tag, err := h.finished(l, header, body[:l.finishAt])
	if err != nil {
		return received{}, err
	}
	if !hmac.Equal(tag, body[l.finishAt:]) {
		return received{}, ErrFinished
	}
	if h.next == confirm {
		d, err := parseDecision(body[:l.fieldEnd])
		return received{decision: d}, err
	}
	id, err := attest.ParsePublicIdentity(body[:attest.PublicIdentitySize])
	if err != nil {
		return received{}, err
	}
	verify := peercred.VerifyResponder
	var r request
	if h.next == initiatorAuth {
		r, err = parseRequest(body[attest.PublicIdentitySize:l.fieldEnd])
		if err != nil {
			return received{}, err
		}
		verify = peercred.VerifyInitiator
	}
	t, err := h.checkpoint(header, body[:l.fieldEnd])
	if err != nil {
		return received{}, err
	}
	if err := verify(id, t, body[l.fieldEnd:l.finishAt]); err != nil {
		return received{}, err
	}
	return received{identity: id, request: r}, nil
}

// Keep only the authenticated values needed to check the outcome. The
// final key schedule cannot take a different request from the caller.
func (h *handshake) advance(
	header, body []byte, req request, result decision,
) {
	addEvent(h.events, header, body)
	switch h.next {
	case initiatorAuth:
		req.display = display{}
		h.req = req
	case confirm:
		result.display = display{}
		h.result = result
	}
	h.next++
}
