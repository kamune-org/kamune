package peer

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

const (
	headerSize = 2 + chacha20poly1305.NonceSizeX
	proofEnd   = attest.PublicIdentitySize + peercred.ProofSize
)

// fieldEnd is the signed prefix for auth, or the decision length for
// Confirm. finishAt is the number of bytes covered before Finished.
type layout struct {
	key      []byte
	finished []byte
	fieldEnd int
	finishAt int
}

func frameLayout(kind byte) (layout, error) {
	switch kind {
	case responderAuth:
		return layout{
			key:      domain.PeerResponderAuthKey.Prefix(),
			finished: domain.PeerResponderFinished.Prefix(),
			fieldEnd: attest.PublicIdentitySize,
			finishAt: proofEnd,
		}, nil
	case initiatorAuth:
		return layout{
			key:      domain.PeerInitiatorAuthKey.Prefix(),
			finished: domain.PeerInitiatorFinished.Prefix(),
			fieldEnd: attest.PublicIdentitySize + requestSize,
			finishAt: proofEnd + requestSize,
		}, nil
	case confirm:
		return layout{
			key:      domain.PeerConfirmKey.Prefix(),
			finished: domain.PeerConfirmFinished.Prefix(),
			fieldEnd: decisionSize,
			finishAt: decisionSize,
		}, nil
	default:
		return layout{}, ErrFrame
	}
}

func (l layout) wireSize() int {
	return headerSize + l.finishAt + sha512.Size + chacha20poly1305.Overhead
}

// RFC006 K encodes an explicit u32 length even for the empty context.
func expand(key, domain, context []byte, size int) ([]byte, error) {
	info := binary.BigEndian.AppendUint32(domain, uint32(len(context)))
	info = append(info, context...)
	return hkdf.Expand(sha512.New, key, string(info), size)
}

func (h *handshake) protection(
	l layout, header []byte,
) ([]byte, []byte, error) {
	prior := h.digest()
	key, err := expand(h.secret, l.key, prior[:], chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	ad := append(domain.PeerHandshakeAD.Prefix(), prior[:]...)
	return key, append(ad, header...), nil
}

// Only a completed event advances the transcript. Both partial hashes
// branch from the same prior events, with one length for header and prefix.
func (h *handshake) checkpoint(
	header, prefix []byte,
) ([sha512.Size]byte, error) {
	var out [sha512.Size]byte
	branch, err := h.events.Clone()
	if err != nil {
		return out, err
	}
	addEvent(branch, header, prefix)
	branch.Sum(out[:0])
	return out, nil
}

func (h *handshake) finished(
	l layout, header, signed []byte,
) ([]byte, error) {
	t, err := h.checkpoint(header, signed)
	if err != nil {
		return nil, err
	}
	key, err := expand(h.secret, l.finished, nil, sha512.Size)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	mac := hmac.New(sha512.New, key)
	mac.Write(t[:])
	return mac.Sum(nil), nil
}
