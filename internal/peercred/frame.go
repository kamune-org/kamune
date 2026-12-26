package peercred

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/pkg/attest"
)

var ErrFrameSignature = errors.New("invalid peer frame signature")

func frameInput(metadata, data []byte) []byte {
	msg := binary.AppendUvarint(domain.PeerFrameSign.Prefix(),
		uint64(len(metadata)))
	msg = append(msg, metadata...)
	return append(msg, data...)
}

// SignFrame signs only the RFC007 envelope input. The session layer
// validates the original Metadata and Data bytes. A frame signature
// cannot authorize a peer credential or a pairing.
func (k Key) SignFrame(metadata, data []byte) ([]byte, error) {
	s := k.state
	if s == nil {
		return nil, ErrClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ed == nil {
		return nil, ErrClosed
	}
	return ed25519.Sign(s.ed, frameInput(metadata, data)), nil
}

// VerifyFrame checks supplementary Ed25519 authorship only. For a live
// record require successful session AEAD and ordering independently.
func VerifyFrame(
	id attest.PublicIdentity, metadata, data, signature []byte,
) error {
	pin, err := id.MarshalBinary()
	if err != nil || len(signature) != ed25519.SignatureSize {
		return ErrFrameSignature
	}
	key := pin[2 : 2+ed25519.PublicKeySize]
	if !ed25519.Verify(key, frameInput(metadata, data), signature) {
		return ErrFrameSignature
	}
	return nil
}
