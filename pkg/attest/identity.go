package attest

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"

	"github.com/kamune-org/kamune/internal/domain"
)

const (
	identityVersion = 0x01
	identitySuite   = 0x01
	mlOffset        = 2 + ed25519.PublicKeySize

	// PublicIdentitySize is the complete RFC007 peer or deployment pin.
	PublicIdentitySize = mlOffset + mldsa.MLDSA65PublicKeySize
)

var ErrInvalidIdentity = errors.New("invalid public identity")

// PublicIdentity holds the canonical RFC007 bytes. Equality compares the
// complete pin. Parsing proves neither key ownership nor a service role.
// The zero value cannot be encoded or hashed.
type PublicIdentity struct {
	wire string
}

// NewPublicIdentity encodes two raw public keys in RFC007 order.
func NewPublicIdentity(
	ed ed25519.PublicKey, ml []byte,
) (PublicIdentity, error) {
	if len(ed) != ed25519.PublicKeySize || len(ml) != mldsa.MLDSA65PublicKeySize {
		return PublicIdentity{}, fmt.Errorf("%w: key size", ErrInvalidIdentity)
	}
	if err := checkPoint(ed); err != nil || !onCurve(ed) {
		return PublicIdentity{}, fmt.Errorf("%w: Ed25519", ErrInvalidIdentity)
	}
	// RFC007 assigns no sentinel among full-length ML-DSA encodings.
	// Authentication must verify both signatures even after this succeeds.
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), ml); err != nil {
		return PublicIdentity{}, fmt.Errorf("%w: ML-DSA-65: %w",
			ErrInvalidIdentity, err)
	}
	var wire [PublicIdentitySize]byte
	wire[0], wire[1] = identityVersion, identitySuite
	copy(wire[2:mlOffset], ed)
	copy(wire[mlOffset:], ml)
	return PublicIdentity{wire: string(wire[:])}, nil
}

// ParsePublicIdentity accepts exactly one canonical public identity.
func ParsePublicIdentity(b []byte) (PublicIdentity, error) {
	if len(b) != PublicIdentitySize {
		return PublicIdentity{}, fmt.Errorf("%w: size", ErrInvalidIdentity)
	}
	if b[0] != identityVersion || b[1] != identitySuite {
		return PublicIdentity{}, fmt.Errorf("%w: header", ErrInvalidIdentity)
	}
	return NewPublicIdentity(b[2:mlOffset], b[mlOffset:])
}

// MarshalBinary returns an independent copy for proofs and pins.
func (id PublicIdentity) MarshalBinary() ([]byte, error) {
	if id.wire == "" {
		return nil, ErrInvalidIdentity
	}
	return []byte(id.wire), nil
}

// PeerFingerprint returns the full peer digest for comparison.
func (id PublicIdentity) PeerFingerprint() ([32]byte, error) {
	return id.digest(domain.PeerFingerprint.Prefix())
}

// DeploymentFingerprint returns the digest shared by both service roles.
func (id PublicIdentity) DeploymentFingerprint() ([32]byte, error) {
	return id.digest(domain.DeploymentFingerprint.Prefix())
}

// RelayServiceID derives the relay routing identifier directly from the pin.
func (id PublicIdentity) RelayServiceID() ([32]byte, error) {
	return id.digest(domain.RelayServiceID.Prefix())
}

// BrokerServiceID derives the broker routing identifier directly from the pin.
func (id PublicIdentity) BrokerServiceID() ([32]byte, error) {
	return id.digest(domain.BrokerServiceID.Prefix())
}

func (id PublicIdentity) digest(prefix []byte) ([32]byte, error) {
	var out [32]byte
	if id.wire == "" {
		return out, ErrInvalidIdentity
	}
	h := sha512.New512_256()
	h.Write(prefix)
	h.Write([]byte(id.wire))
	h.Sum(out[:0])
	return out, nil
}
