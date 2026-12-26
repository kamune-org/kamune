// Package peercred owns separate signing handles for RFC007 peers and
// RFC009/RFC011 deployments. The caller must bind each checkpoint to the
// exchange, the complete signer identity and all required prior events.
// A proof alone confers no trust, pairing or deployment authority.
package peercred

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"io"
	"sync"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/pkg/attest"
)

const ProofSize = ed25519.SignatureSize + mldsa.MLDSA65SignatureSize

var (
	ErrSeeds  = errors.New("invalid signing seeds")
	ErrClosed = errors.New("signing credential closed")
	ErrProof  = errors.New("invalid hybrid proof")
)

// Key copies share a single lifetime. The zero value cannot sign.
type Key struct {
	state *signer
}

type signer struct {
	ml *mldsa.PrivateKey
	id attest.PublicIdentity
	ed ed25519.PrivateKey
	mu sync.RWMutex
}

// Generate creates an independent in-memory identity. Never call it as
// recovery for a missing or invalid stored identity.
func Generate() (Key, error) {
	var ed [ed25519.SeedSize]byte
	var ml [mldsa.PrivateKeySize]byte
	defer clear(ed[:])
	defer clear(ml[:])
	if _, err := io.ReadFull(rand.Reader, ed[:]); err != nil {
		return Key{}, err
	}
	if _, err := io.ReadFull(rand.Reader, ml[:]); err != nil {
		return Key{}, err
	}
	return FromSeeds(ed[:], ml[:])
}

// FromSeeds derives both keys. The storage owner must verify Identity
// against the complete recorded identity before publishing the key.
// The caller retains ownership of the input buffers.
func FromSeeds(ed, ml []byte) (Key, error) {
	s, err := newSigner(ed, ml)
	return Key{state: s}, err
}

func newSigner(ed, ml []byte) (*signer, error) {
	if len(ed) != ed25519.SeedSize || len(ml) != mldsa.PrivateKeySize ||
		subtle.ConstantTimeCompare(ed, ml) == 1 {
		return nil, ErrSeeds
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), ml)
	if err != nil {
		return nil, err
	}
	s := &signer{ml: pq, ed: ed25519.NewKeyFromSeed(ed)}
	s.id, err = attest.NewPublicIdentity(
		s.ed.Public().(ed25519.PublicKey), pq.PublicKey().Bytes(),
	)
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// Identity remains public after close.
func (k Key) Identity() attest.PublicIdentity {
	return k.state.identity()
}

func (s *signer) identity() attest.PublicIdentity {
	if s == nil {
		return attest.PublicIdentity{}
	}
	return s.id
}

// Close waits for active signing operations and disables all aliases.
// Clear owned key material on a best-effort basis. Copies held by the
// runtime or cryptographic libraries cannot be reliably erased here.
func (k Key) Close() {
	k.state.close()
}

func (s *signer) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ml != nil {
		clear(s.ed)
		s.ed = nil
		*s.ml = mldsa.PrivateKey{}
		s.ml = nil
	}
}

func (k Key) SignResponder(t [sha512.Size]byte) ([]byte, error) {
	return k.state.sign(append(domain.PeerResponderSign.Prefix(), t[:]...))
}

func (k Key) SignInitiator(t [sha512.Size]byte) ([]byte, error) {
	return k.state.sign(append(domain.PeerInitiatorSign.Prefix(), t[:]...))
}

// SignPairLo and SignPairHi require the RFC010 commitment after local
// approval. Identity ordering is independent of the handshake roles.
func (k Key) SignPairLo(c [sha512.Size]byte) ([]byte, error) {
	return k.state.sign(append(domain.PairLoSign.Prefix(), c[:]...))
}

func (k Key) SignPairHi(c [sha512.Size]byte) ([]byte, error) {
	return k.state.sign(append(domain.PairHiSign.Prefix(), c[:]...))
}

func (s *signer) sign(message []byte) ([]byte, error) {
	if s == nil {
		return nil, ErrClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ml == nil {
		return nil, ErrClosed
	}
	pq, err := s.ml.Sign(rand.Reader, message, nil)
	if err != nil {
		return nil, err
	}
	return append(ed25519.Sign(s.ed, message), pq...), nil
}

func VerifyResponder(
	id attest.PublicIdentity, t [sha512.Size]byte, proof []byte,
) error {
	return verify(id, append(domain.PeerResponderSign.Prefix(), t[:]...), proof)
}

func VerifyInitiator(
	id attest.PublicIdentity, t [sha512.Size]byte, proof []byte,
) error {
	return verify(id, append(domain.PeerInitiatorSign.Prefix(), t[:]...), proof)
}

func VerifyPairLo(
	id attest.PublicIdentity, c [sha512.Size]byte, proof []byte,
) error {
	return verify(id, append(domain.PairLoSign.Prefix(), c[:]...), proof)
}

func VerifyPairHi(
	id attest.PublicIdentity, c [sha512.Size]byte, proof []byte,
) error {
	return verify(id, append(domain.PairHiSign.Prefix(), c[:]...), proof)
}

func verify(id attest.PublicIdentity, message, proof []byte) error {
	if len(proof) != ProofSize {
		return ErrProof
	}
	wire, err := id.MarshalBinary()
	if err != nil {
		return ErrProof
	}
	// The public identity parser enforces the two-byte header and sizes.
	const offset = 2 + ed25519.PublicKeySize
	if !ed25519.Verify(wire[2:offset], message, proof[:ed25519.SignatureSize]) {
		return ErrProof
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA65(), wire[offset:])
	if err != nil {
		return ErrProof
	}
	if mldsa.Verify(pq, message, proof[ed25519.SignatureSize:], nil) != nil {
		return ErrProof
	}
	return nil
}

// SameActive reports whether both handles share one live signing state.
// The owner still has to serialize the operation itself with close.
func (k Key) SameActive(other Key) bool {
	if k.state == nil || k.state != other.state {
		return false
	}
	k.state.mu.RLock()
	defer k.state.mu.RUnlock()
	return k.state.ml != nil
}
