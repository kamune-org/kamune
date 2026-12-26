package peer

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"io"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Both roles compare all 1,986 bytes. The order is independent of the
// handshake direction and of which endpoint first asked to pair.
func pairOrder(local, remote attest.PublicIdentity) (pairPosition, error) {
	l, err := local.MarshalBinary()
	if err != nil {
		return 0, err
	}
	r, err := remote.MarshalBinary()
	if err != nil {
		return 0, err
	}
	switch bytes.Compare(l, r) {
	case -1:
		return pairLo, nil
	case 1:
		return pairHi, nil
	default:
		return 0, ErrPairState
	}
}

// Draw once per new selection. After state is discarded, historical
// uniqueness is probabilistic. Never restore a generation for a retry.
func freshGeneration() (generation, error) {
	var g generation
	if _, err := io.ReadFull(rand.Reader, g[:]); err != nil {
		return generation{}, err
	}
	if g == (generation{}) {
		return generation{}, ErrPairState
	}
	return g, nil
}

type pairBinding struct {
	identities [2]attest.PublicIdentity
	p          []byte
	commitment [sha512.Size]byte
	generation generation
}

// RFC010 §§7.1 and 7.4 share exactly one encoding of P.
func pairPrefix(
	local, remote attest.PublicIdentity, gen generation,
) ([]byte, pairPosition, error) {
	if gen == (generation{}) {
		return nil, 0, ErrPairPayload
	}
	pos, err := pairOrder(local, remote)
	if err != nil {
		return nil, 0, err
	}
	if pos == pairHi {
		local, remote = remote, local
	}
	const size = 1 + 2*attest.PublicIdentitySize + generationSize
	p := make([]byte, 1, size)
	p[0] = version
	for _, id := range [2]attest.PublicIdentity{local, remote} {
		wire, err := id.MarshalBinary()
		if err != nil {
			return nil, 0, err
		}
		p = append(p, wire...)
	}
	return append(p, gen[:]...), pos, nil
}

// The final transcript binds C to exactly one verified connection.
func bindPair(
	local, remote attest.PublicIdentity, intent pairIntent,
	gen generation, final [sha512.Size]byte,
) (pairBinding, pairPosition, error) {
	if !intent.valid() {
		return pairBinding{}, 0, ErrPairPayload
	}
	p, pos, err := pairPrefix(local, remote, gen)
	if err != nil {
		return pairBinding{}, 0, err
	}
	b := pairBinding{p: p, generation: gen}
	b.identities[pos-1], b.identities[pos.other()-1] = local, remote
	h := sha512.New()
	h.Write(domain.PairCommitment.Prefix())
	h.Write([]byte{byte(intent)})
	h.Write(b.p)
	h.Write(final[:])
	h.Sum(b.commitment[:0])
	return b, pos, nil
}

func (b *pairBinding) authorize(
	key peercred.Key, pos pairPosition,
) ([]byte, error) {
	if !pos.valid() || b.identities[pos-1] != key.Identity() {
		return nil, ErrPairState
	}
	sign := key.SignPairLo
	if pos == pairHi {
		sign = key.SignPairHi
	}
	proof, err := sign(b.commitment)
	if err != nil {
		return nil, err
	}
	return pairPayload{
		code: pairAuthorization, generation: b.generation,
		signer: pos, body: proof,
	}.encode()
}

type verifiedAuthorization struct {
	raw        []byte
	commitment [sha512.Size]byte
	position   pairPosition
}

// pos is the expected sender, computed locally before inspecting raw.
func (b *pairBinding) verify(
	pos pairPosition, raw []byte,
) (verifiedAuthorization, error) {
	m, err := parsePairPayload(raw)
	if err != nil {
		return verifiedAuthorization{}, err
	}
	if !pos.valid() || m.signer != pos || m.generation != b.generation ||
		m.code != pairAuthorization {
		return verifiedAuthorization{}, ErrPairPayload
	}
	verify := peercred.VerifyPairLo
	if pos == pairHi {
		verify = peercred.VerifyPairHi
	}
	if err := verify(b.identities[pos-1], b.commitment, m.body); err != nil {
		return verifiedAuthorization{}, err
	}
	return verifiedAuthorization{
		raw: bytes.Clone(raw), commitment: b.commitment, position: pos,
	}, nil
}

type pairCandidate struct {
	root []byte
	a    [sha512.Size]byte
}

func (c *pairCandidate) discard() {
	clear(c.root)
	*c = pairCandidate{}
}

// Only after local approval and both proofs. The two wire values are
// the complete original inner payloads, including the randomized proofs.
func (b *pairBinding) derive(
	exporter []byte, auth [2]verifiedAuthorization,
) (pairCandidate, error) {
	var c pairCandidate
	if len(exporter) != sha512.Size {
		return c, ErrPairState
	}
	h := sha512.New()
	h.Write(b.commitment[:])
	for i, proof := range auth {
		if proof.position != pairPosition(i+1) ||
			proof.commitment != b.commitment || len(proof.raw) != authorizationSize {
			return c, ErrPairState
		}
		h.Write(proof.raw)
	}
	h.Sum(c.a[:0])
	ctx := append(b.p, c.a[:]...)
	root, err := expand(exporter, domain.PairRoot.Prefix(), ctx, sha512.Size)
	if err != nil {
		return pairCandidate{}, err
	}
	c.root = root
	return c, nil
}

func (c *pairCandidate) confirmKey(
	b *pairBinding, pos pairPosition,
) ([]byte, error) {
	if !pos.valid() || len(c.root) != sha512.Size {
		return nil, ErrPairState
	}
	label := domain.PairLoConfirm
	if pos == pairHi {
		label = domain.PairHiConfirm
	}
	return expand(c.root, label.Prefix(), b.commitment[:], sha512.Size)
}

func (c *pairCandidate) confirmation(
	b *pairBinding, pos pairPosition,
) (pairPayload, error) {
	key, err := c.confirmKey(b, pos)
	if err != nil {
		return pairPayload{}, err
	}
	defer clear(key)
	h := hmac.New(sha512.New, key)
	h.Write(c.a[:])
	return pairPayload{
		code: pairConfirmation, generation: b.generation,
		signer: pos, body: h.Sum(nil),
	}, nil
}

func (c *pairCandidate) check(
	b *pairBinding, pos pairPosition, m pairPayload,
) error {
	if m.signer != pos || m.generation != b.generation ||
		m.code != pairConfirmation {
		return ErrPairPayload
	}
	want, err := c.confirmation(b, pos)
	if err != nil {
		return err
	}
	if !hmac.Equal(want.body, m.body) {
		return ErrPairConfirm
	}
	return nil
}
