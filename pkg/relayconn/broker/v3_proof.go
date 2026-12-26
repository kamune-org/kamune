package broker

import (
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

func helloV3(id v3ID, n int) ([]byte, error) {
	raw := make([]byte, n)
	raw[0] = v3Role
	copy(raw[1:17], id[:])
	if _, err := rand.Read(raw[17:v3KeyAt]); err != nil {
		return nil, errV3Key
	}
	return raw, nil
}

func offerV3(id v3ID) ([]byte, hpke.PrivateKey, error) {
	c, err := helloV3(id, v3CLen)
	if err != nil {
		return nil, nil, err
	}
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, nil, errV3Key
	}
	pub := key.PublicKey().Bytes()
	if len(pub) != v3CLen-v3KeyAt {
		return nil, nil, errV3Exchange
	}
	copy(c[v3KeyAt:], pub)
	return c, key, nil
}

// Only the setup owner can consume the completed, cookie-validated
// assembly. Neither an arbitrary key nor a raw datagram suffices.
func (a *v3Assembly) answer(
	signer peercred.BrokerSigner,
) ([]byte, *v3Pending, error) {
	if a.kind != v3Client || a.seen != 3 || len(a.body) != v3CLen {
		return nil, nil, errV3Flight
	}
	c, h := a.body, a.challenge
	*a = v3Assembly{}
	pub, err := hpke.MLKEM768X25519().NewPublicKey(c[v3KeyAt:])
	if err != nil {
		return nil, nil, errV3Exchange
	}
	id, err := signer.Identity().MarshalBinary()
	if err != nil {
		return nil, nil, errV3Identity
	}
	s, err := helloV3(h.id(), v3SLen)
	if err != nil {
		return nil, nil, err
	}
	enc, sender, err := hpke.NewSender(pub, hpke.HKDFSHA512(), hpke.ExportOnly(),
		domain.BrokerKEXInfo.Prefix())
	if err != nil || len(enc) != v3IdentityAt-v3KeyAt {
		return nil, nil, errV3Exchange
	}
	hs, err := extractV3(sender)
	if err != nil {
		return nil, nil, errV3Exchange
	}
	defer clear(hs)
	copy(s[v3KeyAt:v3IdentityAt], enc)
	copy(s[v3IdentityAt:v3ProofAt], id)
	proof, err := signer.SignBroker(h.transcript(c, s[:v3ProofAt], nil))
	if err != nil || len(proof) != v3FinishedAt-v3ProofAt {
		return nil, nil, errV3Proof
	}
	copy(s[v3ProofAt:v3FinishedAt], proof)
	f, err := finishedV3(hs, domain.BrokerServerFinished.Prefix(),
		h.transcript(c, s[:v3FinishedAt], nil))
	if err != nil {
		return nil, nil, err
	}
	copy(s[v3FinishedAt:], f)
	clear(f)
	p, err := h.provisional(hs, c, s)
	if err != nil {
		return nil, nil, err
	}
	return s, p, nil
}

func (a *v3Assembly) verify(
	c []byte, key hpke.PrivateKey,
) (attest.PublicIdentity, *v3Pending, error) {
	var none attest.PublicIdentity
	if a.kind != v3Server || a.seen != 0x7f || len(a.body) != v3SLen ||
		len(c) != v3CLen || key == nil {
		return none, nil, errV3Flight
	}
	s, h := a.body, a.challenge
	*a = v3Assembly{}
	id, err := attest.ParsePublicIdentity(s[v3IdentityAt:v3ProofAt])
	if err != nil {
		return none, nil, errV3Identity
	}
	t := h.transcript(c, s[:v3ProofAt], nil)
	if peercred.VerifyBroker(id, t, s[v3ProofAt:v3FinishedAt]) != nil {
		return none, nil, errV3Proof
	}
	recipient, err := hpke.NewRecipient(s[v3KeyAt:v3IdentityAt], key,
		hpke.HKDFSHA512(), hpke.ExportOnly(), domain.BrokerKEXInfo.Prefix())
	if err != nil {
		return none, nil, errV3Exchange
	}
	hs, err := extractV3(recipient)
	if err != nil {
		return none, nil, errV3Exchange
	}
	defer clear(hs)
	want, err := finishedV3(hs, domain.BrokerServerFinished.Prefix(),
		h.transcript(c, s[:v3FinishedAt], nil))
	if err != nil {
		return none, nil, err
	}
	defer clear(want)
	if !hmac.Equal(want, s[v3FinishedAt:]) {
		return none, nil, errV3Finished
	}
	p, err := h.provisional(hs, c, s)
	if err != nil {
		return none, nil, err
	}
	return id, p, nil
}
