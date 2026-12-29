package broker

import (
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

func hello(id wireID, n int) ([]byte, error) {
	raw := make([]byte, n)
	raw[0] = brokerRole
	copy(raw[1:17], id[:])
	if _, err := rand.Read(raw[17:keyAt]); err != nil {
		return nil, errKey
	}
	return raw, nil
}

func offer(id wireID) ([]byte, hpke.PrivateKey, error) {
	c, err := hello(id, clientLen)
	if err != nil {
		return nil, nil, err
	}
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, nil, errKey
	}
	pub := key.PublicKey().Bytes()
	if len(pub) != clientLen-keyAt {
		return nil, nil, errExchange
	}
	copy(c[keyAt:], pub)
	return c, key, nil
}

// Only the setup owner can consume the completed, cookie-validated
// assembly. Neither an arbitrary key nor a raw datagram suffices.
func (a *assembly) answer(
	signer peercred.BrokerSigner,
) ([]byte, *setupPending, error) {
	if a.kind != kindClient || a.seen != 3 || len(a.body) != clientLen {
		return nil, nil, errFlight
	}
	c, h := a.body, a.challenge
	*a = assembly{}
	pub, err := hpke.MLKEM768X25519().NewPublicKey(c[keyAt:])
	if err != nil {
		return nil, nil, errExchange
	}
	id, err := signer.Identity().MarshalBinary()
	if err != nil {
		return nil, nil, errIdentity
	}
	s, err := hello(h.id(), serverLen)
	if err != nil {
		return nil, nil, err
	}
	enc, sender, err := hpke.NewSender(pub, hpke.HKDFSHA512(), hpke.ExportOnly(),
		domain.BrokerKEXInfo.Prefix())
	if err != nil || len(enc) != identityAt-keyAt {
		return nil, nil, errExchange
	}
	hs, err := extract(sender)
	if err != nil {
		return nil, nil, errExchange
	}
	defer clear(hs)
	copy(s[keyAt:identityAt], enc)
	copy(s[identityAt:proofAt], id)
	proof, err := signer.SignBroker(h.transcript(c, s[:proofAt], nil))
	if err != nil || len(proof) != finishedAt-proofAt {
		return nil, nil, errProof
	}
	copy(s[proofAt:finishedAt], proof)
	f, err := computeFinished(hs, domain.BrokerServerFinished.Prefix(),
		h.transcript(c, s[:finishedAt], nil))
	if err != nil {
		return nil, nil, err
	}
	copy(s[finishedAt:], f)
	clear(f)
	p, err := h.provisional(hs, c, s)
	if err != nil {
		return nil, nil, err
	}
	return s, p, nil
}

func (a *assembly) verify(
	c []byte, key hpke.PrivateKey,
) (attest.PublicIdentity, *setupPending, error) {
	var none attest.PublicIdentity
	if a.kind != kindServer || a.seen != 0x7f || len(a.body) != serverLen ||
		len(c) != clientLen || key == nil {
		return none, nil, errFlight
	}
	s, h := a.body, a.challenge
	*a = assembly{}
	id, err := attest.ParsePublicIdentity(s[identityAt:proofAt])
	if err != nil {
		return none, nil, errIdentity
	}
	t := h.transcript(c, s[:proofAt], nil)
	if peercred.VerifyBroker(id, t, s[proofAt:finishedAt]) != nil {
		return none, nil, errProof
	}
	recipient, err := hpke.NewRecipient(s[keyAt:identityAt], key,
		hpke.HKDFSHA512(), hpke.ExportOnly(), domain.BrokerKEXInfo.Prefix())
	if err != nil {
		return none, nil, errExchange
	}
	hs, err := extract(recipient)
	if err != nil {
		return none, nil, errExchange
	}
	defer clear(hs)
	want, err := computeFinished(hs, domain.BrokerServerFinished.Prefix(),
		h.transcript(c, s[:finishedAt], nil))
	if err != nil {
		return none, nil, err
	}
	defer clear(want)
	if !hmac.Equal(want, s[finishedAt:]) {
		return none, nil, errFinished
	}
	p, err := h.provisional(hs, c, s)
	if err != nil {
		return none, nil, err
	}
	return id, p, nil
}
