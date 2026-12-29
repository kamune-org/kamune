package relayleg

import (
	"bytes"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"sync"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

// RFC009 §6.3. Carrier framing is outside both fixed-size layouts.
const (
	clientType  = 0x03
	serverType  = 0x04
	modeAt      = 5
	nonceOffset = 6
	keyAt       = 38
	binderAt    = 1254
	clientSize  = 1286
	identityAt  = 1158
	proofAt     = 3144
	finishedAt  = 6517
	serverSize  = 6581
)

var (
	errHeader   = errors.New("invalid relay hello")
	errVersion  = errors.New("unsupported relay version")
	errMode     = errors.New("relay access mode mismatch")
	errExchange = errors.New("relay key exchange failed")
	errIdentity = errors.New("invalid relay deployment identity")
	errProof    = errors.New("relay deployment proof failed")
	errFinished = errors.New("relay key confirmation failed")
	errConsumed = errors.New("relay attempt no longer active")
)

func header(raw []byte, size int, typ, mode byte) error {
	if len(raw) != size || raw[0] != 'K' || raw[1] != 'R' {
		return errHeader
	}
	if raw[2] != 3 {
		return errVersion
	}
	if raw[3] != typ || raw[4] != 1 {
		return errHeader
	}
	if raw[modeAt] != mode {
		return errMode
	}
	return nil
}

func start(raw []byte, typ, mode byte) error {
	copy(raw, []byte{'K', 'R', 3, typ, 1, mode})
	if _, err := rand.Read(raw[nonceOffset:keyAt]); err != nil {
		return errExchange
	}
	return nil
}

// Copies of an attempt share one use, including on parse failure. Neither
// the private access key nor a mutable caller frame is retained.
type clientAttempt struct {
	redacted
	pending *helloState
}

type helloState struct {
	redacted
	key  hpke.PrivateKey
	mix  []byte
	mu   sync.Mutex
	wire [clientSize]byte
}

func begin(access accessPolicy) (clientAttempt, []byte, error) {
	mode, err := access.mode()
	if err != nil {
		return clientAttempt{}, nil, err
	}
	c := new(helloState)
	if err := start(c.wire[:], clientType, mode); err != nil {
		return clientAttempt{}, nil, err
	}
	c.key, err = hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return clientAttempt{}, nil, errExchange
	}
	pub := c.key.PublicKey().Bytes()
	if len(pub) != binderAt-keyAt {
		return clientAttempt{}, nil, errExchange
	}
	copy(c.wire[keyAt:binderAt], pub)
	c.mix, err = access.bind(&c.wire, true)
	if err != nil {
		return clientAttempt{}, nil, err
	}
	return clientAttempt{pending: c}, bytes.Clone(c.wire[:]), nil
}

func (a clientAttempt) take() (hpke.PrivateKey, []byte) {
	c := a.pending
	if c == nil {
		return nil, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key, mix := c.key, c.mix
	c.key, c.mix = nil, nil
	return key, mix
}

func (a clientAttempt) discard() {
	_, mix := a.take()
	clear(mix)
}

// No candidate leaves this step until both proofs and Finished verify.
// Independent trust in the candidate remains a separate prerequisite.
func (a clientAttempt) finish(raw []byte) (handshakeCandidate, error) {
	key, mix := a.take()
	defer clear(mix)
	if key == nil {
		return handshakeCandidate{}, errConsumed
	}
	c := a.pending.wire[:]
	if err := header(raw, serverSize, serverType, c[modeAt]); err != nil {
		return handshakeCandidate{}, err
	}
	s := bytes.Clone(raw)
	id, err := attest.ParsePublicIdentity(s[identityAt:proofAt])
	if err != nil {
		return handshakeCandidate{}, errIdentity
	}
	t := transcript(c, s[:proofAt])
	if peercred.VerifyRelay(id, t, s[proofAt:finishedAt]) != nil {
		return handshakeCandidate{}, errProof
	}
	r, err := hpke.NewRecipient(s[keyAt:identityAt], key,
		hpke.HKDFSHA512(), hpke.ExportOnly(), domain.RelayKEXInfo.Prefix())
	if err != nil {
		return handshakeCandidate{}, errExchange
	}
	hs, err := extract(r, mix)
	if err != nil {
		return handshakeCandidate{}, errExchange
	}
	defer clear(hs)
	want, err := computeFinished(hs, transcript(c, s[:finishedAt]))
	if err != nil {
		return handshakeCandidate{}, err
	}
	defer clear(want)
	if !hmac.Equal(want, s[finishedAt:]) {
		return handshakeCandidate{}, errFinished
	}
	keys, err := deriveTraffic(hs, transcript(c, s))
	if err != nil {
		return handshakeCandidate{}, err
	}
	return handshakeCandidate{client: &provisional{id: id, keys: keys}}, nil
}

// answer must run under an admission reservation. The caller drops
// every error silently. No legacy alerts, keys or retries are involved.
func answer(
	access accessPolicy, signer peercred.RelaySigner, raw []byte,
) (awaitRegister, []byte, error) {
	mode, err := access.mode()
	if err != nil {
		return awaitRegister{}, nil, err
	}
	if err := header(raw, clientSize, clientType, mode); err != nil {
		return awaitRegister{}, nil, err
	}
	c := [clientSize]byte(raw)
	mix, err := access.bind(&c, false)
	if err != nil {
		return awaitRegister{}, nil, err
	}
	defer clear(mix)
	// No key parsing, server randomness or signing before this point.
	pub, err := hpke.MLKEM768X25519().NewPublicKey(c[keyAt:binderAt])
	if err != nil {
		return awaitRegister{}, nil, errExchange
	}
	id := signer.Identity()
	identity, err := id.MarshalBinary()
	if err != nil {
		return awaitRegister{}, nil, errIdentity
	}
	s := make([]byte, serverSize)
	if err := start(s, serverType, mode); err != nil {
		return awaitRegister{}, nil, err
	}
	enc, sender, err := hpke.NewSender(pub, hpke.HKDFSHA512(), hpke.ExportOnly(),
		domain.RelayKEXInfo.Prefix())
	if err != nil || len(enc) != identityAt-keyAt {
		return awaitRegister{}, nil, errExchange
	}
	hs, err := extract(sender, mix)
	if err != nil {
		return awaitRegister{}, nil, errExchange
	}
	defer clear(hs)
	copy(s[keyAt:identityAt], enc)
	copy(s[identityAt:proofAt], identity)
	proof, err := signer.SignRelay(transcript(c[:], s[:proofAt]))
	if err != nil || len(proof) != finishedAt-proofAt {
		return awaitRegister{}, nil, errProof
	}
	copy(s[proofAt:finishedAt], proof)
	f, err := computeFinished(hs, transcript(c[:], s[:finishedAt]))
	if err != nil {
		return awaitRegister{}, nil, err
	}
	copy(s[finishedAt:], f)
	clear(f)
	keys, err := deriveTraffic(hs, transcript(c[:], s))
	if err != nil {
		return awaitRegister{}, nil, err
	}
	return awaitRegister{server: &provisional{id: id, keys: keys}}, s, nil
}

// These distinct handles confer no service or registration rights.
// The client still needs independent deployment trust. The server still
// needs an authenticated and valid Register at sequence zero.
type handshakeCandidate struct {
	redacted
	client *provisional
}

type awaitRegister struct {
	redacted
	server *provisional
}

type provisional struct {
	redacted
	keys *trafficKeys
	id   attest.PublicIdentity
	mu   sync.Mutex
}

func (c handshakeCandidate) discard() { c.client.discard() }
func (s awaitRegister) discard()      { s.server.discard() }

func (p *provisional) discard() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.keys != nil {
		*p.keys = trafficKeys{}
		p.keys = nil
	}
	p.id = attest.PublicIdentity{}
}
