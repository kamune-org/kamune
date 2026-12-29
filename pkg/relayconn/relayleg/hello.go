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
	v3ClientType = 0x03
	v3ServerType = 0x04
	v3ModeAt     = 5
	v3NonceAt    = 6
	v3KeyAt      = 38
	v3BinderAt   = 1254
	v3ClientSize = 1286
	v3IdentityAt = 1158
	v3ProofAt    = 3144
	v3FinishedAt = 6517
	v3ServerSize = 6581
)

var (
	errV3Header   = errors.New("invalid relay hello")
	errV3Version  = errors.New("unsupported relay version")
	errV3Mode     = errors.New("relay access mode mismatch")
	errV3Exchange = errors.New("relay key exchange failed")
	errV3Identity = errors.New("invalid relay deployment identity")
	errV3Proof    = errors.New("relay deployment proof failed")
	errV3Finished = errors.New("relay key confirmation failed")
	errV3Consumed = errors.New("relay attempt no longer active")
)

func headerV3(raw []byte, size int, typ, mode byte) error {
	if len(raw) != size || raw[0] != 'K' || raw[1] != 'R' {
		return errV3Header
	}
	if raw[2] != 3 {
		return errV3Version
	}
	if raw[3] != typ || raw[4] != 1 {
		return errV3Header
	}
	if raw[v3ModeAt] != mode {
		return errV3Mode
	}
	return nil
}

func startV3(raw []byte, typ, mode byte) error {
	copy(raw, []byte{'K', 'R', 3, typ, 1, mode})
	if _, err := rand.Read(raw[v3NonceAt:v3KeyAt]); err != nil {
		return errV3Exchange
	}
	return nil
}

// Copies of an attempt share one use, including on parse failure. Neither
// the private access key nor a mutable caller frame is retained.
type v3Attempt struct {
	v3Redacted
	pending *v3Hello
}

type v3Hello struct {
	v3Redacted
	key  hpke.PrivateKey
	mix  []byte
	mu   sync.Mutex
	wire [v3ClientSize]byte
}

func beginV3(access v3Access) (v3Attempt, []byte, error) {
	mode, err := access.mode()
	if err != nil {
		return v3Attempt{}, nil, err
	}
	c := new(v3Hello)
	if err := startV3(c.wire[:], v3ClientType, mode); err != nil {
		return v3Attempt{}, nil, err
	}
	c.key, err = hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return v3Attempt{}, nil, errV3Exchange
	}
	pub := c.key.PublicKey().Bytes()
	if len(pub) != v3BinderAt-v3KeyAt {
		return v3Attempt{}, nil, errV3Exchange
	}
	copy(c.wire[v3KeyAt:v3BinderAt], pub)
	c.mix, err = access.bind(&c.wire, true)
	if err != nil {
		return v3Attempt{}, nil, err
	}
	return v3Attempt{pending: c}, bytes.Clone(c.wire[:]), nil
}

func (a v3Attempt) take() (hpke.PrivateKey, []byte) {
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

func (a v3Attempt) discard() {
	_, mix := a.take()
	clear(mix)
}

// No candidate leaves this step until both proofs and Finished verify.
// Independent trust in the candidate remains a separate prerequisite.
func (a v3Attempt) finish(raw []byte) (v3Candidate, error) {
	key, mix := a.take()
	defer clear(mix)
	if key == nil {
		return v3Candidate{}, errV3Consumed
	}
	c := a.pending.wire[:]
	if err := headerV3(raw, v3ServerSize, v3ServerType, c[v3ModeAt]); err != nil {
		return v3Candidate{}, err
	}
	s := bytes.Clone(raw)
	id, err := attest.ParsePublicIdentity(s[v3IdentityAt:v3ProofAt])
	if err != nil {
		return v3Candidate{}, errV3Identity
	}
	t := transcriptV3(c, s[:v3ProofAt])
	if peercred.VerifyRelay(id, t, s[v3ProofAt:v3FinishedAt]) != nil {
		return v3Candidate{}, errV3Proof
	}
	r, err := hpke.NewRecipient(s[v3KeyAt:v3IdentityAt], key,
		hpke.HKDFSHA512(), hpke.ExportOnly(), domain.RelayKEXInfo.Prefix())
	if err != nil {
		return v3Candidate{}, errV3Exchange
	}
	hs, err := extractV3(r, mix)
	if err != nil {
		return v3Candidate{}, errV3Exchange
	}
	defer clear(hs)
	want, err := finishedV3(hs, transcriptV3(c, s[:v3FinishedAt]))
	if err != nil {
		return v3Candidate{}, err
	}
	defer clear(want)
	if !hmac.Equal(want, s[v3FinishedAt:]) {
		return v3Candidate{}, errV3Finished
	}
	keys, err := trafficV3(hs, transcriptV3(c, s))
	if err != nil {
		return v3Candidate{}, err
	}
	return v3Candidate{client: &v3Provisional{id: id, keys: keys}}, nil
}

// answerV3 must run under an admission reservation. The caller drops
// every error silently. No legacy alerts, keys or retries are involved.
func answerV3(
	access v3Access, signer peercred.RelaySigner, raw []byte,
) (v3AwaitRegister, []byte, error) {
	mode, err := access.mode()
	if err != nil {
		return v3AwaitRegister{}, nil, err
	}
	if err := headerV3(raw, v3ClientSize, v3ClientType, mode); err != nil {
		return v3AwaitRegister{}, nil, err
	}
	c := [v3ClientSize]byte(raw)
	mix, err := access.bind(&c, false)
	if err != nil {
		return v3AwaitRegister{}, nil, err
	}
	defer clear(mix)
	// No key parsing, server randomness or signing before this point.
	pub, err := hpke.MLKEM768X25519().NewPublicKey(c[v3KeyAt:v3BinderAt])
	if err != nil {
		return v3AwaitRegister{}, nil, errV3Exchange
	}
	id := signer.Identity()
	identity, err := id.MarshalBinary()
	if err != nil {
		return v3AwaitRegister{}, nil, errV3Identity
	}
	s := make([]byte, v3ServerSize)
	if err := startV3(s, v3ServerType, mode); err != nil {
		return v3AwaitRegister{}, nil, err
	}
	enc, sender, err := hpke.NewSender(pub, hpke.HKDFSHA512(), hpke.ExportOnly(),
		domain.RelayKEXInfo.Prefix())
	if err != nil || len(enc) != v3IdentityAt-v3KeyAt {
		return v3AwaitRegister{}, nil, errV3Exchange
	}
	hs, err := extractV3(sender, mix)
	if err != nil {
		return v3AwaitRegister{}, nil, errV3Exchange
	}
	defer clear(hs)
	copy(s[v3KeyAt:v3IdentityAt], enc)
	copy(s[v3IdentityAt:v3ProofAt], identity)
	proof, err := signer.SignRelay(transcriptV3(c[:], s[:v3ProofAt]))
	if err != nil || len(proof) != v3FinishedAt-v3ProofAt {
		return v3AwaitRegister{}, nil, errV3Proof
	}
	copy(s[v3ProofAt:v3FinishedAt], proof)
	f, err := finishedV3(hs, transcriptV3(c[:], s[:v3FinishedAt]))
	if err != nil {
		return v3AwaitRegister{}, nil, err
	}
	copy(s[v3FinishedAt:], f)
	clear(f)
	keys, err := trafficV3(hs, transcriptV3(c[:], s))
	if err != nil {
		return v3AwaitRegister{}, nil, err
	}
	return v3AwaitRegister{server: &v3Provisional{id: id, keys: keys}}, s, nil
}

// These distinct handles confer no service or registration rights.
// The client still needs independent deployment trust. The server still
// needs an authenticated and valid Register at sequence zero.
type v3Candidate struct {
	v3Redacted
	client *v3Provisional
}

type v3AwaitRegister struct {
	v3Redacted
	server *v3Provisional
}

type v3Provisional struct {
	v3Redacted
	keys *v3Traffic
	id   attest.PublicIdentity
	mu   sync.Mutex
}

func (c v3Candidate) discard()     { c.client.discard() }
func (s v3AwaitRegister) discard() { s.server.discard() }

func (p *v3Provisional) discard() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.keys != nil {
		*p.keys = v3Traffic{}
		p.keys = nil
	}
	p.id = attest.PublicIdentity{}
}
