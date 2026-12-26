// Package peer implements the isolated RFC007 protocol. No client or
// listener selects it until the coordinated RFC006 integration gates.
package peer

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"sync"

	"github.com/kamune-org/kamune/internal/domain"
)

const (
	version        = 0x03
	clientHello    = 0x01
	serverHello    = 0x02
	responderAuth  = 0x03
	initiatorAuth  = 0x04
	confirm        = 0x05
	clientSize     = 1282
	serverSize     = 1154
	clientKeyStart = 66
	serverKeyStart = 34
)

var (
	ErrFrame    = errors.New("invalid peer handshake frame")
	ErrExchange = errors.New("peer key exchange failed")
	ErrState    = errors.New("invalid peer handshake state")
)

type role byte

const (
	dialer role = iota + 1
	listener
)

// A pending exchange has exactly one use, including on malformed input.
// The frame returned to the carrier has independent storage.
type pendingHello struct {
	key  hpke.PrivateKey
	mu   sync.Mutex
	wire [clientSize]byte
}

func startHello() (*pendingHello, []byte, error) {
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	c := &pendingHello{key: key}
	c.wire[0], c.wire[1] = version, clientHello
	// Independent 32-byte nonce and 32-byte tag. No tag is reserved.
	if _, err := io.ReadFull(rand.Reader, c.wire[2:clientKeyStart]); err != nil {
		return nil, nil, err
	}
	pub := key.PublicKey().Bytes()
	if len(pub) != clientSize-clientKeyStart {
		return nil, nil, ErrExchange
	}
	copy(c.wire[clientKeyStart:], pub)
	return c, bytes.Clone(c.wire[:]), nil
}

func (c *pendingHello) discard() {
	c.mu.Lock()
	c.key = nil
	c.mu.Unlock()
}

func (c *pendingHello) complete(raw []byte) (*handshake, error) {
	c.mu.Lock()
	key := c.key
	c.key = nil
	c.mu.Unlock()
	if key == nil {
		return nil, ErrState
	}
	if !validHeader(raw, serverHello, serverSize) {
		return nil, ErrFrame
	}
	r, err := hpke.NewRecipient(raw[serverKeyStart:], key,
		hpke.HKDFSHA512(), hpke.ExportOnly(), domain.PeerKEXInfo.Prefix())
	if err != nil {
		return nil, errors.Join(ErrExchange, err)
	}
	return begin(dialer, c.wire[:], raw, r)
}

func validHeader(wire []byte, kind byte, size int) bool {
	return len(wire) == size && wire[0] == version && wire[1] == kind
}

type parsedHello struct {
	key  hpke.PublicKey
	wire [clientSize]byte
}

func parseHello(raw []byte) (*parsedHello, error) {
	if !validHeader(raw, clientHello, clientSize) {
		return nil, ErrFrame
	}
	c := &parsedHello{wire: [clientSize]byte(raw)}
	key, err := hpke.MLKEM768X25519().NewPublicKey(c.wire[clientKeyStart:])
	if err != nil {
		return nil, errors.Join(ErrExchange, err)
	}
	c.key = key
	return c, nil
}

// Respond only after reserving hello-stage capacity. A parsed hello is
// unauthenticated and carries no expectation or admission authority.
func (c *parsedHello) respond() (*handshake, []byte, error) {
	wire := make([]byte, serverSize)
	wire[0], wire[1] = version, serverHello
	if _, err := io.ReadFull(rand.Reader, wire[2:serverKeyStart]); err != nil {
		return nil, nil, err
	}
	enc, s, err := hpke.NewSender(c.key, hpke.HKDFSHA512(), hpke.ExportOnly(),
		domain.PeerKEXInfo.Prefix())
	if err != nil || len(enc) != serverSize-serverKeyStart {
		return nil, nil, errors.Join(ErrExchange, err)
	}
	copy(wire[serverKeyStart:], enc)
	h, err := begin(listener, c.wire[:], wire, s)
	if err != nil {
		return nil, nil, err
	}
	return h, wire, nil
}

// A handshake is owned by one attempt and driven serially. No HPKE
// context, ephemeral private key or raw frame survives in this state.
type handshake struct {
	events hash.Cloner
	secret []byte
	req    request
	result decision
	side   role
	next   byte
	sent   bool
}

type exporter interface {
	Export(string, int) ([]byte, error)
}

func begin(side role, client, server []byte, e exporter) (*handshake, error) {
	ss, err := e.Export(string(domain.PeerKEXExport.Prefix()), sha512.Size)
	if err != nil {
		return nil, err
	}
	defer clear(ss)
	events, ok := sha512.New().(hash.Cloner)
	if !ok || len(ss) != sha512.Size {
		return nil, ErrExchange
	}
	// Go's Extract takes secret first. RFC007 has no additional mix.
	hs, err := hkdf.Extract(sha512.New, ss, domain.PeerHandshakeSecret.Prefix())
	if err != nil {
		return nil, err
	}
	events.Write(domain.PeerTranscript.Prefix())
	addEvent(events, client, nil)
	addEvent(events, server, nil)
	return &handshake{
		events: events, secret: hs, side: side, next: responderAuth,
	}, nil
}

// Each event includes exactly one length, even when the header and
// padded plaintext are supplied separately. All inputs are bounded by
// the fixed frame sizes before reaching this function.
func addEvent(h hash.Hash, header, payload []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(header)+len(payload)))
	h.Write(n[:])
	h.Write(header)
	h.Write(payload)
}

func (h *handshake) digest() [sha512.Size]byte {
	var out [sha512.Size]byte
	h.events.Sum(out[:0])
	return out
}

func (h *handshake) discard() {
	clear(h.secret)
	*h = handshake{}
}
