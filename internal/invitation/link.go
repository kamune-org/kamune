package invitation

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/kamune-org/kamune/internal/serviceaddr"
)

const (
	prefix      = "kamune://invite/"
	linkFormat  = 0x01
	peerVersion = 0x03
	fixedSize   = 101
	maxPayload  = fixedSize + serviceaddr.MaxShared
	maxLink     = len(prefix) + (maxPayload*8+5)/6
)

var (
	ErrLink = errors.New("invalid invitation link")
	baseURL = base64.RawURLEncoding.Strict()
)

// Keep both the token and the complete link out of diagnostics. Even
// an invalid or expired invitation may still be sensitive elsewhere.
type secret struct{}

func (secret) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[redacted]"))
}

func (secret) LogValue() slog.Value { return slog.StringValue("[redacted]") }

func (secret) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

type token struct {
	secret
	raw [32]byte
}

// Issue only after verifying the selected service and role. A failed
// attempt cannot supply the token for the next invitation.
func freshToken() (token, error) {
	var t token
	if _, err := io.ReadFull(rand.Reader, t.raw[:]); err != nil {
		clear(t.raw[:])
		return token{}, err
	}
	if t.raw == ([32]byte{}) {
		return token{}, ErrLink
	}
	return t, nil
}

type payload struct {
	secret
	endpoint serviceaddr.Endpoint
	window   lifetime
	instance [16]byte
	ticket   token
	inviter  [32]byte
}

func (p *payload) discard() { *p = payload{} }

func (p *payload) validate() error {
	if p.instance == ([16]byte{}) || p.ticket.raw == ([32]byte{}) {
		return ErrLink
	}
	if !p.window.valid() {
		return ErrLifetime
	}
	return nil
}

func (p *payload) encode() ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	address := p.endpoint.String()
	if len(address) == 0 || len(address) > serviceaddr.MaxShared {
		return nil, ErrLink
	}
	b := make([]byte, 0, fixedSize+len(address))
	b = append(b, linkFormat, peerVersion, byte(p.endpoint.Transport()))
	b = binary.BigEndian.AppendUint16(b, uint16(len(address)))
	b = append(b, address...)
	b = append(b, p.instance[:]...)
	b = append(b, p.ticket.raw[:]...)
	b = append(b, p.inviter[:]...)
	b = binary.BigEndian.AppendUint64(b, p.window.created)
	return binary.BigEndian.AppendUint64(b, p.window.expiry), nil
}

// Decode structure only. Do not use the fields for redemption without
// starting a local deadline and applying the separate trust checks.
func decodePayload(raw []byte) (payload, error) {
	if len(raw) <= fixedSize || len(raw) > maxPayload ||
		raw[0] != linkFormat || raw[1] != peerVersion {
		return payload{}, ErrLink
	}
	n := int(binary.BigEndian.Uint16(raw[3:5]))
	if n != len(raw)-fixedSize {
		return payload{}, ErrLink
	}
	endpoint, err := serviceaddr.ParseShared(string(raw[5 : 5+n]))
	if err != nil || endpoint.Transport() != serviceaddr.Transport(raw[2]) {
		return payload{}, ErrLink
	}
	b := raw[5+n:]
	p := payload{
		endpoint: endpoint, instance: [16]byte(b[:16]),
		ticket:  token{raw: [32]byte(b[16:48])},
		inviter: [32]byte(b[48:80]),
		window: lifetime{
			created: binary.BigEndian.Uint64(b[80:88]),
			expiry:  binary.BigEndian.Uint64(b[88:96]),
		},
	}
	if err := p.validate(); err != nil {
		p.discard()
		return payload{}, err
	}
	return p, nil
}

// Structural serialization is private. A service owner still has to
// authorize each share against the live accepted listener and timer.
func (p *payload) link() (string, error) {
	b, err := p.encode()
	if err != nil {
		return "", err
	}
	defer clear(b)
	return prefix + baseURL.EncodeToString(b), nil
}

func parseLink(s string, at instant) (payload, *deadline, error) {
	if len(s) > maxLink || len(s) < len(prefix)+baseURL.EncodedLen(fixedSize+1) ||
		!strings.HasPrefix(s, prefix) {
		return payload{}, nil, ErrLink
	}
	encoded := s[len(prefix):]
	// Go's strict decoder still skips newlines. No alternate spelling
	// of the invitation is allowed, including nonzero unused bits.
	if strings.ContainsAny(encoded, "\r\n") {
		return payload{}, nil, ErrLink
	}
	var raw [maxPayload]byte
	defer clear(raw[:])
	n, err := baseURL.Decode(raw[:], []byte(encoded))
	if err != nil {
		return payload{}, nil, ErrLink
	}
	p, err := decodePayload(raw[:n])
	if err != nil {
		return payload{}, nil, err
	}
	canonical, err := p.link()
	if err != nil || canonical != s {
		p.discard()
		return payload{}, nil, ErrLink
	}
	d, err := startDeadline(p.window, at)
	if err == nil {
		err = d.bind(at, p.instance, p.window.expiry)
	}
	if err != nil {
		p.discard()
		return payload{}, nil, err
	}
	return p, d, nil
}
