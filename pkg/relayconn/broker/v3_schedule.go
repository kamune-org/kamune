package broker

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kamune-org/kamune/internal/domain"
)

var (
	errV3Exchange = errors.New("broker key exchange failed")
	errV3Identity = errors.New("invalid broker deployment identity")
	errV3Proof    = errors.New("invalid broker deployment proof")
	errV3Finished = errors.New("broker key confirmation failed")
	errV3Trust    = errors.New("broker deployment not approved")
	errV3Ready    = errors.New("invalid broker readiness")
	errV3Limit    = errors.New("invalid broker limit")
)

// RFC006 §6.2 and RFC011 §6.1. Each checkpoint replaces the S
// entry from the start. Only the final transcript includes F.
func (c *v3Challenge) transcript(
	client, server, confirm []byte,
) [sha512.Size]byte {
	h := sha512.New()
	h.Write(domain.BrokerTranscript.Prefix())
	for _, event := range [][]byte{c.p[:], c.b[:], client, server, confirm} {
		if event == nil {
			continue
		}
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(event)))
		h.Write(n[:])
		h.Write(event)
	}
	return [sha512.Size]byte(h.Sum(nil))
}

type v3Exporter interface {
	Export(string, int) ([]byte, error)
}

func extractV3(e v3Exporter) ([]byte, error) {
	ss, err := e.Export(string(domain.BrokerKEXExport.Prefix()), sha512.Size)
	defer clear(ss)
	if err != nil || len(ss) != sha512.Size {
		return nil, errV3Exchange
	}
	// Go takes secret before salt. The broker has no access mix.
	return hkdf.Extract(sha512.New, ss, domain.BrokerHandshakeSecret.Prefix())
}

func expandV3(key, prefix, context []byte, n int) ([]byte, error) {
	info := binary.BigEndian.AppendUint32(prefix, uint32(len(context)))
	info = append(info, context...)
	return hkdf.Expand(sha512.New, key, string(info), n)
}

func finishedV3(
	hs, prefix []byte, t [sha512.Size]byte,
) ([]byte, error) {
	key, err := expandV3(hs, prefix, nil, sha512.Size)
	if err != nil {
		return nil, errV3Exchange
	}
	defer clear(key)
	m := hmac.New(sha512.New, key)
	m.Write(t[:])
	return m.Sum(nil), nil
}

type v3Direction struct {
	v3Redacted
	key  [chacha20poly1305.KeySize]byte
	base [chacha20poly1305.NonceSizeX]byte
}

type v3Traffic struct {
	v3Redacted
	final    [sha512.Size]byte
	c2s, s2c v3Direction
}

// The server predicts the exact canonical F to dispose of hs early.
// Nothing is installed unless the received F matches in its entirety.
type v3Pending struct {
	v3Redacted
	keys     *v3Traffic
	ready    *[chacha20poly1305.KeySize]byte
	f        [v3ConfirmLen]byte
	observed [6]byte
}

func (p *v3Pending) discard() {
	if p == nil {
		return
	}
	if p.keys != nil {
		*p.keys = v3Traffic{}
	}
	if p.ready != nil {
		clear(p.ready[:])
	}
	*p = v3Pending{}
}

func (c *v3Challenge) provisional(
	hs, client, server []byte,
) (*v3Pending, error) {
	f, err := finishedV3(hs, domain.BrokerClientFinished.Prefix(),
		c.transcript(client, server, nil))
	if err != nil {
		return nil, err
	}
	defer clear(f)
	// Retain the observed tuple authenticated by this transcript.
	// The assembly and its challenge do not survive until Ready.
	p := &v3Pending{
		ready:    new([chacha20poly1305.KeySize]byte),
		observed: [6]byte(c.b[v3Header:]),
	}
	putHeaderV3(p.f[:], v3Confirm, c.id())
	copy(p.f[v3Header:], f)
	final := c.transcript(client, server, p.f[:])
	root, err := expandV3(hs, domain.BrokerTrafficSecret.Prefix(),
		final[:], sha512.Size)
	if err != nil {
		return nil, errV3Exchange
	}
	defer clear(root)
	p.keys = &v3Traffic{final: final}
	for _, field := range []struct{ key, prefix, context, dst []byte }{
		{hs, domain.BrokerReady.Prefix(), final[:], p.ready[:]},
		{root, domain.BrokerC2SKey.Prefix(), nil, p.keys.c2s.key[:]},
		{root, domain.BrokerC2SNonceBase.Prefix(), nil, p.keys.c2s.base[:]},
		{root, domain.BrokerS2CKey.Prefix(), nil, p.keys.s2c.key[:]},
		{root, domain.BrokerS2CNonceBase.Prefix(), nil, p.keys.s2c.base[:]},
	} {
		v, err := expandV3(field.key, field.prefix, field.context, len(field.dst))
		if err != nil {
			p.discard()
			return nil, errV3Exchange
		}
		copy(field.dst, v)
		clear(v)
	}
	return p, nil
}
