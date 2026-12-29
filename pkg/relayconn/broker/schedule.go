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
	errExchange = errors.New("broker key exchange failed")
	errIdentity = errors.New("invalid broker deployment identity")
	errProof    = errors.New("invalid broker deployment proof")
	errFinished = errors.New("broker key confirmation failed")
	errTrust    = errors.New("broker deployment not approved")
	errReady    = errors.New("invalid broker readiness")
	errLimit    = errors.New("invalid broker limit")
)

// RFC006 §6.2 and RFC011 §6.1. Each checkpoint replaces the S
// entry from the start. Only the final transcript includes F.
func (c *setupChallenge) transcript(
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

type exporter interface {
	Export(string, int) ([]byte, error)
}

func extract(e exporter) ([]byte, error) {
	ss, err := e.Export(string(domain.BrokerKEXExport.Prefix()), sha512.Size)
	defer clear(ss)
	if err != nil || len(ss) != sha512.Size {
		return nil, errExchange
	}
	// Go takes secret before salt. The broker has no access mix.
	return hkdf.Extract(sha512.New, ss, domain.BrokerHandshakeSecret.Prefix())
}

func expand(key, prefix, context []byte, n int) ([]byte, error) {
	info := binary.BigEndian.AppendUint32(prefix, uint32(len(context)))
	info = append(info, context...)
	return hkdf.Expand(sha512.New, key, string(info), n)
}

func computeFinished(
	hs, prefix []byte, t [sha512.Size]byte,
) ([]byte, error) {
	key, err := expand(hs, prefix, nil, sha512.Size)
	if err != nil {
		return nil, errExchange
	}
	defer clear(key)
	m := hmac.New(sha512.New, key)
	m.Write(t[:])
	return m.Sum(nil), nil
}

type direction struct {
	redacted
	key  [chacha20poly1305.KeySize]byte
	base [chacha20poly1305.NonceSizeX]byte
}

type trafficKeys struct {
	redacted
	final    [sha512.Size]byte
	c2s, s2c direction
}

// The server predicts the exact canonical F to dispose of hs early.
// Nothing is installed unless the received F matches in its entirety.
type setupPending struct {
	redacted
	keys     *trafficKeys
	ready    *[chacha20poly1305.KeySize]byte
	f        [confirmLen]byte
	observed [6]byte
}

func (p *setupPending) discard() {
	if p == nil {
		return
	}
	if p.keys != nil {
		*p.keys = trafficKeys{}
	}
	if p.ready != nil {
		clear(p.ready[:])
	}
	*p = setupPending{}
}

func (c *setupChallenge) provisional(
	hs, client, server []byte,
) (*setupPending, error) {
	f, err := computeFinished(hs, domain.BrokerClientFinished.Prefix(),
		c.transcript(client, server, nil))
	if err != nil {
		return nil, err
	}
	defer clear(f)
	// Retain the observed tuple authenticated by this transcript.
	// The assembly and its challenge do not survive until Ready.
	p := &setupPending{
		ready:    new([chacha20poly1305.KeySize]byte),
		observed: [6]byte(c.b[headerSize:]),
	}
	putHeader(p.f[:], kindConfirm, c.id())
	copy(p.f[headerSize:], f)
	final := c.transcript(client, server, p.f[:])
	root, err := expand(hs, domain.BrokerTrafficSecret.Prefix(),
		final[:], sha512.Size)
	if err != nil {
		return nil, errExchange
	}
	defer clear(root)
	p.keys = &trafficKeys{final: final}
	for _, field := range []struct{ key, prefix, context, dst []byte }{
		{hs, domain.BrokerReady.Prefix(), final[:], p.ready[:]},
		{root, domain.BrokerC2SKey.Prefix(), nil, p.keys.c2s.key[:]},
		{root, domain.BrokerC2SNonceBase.Prefix(), nil, p.keys.c2s.base[:]},
		{root, domain.BrokerS2CKey.Prefix(), nil, p.keys.s2c.key[:]},
		{root, domain.BrokerS2CNonceBase.Prefix(), nil, p.keys.s2c.base[:]},
	} {
		v, err := expand(field.key, field.prefix, field.context, len(field.dst))
		if err != nil {
			p.discard()
			return nil, errExchange
		}
		copy(field.dst, v)
		clear(v)
	}
	return p, nil
}
