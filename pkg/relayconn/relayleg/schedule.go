package relayleg

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kamune-org/kamune/internal/domain"
)

func computeMAC(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha512.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// The server event is replaced, never extended, at each checkpoint.
// These inputs have already been bounded to the two RFC009 layouts.
func transcript(c, s []byte) [sha512.Size]byte {
	h := sha512.New()
	h.Write(domain.RelayTranscript.Prefix())
	for _, event := range [][]byte{c, s} {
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

func extract(e exporter, mix []byte) ([]byte, error) {
	ss, err := e.Export(string(domain.RelayKEXExport.Prefix()), sha512.Size)
	defer clear(ss)
	if err != nil || len(ss) != sha512.Size ||
		(len(mix) != 0 && len(mix) != sha512.Size) {
		return nil, errExchange
	}
	var ikm [2 * sha512.Size]byte
	defer clear(ikm[:])
	copy(ikm[:], ss)
	copy(ikm[sha512.Size:], mix)
	// Go's Extract takes the secret before the salt.
	return hkdf.Extract(sha512.New, ikm[:sha512.Size+len(mix)],
		domain.RelayHandshakeSecret.Prefix())
}

func expand(key, prefix, ctx []byte, n int) ([]byte, error) {
	info := binary.BigEndian.AppendUint32(prefix, uint32(len(ctx)))
	info = append(info, ctx...)
	return hkdf.Expand(sha512.New, key, string(info), n)
}

func computeFinished(hs []byte, t [sha512.Size]byte) ([]byte, error) {
	key, err := expand(hs, domain.RelayServerFinished.Prefix(), nil, sha512.Size)
	if err != nil {
		return nil, errExchange
	}
	defer clear(key)
	return computeMAC(key, t[:]), nil
}

type trafficDirection struct {
	redacted
	key  [chacha20poly1305.KeySize]byte
	base [chacha20poly1305.NonceSizeX]byte
}

type trafficKeys struct {
	redacted
	final    [sha512.Size]byte
	c2s, s2c trafficDirection
}

func deriveTraffic(hs []byte, final [sha512.Size]byte) (*trafficKeys, error) {
	root, err := expand(hs, domain.RelayTrafficSecret.Prefix(),
		final[:], sha512.Size)
	if err != nil {
		return nil, errExchange
	}
	defer clear(root)
	out := &trafficKeys{final: final}
	for _, field := range []struct {
		prefix, dst []byte
	}{
		{domain.RelayC2SKey.Prefix(), out.c2s.key[:]},
		{domain.RelayC2SNonceBase.Prefix(), out.c2s.base[:]},
		{domain.RelayS2CKey.Prefix(), out.s2c.key[:]},
		{domain.RelayS2CNonceBase.Prefix(), out.s2c.base[:]},
	} {
		value, err := expand(root, field.prefix, nil, len(field.dst))
		if err != nil {
			*out = trafficKeys{}
			return nil, errExchange
		}
		copy(field.dst, value)
		clear(value)
	}
	return out, nil
}
