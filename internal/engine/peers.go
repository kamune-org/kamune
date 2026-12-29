package engine

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"

	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

var ErrPeers = errors.New("invalid v3 peer state")

// The last field is the exact encrypted pin table, including its nonce
// and tag. A pin mutation must reseal peers in the same transaction.
func (h storeHeader) peerAD(local, sealedPins []byte) []byte {
	ad := append(h.ad("peers", local), 1)
	return append(ad, sealedPins...)
}

// Detect changes relative to this writer's last commit. This digest is
// volatile. A prior valid image restored between opens is out of scope.
func storeImage(b *bolt.Bucket) [32]byte {
	h := sha512.New512_256()
	for _, name := range [...]string{
		"format", "id", "salt", "wrapped", "identity",
		"ed25519", "mldsa65", "pins", "peers", "services", "client",
	} {
		value := b.Get([]byte(name))
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(value)))
		_, _ = h.Write(size[:])
		_, _ = h.Write(value)
	}
	return [32]byte(h.Sum(nil))
}

func (t pinTable) covers(l *peerstate.Ledger) bool {
	for id := range l.Peers {
		found := false
		for _, pin := range t {
			if pin.identity == id {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func peerAD(b *bolt.Bucket, local attest.PublicIdentity) ([]byte, error) {
	wire, err := local.MarshalBinary()
	if err != nil {
		return nil, ErrPeers
	}
	h := storeHeader{id: b.Get([]byte("id")), salt: b.Get([]byte("salt"))}
	return h.peerAD(wire, b.Get([]byte("pins"))), nil
}

func (p pinCipher) loadPeers(
	b *bolt.Bucket, local attest.PublicIdentity, table pinTable,
) (*peerstate.Ledger, error) {
	ad, err := peerAD(b, local)
	if err != nil {
		return nil, err
	}
	raw, err := p.cipher.DecryptWithAD(b.Get([]byte("peers")), ad)
	if err != nil {
		return nil, ErrPeers
	}
	defer clear(raw)
	l, err := peerstate.Decode(local, raw)
	if err != nil || !table.covers(l) {
		l.Discard()
		return nil, ErrPeers
	}
	return l, nil
}

func (p pinCipher) savePeers(
	b *bolt.Bucket, l *peerstate.Ledger,
) error {
	ad, err := peerAD(b, l.Local)
	if err != nil {
		return err
	}
	raw, err := l.Encode()
	if err != nil {
		return err
	}
	defer clear(raw)
	return b.Put([]byte("peers"), p.cipher.EncryptWithAD(raw, ad))
}
