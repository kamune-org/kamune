package engine

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"

	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/enigma"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// The sealed table reveals a count through its length. Slots are never reused.
const (
	maxPins     = 32
	contactSize = len(peerpin.Contact{})
	entrySize   = contactSize + 8 + attest.PublicIdentitySize
)

var (
	ErrPins     = errors.New("invalid v3 peer pin table")
	ErrPinLimit = errors.New("v3 peer pin table full")
)

func validPinSize(n int) bool {
	const minSize = overhead + 1
	return n >= minSize && n <= minSize+maxPins*entrySize &&
		(n-minSize)%entrySize == 0
}

func (h storeHeader) pinAD(local []byte) []byte {
	// ad builds a fresh buffer. No Bolt-backed slices survive the view.
	return append(h.ad("pins", local), 1)
}

type pinCipher struct {
	cipher *enigma.Enigma
	ad     []byte
}

type peerPin struct {
	identity attest.PublicIdentity
	contact  peerpin.Contact
	number   uint64
}

type pinTable []peerPin

func (t pinTable) find(c peerpin.Contact) (int, bool) {
	return slices.BinarySearchFunc(t, c, func(p peerPin, c peerpin.Contact) int {
		return bytes.Compare(p.contact[:], c[:])
	})
}

// Session and pairing rights follow the full identity. No two local
// contacts may address the same relationship.
func (t pinTable) contains(id attest.PublicIdentity) bool {
	for i := range t {
		if t[i].identity == id {
			return true
		}
	}
	return false
}

// Stage in a new slice. In particular, an aborted incognito enrollment
// must not move elements of the currently committed table.
func (t pinTable) insert(pin peerPin) (pinTable, error) {
	at, ok := t.find(pin.contact)
	if ok || t.contains(pin.identity) {
		return nil, peerpin.ErrChanged
	}
	if len(t) >= maxPins {
		return nil, ErrPinLimit
	}
	result := make(pinTable, len(t)+1)
	copy(result, t[:at])
	result[at] = pin
	copy(result[at+1:], t[at:])
	return result, nil
}

func (p pinCipher) load(
	b *bolt.Bucket, local attest.PublicIdentity,
) (pinTable, error) {
	wire, err := local.MarshalBinary()
	if err != nil {
		return nil, ErrPins
	}
	h := storeHeader{id: b.Get([]byte("id")), salt: b.Get([]byte("salt"))}
	if !bytes.Equal(p.ad, h.pinAD(wire)) {
		return nil, ErrPins
	}
	raw, err := p.cipher.DecryptWithAD(b.Get([]byte("pins")), p.ad)
	if err != nil {
		return nil, ErrPins
	}
	defer clear(raw)
	return parsePins(raw, local)
}

func parsePins(raw []byte, local attest.PublicIdentity) (pinTable, error) {
	if len(raw) == 0 || raw[0] > maxPins ||
		len(raw) != 1+int(raw[0])*entrySize {
		return nil, ErrPins
	}
	table := make(pinTable, int(raw[0]))
	raw = raw[1:]
	var previous peerpin.Contact
	for i := range table {
		contact := peerpin.Contact(raw[:contactSize])
		revision := binary.BigEndian.Uint64(raw[contactSize:])
		if bytes.Compare(previous[:], contact[:]) >= 0 || revision == 0 {
			return nil, ErrPins
		}
		id, err := attest.ParsePublicIdentity(raw[contactSize+8 : entrySize])
		if err != nil || id == local || table[:i].contains(id) {
			return nil, ErrPins
		}
		table[i] = peerPin{identity: id, contact: contact, number: revision}
		previous = contact
		raw = raw[entrySize:]
	}
	return table, nil
}

func (p pinCipher) save(b *bolt.Bucket, table pinTable) error {
	raw := make([]byte, 1+len(table)*entrySize)
	defer clear(raw)
	raw[0] = byte(len(table))
	dst := raw[1:]
	for _, entry := range table {
		wire, err := entry.identity.MarshalBinary()
		if err != nil {
			return err
		}
		copy(dst, entry.contact[:])
		binary.BigEndian.PutUint64(dst[contactSize:], entry.number)
		copy(dst[contactSize+8:], wire)
		dst = dst[entrySize:]
	}
	sealed := p.cipher.EncryptWithAD(raw, p.ad)
	return b.Put([]byte("pins"), sealed)
}
