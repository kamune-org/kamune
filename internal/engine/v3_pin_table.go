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

// One sealed table, with a visible count through its length. This is an
// enrollment-only prototype. No revision can be replaced or deleted.
const (
	v3MaxPins     = 32
	v3ContactSize = len(peerpin.Contact{})
	v3EntrySize   = v3ContactSize + 8 + attest.PublicIdentitySize
)

var (
	ErrV3Pins     = errors.New("invalid v3 peer pin table")
	ErrV3PinLimit = errors.New("v3 peer pin table full")
)

func validV3PinSize(n int) bool {
	const minSize = v3Overhead + 1
	return n >= minSize && n <= minSize+v3MaxPins*v3EntrySize &&
		(n-minSize)%v3EntrySize == 0
}

func (h v3Header) pinAD(local []byte) []byte {
	// ad builds a fresh buffer. No Bolt-backed slices survive the view.
	return append(h.ad("pins", local), 1)
}

type v3PinCipher struct {
	cipher *enigma.Enigma
	ad     []byte
}

type v3Pin struct {
	identity attest.PublicIdentity
	contact  peerpin.Contact
}

type v3PinTable []v3Pin

func (t v3PinTable) find(c peerpin.Contact) (int, bool) {
	return slices.BinarySearchFunc(t, c, func(p v3Pin, c peerpin.Contact) int {
		return bytes.Compare(p.contact[:], c[:])
	})
}

// Session and pairing rights follow the full identity. No two local
// contacts may address the same relationship.
func (t v3PinTable) contains(id attest.PublicIdentity) bool {
	for i := range t {
		if t[i].identity == id {
			return true
		}
	}
	return false
}

// Stage in a new slice. In particular, an aborted incognito enrollment
// must not move elements of the currently committed table.
func (t v3PinTable) insert(pin v3Pin) (v3PinTable, error) {
	at, ok := t.find(pin.contact)
	if ok || t.contains(pin.identity) {
		return nil, peerpin.ErrChanged
	}
	if len(t) >= v3MaxPins {
		return nil, ErrV3PinLimit
	}
	result := make(v3PinTable, len(t)+1)
	copy(result, t[:at])
	result[at] = pin
	copy(result[at+1:], t[at:])
	return result, nil
}

func (p v3PinCipher) load(
	b *bolt.Bucket, local attest.PublicIdentity,
) (v3PinTable, error) {
	wire, err := local.MarshalBinary()
	if err != nil {
		return nil, ErrV3Pins
	}
	h := v3Header{id: b.Get([]byte("id")), salt: b.Get([]byte("salt"))}
	if !bytes.Equal(p.ad, h.pinAD(wire)) {
		return nil, ErrV3Pins
	}
	raw, err := p.cipher.DecryptWithAD(b.Get([]byte("pins")), p.ad)
	if err != nil {
		return nil, ErrV3Pins
	}
	defer clear(raw)
	return parseV3Pins(raw, local)
}

func parseV3Pins(raw []byte, local attest.PublicIdentity) (v3PinTable, error) {
	if len(raw) == 0 || raw[0] > v3MaxPins ||
		len(raw) != 1+int(raw[0])*v3EntrySize {
		return nil, ErrV3Pins
	}
	table := make(v3PinTable, int(raw[0]))
	raw = raw[1:]
	var previous peerpin.Contact
	for i := range table {
		contact := peerpin.Contact(raw[:v3ContactSize])
		revision := binary.BigEndian.Uint64(raw[v3ContactSize:])
		if bytes.Compare(previous[:], contact[:]) >= 0 || revision != 1 {
			return nil, ErrV3Pins
		}
		id, err := attest.ParsePublicIdentity(raw[v3ContactSize+8 : v3EntrySize])
		if err != nil || id == local || table[:i].contains(id) {
			return nil, ErrV3Pins
		}
		table[i] = v3Pin{identity: id, contact: contact}
		previous = contact
		raw = raw[v3EntrySize:]
	}
	return table, nil
}

func (p v3PinCipher) save(b *bolt.Bucket, table v3PinTable) error {
	raw := make([]byte, 1+len(table)*v3EntrySize)
	defer clear(raw)
	raw[0] = byte(len(table))
	dst := raw[1:]
	for _, entry := range table {
		wire, err := entry.identity.MarshalBinary()
		if err != nil {
			return err
		}
		copy(dst, entry.contact[:])
		binary.BigEndian.PutUint64(dst[v3ContactSize:], 1)
		copy(dst[v3ContactSize+8:], wire)
		dst = dst[v3EntrySize:]
	}
	sealed := p.cipher.EncryptWithAD(raw, p.ad)
	return b.Put([]byte("pins"), sealed)
}
