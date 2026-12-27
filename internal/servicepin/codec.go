package servicepin

import (
	"bytes"
	"encoding/binary"
	"maps"
	"slices"
	"strings"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

const (
	version    = 1
	headerSize = 1 + 2 + 2
	refSize    = len(Installation{})
	pinSize    = refSize + 8 + attest.PublicIdentitySize
	keyFields  = 2 + refSize
	minKey     = len("ws://a:1")
	MaxSize    = headerSize + InstallationLimit*pinSize +
		EndpointLimit*(keyFields+serviceaddr.MaxAddress)
)

// ValidSize is an outer bound before opening a sealed table. The inner
// counts and keys are checked only after authentication.
func ValidSize(n int) bool {
	return n == headerSize ||
		n >= headerSize+pinSize+keyFields+minKey && n <= MaxSize
}

func counts(n, m int) bool {
	return n <= InstallationLimit && n <= m && m <= EndpointLimit &&
		(n == 0) == (m == 0)
}

// Keys and identities have opaque representations. Only their own
// parsers can construct nonzero values. Check the relations as a whole.
func (b Book) valid() bool {
	if b.pins == nil || b.keys == nil || !counts(len(b.pins), len(b.keys)) {
		return false
	}
	seen := make(map[attest.PublicIdentity]bool, len(b.pins))
	for ref, p := range b.pins {
		if ref == (Installation{}) || p.number == 0 ||
			p.identity == (attest.PublicIdentity{}) || seen[p.identity] {
			return false
		}
		seen[p.identity] = true
	}
	used := make(map[Installation]bool, len(b.pins))
	for key, ref := range b.keys {
		if key == (serviceaddr.Key{}) || b.pins[ref].number == 0 {
			return false
		}
		used[ref] = true
	}
	return len(used) == len(b.pins)
}

type association struct {
	text string
	ref  Installation
}

// Encode is for the protected local store only. Sort by actual key
// bytes independently of the length prefix.
func (b Book) Encode() ([]byte, error) {
	if !b.valid() {
		return nil, ErrTable
	}
	size := headerSize + len(b.pins)*pinSize
	associations := make([]association, 0, len(b.keys))
	for k, ref := range b.keys {
		text := k.String()
		size += keyFields + len(text)
		associations = append(associations, association{text, ref})
	}
	slices.SortFunc(associations, func(a, b association) int {
		return strings.Compare(a.text, b.text)
	})
	out := make([]byte, 1, size)
	out[0] = version
	out = binary.BigEndian.AppendUint16(out, uint16(len(b.pins)))
	out = binary.BigEndian.AppendUint16(out, uint16(len(b.keys)))
	refs := slices.SortedFunc(maps.Keys(b.pins), func(a, b Installation) int {
		return bytes.Compare(a[:], b[:])
	})
	for _, ref := range refs {
		p := b.pins[ref]
		wire, err := p.identity.MarshalBinary()
		if err != nil {
			return nil, ErrTable
		}
		out = append(out, ref[:]...)
		out = binary.BigEndian.AppendUint64(out, p.number)
		out = append(out, wire...)
	}
	for _, entry := range associations {
		out = binary.BigEndian.AppendUint16(out, uint16(len(entry.text)))
		out = append(out, entry.text...)
		out = append(out, entry.ref[:]...)
	}
	return out, nil
}

// Decode accepts exactly one canonical image. Structural validation
// cannot authenticate the table or detect restoration of an old image.
func Decode(raw []byte) (Book, error) {
	if !ValidSize(len(raw)) || raw[0] != version {
		return Book{}, ErrTable
	}
	n := int(binary.BigEndian.Uint16(raw[1:]))
	m := int(binary.BigEndian.Uint16(raw[3:]))
	raw = raw[headerSize:]
	if !counts(n, m) || len(raw) < n*pinSize+m*(keyFields+minKey) ||
		len(raw) > n*pinSize+m*(keyFields+serviceaddr.MaxAddress) {
		return Book{}, ErrTable
	}
	b := New()
	var last Installation
	for range n {
		ref := Installation(raw[:refSize])
		if bytes.Compare(last[:], ref[:]) >= 0 {
			return Book{}, ErrTable
		}
		number := binary.BigEndian.Uint64(raw[refSize:])
		id, err := attest.ParsePublicIdentity(raw[refSize+8 : pinSize])
		if err != nil {
			return Book{}, ErrTable
		}
		b.pins[ref] = pin{identity: id, number: number}
		last, raw = ref, raw[pinSize:]
	}
	var previous string
	for range m {
		if len(raw) < keyFields {
			return Book{}, ErrTable
		}
		size := int(binary.BigEndian.Uint16(raw))
		if size > serviceaddr.MaxAddress || len(raw) < size+keyFields {
			return Book{}, ErrTable
		}
		text := string(raw[2 : 2+size])
		key, err := serviceaddr.ParseKey(text)
		if err != nil || text <= previous {
			return Book{}, ErrTable
		}
		b.keys[key] = Installation(raw[2+size : size+keyFields])
		previous, raw = text, raw[size+keyFields:]
	}
	if len(raw) != 0 || !b.valid() {
		return Book{}, ErrTable
	}
	return b, nil
}
