package peerstate

import (
	"bytes"
	"encoding/binary"
	"maps"
	"slices"

	"github.com/kamune-org/kamune/pkg/attest"
)

const (
	headerSize = 12
	peerWidth  = attest.PublicIdentitySize + 1 + 3*8 + 32 + 64 + 1 + CheckLimit*8
	entryWidth = 24 + 1 + 32 + 8 + 3 + 4*8 + 24 + 64
)

const (
	missingBody byte = 1 << iota
	noFallback
	invalidated
)

// Check the only possible lengths using the pin count inferred from
// the outer layout, before decryption or the store's passphrase KDF.
func ValidSize(n, pins int) bool {
	if pins < 0 || pins > PeerLimit || n < headerSize {
		return false
	}
	for i := range pins + 1 {
		left := n - headerSize - i*peerWidth
		if left >= 0 && left <= SessionLimit*entryWidth && left%entryWidth == 0 {
			return true
		}
	}
	return false
}

func ledgerSize(peers, sessions int) int {
	return headerSize + peers*peerWidth + sessions*entryWidth
}

type peerEncoding struct {
	r    *Relationship
	wire []byte
}

// Encode returns an owned plaintext for immediate sealing and clearing.
func (l *Ledger) Encode() ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	peers := make([]peerEncoding, 0, len(l.Peers))
	for id, r := range l.Peers {
		wire, err := id.MarshalBinary()
		if err != nil {
			return nil, err
		}
		peers = append(peers, peerEncoding{r: r, wire: wire})
	}
	slices.SortFunc(peers, func(a, b peerEncoding) int {
		return bytes.Compare(a.wire, b.wire)
	})
	indices := make(map[attest.PublicIdentity]byte, len(peers))
	out := make([]byte, 0, ledgerSize(len(peers), len(l.Sessions)))
	out = binary.BigEndian.AppendUint64(out, uint64(l.Floor))
	out = append(out, bit(l.Uncertain, 1), byte(len(peers)))
	out = binary.BigEndian.AppendUint16(out, uint16(len(l.Sessions)))
	for i, p := range peers {
		indices[p.r.Remote] = byte(i)
		out = p.appendTo(out)
	}
	for _, id := range slices.Sorted(maps.Keys(l.Sessions)) {
		s := l.Sessions[id]
		out = s.appendTo(out, indices[s.Remote])
	}
	return out, nil
}

func bit(enabled bool, mask byte) byte {
	if enabled {
		return mask
	}
	return 0
}

func (p peerEncoding) appendTo(out []byte) []byte {
	r := p.r
	out = append(out, p.wire...)
	out = append(out, r.Version)
	out = binary.BigEndian.AppendUint64(out, r.Number)
	out = binary.BigEndian.AppendUint64(out, r.Authority)
	out = binary.BigEndian.AppendUint64(out, r.Attempts)
	out = append(out, r.Generation[:]...)
	out = append(out, r.Root[:]...)
	out = append(out, bit(r.Suspended, 1))
	for _, n := range r.Markers {
		out = binary.BigEndian.AppendUint64(out, n)
	}
	return out
}

func (s *Entry) appendTo(out []byte, peer byte) []byte {
	out = append(out, s.ID...)
	out = append(out, peer)
	out = append(out, s.Generation[:]...)
	out = binary.BigEndian.AppendUint64(out, s.Owner)
	flags := bit(s.Missing, missingBody) | bit(s.DenyFallback, noFallback) |
		bit(s.Invalidated, invalidated)
	out = append(out, byte(s.LastRole), byte(s.State), flags)
	for _, at := range [...]Stamp{s.Created, s.Attached, s.Checkpoint, s.Ended} {
		out = binary.BigEndian.AppendUint64(out, uint64(at.UTC()))
	}
	var destination [24]byte
	copy(destination[:], s.ReplacedBy)
	out = append(out, destination[:]...)
	return append(out, s.Pool[:]...)
}

// Decode validates the original state before the owner handles restart.
// local must come from the authenticated store. The owner also checks
// all remote identities against the independent pin table.
func Decode(local attest.PublicIdentity, raw []byte) (*Ledger, error) {
	if len(raw) < headerSize || raw[8] > 1 {
		return nil, ErrLedger
	}
	p, n := int(raw[9]), int(binary.BigEndian.Uint16(raw[10:]))
	if p > PeerLimit || n > SessionLimit || len(raw) != ledgerSize(p, n) {
		return nil, ErrLedger
	}
	l := NewLedger(local)
	valid := false
	defer func() {
		if !valid {
			l.Discard()
		}
	}()
	l.Floor = int64(binary.BigEndian.Uint64(raw))
	l.Uncertain = raw[8] != 0
	raw = raw[headerSize:]
	ids := make([]attest.PublicIdentity, p)
	var previous []byte
	for i := range ids {
		wire := raw[:attest.PublicIdentitySize]
		if bytes.Compare(previous, wire) >= 0 {
			return nil, ErrLedger
		}
		remote, err := attest.ParsePublicIdentity(wire)
		if err != nil {
			return nil, ErrLedger
		}
		previous, ids[i] = wire, remote
		r := new(Relationship)
		l.Peers[remote] = r
		r.Local, r.Remote = local, remote
		if err := r.readRow(raw[attest.PublicIdentitySize:peerWidth]); err != nil {
			return nil, err
		}
		raw = raw[peerWidth:]
	}
	var last ID
	for range n {
		id := ID(raw[:24])
		if id <= last || int(raw[24]) >= p {
			return nil, ErrLedger
		}
		last = id
		s := new(Entry)
		l.Sessions[id] = s
		s.ID, s.Local, s.Remote = id, local, ids[raw[24]]
		s.Version = l.Peers[s.Remote].Version
		if err := s.readRow(raw[:entryWidth]); err != nil {
			return nil, err
		}
		raw = raw[entryWidth:]
	}
	if err := l.Validate(); err != nil {
		return nil, err
	}
	valid = true
	return l, nil
}

func (r *Relationship) readRow(row []byte) error {
	r.Version = row[0]
	r.Number = binary.BigEndian.Uint64(row[1:])
	r.Authority = binary.BigEndian.Uint64(row[9:])
	r.Attempts = binary.BigEndian.Uint64(row[17:])
	copy(r.Generation[:], row[25:57])
	copy(r.Root[:], row[57:121])
	if row[121] > 1 {
		return ErrLedger
	}
	r.Suspended = row[121] == 1
	for i := range r.Markers {
		r.Markers[i] = binary.BigEndian.Uint64(row[122+i*8:])
	}
	return nil
}

func (s *Entry) readRow(row []byte) error {
	copy(s.Generation[:], row[25:57])
	s.Owner = binary.BigEndian.Uint64(row[57:])
	s.LastRole, s.State = Role(row[65]), State(row[66])
	flags := row[67]
	if flags & ^(missingBody|noFallback|invalidated) != 0 {
		return ErrLedger
	}
	s.Missing = flags&missingBody != 0
	s.DenyFallback = flags&noFallback != 0
	s.Invalidated = flags&invalidated != 0
	stamp := func(at int) Stamp {
		return FromUTC(int64(binary.BigEndian.Uint64(row[at:])))
	}
	s.Created, s.Attached = stamp(68), stamp(76)
	s.Checkpoint, s.Ended = stamp(84), stamp(92)
	if [24]byte(row[100:124]) != ([24]byte{}) {
		s.ReplacedBy = ID(row[100:124])
	}
	copy(s.Pool[:], row[124:])
	return nil
}
