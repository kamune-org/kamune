package peer

import (
	"encoding/binary"
	"errors"
)

const (
	maxIdentifier   = 64
	maxOffers       = 64
	maxVersions     = 16
	maxAnnouncement = 8192
)

var (
	ErrCapabilities       = errors.New("invalid peer capability advertisement")
	ErrAdvertisementSpent = errors.New("peer advertisement already spent")
	ErrExtension          = errors.New("invalid peer extension message")
	ErrUnselected         = errors.New("peer extension version not selected")
	ErrMessageType        = errors.New("unknown peer extension message type")
)

// Compare the original complete ASCII name, including every namespace
// label. DNS, normalization and case conversion play no role.
func validIdentifier(id string) bool {
	if len(id) < 3 || len(id) > maxIdentifier {
		return false
	}
	start, dot := 0, false
	for i := range len(id) {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
		case c == '-':
			if i == start {
				return false
			}
		case c == '.':
			if i == start || id[i-1] == '-' {
				return false
			}
			start = i + 1
			dot = true
		default:
			return false
		}
	}
	return dot && start < len(id) && id[len(id)-1] != '-'
}

type offer struct {
	id       string
	versions []uint16
}

// nil means absent. A non-nil, zero-entry list explicitly advertises
// no features and has a one-byte encoding.
type advertisement []offer

func (list advertisement) encode() ([]byte, error) {
	if list == nil || len(list) > maxOffers {
		return nil, ErrCapabilities
	}
	n := 1
	var prev string
	for _, f := range list {
		if !validIdentifier(f.id) || f.id <= prev ||
			len(f.versions) == 0 || len(f.versions) > maxVersions {
			return nil, ErrCapabilities
		}
		prev = f.id
		var last uint16
		for _, v := range f.versions {
			if v <= last {
				return nil, ErrCapabilities
			}
			last = v
		}
		n += 2 + len(f.id) + 2*len(f.versions)
	}
	if n > maxAnnouncement {
		return nil, ErrCapabilities
	}
	out := make([]byte, 1, n)
	out[0] = byte(len(list))
	for _, f := range list {
		out = append(out, byte(len(f.id)))
		out = append(out, f.id...)
		out = append(out, byte(len(f.versions)))
		for _, v := range f.versions {
			out = binary.BigEndian.AppendUint16(out, v)
		}
	}
	return out, nil
}

func parseAdvertisement(raw []byte) (advertisement, error) {
	// Shortest entry has a three-byte name, two one-byte lengths and
	// one two-byte version. Check the whole count before allocating.
	if len(raw) == 0 || len(raw) > maxAnnouncement || raw[0] > maxOffers ||
		7*int(raw[0]) > len(raw)-1 {
		return nil, ErrCapabilities
	}
	list := make(advertisement, int(raw[0]))
	raw = raw[1:]
	var prev string
	for i := range list {
		if len(raw) < 7 {
			return nil, ErrCapabilities
		}
		n := int(raw[0])
		if n > maxIdentifier || len(raw) < n+2 {
			return nil, ErrCapabilities
		}
		id := string(raw[1 : n+1])
		count := int(raw[n+1])
		raw = raw[n+2:]
		if !validIdentifier(id) || id <= prev || count == 0 || count > maxVersions ||
			2*count > len(raw) {
			return nil, ErrCapabilities
		}
		versions := make([]uint16, count)
		var last uint16
		for j := range versions {
			v := binary.BigEndian.Uint16(raw)
			if v <= last {
				return nil, ErrCapabilities
			}
			versions[j] = v
			last = v
			raw = raw[2:]
		}
		list[i] = offer{id: id, versions: versions}
		prev = id
	}
	if len(raw) != 0 {
		return nil, ErrCapabilities
	}
	return list, nil
}

func highest(left, right []uint16) uint16 {
	for i, j := len(left)-1, len(right)-1; i >= 0 && j >= 0; {
		switch {
		case left[i] > right[j]:
			i--
		case left[i] < right[j]:
			j--
		default:
			return left[i]
		}
	}
	return 0
}

func selectVersions(local, remote advertisement) map[string]uint16 {
	if local == nil || remote == nil {
		return nil
	}
	selected := make(map[string]uint16)
	for i, j := 0, 0; i < len(local) && j < len(remote); {
		l, r := local[i], remote[j]
		switch {
		case l.id < r.id:
			i++
		case l.id > r.id:
			j++
		default:
			if v := highest(l.versions, r.versions); v != 0 {
				selected[l.id] = v
			}
			i++
			j++
		}
	}
	return selected
}

type extension struct {
	id            string
	payload       []byte
	version, kind uint16
}

func (e extension) encode() ([]byte, error) {
	if !validIdentifier(e.id) || e.version == 0 || e.kind == 0 {
		return nil, ErrExtension
	}
	header := 5 + len(e.id)
	if len(e.payload) > maxPlaintext-header {
		return nil, ErrTooLarge
	}
	out := make([]byte, 1, header+len(e.payload))
	out[0] = byte(len(e.id))
	out = append(out, e.id...)
	out = binary.BigEndian.AppendUint16(out, e.version)
	out = binary.BigEndian.AppendUint16(out, e.kind)
	return append(out, e.payload...), nil
}

// The remainder is exactly the payload. Its storage belongs to the
// authenticated record. A feature never receives another route's data.
func parseExtension(raw []byte) (extension, error) {
	if len(raw) < 8 || len(raw) > maxPlaintext {
		return extension{}, ErrExtension
	}
	n := int(raw[0])
	if n > maxIdentifier || len(raw) < 5+n {
		return extension{}, ErrExtension
	}
	e := extension{
		id: string(raw[1 : 1+n]), version: binary.BigEndian.Uint16(raw[1+n:]),
		kind: binary.BigEndian.Uint16(raw[3+n:]), payload: raw[5+n:],
	}
	if !validIdentifier(e.id) || e.version == 0 || e.kind == 0 {
		return extension{}, ErrExtension
	}
	return e, nil
}
