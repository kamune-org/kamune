package serviceaddr

import (
	"net/netip"
	"strconv"
	"strings"
)

// MaxAddress is a provisional local input and serialization budget.
// The separate MaxShared limit always applies inside invitations.
const MaxAddress = 4096

type Role byte

const (
	Relay Role = iota + 1
	Broker
)

type Source byte

const (
	Manual Source = iota + 1
	Imported
)

// Address retains a supplied constraint even if every bit is zero.
// Its canonical spelling round-trips the input. Sharing a verified
// deployment requires a separate trust decision.
type Address struct {
	key         Key
	digest      [32]byte
	constrained bool
}

func (a Address) Key() Key { return a.key }

func (a Address) Constraint() ([32]byte, bool) {
	return a.digest, a.constrained
}

const marker = "?dp=d1-"

func (a Address) String() string {
	s := a.key.String()
	if a.constrained {
		s += marker + digests.EncodeToString(a.digest[:])
	}
	return s
}

// Parse accepts aliases only for standalone entry. A caller must
// select the service independently. Only relay entry defaults to WSS.
func Parse(s string, role Role, source Source) (Address, error) {
	a, err := parse(s, MaxAddress)
	if err != nil || role != Relay && role != Broker ||
		(role == Broker) != (a.key.transport == UDP) ||
		source != Manual && source != Imported ||
		source == Imported && !a.constrained || len(a.String()) > MaxAddress {
		return Address{}, ErrEndpoint
	}
	return a, nil
}

func parse(s string, limit int) (Address, error) {
	if len(s) == 0 || len(s) > limit {
		return Address{}, ErrEndpoint
	}
	for i := range len(s) {
		if s[i] < '!' || s[i] > '~' {
			return Address{}, ErrEndpoint
		}
	}
	var a Address
	if i := strings.IndexByte(s, '?'); i >= 0 {
		raw, ok := strings.CutPrefix(s[i:], marker)
		if !ok || len(raw) != digests.EncodedLen(len(a.digest)) {
			return Address{}, ErrEndpoint
		}
		n, err := digests.Decode(a.digest[:], []byte(raw))
		if err != nil || n != len(a.digest) ||
			digests.EncodeToString(a.digest[:]) != raw {
			return Address{}, ErrEndpoint
		}
		a.constrained, s = true, s[:i]
	}
	k, err := parseRoute(s)
	if err != nil {
		return Address{}, err
	}
	a.key = k
	return a, nil
}

func parseRoute(s string) (Key, error) {
	k := Key{transport: WSS}
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		s, k.transport = rest, 0
		for i, name := range schemes {
			if strings.EqualFold(scheme, name) {
				k.transport = Transport(i)
				break
			}
		}
		if k.transport == 0 {
			return Key{}, ErrEndpoint
		}
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		if k.transport != WS && k.transport != WSS {
			return Key{}, ErrEndpoint
		}
		path := s[i:]
		s = s[:i]
		if path != "/" && path != "/ws" {
			if !validPath(path) {
				return Key{}, ErrEndpoint
			}
			// Preserve escaped bytes. Never clean or decode a route.
			k.path = strings.Clone(path)
		}
	}
	host, port, err := authority(s, k.transport)
	if err != nil {
		return Key{}, err
	}
	k.host, k.port = host, port
	return k, nil
}

func authority(s string, t Transport) (string, uint16, error) {
	var host, suffix string
	if strings.HasPrefix(s, "[") {
		i := strings.IndexByte(s, ']')
		if i < 0 {
			return "", 0, ErrEndpoint
		}
		ip, err := netip.ParseAddr(s[1:i])
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", 0, ErrEndpoint
		}
		host, suffix = ip.Unmap().String(), s[i+1:]
	} else {
		host = s
		if i := strings.IndexByte(s, ':'); i >= 0 {
			host, suffix = s[:i], s[i:]
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
	}
	if !validHost(host, t) {
		return "", 0, ErrEndpoint
	}
	port, err := parsePort(suffix, t)
	if err != nil {
		return "", 0, ErrEndpoint
	}
	return strings.Clone(host), port, nil
}

func parsePort(suffix string, t Transport) (uint16, error) {
	if suffix == "" {
		switch t {
		case WS:
			return 80, nil
		case WSS:
			return 443, nil
		case TCP, TLS, UDP:
			return 0, ErrEndpoint
		}
	}
	port, ok := strings.CutPrefix(suffix, ":")
	if !ok || len(port) == 0 || len(port) > 5 || port[0] == '0' {
		return 0, ErrEndpoint
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return 0, ErrEndpoint
	}
	return uint16(n), nil
}
