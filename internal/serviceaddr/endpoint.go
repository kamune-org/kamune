// Package serviceaddr parses service addresses for RFC009–RFC011.
// An endpoint and its constraints provide no authority to enroll,
// replace or approve an installation. Parsing performs no DNS lookup.
package serviceaddr

import (
	"encoding/base32"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

const MaxShared = 512

type Transport byte

const (
	TCP Transport = 0x01
	TLS Transport = 0x02
	WS  Transport = 0x03
	WSS Transport = 0x04
	UDP Transport = 0x05
)

var (
	ErrEndpoint = errors.New("invalid shared service address")
	schemes     = [...]string{
		TCP: "tcp", TLS: "tls", WS: "ws", WSS: "wss", UDP: "udp",
	}
	digests = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").
		WithPadding(base32.NoPadding)
)

// Key identifies the exact routed endpoint independently of a pin.
// Use only the canonical, query-free spelling for stored associations.
type Key struct {
	host, path string
	port       uint16
	transport  Transport
}

func (k Key) Transport() Transport { return k.transport }

func (k Key) String() string {
	if k.transport == 0 {
		return ""
	}
	address := net.JoinHostPort(k.host, strconv.Itoa(int(k.port)))
	return schemes[k.transport] + "://" + address + k.path
}

func ParseKey(s string) (Key, error) {
	a, err := parse(s, MaxAddress)
	if err != nil || a.constrained || a.key.String() != s {
		return Key{}, ErrEndpoint
	}
	return a.key, nil
}

// Endpoint is the strict, bounded RFC010 invitation form. Only
// ParseShared constructs a nonzero value. A standalone discovery
// address cannot supply a missing digest to an invitation.
type Endpoint struct {
	address Address
}

func (e Endpoint) Transport() Transport { return e.address.key.transport }
func (e Endpoint) Digest() [32]byte     { return e.address.digest }
func (e Endpoint) String() string       { return e.address.String() }
func (e Endpoint) Address() Address     { return e.address }

// Shared attaches a verified deployment fingerprint to this exact
// route. A preexisting constraint, even all zeroes, must still agree.
// This conversion neither chooses a route nor grants trust.
func (a Address) Shared(verified [32]byte) (Endpoint, error) {
	if a.key == (Key{}) || a.constrained && a.digest != verified {
		return Endpoint{}, ErrEndpoint
	}
	a.digest, a.constrained = verified, true
	return ParseShared(a.String())
}

func ParseShared(s string) (Endpoint, error) {
	a, err := parse(s, MaxShared)
	if err != nil || !a.constrained || a.String() != s {
		return Endpoint{}, ErrEndpoint
	}
	return Endpoint{address: a}, nil
}

func validHost(host string, transport Transport) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && ip.Unmap().String() == host &&
			(transport != UDP || ip.Is4())
	}
	// As in relayconn, never pass a noncanonical numeric address
	// through as a name. Validate A-labels without mapping spelling.
	for label := range strings.SplitSeq(host, ".") {
		if !validLabel(label) {
			return false
		}
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	return strings.Trim(last, "0123456789") != ""
}

func validLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 ||
		label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' {
			continue
		}
		return false
	}
	if !strings.HasPrefix(label, "xn--") {
		return true
	}
	u, err := idna.Registration.ToUnicode(label)
	if err != nil || u == label {
		return false
	}
	canonical, err := idna.Registration.ToASCII(u)
	return err == nil && canonical == label
}
