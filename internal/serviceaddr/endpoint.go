// Package serviceaddr checks the canonical nested address shared by
// RFC009, RFC010 and RFC011. It performs no DNS lookup or enrollment.
// Discovery and manually entered addresses have different input rules.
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

// An imported deployment digest is a constraint, never proof of trust.
// Keep the escaped path intact. An empty WebSocket path denotes /ws.
type Endpoint struct {
	host, path string
	digest     [32]byte
	port       uint16
	transport  Transport
}

func (e Endpoint) Transport() Transport { return e.transport }
func (e Endpoint) Digest() [32]byte     { return e.digest }

// The zero value is invalid. Only ParseShared constructs endpoints.
func (e Endpoint) String() string {
	if e.transport == 0 || int(e.transport) >= len(schemes) {
		return ""
	}
	address := net.JoinHostPort(e.host, strconv.Itoa(int(e.port)))
	return schemes[e.transport] + "://" + address + e.path +
		"?dp=d1-" + digests.EncodeToString(e.digest[:])
}

func ParseShared(s string) (Endpoint, error) {
	if len(s) == 0 || len(s) > MaxShared {
		return Endpoint{}, ErrEndpoint
	}
	for i := range len(s) {
		if s[i] < '!' || s[i] > '~' {
			return Endpoint{}, ErrEndpoint
		}
	}
	address, raw, ok := strings.Cut(s, "?dp=d1-")
	if !ok || len(raw) != 52 {
		return Endpoint{}, ErrEndpoint
	}
	var e Endpoint
	n, err := digests.Decode(e.digest[:], []byte(raw))
	if err != nil || n != len(e.digest) {
		return Endpoint{}, ErrEndpoint
	}
	scheme, rest, ok := strings.Cut(address, "://")
	if !ok || scheme == "" {
		return Endpoint{}, ErrEndpoint
	}
	for i, name := range schemes {
		if scheme == name {
			e.transport = Transport(i)
			break
		}
	}
	if e.transport == 0 {
		return Endpoint{}, ErrEndpoint
	}
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		e.path = rest[slash:]
		rest = rest[:slash]
		if (e.transport != WS && e.transport != WSS) || !validPath(e.path) {
			return Endpoint{}, ErrEndpoint
		}
	}
	host, port, err := net.SplitHostPort(rest)
	if err != nil || !validHost(host, e.transport) {
		return Endpoint{}, ErrEndpoint
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return Endpoint{}, ErrEndpoint
	}
	e.host, e.port = host, uint16(number)
	// Also checks brackets, decimal spelling and unused Base32 bits.
	if e.String() != s {
		return Endpoint{}, ErrEndpoint
	}
	return e, nil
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
