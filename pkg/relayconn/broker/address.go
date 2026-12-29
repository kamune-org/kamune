package broker

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
)

var (
	errNetworks    = errors.New("unavailable broker network information")
	errDestination = errors.New("broker match destination denied")
)

// Local configuration for one broker. No operation supplies these fields.
type addressConfig struct {
	AllowPrivatePeers bool
}

// Immutable once built. Replace on policy or network changes before
// dispatch. A missing snapshot cannot admit even a public destination.
type addressPolicy struct {
	redacted
	broadcasts map[netip.Addr]struct{}
	broker     netip.AddrPort
	private    bool
}

func normalizeEndpoint(ap netip.AddrPort) netip.AddrPort {
	ip := ap.Addr().Unmap()
	if !ip.Is4() || ap.Addr().Zone() != "" || ap.Port() == 0 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip, ap.Port())
}

// Both inputs to this test have already been normalized to IPv4.
func privatePeer(ip netip.Addr) bool {
	b := ip.As4()
	return ip.IsPrivate() || b[0] == 100 && b[1] >= 64 && b[1] < 128
}

func (p addressPolicy) permits(self, peer netip.AddrPort) bool {
	self, peer = normalizeEndpoint(self), normalizeEndpoint(peer)
	if !p.broker.IsValid() || !self.IsValid() || !peer.IsValid() ||
		peer == self || peer == p.broker {
		return false
	}
	ip := peer.Addr()
	first := ip.As4()[0]
	// 224/4 and 240/4 include multicast and limited broadcast.
	if first == 0 || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		first >= 224 {
		return false
	}
	if _, broadcast := p.broadcasts[ip]; broadcast {
		return false
	}
	return !privatePeer(ip) || p.private && privatePeer(self.Addr())
}

// Build from trusted broadcast network prefixes, never from the broker.
// Store only the directed broadcasts. No interface lookup or prefix
// scan is needed while processing a datagram.
func (cfg addressConfig) bind(
	broker netip.AddrPort, networks []netip.Prefix,
) (addressPolicy, error) {
	broker = normalizeEndpoint(broker)
	if !broker.IsValid() {
		return addressPolicy{}, errSource
	}
	p := addressPolicy{
		broker: broker, private: cfg.AllowPrivatePeers,
		broadcasts: make(map[netip.Addr]struct{}),
	}
	for _, network := range networks {
		if !network.IsValid() {
			return addressPolicy{}, errNetworks
		}
		addr, bits := network.Addr(), network.Bits()
		if addr.Is4In6() {
			if bits < 96 {
				return addressPolicy{}, errNetworks
			}
			addr, bits = addr.Unmap(), bits-96
		}
		if !addr.Is4() || bits >= 31 {
			continue
		}
		ip := addr.As4()
		host := ^uint32(0) >> bits
		binary.BigEndian.PutUint32(ip[:], binary.BigEndian.Uint32(ip[:])|host)
		p.broadcasts[netip.AddrFrom4(ip)] = struct{}{}
	}
	return p, nil
}

// A net.IPNet may use a mapped 16-byte IP with a native 32-bit mask.
// Only a 128-bit mapped prefix includes the extra 96 bits.
func interfacePrefix(n *net.IPNet) (netip.Prefix, error) {
	ip, ok := netip.AddrFromSlice(n.IP)
	ones, width := n.Mask.Size()
	if width == 32 {
		ip = ip.Unmap()
	}
	if !ok || width != ip.BitLen() {
		return netip.Prefix{}, errNetworks
	}
	return netip.PrefixFrom(ip, ones), nil
}

// Collect local broadcast information outside the reader and channel
// lock. Distinguish an empty set from incomplete interface information.
func (cfg addressConfig) snapshot(
	broker netip.AddrPort, known []netip.Prefix,
) (addressPolicy, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return addressPolicy{}, errNetworks
	}
	networks := known[:len(known):len(known)]
	for _, iface := range interfaces {
		if iface.Flags&net.FlagBroadcast == 0 ||
			iface.Flags&(net.FlagPointToPoint|net.FlagLoopback) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return addressPolicy{}, errNetworks
		}
		for _, addr := range addrs {
			n, ok := addr.(*net.IPNet)
			if !ok || n == nil {
				return addressPolicy{}, errNetworks
			}
			prefix, err := interfacePrefix(n)
			if err != nil {
				return addressPolicy{}, err
			}
			networks = append(networks, prefix)
		}
	}
	return cfg.bind(broker, networks)
}
