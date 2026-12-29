package broker

import (
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func addrPolicyV3(t testing.TB, allow bool, prefixes ...string) v3AddressPolicy {
	t.Helper()
	var networks []netip.Prefix
	for _, s := range prefixes {
		networks = append(networks, netip.MustParsePrefix(s))
	}
	cfg := v3AddressConfig{AllowPrivatePeers: allow}
	p, err := cfg.bind(serverAddrV3, networks)
	require.New(t).NoError(err)
	return p
}

func TestV3MatchDestinationEdges(t *testing.T) {
	a := require.New(t)
	for _, allow := range []bool{false, true} {
		p := addrPolicyV3(t, allow)
		for _, tc := range []struct {
			ip   string
			want bool
		}{
			{"0.0.0.0", false}, {"0.255.255.255", false}, {"1.0.0.0", true},
			{"126.255.255.255", true}, {"127.0.0.0", false}, {"127.0.0.1", false},
			{"127.255.255.255", false}, {"128.0.0.0", true},
			{"169.253.255.255", true}, {"169.254.0.0", false},
			{"169.254.255.255", false}, {"169.255.0.0", true},
			{"223.255.255.255", true}, {"224.0.0.0", false}, {"239.255.255.255", false},
			{"240.0.0.0", false}, {"255.255.255.254", false}, {"255.255.255.255", false},
			{"192.0.2.255", true}, {"198.18.0.1", true},
		} {
			for _, prefix := range []string{"", "::ffff:"} {
				peer := netip.AddrPortFrom(netip.MustParseAddr(prefix+tc.ip), 65535)
				a.Equal(tc.want, p.permits(clientAddrV3, peer), "%s", peer)
			}
		}
	}
}

func TestV3MatchPrivatePolicy(t *testing.T) {
	a := require.New(t)
	// Include both edges and adjacent addresses as self and peer.
	// No interface prefix is known in this fixture.
	type sample struct {
		ip    string
		group bool
	}
	cases := []sample{
		{"9.255.255.255", false}, {"10.0.0.0", true}, {"10.255.255.255", true}, {"11.0.0.0", false},
		{"100.63.255.255", false}, {"100.64.0.0", true}, {"100.127.255.255", true}, {"100.128.0.0", false},
		{"172.15.255.255", false}, {"172.16.0.0", true}, {"172.31.255.255", true}, {"172.32.0.0", false},
		{"192.167.255.255", false}, {"192.168.0.0", true}, {"192.168.255.255", true}, {"192.169.0.0", false},
	}
	var off v3AddressConfig
	for _, broker := range []netip.AddrPort{serverAddrV3, netip.MustParseAddrPort("10.0.0.1:3001")} {
		disabled, err := off.bind(broker, nil)
		a.NoError(err)
		enabled, err := (v3AddressConfig{AllowPrivatePeers: true}).bind(broker, nil)
		a.NoError(err)
		for _, source := range cases {
			self := netip.AddrPortFrom(netip.MustParseAddr(source.ip), 1)
			for _, dest := range cases {
				peer := netip.AddrPortFrom(netip.MustParseAddr(dest.ip), 2)
				a.Equal(!dest.group, disabled.permits(self, peer), "off %s %s", self, peer)
				a.Equal(!dest.group || source.group, enabled.permits(self, peer), "on %s %s", self, peer)
			}
		}
	}
}

func TestV3MatchEndpoints(t *testing.T) {
	a := require.New(t)
	mapped := func(ap netip.AddrPort) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom16(ap.Addr().As16()), ap.Port())
	}
	cfg := v3AddressConfig{AllowPrivatePeers: true}
	p, err := cfg.bind(mapped(serverAddrV3), nil)
	a.NoError(err)
	a.False(v3AddressPolicy{}.permits(clientAddrV3, otherAddrV3))
	for _, bad := range []netip.AddrPort{{}, netip.MustParseAddrPort("192.0.2.4:0"),
		netip.MustParseAddrPort("[2001:db8::1]:1"), netip.MustParseAddrPort("[::ffff:192.0.2.3%en0]:1")} {
		a.False(p.permits(bad, otherAddrV3))
		a.False(p.permits(clientAddrV3, bad))
		_, err := cfg.bind(bad, nil)
		a.ErrorIs(err, errV3Source)
	}
	for _, same := range []netip.AddrPort{serverAddrV3, clientAddrV3} {
		a.False(p.permits(clientAddrV3, same))
		a.False(p.permits(mapped(clientAddrV3), mapped(same)))
		a.True(p.permits(clientAddrV3, netip.AddrPortFrom(same.Addr(), same.Port()+1)))
	}
	a.True(p.permits(netip.MustParseAddrPort("[::ffff:100.64.0.1]:1"), netip.MustParseAddrPort("[::ffff:10.0.0.1]:1")))
	a.Equal("[redacted]", fmt.Sprintf("%#v", p))
}

func TestV3MatchDirectedBroadcasts(t *testing.T) {
	a := require.New(t)
	p := addrPolicyV3(t, true, "192.0.2.9/23", "192.0.2.4/25", "198.51.100.1/30",
		"203.0.113.8/31", "203.0.113.10/32", "::ffff:10.0.0.2/126", "2001:db8::/64")
	self := netip.MustParseAddrPort("172.16.0.2:55")
	for _, ip := range []string{"192.0.3.255", "192.0.2.127", "198.51.100.3", "10.0.0.3", "::ffff:192.0.2.127"} {
		a.False(p.permits(self, netip.AddrPortFrom(netip.MustParseAddr(ip), 7)), ip)
	}
	for _, ip := range []string{"192.0.2.255", "192.0.2.126", "192.0.3.254", "198.51.100.2",
		"198.51.100.7", "203.0.113.9", "203.0.113.10", "10.0.0.2"} {
		a.True(p.permits(self, netip.AddrPortFrom(netip.MustParseAddr(ip), 7)), ip)
	}
	a.Len(p.broadcasts, 4)
	for _, bad := range []netip.Prefix{{}, netip.MustParsePrefix("::ffff:192.0.2.1/95")} {
		broken, err := (v3AddressConfig{}).bind(serverAddrV3, []netip.Prefix{bad})
		a.ErrorIs(err, errV3Networks)
		a.False(broken.permits(clientAddrV3, otherAddrV3))
	}
}

func TestV3MatchNetworkSnapshot(t *testing.T) {
	a := require.New(t)
	ip := net.ParseIP("192.0.2.8")
	for _, tc := range []net.IPNet{
		{IP: ip.To4(), Mask: net.CIDRMask(25, 32)},
		{IP: ip, Mask: net.CIDRMask(25, 32)},
		{IP: ip, Mask: net.CIDRMask(121, 128)},
	} {
		prefix, err := interfacePrefixV3(&tc)
		a.NoError(err)
		known := []netip.Prefix{prefix}
		p, err := (v3AddressConfig{}).bind(serverAddrV3, known)
		a.NoError(err)
		known[0] = netip.MustParsePrefix("192.0.2.0/24")
		a.False(p.permits(clientAddrV3, netip.MustParseAddrPort("192.0.2.127:81")))
		a.True(p.permits(clientAddrV3, netip.MustParseAddrPort("192.0.2.255:81")))
	}
	for _, bad := range []net.IPNet{{}, {IP: ip, Mask: net.IPMask{255, 0, 255, 0}},
		{IP: ip.To4(), Mask: net.CIDRMask(64, 128)}, {IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(25, 32)}} {
		_, err := interfacePrefixV3(&bad)
		a.ErrorIs(err, errV3Networks)
	}
	local, err := (v3AddressConfig{}).snapshot(serverAddrV3, []netip.Prefix{netip.MustParsePrefix("192.0.2.4/26")})
	a.NoError(err)
	a.False(local.permits(clientAddrV3, netip.MustParseAddrPort("192.0.2.63:81")))
}
