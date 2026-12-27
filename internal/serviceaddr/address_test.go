package serviceaddr

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStandaloneAssociations(t *testing.T) {
	a := require.New(t)
	for _, tt := range []struct {
		role           Role
		raw, canonical string
	}{
		{Relay, "Relay.Example.", "wss://relay.example:443"},
		{Relay, "WSS://Relay:443/ws", "wss://relay:443"},
		{Relay, "relay/", "wss://relay:443"},
		{Relay, "ws://relay", "ws://relay:80"},
		{Relay, "ws://A.:321//a%3F%23%25/", "ws://a:321//a%3F%23%25/"},
		{Relay, "WS://XN--BCHER-KVA.Example./%00", "ws://xn--bcher-kva.example:80/%00"},
		{Relay, "[::ffff:192.0.2.1]", "wss://192.0.2.1:443"},
		{Relay, "tls://[2001:0DB8:0::1]:443", "tls://[2001:db8::1]:443"},
		{Relay, "tcp://127.0.0.1.:65535", "tcp://127.0.0.1:65535"},
		{Broker, "UDP://[::ffff:192.0.2.1]:1", "udp://192.0.2.1:1"},
		{Broker, "udp://Broker.Example.:3000", "udp://broker.example:3000"},
	} {
		plain, err := Parse(tt.raw, tt.role, Manual)
		a.NoError(err, tt.raw)
		a.Equal(tt.canonical, plain.String())
		a.Equal(tt.canonical, plain.Key().String())
		digest, set := plain.Constraint()
		a.False(set)
		a.Zero(digest)
		key, err := ParseKey(tt.canonical)
		a.NoError(err)
		a.Equal(plain.Key(), key)
		_, err = ParseKey(tt.raw)
		a.ErrorIs(err, ErrEndpoint)
		_, err = Parse(tt.raw, tt.role, Imported)
		a.ErrorIs(err, ErrEndpoint)
		_, err = ParseShared(tt.raw + dp)
		a.ErrorIs(err, ErrEndpoint)

		shared, err := ParseShared(tt.canonical + dp)
		a.NoError(err)
		for _, source := range []Source{Manual, Imported} {
			imported, err := Parse(tt.raw+dp, tt.role, source)
			a.NoError(err)
			a.Equal(key, imported.Key())
			a.Equal(shared.Address(), imported)
			a.Equal(shared.Transport(), key.Transport())
			digest, set = imported.Constraint()
			a.True(set)
			a.Equal(shared.Digest(), digest)
			a.Equal(tt.canonical+dp, imported.String())
			_, err = ParseKey(imported.String())
			a.ErrorIs(err, ErrEndpoint)
		}
	}
}

func TestKeyScope(t *testing.T) {
	a := require.New(t)
	zero := marker + strings.Repeat("a", 52)
	keys := make(map[Key]bool)
	for _, raw := range []string{
		"tcp://a:443", "tls://a:443", "ws://a:443", "udp://a:443",
		"wss://a:443", "wss://a:80", "wss://b:443", "wss://a:443/A",
		"wss://a:443/a", "wss://a:443/a/", "wss://a:443//a",
		"wss://a:443/%3F", "wss://a:443/%253F", "wss://a:443/wS",
	} {
		key, err := ParseKey(raw)
		a.NoError(err)
		a.False(keys[key])
		keys[key] = true
		role := Relay
		if key.Transport() == UDP {
			role = Broker
		}
		plain, err := Parse(raw, role, Manual)
		a.NoError(err)
		withZero, err := Parse(raw+zero, role, Imported)
		a.NoError(err)
		digest, set := withZero.Constraint()
		a.True(set)
		a.Zero(digest)
		pinned, err := Parse(raw+dp, role, Imported)
		a.NoError(err)
		a.Equal(key, plain.Key())
		a.Equal(key, withZero.Key())
		a.Equal(key, pinned.Key())
		a.NotEqual(withZero, plain)
		a.NotEqual(withZero, pinned)
	}
	a.Empty((Key{}).String())
	a.Empty((Address{}).String())
	a.Zero((Endpoint{}).Address())
}

func TestInvalidStandaloneAddress(t *testing.T) {
	a := require.New(t)
	for _, raw := range []string{
		"", ":", "://r", "wss:///ws", "https://r", "wss:r", "tls://r", "tcp://r",
		"wss://r:", "r:-1", "r:+1", "r:0", "r:01", "r:65536", "r:000001",
		"udp://r", "udp://r:1/", "tcp://r:1/", "tls://r:1/ws",
		"udp://[::1]:1", "udp://192.168.0.256:1", "192.168.00.1", "127.1",
		"r..", "r.01", "-r", "xn--a", "bücher.example", "r\x00", " r",
		"r\n", "r\t", "r\x7f", "r%", "u:p@r", "user@r", "r#", "r/path#x",
		"[", "[]", "[r]", "[192.0.2.1]", "[fe80::1%en0]", "[::1]junk",
		"[::1]:", "[::1]:1:1", "::1", "[::ffff:192.0.2.1%en0]",
		"r/a/../b", "r/./x", "r/.", "r/%2f", "r/%2F", "r/%5C", "r/%2E",
		"r/%20%", "r/a;b", "r/@x", "r/\\", "r?rk=secret", "r?cert=secret",
		"r?tls=skip", "r?", "r?dp=", "r?dp=d2-" + dp[7:], "r" + dp + "&",
		"r" + dp + "?", "r" + dp + "#secret", "r" + dp + dp, "r" + dp + "&dp=" + dp[4:],
		"r" + dp + "=", "r" + strings.ToUpper(dp), "r" + dp[:len(dp)-1] + "b",
		"r" + marker + strings.Repeat("0", 52), "r" + dp[:12] + "\n" + dp[12:],
	} {
		for _, role := range []Role{Relay, Broker} {
			for _, src := range []Source{Manual, Imported} {
				addr, err := Parse(raw, role, src)
				a.Equal(ErrEndpoint, err, raw)
				a.Zero(addr)
			}
		}
		k, err := ParseKey(raw)
		a.Equal(ErrEndpoint, err)
		a.Zero(k)
	}
	for _, tc := range []struct {
		raw  string
		role Role
		src  Source
	}{
		{"r" + dp, 0, Manual}, {"r" + dp, 255, Imported},
		{"r" + dp, Relay, 0}, {"r" + dp, Relay, 255},
		{"r:44" + dp, Broker, Imported}, {"ws://r" + dp, Broker, Manual},
		{"udp://r:1" + dp, Relay, Manual}, {"udp://r:1" + dp, Relay, Imported},
	} {
		addr, err := Parse(tc.raw, tc.role, tc.src)
		a.Equal(ErrEndpoint, err)
		a.Zero(addr)
	}
}

func TestAddressLimits(t *testing.T) {
	a := require.New(t)
	const base = "wss://r:443/"
	for _, suffix := range []string{"", dp} {
		path := strings.Repeat("x", MaxAddress-len(base)-len(suffix))
		canonical := base + path + suffix
		alias := "r/" + path + suffix
		x, err := Parse(canonical, Relay, Manual)
		a.NoError(err)
		y, err := Parse(alias, Relay, Manual)
		a.NoError(err)
		a.Equal(x, y)
		a.Equal(canonical, x.String())
		key, err := ParseKey(x.Key().String())
		a.NoError(err)
		a.Equal(x.Key(), key)
		_, err = ParseShared(canonical)
		a.ErrorIs(err, ErrEndpoint)
		for _, tooLong := range []string{base + "x" + path + suffix, "r/x" + path + suffix, "wss://r.:443/" + path + suffix} {
			_, err = Parse(tooLong, Relay, Manual)
			a.ErrorIs(err, ErrEndpoint)
		}
	}
}

func FuzzServiceAddress(f *testing.F) {
	for _, raw := range []string{
		"relay", "tcp://a:443" + dp, "udp://b:3", "WSS://Relay./ws",
		"wss://[::1]:443/%3F", "udp://[::ffff:127.0.0.1]:123" + dp,
		"r" + marker + strings.Repeat("a", 52), "r/./", "r" + dp + "&rk=x",
	} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a := require.New(t)
		for _, role := range []Role{Relay, Broker} {
			x, err := Parse(s, role, Manual)
			imported, impErr := Parse(s, role, Imported)
			if err != nil {
				a.Equal(ErrEndpoint, err)
				a.Zero(x)
				a.Equal(ErrEndpoint, impErr)
				a.Zero(imported)
				continue
			}
			a.Equal(role == Broker, x.Key().Transport() == UDP)
			a.LessOrEqual(len(x.String()), MaxAddress)
			y, err := Parse(x.String(), role, Manual)
			a.NoError(err)
			a.Equal(x, y)
			key, err := ParseKey(x.Key().String())
			a.NoError(err)
			a.Equal(x.Key(), key)
			_, set := x.Constraint()
			if set {
				a.NoError(impErr)
				a.Equal(x, imported)
				if len(x.String()) <= MaxShared {
					ep, err := ParseShared(x.String())
					a.NoError(err)
					a.Equal(x, ep.Address())
				}
			} else {
				a.Equal(ErrEndpoint, impErr)
				a.Zero(imported)
			}
		}
	})
}

func BenchmarkServiceAddress(b *testing.B) {
	for label, raw := range map[string]string{
		"normalize": "WSS://Relay.Example./route%20a" + dp,
		"maximum":   "wss://r:443/" + strings.Repeat("x", MaxAddress-len("wss://r:443/")-len(dp)) + dp,
	} {
		b.Run(label, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Parse(raw, Relay, Imported); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
