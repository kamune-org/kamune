package serviceaddr

import (
	"bytes"
	"encoding/base32"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const dp = "?dp=d1-p52hcgkespoohtozylirtypnpubnu4nr2mv66c63a3tkzpvosara"

func TestCanonicalEndpoints(t *testing.T) {
	a := require.New(t)
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(dp[7:]))
	a.NoError(err)
	limit := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61)
	a.Len(limit, 253)
	for address, mode := range map[string]Transport{
		"tcp://example.org:1":                               TCP,
		"tls://xn--bcher-kva.example:443":                   TLS,
		"tls://[2001:db8::1]:65535":                         TLS,
		"tcp://" + limit + ":80":                            TCP,
		"ws://127.0.0.1:80":                                 WS,
		"ws://relay:65535/abc-_.~":                          WS,
		"wss://[::1]:443":                                   WSS,
		"wss://service:443/ws/":                             WSS,
		"wss://service:443//":                               WSS,
		"wss://service:443/wS":                              WSS,
		"wss://service:443/a.../%2B/%00%FF/%3F/%23/%25/%20": WSS,
		"udp://203.0.113.1:99":                              UDP,
		"udp://a-b.3-x.test:443":                            UDP,
	} {
		e, err := ParseShared(address + dp)
		a.NoError(err, address)
		a.Equal(mode, e.Transport())
		a.Equal([32]byte(raw), e.Digest())
		a.Equal(address+dp, e.String())
	}
	full := "ws://a:1/"
	full += strings.Repeat("x", MaxShared-len(full)-len(dp))
	maximum, err := ParseShared(full + dp)
	a.NoError(err)
	a.Len(maximum.String(), MaxShared)
	_, err = ParseShared(full + "x" + dp)
	a.ErrorIs(err, ErrEndpoint)
	empty, err := ParseShared("tcp://a:1?dp=d1-" + strings.Repeat("a", 52))
	a.NoError(err)
	a.Zero(empty.Digest())
	a.NotZero(empty.Transport())
	a.Empty((Endpoint{}).String())
}

func TestRejectSharedAliases(t *testing.T) {
	a := require.New(t)
	deny := func(s string) {
		t.Helper()
		e, err := ParseShared(s)
		a.ErrorIs(err, ErrEndpoint, s)
		a.Zero(e)
		a.Equal(ErrEndpoint, err)
	}
	for _, address := range []string{
		"", "://a:1", "wss:a:443", "ws:/a:443", "http://a:80", "WSS://a:443",
		"wss://a", "ws://a:", "ws://a:0", "tcp://a:01", "tls://a:+1", "ws://a:65536",
		"ws://a:1\r", "ws://a :1", "ws://a%3A1", "ws://user@a:1", "ws://:1",
		"ws://A:1", "ws://a.:1", "ws://a..b:1", "ws://.a:1", "ws://a-.b:1",
		"ws://-a:1", "ws://b_1:1", "ws://a.01:1", "ws://1.2.03.4:1", "ws://123:1",
		"ws://example.test:1#secret", "tcp://a:443/", "tls://a:443/abc", "udp://a:1/ws",
		"ws://xn--:1", "ws://xn--a.example:1", "ws://bücher.example:1", "ws://[a]:1",
		"ws://" + strings.Repeat("a", 64) + ":1", "ws://" + strings.Repeat("z.", 126) + "ab:1",
		"ws://[127.0.0.1]:1", "wss://[::ffff:127.0.0.1]:1", "ws://[::01]:1",
		"wss://[fe80::1%en0]:1", "wss://::1:1", "udp://[::1]:1", "ws://[2001:DB8::1]:1",
	} {
		deny(address + dp)
	}
	for _, path := range []string{
		"/", "/ws", "/.", "/..", "/a/../b", "/a/./", "/\\", "/a;b", "/a?b",
		"/#", "/a@b", "/%", "/%1", "/%AAA%", "/%gg", "/%3f", "/%2F", "/%5C",
		"/%41", "/%61", "/%30", "/%2D", "/%2E", "/%7E", "/%5F", "/%2E%2E",
	} {
		deny("wss://a:1" + path + dp)
	}
	for _, query := range []string{
		"", "?", "?dp=", "?dp=d2-" + dp[7:], "?rk=" + dp[7:], strings.ToUpper(dp),
		dp[:len(dp)-1], dp + "=", dp + dp, dp + "#x", dp + "&x=1", dp + "&dp=" + dp[4:],
		dp[:len(dp)-1] + "b", "?dp=d1-" + strings.Repeat("0", 52),
	} {
		deny("wss://a:1" + query)
	}
}

func TestEscapedPathBytes(t *testing.T) {
	a := require.New(t)
	for _, alias := range []string{"", "relative", "/", "/ws"} {
		a.False(validPath(alias))
	}
	const hex = "0123456789ABCDEF"
	const plain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~-"
	for i := range 256 {
		escaped := string([]byte{'/', '%', hex[i>>4], hex[i&15]})
		want := !bytes.ContainsAny([]byte{byte(i)}, plain+"/\\")
		a.Equal(want, validPath(escaped), "byte %x", i)
	}
}

func FuzzSharedEndpoint(f *testing.F) {
	for _, s := range []string{"tcp://a:443", "ws://[::1]:80/a%25", "udp://broker:1", "wss://xn--bcher-kva.de:443", "ws://a:1/.."} {
		f.Add(s + dp)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a := require.New(t)
		e, err := ParseShared(s)
		if err != nil {
			a.Equal(ErrEndpoint, err)
			a.Zero(e)
			return
		}
		a.LessOrEqual(len(s), MaxShared)
		a.Equal(s, e.String())
		a.NotZero(e.Transport())
		again, err := ParseShared(e.String())
		a.NoError(err)
		a.Equal(e, again)
	})
}

func TestSharedAddressConstraint(t *testing.T) {
	a := require.New(t)
	const addr = "udp://192.0.2.3:3030"
	selected, err := Parse(addr, Broker, Manual)
	a.NoError(err)
	for _, id := range [][32]byte{{}, {1}} {
		endpoint, err := selected.Shared(id)
		a.NoError(err)
		a.Equal(selected.Key(), endpoint.Address().Key())
		a.Equal(id, endpoint.Digest())
		again, err := endpoint.Address().Shared(id)
		a.NoError(err)
		a.Equal(endpoint, again)
		id[0]++
		bad, err := endpoint.Address().Shared(id)
		a.ErrorIs(err, ErrEndpoint)
		a.Zero(bad)
	}
	_, ok := selected.Constraint()
	a.False(ok)
	long, err := Parse("wss://a:1/"+strings.Repeat("x", MaxShared), Relay, Manual)
	a.NoError(err)
	for _, route := range []Address{{}, long} {
		_, err := route.Shared([32]byte{1})
		a.ErrorIs(err, ErrEndpoint)
	}
}
