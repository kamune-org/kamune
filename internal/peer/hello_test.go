package peer

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"io"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

func liveHello(t testing.TB, zeroTag bool) (*handshake, *handshake, []byte, []byte) {
	t.Helper()
	a := require.New(t)
	c, first, err := startHello()
	a.NoError(err)
	defer c.discard()
	a.Len(first, 1282)
	a.Equal([]byte{3, 1}, first[:2])
	a.Equal(first[66:], c.key.PublicKey().Bytes())
	if zeroTag {
		clear(first[34:66])
		clear(c.wire[34:66])
	}
	parsed, err := parseHello(first)
	a.NoError(err)
	server, second, err := parsed.respond()
	a.NoError(err)
	t.Cleanup(server.discard)
	a.Len(second, 1154)
	a.Equal([]byte{3, 2}, second[:2])
	client, err := c.complete(second)
	a.NoError(err)
	t.Cleanup(client.discard)
	a.Equal(client.secret, server.secret)
	a.Len(client.secret, 64)
	a.Equal(client.digest(), server.digest())
	a.Equal(dialer, client.side)
	a.Equal(listener, server.side)
	return client, server, first, second
}

func TestFreshHellos(t *testing.T) {
	a := require.New(t)
	h, _, c, s := liveHello(t, false)
	other, _, c2, s2 := liveHello(t, false)
	a.NotEqual(c[2:34], c2[2:34])
	a.NotEqual(c[34:66], c2[34:66])
	a.NotEqual(c[66:], c2[66:])
	a.NotEqual(s[2:34], s2[2:34])
	a.NotEqual(s[34:], s2[34:])
	a.NotEqual(h.secret, other.secret)
	a.NotEqual(h.digest(), other.digest())
	old := h.secret
	h.discard()
	a.Zero([64]byte(old))
	a.Nil(h.events)
}

func TestZeroTagAndEventBoundaries(t *testing.T) {
	a := require.New(t)
	client, server, c, s := liveHello(t, true)
	a.Zero([32]byte(c[34:66]))
	label := "kamune/peer/3/transcript"
	events := append([]byte{byte(len(label))}, label...)
	for _, event := range [][]byte{c, s} {
		events = binary.BigEndian.AppendUint32(events, uint32(len(event)))
		events = append(events, event...)
	}
	clear(c)
	clear(s)
	a.Equal(sha512.Sum512(events), client.digest())
	a.Equal(sha512.Sum512(events), server.digest())
}

func TestRejectHello(t *testing.T) {
	v := recorded(t)
	for _, name := range []string{"client_hello", "server_hello"} {
		good := v.input(t, name)
		version := bytes.Clone(good)
		version[0] = 2
		kind := bytes.Clone(good)
		kind[1] ^= 3
		for desc, wire := range map[string][]byte{
			"empty": nil, "short": good[:len(good)-1],
			"trailing": append(bytes.Clone(good), 0),
			"version":  version, "type": kind,
			"selector": bytes.Join([][]byte{good[:2], {1}, good[2:]}, nil),
		} {
			t.Run(name+"/"+desc, func(t *testing.T) {
				a := require.New(t)
				if name == "client_hello" {
					hello, err := parseHello(wire)
					a.ErrorIs(err, ErrFrame)
					a.Nil(hello)
					return
				}
				c := v.hello(t)
				h, err := c.complete(wire)
				a.ErrorIs(err, ErrFrame)
				a.Nil(h)
				a.Nil(c.key)
				h, err = c.complete(good)
				a.ErrorIs(err, ErrState)
				a.Nil(h)
			})
		}
	}
	a := require.New(t)
	client := v.input(t, "client_hello")
	copy(client[66:], bytes.Repeat([]byte{0xff}, 1216))
	_, err := parseHello(client)
	a.ErrorIs(err, ErrExchange)
	server := v.input(t, "server_hello")
	clear(server[34:])
	c := v.hello(t)
	h, err := c.complete(server)
	a.ErrorIs(err, ErrExchange)
	a.Nil(h)
	a.Nil(c.key)
}

func TestHelloConsumedOnce(t *testing.T) {
	a := require.New(t)
	v := recorded(t)
	server := v.input(t, "server_hello")
	c := v.hello(t)
	c.discard()
	_, err := c.complete(server)
	a.ErrorIs(err, ErrState)

	c = v.hello(t)
	results := make(chan error, 2)
	for range 2 {
		go func() {
			h, err := c.complete(server)
			if h != nil {
				h.discard()
			}
			results <- err
		}()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	a.NoError(first)
	a.ErrorIs(second, ErrState)
}

func TestFailedHelloRandomness(t *testing.T) {
	a := require.New(t)
	parsed, err := parseHello(recorded(t).input(t, "client_hello"))
	a.NoError(err)
	old := rand.Reader
	defer func() { rand.Reader = old }()
	rand.Reader = iotest.ErrReader(io.ErrUnexpectedEOF)
	h, out, err := parsed.respond()
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Nil(h)
	a.Nil(out)
}
