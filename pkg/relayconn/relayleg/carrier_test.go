package relayleg

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"
)

func streamPairV3(t *testing.T, secure bool) (v3Stream, v3Stream) {
	t.Helper()
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	listener, err := new(net.ListenConfig).Listen(ctx, "tcp4", "127.0.0.1:0")
	a.NoError(err)
	defer listener.Close()
	client, err := new(net.Dialer).DialContext(ctx, "tcp4", listener.Addr().String())
	a.NoError(err)
	t.Cleanup(func() { _ = client.Close() })
	server, err := listener.Accept()
	a.NoError(err)
	t.Cleanup(func() { _ = server.Close() })
	if !secure {
		return v3Stream{client}, v3Stream{server}
	}
	// Trust only this loopback server certificate for the test.
	issuer := httptest.NewTLSServer(http.NotFoundHandler())
	defer issuer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(issuer.Certificate())
	c := tls.Client(client, &tls.Config{
		RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13,
	})
	s := tls.Server(server, &tls.Config{
		Certificates: issuer.TLS.Certificates, MinVersion: tls.VersionTLS13,
	})
	done := make(chan error, 1)
	go func() { done <- s.HandshakeContext(ctx) }()
	a.NoError(c.HandshakeContext(ctx))
	a.NoError(<-done)
	a.NotEmpty(c.ConnectionState().VerifiedChains)
	a.GreaterOrEqual(c.ConnectionState().Version, uint16(tls.VersionTLS13))
	return v3Stream{c}, v3Stream{s}
}

func socketPairV3(t *testing.T, secure bool) (v3Socket, v3Socket) {
	t.Helper()
	a := require.New(t)
	type accepted struct {
		conn *websocket.Conn
		err  error
	}
	ready := make(chan accepted, 1)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		ready <- accepted{c, err}
	}))
	if secure {
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(s.URL, "http")+"/ws",
		&websocket.DialOptions{HTTPClient: s.Client()})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	a.NoError(err)
	t.Cleanup(func() { _ = client.CloseNow() })
	select {
	case peer := <-ready:
		a.NoError(peer.err)
		t.Cleanup(func() { _ = peer.conn.CloseNow() })
		return v3Socket{client}, v3Socket{peer.conn}
	case <-ctx.Done():
		t.Fatal("no server socket")
		return v3Socket{}, v3Socket{}
	}
}

func helloFrameV3(t *testing.T, from, to v3Carrier, raw []byte, size int) []byte {
	t.Helper()
	a := require.New(t)
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- from.write(ctx, raw) }()
	b, err := to.read(ctx, v3Bounds{size, size})
	a.NoError(err)
	a.NoError(<-done)
	a.Equal(raw, b)
	return b
}

func TestV3AllCarriers(t *testing.T) {
	d := deploymentV3(t)
	private, _ := testAccessV3(t)
	for _, transport := range []string{"tcp", "tls", "ws", "wss"} {
		for _, access := range []v3Access{publicV3(), private} {
			mode, _ := access.mode()
			name := map[byte]string{1: "public", 2: "private"}[mode]
			t.Run(transport+"/"+name, func(t *testing.T) {
				a := require.New(t)
				var left, right v3Carrier
				if transport == "tcp" || transport == "tls" {
					left, right = streamPairV3(t, transport == "tls")
				} else {
					left, right = socketPairV3(t, transport == "wss")
				}
				p, c, err := beginV3(access)
				a.NoError(err)
				defer p.discard()
				gotC := helloFrameV3(t, left, right, c, 1286)
				w, s, err := answerV3(access, d.Relay(), gotC)
				a.NoError(err)
				defer w.discard()
				gotS := helloFrameV3(t, right, left, s, 6581)
				candidate, err := p.finish(gotS)
				a.NoError(err)
				defer candidate.discard()
				a.Equal(d.Identity(), candidate.client.id)
				client, err := takeRecordsV3(candidate.client, true, left)
				a.NoError(err)
				defer client.close()
				server, err := takeRecordsV3(w.server, false, right)
				a.NoError(err)
				defer server.close()
				registerV3(t, client, server)
				example := fixturesV3()
				transferV3(t, server, client, example["matched"])
				for _, size := range []int{65447, 65511} {
					payload := messageV3(bytes.Repeat([]byte{0x42}, size))
					a.Len(payload, size+8)
					transferV3(t, server, client, payload)
					transferV3(t, client, server, payload)
				}
				transferV3(t, client, server, example["ping"])
				transferV3(t, server, client, example["pong"])
				a.Equal(client.leg.c2s, server.leg.c2s)
				a.Equal(client.leg.s2c, server.leg.s2c)
			})
		}
	}
}

func TestV3StreamReadsBoundBeforeBody(t *testing.T) {
	for _, tc := range []struct {
		bound v3Bounds
		size  uint16
	}{
		{v3Bounds{1286, 1286}, 1285}, {v3Bounds{6581, 6581}, 6582},
		{v3Bounds{17, 96}, 97}, {v3Bounds{17, 95}, 96},
		{v3Bounds{17, 65535}, 16}, {v3Bounds{17, 65535}, 0},
	} {
		a := require.New(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		left, right := net.Pipe()
		done := make(chan error, 1)
		go func() {
			_, err := left.Write(binary.BigEndian.AppendUint16(nil, tc.size))
			done <- err
		}()
		b, err := (v3Stream{right}).read(ctx, tc.bound)
		a.ErrorIs(err, errV3Framing)
		a.Nil(b)
		a.NoError(<-done)
		cancel()
		a.NoError(left.Close())
		a.NoError(right.Close())
	}
}

func TestV3TruncatedRecord(t *testing.T) {
	for _, raw := range [][]byte{{0}, {0, 56, 1, 2, 3}} {
		a := require.New(t)
		left, right := net.Pipe()
		_, s := testLegsV3(t, v3Stream{left}, v3Stream{right})
		done := make(chan error, 1)
		go func() {
			_, err := left.Write(raw)
			_ = left.Close()
			done <- err
		}()
		b, err := s.receive(t.Context())
		a.ErrorIs(err, io.ErrUnexpectedEOF)
		a.Nil(b)
		a.Nil(s.leg.keys)
		a.NoError(<-done)
	}
}

func TestV3SocketRequiresExactlyOneBinaryMessage(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kind  websocket.MessageType
		n     int
		valid bool
	}{
		{"binary fragments", websocket.MessageBinary, 1286, true},
		{"text", websocket.MessageText, 1286, false},
		{"empty", websocket.MessageBinary, 0, false},
		{"short", websocket.MessageBinary, 1285, false},
		{"overlong", websocket.MessageBinary, 1287, false},
		{"two in one", websocket.MessageBinary, 2572, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			c, s := socketPairV3(t, false)
			ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
			defer stop()
			w, err := c.conn.Writer(ctx, tc.kind)
			a.NoError(err)
			body := bytes.Repeat([]byte{'a'}, tc.n)
			for _, chunk := range [][]byte{body[:tc.n/2], body[tc.n/2:]} {
				_, err := w.Write(chunk)
				a.NoError(err)
			}
			a.NoError(w.Close())
			raw, err := s.read(ctx, v3Bounds{1286, 1286})
			if tc.valid {
				a.NoError(err)
				a.Equal(body, raw)
			} else {
				a.Error(err)
				a.Nil(raw)
				s.abort()
			}
		})
	}
}
