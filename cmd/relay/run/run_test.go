package run

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/cmd/relay/internal/config"
	"github.com/kamune-org/kamune/cmd/relay/internal/deployment"
	"github.com/kamune-org/kamune/cmd/relay/internal/handlers"
)

func TestRun_PreflightFailureDoesNotStartEarlierListener(t *testing.T) {
	a := require.New(t)
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	a.NoError(err)
	address := reservation.Addr().String()
	a.NoError(reservation.Close())

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "relay.toml")
	state := filepath.Join(dir, "identity")
	a.NoError(deployment.Init(state))
	cfg := fmt.Sprintf(`
[server]
version=3
access="public"
data_dir=%q
endpoints=["tls://localhost:8890"]

[diagnose]
enabled = true
address = %q

[tls]
enabled = true
address = "127.0.0.1:0"
cert_file = %q
key_file = %q

[session]
token_ttl = "1m"
max_concurrent_sessions = 10

`, state, address, filepath.Join(dir, "missing.crt"), filepath.Join(dir, "missing.key"))
	a.NoError(os.WriteFile(cfgPath, []byte(cfg), 0600))

	err = Run(cfgPath)
	a.Error(err)
	a.Contains(err.Error(), "load tls config")

	time.Sleep(50 * time.Millisecond)
	listener, err := net.Listen("tcp", address)
	a.NoError(err, "diagnose listener leaked after preflight failure")
	if listener != nil {
		a.NoError(listener.Close())
	}
}

// TestNewWSServer_OneRequestPerConnection checks that a ws or wss server
// closes a connection after its first response instead of holding it open
// for further requests, and that wss does not negotiate HTTP/2.
func TestNewWSServer_OneRequestPerConnection(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		name := "ws"
		if useTLS {
			name = "wss"
		}
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			var tlsCfg *tls.Config
			if useTLS {
				tlsCfg = testTLSConfig(t)
			}
			srv := newWSServer("127.0.0.1:0", http.NewServeMux(), tlsCfg)
			a.NotNil(srv.ErrorLog)
			a.Equal(
				handlers.HTTPErrorLog().Writer(), srv.ErrorLog.Writer(),
				"TLS handshake errors must go to slog at debug",
			)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			a.NoError(err)
			done := make(chan struct{})
			go func() {
				defer close(done)
				if useTLS {
					_ = srv.ServeTLS(ln, "", "")
				} else {
					_ = srv.Serve(ln)
				}
			}()
			t.Cleanup(func() {
				_ = srv.Close()
				<-done
			})

			var conn net.Conn
			if useTLS {
				tc, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
					InsecureSkipVerify: true,
					NextProtos:         []string{"h2", "http/1.1"},
				})
				a.NoError(err)
				a.Equal(
					"http/1.1", tc.ConnectionState().NegotiatedProtocol,
				)
				conn = tc
			} else {
				conn, err = net.Dial("tcp", ln.Addr().String())
				a.NoError(err)
			}
			defer conn.Close()

			_, err = io.WriteString(
				conn, "GET / HTTP/1.1\r\nHost: relay\r\n\r\n",
			)
			a.NoError(err)
			a.NoError(conn.SetReadDeadline(time.Now().Add(10 * time.Second)))
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			a.NoError(err)
			a.Equal(http.StatusNotFound, resp.StatusCode)
			a.True(resp.Close, "response must announce the close")
			_, err = io.Copy(io.Discard, resp.Body)
			a.NoError(err)
			a.NoError(resp.Body.Close())

			_, err = br.ReadByte()
			a.Error(err)
			var ne net.Error
			a.False(
				errors.As(err, &ne) && ne.Timeout(),
				"server must close the connection, not leave it idle",
			)
		})
	}
}

// TestNewWSServer_Upgrades checks that /ws still upgrades on a ws and a wss
// server with keep-alives off: the 101 response must keep its
// Connection: Upgrade header.
func TestNewWSServer_Upgrades(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		name := "ws"
		if useTLS {
			name = "wss"
		}
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			cfg, d := serviceFixture(t)
			srv, _ := launch(t, cfg, d)
			opts := &websocket.DialOptions{}
			if useTLS {
				opts.HTTPClient = &http.Client{Transport: &http.Transport{
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				}}
			}
			dialCtx, dialCancel := context.WithTimeout(
				context.Background(), 10*time.Second,
			)
			defer dialCancel()
			conn, resp, err := websocket.Dial(
				dialCtx, name+"://"+srv.listeners[name].Addr().String()+"/ws", opts,
			)
			a.NoError(err)
			a.Equal(http.StatusSwitchingProtocols, resp.StatusCode)
			a.NoError(conn.Close(websocket.StatusNormalClosure, ""))
		})
	}
}

// TestServeWS_RateLimitsBeforeTLS checks that a wss peer over its quota is
// refused at accept, before the relay signs a TLS handshake for it.
func TestServeWS_RateLimitsBeforeTLS(t *testing.T) {
	a := require.New(t)
	cfg := config.Config{
		WSS: config.WSS{Enabled: true, Address: "127.0.0.1:0"},
		Session: config.Session{
			TokenTTL:              time.Minute,
			MaxConcurrentSessions: 10,
		},
		RateLimit: config.RateLimit{
			TimeWindow: time.Minute,
			Quota:      1,
			MaxEntries: 100,
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	tlsCfg := testTLSConfig(t)
	srv := newWSServer("127.0.0.1:0", http.NewServeMux(), tlsCfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	a.NoError(err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serveWS(srv, ln, handlers.New(ctx, cfg))
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})

	clientCfg := &tls.Config{InsecureSkipVerify: true}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	first, err := tls.DialWithDialer(
		dialer, "tcp", ln.Addr().String(), clientCfg,
	)
	a.NoError(err, "first connection is within quota")
	defer first.Close()

	second, err := tls.DialWithDialer(
		dialer, "tcp", ln.Addr().String(), clientCfg,
	)
	if err == nil {
		second.Close()
	}
	a.Error(err, "a peer over quota must not get a TLS handshake")
}

func TestSharedRateLimitListeners(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*config.Config)
		wantFor []string
	}{
		{
			name: "loopback ws behind a tunnel",
			mutate: func(c *config.Config) {
				c.WS = config.WS{Enabled: true, Address: "127.0.0.1:8080"}
			},
			wantFor: []string{"ws"},
		},
		{
			name: "localhost ws",
			mutate: func(c *config.Config) {
				c.WS = config.WS{Enabled: true, Address: "localhost:8080"}
			},
			wantFor: []string{"ws"},
		},
		{
			name: "private wss and ipv6 loopback ws",
			mutate: func(c *config.Config) {
				c.WS = config.WS{Enabled: true, Address: "[::1]:8080"}
				c.WSS = config.WSS{Enabled: true, Address: "10.1.2.3:443"}
			},
			wantFor: []string{"ws", "wss"},
		},
		{
			name: "public bind",
			mutate: func(c *config.Config) {
				c.WS = config.WS{Enabled: true, Address: "0.0.0.0:8888"}
				c.WSS = config.WSS{Enabled: true, Address: ":8891"}
			},
		},
		{
			name: "disabled listener",
			mutate: func(c *config.Config) {
				c.WS = config.WS{Enabled: false, Address: "127.0.0.1:8080"}
			},
		},
		{
			name: "trusted proxies set",
			mutate: func(c *config.Config) {
				c.WS = config.WS{Enabled: true, Address: "127.0.0.1:8080"}
				c.Server.TrustedProxies = []string{"127.0.0.1/32"}
			},
		},
		{
			name: "rate limit off",
			mutate: func(c *config.Config) {
				c.WS = config.WS{Enabled: true, Address: "127.0.0.1:8080"}
				c.RateLimit.Disabled = true
			},
		},
		{
			name: "hostname bind",
			mutate: func(c *config.Config) {
				c.WS = config.WS{Enabled: true, Address: "relay.example:80"}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			cfg := config.Config{
				TCP: config.TCP{Enabled: true, Address: "127.0.0.1:8889"},
			}
			tc.mutate(&cfg)
			var got []string
			for _, l := range sharedRateLimitListeners(cfg) {
				got = append(got, l.name)
			}
			a.Equal(tc.wantFor, got)
		})
	}
}
