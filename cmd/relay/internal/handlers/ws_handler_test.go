package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/cmd/relay/internal/config"
	"github.com/kamune-org/kamune/internal/admit"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/relayhub"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

// testConfig returns a config that passes Validate, with the rate limiter
// on at the given quota (0 turns it off).
func testConfig(quota uint64) config.Config {
	return config.Config{
		WS: config.WS{Enabled: true, Address: "127.0.0.1:0"},
		Session: config.Session{
			TokenTTL:              time.Minute,
			MaxConcurrentSessions: 100,
		},
		RateLimit: config.RateLimit{
			Disabled:   quota == 0,
			TimeWindow: time.Minute,
			Quota:      quota,
			MaxEntries: 100,
		},
	}
}

func newTestHandler(t *testing.T, cfg config.Config) *Handler {
	t.Helper()
	return New(t.Context(), cfg)
}

// Exercise the real admission path behind the trusted proxy middleware.
func relayWS(t *testing.T, cfg config.Config) http.Handler {
	t.Helper()
	a := require.New(t)
	d, err := peercred.DeploymentFromSeeds(make([]byte, 32), append([]byte{1}, make([]byte, 31)...))
	a.NoError(err)
	t.Cleanup(d.Close)
	hub, err := relayhub.New(relayhub.Limits{Sessions: 2, Queue: 2, TTLSecs: 60})
	a.NoError(err)
	t.Cleanup(hub.Close)
	access := relayleg.PublicAccess()
	t.Cleanup(access.Close)
	rate := admit.Rate{PerSecond: 1.0 / 60, Burst: int(cfg.RateLimit.Quota)}
	service, err := relayconn.NewService(hub, access, d.Relay(), 8, rate)
	a.NoError(err)
	return New(t.Context(), cfg).RelayWebSocket(service.WebSocket(t.Context()))
}

func TestHandler_ClientIPHeaderFromConfig(t *testing.T) {
	tests := []struct {
		name   string
		header string
		lines  []headerLine
		want   string
	}{
		{
			name:  "unset reads x-forwarded-for",
			lines: []headerLine{{"X-Real-Ip", "203.0.113.99"}, {"X-Forwarded-For", "198.51.100.7"}},
			want:  "198.51.100.7",
		},
		{
			name:   "lower case name is canonicalized",
			header: "cf-connecting-ip",
			lines:  []headerLine{{"X-Forwarded-For", "203.0.113.99"}, {"CF-Connecting-IP", "198.51.100.7"}},
			want:   "198.51.100.7",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			cfg := testConfig(0)
			cfg.Server.TrustedProxies = []string{"127.0.0.0/8"}
			cfg.Server.ClientIPHeader = tc.header
			h := newTestHandler(t, cfg)
			r := newRequest("127.0.0.1:1234", tc.lines...)
			a.Equal(tc.want, h.clientIP(r))
		})
	}
}

func TestWebSocketHandler_RateLimitsIPv6ByPrefix(t *testing.T) {
	cfg := testConfig(1)
	cfg.Server.TrustedProxies = []string{"127.0.0.0/8"}
	h := relayWS(t, cfg)
	log := captureLog(t, slog.LevelInfo)

	tests := []struct {
		client  string
		limited bool
	}{
		{client: "2001:db8:1:2::1", limited: false},
		{client: "2001:db8:1:2:ffff:ffff:ffff:2", limited: true},
		{client: "2001:db8:1:3::1", limited: false},
	}
	for _, tc := range tests {
		a := require.New(t)
		r := newRequest(
			"127.0.0.1:1234", headerLine{"X-Forwarded-For", tc.client},
		)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		a.NotContains(log.String(), tc.client)
		if tc.limited {
			a.Equal(http.StatusServiceUnavailable, w.Code, tc.client)
		} else {
			a.NotEqual(http.StatusServiceUnavailable, w.Code, tc.client)
		}
	}
}

func TestHandler_Listener(t *testing.T) {
	tests := []struct {
		name     string
		quota    uint64
		trusted  []string
		accepted []bool
	}{
		{
			name:     "direct peer over quota is closed",
			quota:    1,
			accepted: []bool{true, false, false},
		},
		{
			name:     "trusted proxy is not charged",
			quota:    1,
			trusted:  []string{"127.0.0.0/8"},
			accepted: []bool{true, true, true},
		},
		{
			name:     "rate limit off",
			accepted: []bool{true, true, true},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			cfg := testConfig(tc.quota)
			cfg.Server.TrustedProxies = tc.trusted
			h := newTestHandler(t, cfg)

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			a.NoError(err)
			wrapped := h.Listener(ln)
			t.Cleanup(func() { _ = wrapped.Close() })
			accepted := make(chan net.Conn, len(tc.accepted))
			go func() {
				for {
					c, err := wrapped.Accept()
					if err != nil {
						return
					}
					t.Cleanup(func() { _ = c.Close() })
					accepted <- c
				}
			}()

			for i, want := range tc.accepted {
				c, err := net.Dial("tcp", ln.Addr().String())
				a.NoError(err)
				t.Cleanup(func() { _ = c.Close() })
				if want {
					select {
					case <-accepted:
					case <-time.After(10 * time.Second):
						t.Fatalf("connection %d was not accepted", i)
					}
					continue
				}
				a.NoError(c.SetReadDeadline(time.Now().Add(10 * time.Second)))
				_, err = c.Read(make([]byte, 1))
				a.Error(err)
				var ne net.Error
				a.False(
					errors.As(err, &ne) && ne.Timeout(),
					"connection %d over quota must be closed", i,
				)
			}
		})
	}
}

func TestWebSocketHandler_Origin(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/ws", relayWS(t, testConfig(10)))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	addr := strings.TrimPrefix(srv.URL, "http://")
	_, port, err := net.SplitHostPort(addr)
	require.New(t).NoError(err)
	// A page whose name was rebound to the relay's address sends its own
	// host as both Host and Origin.
	rebound := net.JoinHostPort("evil.example", port)
	// client reaches srv whatever host the URL names.
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(
			ctx context.Context, network, _ string,
		) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}}

	tests := []struct {
		name   string
		host   string
		origin string
		ok     bool
	}{
		{name: "native client sends none", host: addr, ok: true},
		{name: "same host", host: addr, origin: "http://" + addr},
		{name: "dns rebinding", host: rebound, origin: "http://" + rebound},
		{name: "cross origin page", host: addr, origin: "https://evil.example"},
		{name: "null origin", host: addr, origin: "null"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			opts := &websocket.DialOptions{
				HTTPClient: client,
				HTTPHeader: http.Header{},
			}
			if tc.origin != "" {
				opts.HTTPHeader.Set("Origin", tc.origin)
			}
			ctx, cancel := context.WithTimeout(
				context.Background(), 10*time.Second,
			)
			defer cancel()
			conn, resp, err := websocket.Dial(
				ctx, "ws://"+tc.host+"/ws", opts,
			)
			if tc.ok {
				a.NoError(err)
				_ = conn.CloseNow()
				return
			}
			a.Error(err)
			a.NotNil(resp)
			a.Equal(http.StatusForbidden, resp.StatusCode)
		})
	}
}
