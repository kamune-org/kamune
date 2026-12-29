package run

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/kamune-org/kamune/cmd/relay/internal/config"
	"github.com/kamune-org/kamune/cmd/relay/internal/deployment"
	"github.com/kamune-org/kamune/cmd/relay/internal/handlers"
)

func Run(cfgPath string) error {
	cfg, err := config.New(cfgPath)
	if err != nil {
		return err
	}
	defer cfg.Access.Close()
	d, err := deployment.Load(cfg.Server.DataDir)
	if err != nil {
		return err
	}
	defer d.Close()
	level, err := cfg.Server.Level()
	if err != nil {
		return err
	}
	slog.SetLogLoggerLevel(level)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt,
		syscall.SIGTERM)
	defer stop()
	server, err := bind(ctx, cfg, d)
	if err != nil {
		return err
	}
	return server.serve()
}

const (
	// wsRequestTimeout bounds reading a ws or wss request and writing a
	// response that is not an upgrade. WebSocketHandler clears both
	// deadlines on a connection it upgrades, so a session is not cut
	// short.
	wsRequestTimeout = 30 * time.Second
	// wsIdleTimeout closes an idle connection. Keep-alives are off, so it
	// is only a backstop.
	wsIdleTimeout = 60 * time.Second
	// wsMaxHeaderBytes caps a request's header block. An upgrade request,
	// even with a CDN's headers added, is a few KiB.
	wsMaxHeaderBytes = 32 << 10
)

// newWSServer returns the HTTP server for a [ws] listener, or for a [wss]
// listener when tlsCfg is set. Its one route, /ws, hijacks the connection
// on success, so a connection only ever needs one request: keep-alives are
// off and HTTP/2 is not offered. Without that, a client could keep a
// socket open indefinitely after a response, or send request after
// request on it. A failed TLS handshake is logged at debug, as a client
// can cause one per connection.
func newWSServer(
	addr string, handler http.Handler, tlsCfg *tls.Config,
) *http.Server {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		Protocols:         &protocols,
		ReadHeaderTimeout: wsRequestTimeout,
		ReadTimeout:       wsRequestTimeout,
		WriteTimeout:      wsRequestTimeout,
		IdleTimeout:       wsIdleTimeout,
		MaxHeaderBytes:    wsMaxHeaderBytes,
		ErrorLog:          handlers.HTTPErrorLog(),
	}
	srv.SetKeepAlivesEnabled(false)
	return srv
}

// proxiedListener is a ws or wss listener that may sit behind a proxy.
type proxiedListener struct {
	name, address string
}

// sharedRateLimitListeners returns the ws and wss listeners bound to a
// loopback, private or link-local address while the rate limiter is on and
// server.trusted_proxies is empty. That is how a relay behind a reverse
// proxy, CDN origin or tunnel such as cloudflared is usually set up. There,
// every connection comes from the proxy's address, so all clients share
// one quota, and a few requests from anyone lock everyone out.
func sharedRateLimitListeners(cfg config.Config) []proxiedListener {
	if !cfg.RateLimit.IsEnabled() || len(cfg.Server.TrustedProxies) > 0 {
		return nil
	}
	var found []proxiedListener
	for _, l := range []struct {
		proxiedListener
		enabled bool
	}{
		{proxiedListener{"ws", cfg.WS.Address}, cfg.WS.Enabled},
		{proxiedListener{"wss", cfg.WSS.Address}, cfg.WSS.Enabled},
	} {
		if l.enabled && privateBind(l.address) {
			found = append(found, l.proxiedListener)
		}
	}
	return found
}

// privateBind reports whether addr binds a loopback, private or link-local
// address rather than a public or unspecified one.
func privateBind(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// warnSharedRateLimit logs a warning for each listener
// sharedRateLimitListeners returns.
func warnSharedRateLimit(cfg config.Config) {
	for _, l := range sharedRateLimitListeners(cfg) {
		slog.Warn(
			"listener is on a private address and "+
				"server.trusted_proxies is empty: if a proxy or tunnel "+
				"fronts it, all clients share the proxy's rate limit",
			slog.String("listener", l.name),
			slog.String("address", l.address),
		)
	}
}

// serveWS serves srv on ln, over TLS when srv has a TLS config. Each
// connection from a direct peer is charged to its rate-limit key as it is
// accepted, before any TLS or HTTP work (see handlers.Handler.Listener).
// Serve closes ln when it returns.
func serveWS(srv *http.Server, ln net.Listener, h *handlers.Handler) error {
	ln = h.Listener(ln)
	if srv.TLSConfig != nil {
		return srv.ServeTLS(ln, "", "")
	}
	return srv.Serve(ln)
}
