package run

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/netutil"

	"github.com/kamune-org/kamune/cmd/relay/internal/config"
	"github.com/kamune-org/kamune/cmd/relay/internal/handlers"
	"github.com/kamune-org/kamune/internal/admit"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/relayhub"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/broker"
)

const pendingSetups = 128

type server struct {
	ctx       context.Context
	stop      context.CancelFunc
	hub       *relayhub.Hub
	listeners map[string]net.Listener
	udp       *net.UDPConn
	headers   map[net.Conn]struct{}
	http      []*http.Server
	jobs      []func() error
	// HTTP shutdown does not wait for hijacked WebSockets.
	conns   sync.WaitGroup
	mu      sync.Mutex
	closing bool
}

// Bind the whole installation before starting any accept loop. A failed
// preflight releases all ports, including previously bound siblings.
func bind(
	ctx context.Context, c config.Config, d peercred.Deployment,
) (*server, error) {
	s := &server{
		listeners: make(map[string]net.Listener),
		headers:   make(map[net.Conn]struct{}),
	}
	ctx, cancel := context.WithCancel(ctx)
	s.ctx, s.stop = ctx, cancel
	success := false
	defer func() {
		if !success {
			s.close()
		}
	}()
	certs := &certStore{dataDir: c.Server.DataDir}
	var stream, web *tls.Config
	var err error
	if c.TLS.Enabled {
		stream, err = certs.serverConfig("tls", c.TLS.CertFile, c.TLS.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load tls config: %w", err)
		}
	}
	if c.WSS.Enabled {
		web, err = certs.serverConfig("wss", c.WSS.CertFile, c.WSS.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load wss config: %w", err)
		}
	}
	limits := relayhub.Limits{
		Queue: 16, Sessions: c.Session.MaxConcurrentSessions,
		TTLSecs:     uint32(c.Session.TokenTTL / time.Second),
		SessionSecs: uint32(c.Session.SessionTTL / time.Second),
	}
	s.hub, err = relayhub.New(limits)
	if err != nil {
		return nil, err
	}
	rl := c.RateLimit
	service, err := relayconn.NewService(s.hub, c.Access, d.Relay(),
		pendingSetups, admit.Rate{
			PerSecond: float64(rl.Quota) / rl.TimeWindow.Seconds(),
			Burst:     int(rl.Quota),
		})
	if err != nil {
		return nil, err
	}
	h := handlers.New(ctx, nil, c)
	mux := http.NewServeMux()
	mux.Handle("/ws", s.track(h.RelayWebSocket(service.WebSocket(ctx))))
	warnSharedRateLimit(c)
	for _, v := range []struct {
		tls        *tls.Config
		name, addr string
		enabled    bool
	}{
		{nil, "tcp", c.TCP.Address, c.TCP.Enabled},
		{stream, "tls", c.TLS.Address, c.TLS.Enabled},
		{nil, "ws", c.WS.Address, c.WS.Enabled},
		{web, "wss", c.WSS.Address, c.WSS.Enabled},
		{nil, "diagnose", c.Diagnose.Address, c.Diagnose.Enabled},
	} {
		if !v.enabled {
			continue
		}
		raw, err := new(net.ListenConfig).Listen(ctx, "tcp", v.addr)
		if err != nil {
			return nil, fmt.Errorf("bind %s: %w", v.name, err)
		}
		ln := netutil.LimitListener(raw, 2*limits.Sessions+pendingSetups)
		s.listeners[v.name] = ln
		switch v.name {
		case "ws", "wss":
			srv := newWSServer(v.addr, mux, v.tls)
			srv.ConnContext = service.ConnContext
			srv.ConnState = s.headerState
			s.http = append(s.http, srv)
			s.jobs = append(s.jobs, func() error { return serveWS(srv, ln, h) })
		case "diagnose":
			health := http.NewServeMux()
			health.Handle("/health", handlers.Health(time.Now(), s.hub.SessionCount))
			srv := newWSServer(v.addr, health, nil)
			srv.ConnState = s.headerState
			s.http = append(s.http, srv)
			s.jobs = append(s.jobs, func() error { return srv.Serve(ln) })
		default:
			if v.tls != nil {
				ln = tls.NewListener(ln, v.tls)
			}
			s.jobs = append(s.jobs, func() error { return s.accept(ln, service) })
		}
	}
	if c.Broker.Enabled {
		addr, err := net.ResolveUDPAddr("udp4", c.Broker.Address)
		if err != nil {
			return nil, err
		}
		s.udp, err = net.ListenUDP("udp4", addr)
		if err != nil {
			return nil, fmt.Errorf("bind broker: %w", err)
		}
		signer := d.Broker()
		s.jobs = append(s.jobs, func() error {
			return broker.Serve(s.ctx, s.udp, signer, c.Broker.RegistrationTTL)
		})
	}
	success = true
	return s, nil
}

// Bound pre-upgrade work before TLS or HTTP parsing. The relay's
// shared admission slot takes over when the socket is hijacked.
func (s *server) headerState(c net.Conn, state http.ConnState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch state {
	case http.StateNew:
		if s.closing || len(s.headers) >= pendingSetups {
			_ = c.Close()
			return
		}
		s.headers[c] = struct{}{}
	case http.StateActive, http.StateIdle:
		// Count the request until close or takeover by the relay.
	case http.StateClosed, http.StateHijacked:
		delete(s.headers, c)
	}
}

func (s *server) track(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			return
		}
		s.conns.Add(1)
		s.mu.Unlock()
		defer s.conns.Done()
		next.ServeHTTP(w, r)
	})
}

func (s *server) accept(ln net.Listener, service *relayconn.Service) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		s.conns.Go(func() { _ = service.Serve(s.ctx, c) })
	}
}

func (s *server) close() {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	s.stop()
	for _, srv := range s.http {
		_ = srv.Close()
	}
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	if s.udp != nil {
		_ = s.udp.Close()
	}
	if s.hub != nil {
		s.hub.Close()
	}
}

func (s *server) serve() error {
	results := make(chan error, len(s.jobs))
	for _, job := range s.jobs {
		go func() { results <- job() }()
	}
	slog.Info("deployment ready", slog.Int("listeners", len(s.jobs)))
	var err error
	n := len(s.jobs)
	select {
	case err = <-results:
		n--
		if s.ctx.Err() != nil {
			err = nil
		}
	case <-s.ctx.Done():
	}
	s.close()
	for range n {
		other := <-results
		if other != nil && !errors.Is(other, context.Canceled) &&
			!errors.Is(other, net.ErrClosed) &&
			!errors.Is(other, http.ErrServerClosed) {
			err = errors.Join(err, other)
		}
	}
	s.conns.Wait()
	return err
}
