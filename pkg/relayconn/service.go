package relayconn

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/coder/websocket"

	"github.com/kamune-org/kamune/internal/admit"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/relayhub"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

var errAdmission = errors.New("relay setup refused locally")

// Service accepts all four carriers into the same switch. Rate and
// pending setup slots are shared across endpoints. The caller owns
// the hub, the deployment and the access policy until shutdown.
type Service struct {
	hub              *relayhub.Hub
	limit            *admit.Limiter
	authLog, rateLog *admit.Limiter
	pending          chan struct{}
	access           relayleg.ServiceAccess
	signer           peercred.RelaySigner
}

func NewService(
	hub *relayhub.Hub, access relayleg.ServiceAccess, signer peercred.RelaySigner,
	pending int, rate admit.Rate,
) (*Service, error) {
	if hub == nil || access.Check() != nil || pending < 1 ||
		pending > 1024 ||
		rate.Validate() != nil || rate.PerSecond <= 0 {
		return nil, errAdmission
	}
	if _, err := signer.Identity().RelayServiceID(); err != nil {
		return nil, err
	}
	sample := admit.Rate{PerSecond: 0.2, Burst: 1}
	return &Service{
		authLog: admit.NewLimiter(sample, 1, nil),
		rateLog: admit.NewLimiter(sample, 1, nil),
		hub:     hub, access: access, signer: signer,
		pending: make(chan struct{}, pending),
		limit:   admit.NewLimiter(rate, 1024, nil),
	}, nil
}

func (s *Service) admit(remote net.Addr) bool {
	if !s.limit.Allow(admit.SourceKey(remote)) {
		if s.rateLog.Allow("rate") {
			slog.Warn("relay setup rate limited")
		}
		return false
	}
	select {
	case s.pending <- struct{}{}:
		return true
	default:
		return false
	}
}

type acceptedAt struct{}

// ConnContext starts the setup budget at HTTP accept, including TLS
// and request headers. Install it on the WS and WSS servers.
func (s *Service) ConnContext(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, acceptedAt{}, time.Now())
}

// Serve one accepted TCP or TLS socket, including any TLS handshake
// inside the setup deadline. The caller owns the listener.
func (s *Service) Serve(ctx context.Context, c net.Conn) error {
	defer func() { _ = c.Close() }()
	if !s.admit(c.RemoteAddr()) {
		return errAdmission
	}
	setup, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	if t, ok := c.(*tls.Conn); ok {
		if err := t.HandshakeContext(setup); err != nil {
			<-s.pending
			return err
		}
		if t.ConnectionState().Version < tls.VersionTLS13 {
			<-s.pending
			return errAdmission
		}
	}
	return s.serve(ctx, setup, relayleg.StreamCarrier(c))
}

func (s *Service) WebSocket(ctx context.Context) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.Header["Origin"]; ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		addr, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || r.TLS != nil && r.TLS.Version < tls.VersionTLS13 ||
			!s.admit(net.TCPAddrFromAddrPort(addr)) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		start, ok := r.Context().Value(acceptedAt{}).(time.Time)
		if !ok {
			start = time.Now()
		}
		setup, stop := context.WithDeadline(ctx, start.Add(30*time.Second))
		defer stop()
		if setup.Err() != nil {
			<-s.pending
			http.Error(w, "timeout", http.StatusRequestTimeout)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			<-s.pending
			return
		}
		_ = s.serve(ctx, setup, relayleg.SocketCarrier(c))
	})
}

func writeFrame(
	ctx context.Context, r relayleg.ServiceRecords, f relaywire.Frame,
) error {
	raw, err := relaywire.Marshal(f)
	if err != nil {
		return err
	}
	defer clear(raw)
	return r.Send(ctx, raw)
}

func readFrame(
	ctx context.Context, r relayleg.ServiceRecords,
) (relaywire.Frame, error) {
	raw, err := r.Receive(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return relaywire.Parse(raw)
}

func (s *Service) register(
	ctx context.Context, r relayleg.ServiceRecords,
) (*relayhub.Leg, error) {
	frame, err := readFrame(ctx, r)
	if err != nil && !errors.Is(err, relaywire.ErrFrame) {
		return nil, err
	}
	req, _ := frame.(relaywire.Register)
	leg, reply, err := s.hub.Register(ctx, req)
	if err != nil {
		return nil, err
	}
	if err = writeFrame(ctx, r, reply); leg == nil {
		return nil, err
	}
	if err == nil {
		err = r.Registered()
	}
	if err != nil {
		leg.Close()
		return nil, err
	}
	return leg, nil
}

func (s *Service) serve(
	ctx, setup context.Context, c relayleg.ServiceCarrier,
) error {
	r, err := c.Answer(setup, s.access, s.signer)
	if err != nil {
		if setup.Err() == nil && s.authLog.Allow("auth") {
			slog.Warn("relay authentication failed")
		}
		<-s.pending
		return err
	}
	defer r.Close()
	leg, err := s.register(setup, r)
	<-s.pending
	if leg == nil {
		return err
	}
	defer leg.Close()
	// A stopped leg interrupts a blocked carrier in either direction.
	// Never wait for a peer writer before closing its failed sibling.
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
		case <-leg.Done():
		}
		r.Close()
	}()
	reader := make(chan error, 1)
	go func() {
		defer leg.Close()
		for {
			f, err := readFrame(ctx, r)
			if err == nil {
				err = leg.Submit(f)
			}
			if err != nil {
				reader <- err
				return
			}
		}
	}()
	for {
		f, err := leg.Next(ctx)
		if err == nil {
			err = writeFrame(ctx, r, f)
		}
		if err != nil {
			leg.Close()
			<-done
			readErr := <-reader
			if errors.Is(err, relayhub.ErrClosed) {
				return readErr
			}
			return err
		}
	}
}
