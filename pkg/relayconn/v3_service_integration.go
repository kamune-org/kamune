//go:build kamune_v3_integration

package relayconn

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/kamune-org/kamune/internal/admit"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/relayhub"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

var errV3Admission = errors.New("relay setup refused locally")

// The isolated relay accepts all four carriers into the same switch.
// Rate and pending setup slots are shared across the test endpoints.
type V3TestService struct {
	hub     *relayhub.Hub
	limit   *admit.Limiter
	pending chan struct{}
	access  relayleg.V3TestAccess
	signer  peercred.RelaySigner
}

func V3TestNewService(
	hub *relayhub.Hub, access relayleg.V3TestAccess, signer peercred.RelaySigner,
	pending int, rate admit.Rate,
) (*V3TestService, error) {
	if hub == nil || access.Check() != nil || pending < 1 ||
		rate.Validate() != nil || rate.PerSecond <= 0 {
		return nil, errV3Admission
	}
	if _, err := signer.Identity().RelayServiceID(); err != nil {
		return nil, err
	}
	return &V3TestService{hub: hub, access: access, signer: signer,
		pending: make(chan struct{}, pending),
		limit:   admit.NewLimiter(rate, 1024, nil),
	}, nil
}

func (s *V3TestService) admit(remote net.Addr) bool {
	if !s.limit.Allow(admit.SourceKey(remote)) {
		return false
	}
	select {
	case s.pending <- struct{}{}:
		return true
	default:
		return false
	}
}

// Serve one accepted TCP or TLS socket, including any TLS handshake
// inside the setup deadline. The caller owns the listener.
func (s *V3TestService) Serve(ctx context.Context, c net.Conn) error {
	defer func() { _ = c.Close() }()
	if !s.admit(c.RemoteAddr()) {
		return errV3Admission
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
			return errV3Admission
		}
	}
	return s.serve(ctx, setup, relayleg.V3TestStream(c))
}

func (s *V3TestService) WebSocket(ctx context.Context) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote, err := net.ResolveTCPAddr("tcp", r.RemoteAddr)
		if err != nil || r.TLS != nil && r.TLS.Version < tls.VersionTLS13 ||
			!s.admit(remote) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		setup, stop := context.WithTimeout(ctx, 30*time.Second)
		defer stop()
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			<-s.pending
			return
		}
		_ = s.serve(ctx, setup, relayleg.V3TestSocket(c))
	})
}

func writeV3(
	ctx context.Context, r relayleg.V3TestRecords, f relaywire.Frame,
) error {
	raw, err := relaywire.Marshal(f)
	if err != nil {
		return err
	}
	defer clear(raw)
	return r.Send(ctx, raw)
}

func readV3(
	ctx context.Context, r relayleg.V3TestRecords,
) (relaywire.Frame, error) {
	raw, err := r.Receive(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return relaywire.Parse(raw)
}

func (s *V3TestService) register(
	ctx context.Context, r relayleg.V3TestRecords,
) (*relayhub.Leg, error) {
	frame, err := readV3(ctx, r)
	if err != nil && !errors.Is(err, relaywire.ErrFrame) {
		return nil, err
	}
	req, _ := frame.(relaywire.Register)
	leg, reply, err := s.hub.Register(ctx, req)
	if err != nil {
		return nil, err
	}
	if err = writeV3(ctx, r, reply); leg == nil {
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

func (s *V3TestService) serve(
	ctx, setup context.Context, c relayleg.V3TestCarrier,
) error {
	r, err := c.Answer(setup, s.access, s.signer)
	if err != nil {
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
			f, err := readV3(ctx, r)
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
			err = writeV3(ctx, r, f)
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
