//go:build !kamune_v3_profile || kamune_v3_integration

package relayconn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/coder/websocket"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

// Local configuration. No certificate or access credential comes from
// a deployment fingerprint, imported address or invitation.
type Client struct {
	Certificate *x509.Certificate
	Access      relayleg.ServiceAccess
	// Local authorization for this credential, never learned from a
	// handshake, imported link, saved route or deployment fingerprint.
	AccessEndpoint serviceaddr.Endpoint
}

type RefusalError struct{ Reason relaywire.Reason }

func (e *RefusalError) Error() string {
	return "relay refused registration"
}

var (
	ErrCertificate = errors.New("relay certificate mismatch")
	ErrOutcome     = errors.New("relay registration outcome unknown")
)

// Check validates the local policy before starting a client. The
// actual route is checked again for every carrier, including retries.
func (c Client) Check() error {
	if c.AccessEndpoint.Transport() == serviceaddr.UDP {
		return serviceaddr.ErrEndpoint
	}
	return c.Access.CheckClient(c.AccessEndpoint != (serviceaddr.Endpoint{}))
}

func (c Client) open(
	ctx context.Context, key serviceaddr.Key,
) (relayleg.ServiceCarrier, error) {
	var zero relayleg.ServiceCarrier
	if err := c.Check(); err != nil {
		return zero, err
	}
	if allowed := c.AccessEndpoint.Address().Key(); allowed != (serviceaddr.Key{}) && allowed != key {
		return zero, serviceaddr.ErrEndpoint
	}
	u, err := url.Parse(key.String())
	if err != nil {
		return zero, err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: u.Hostname()}
	if cert := c.Certificate; cert != nil {
		if key.Transport() != serviceaddr.TLS && key.Transport() != serviceaddr.WSS {
			return zero, ErrCertificate
		}
		config.RootCAs = x509.NewCertPool()
		config.RootCAs.AddCert(cert)
		config.VerifyConnection = func(st tls.ConnectionState) error {
			if len(st.PeerCertificates) == 0 || !cert.Equal(st.PeerCertificates[0]) {
				return ErrCertificate
			}
			return nil
		}
	}
	switch key.Transport() {
	case serviceaddr.TCP, serviceaddr.TLS:
		var conn net.Conn
		if key.Transport() == serviceaddr.TLS {
			d := tls.Dialer{Config: config}
			conn, err = d.DialContext(ctx, "tcp", u.Host)
		} else {
			conn, err = new(net.Dialer).DialContext(ctx, "tcp", u.Host)
		}
		if err != nil {
			return zero, err
		}
		return relayleg.StreamCarrier(conn), nil
	case serviceaddr.WS, serviceaddr.WSS:
		if u.Path == "" {
			u.Path = "/ws"
		}
		client := &http.Client{
			Transport: &http.Transport{TLSClientConfig: config},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		opts := &websocket.DialOptions{HTTPClient: client}
		conn, _, err := websocket.Dial(ctx, u.String(), opts)
		if err != nil {
			return zero, err
		}
		return relayleg.SocketCarrier(conn), nil
	default:
		return zero, serviceaddr.ErrEndpoint
	}
}

// Connect claims one setup including the carrier. A discovery prompt
// returns only after the provisional connection has been destroyed.
// An authenticated refusal is distinct from loss after submission.
func (c Client) Connect(
	setup engine.V3RelaySetup, token engine.V3RelayToken,
) (*Conn, engine.V3RelayQuestion, error) {
	var none engine.V3RelayQuestion
	lost := make(chan struct{})
	x, err := setup.Claim(lost)
	if err != nil {
		return nil, none, err
	}
	defer setup.Cancel()
	if c.AccessEndpoint != (serviceaddr.Endpoint{}) &&
		!x.AllowsAccess(c.AccessEndpoint) {
		return nil, none, engine.ErrV3ServiceTrust
	}
	ctx := x.WireContext()
	carrier, err := c.open(ctx, x.Key())
	if err != nil {
		return nil, none, err
	}
	r, id, err := carrier.Begin(ctx, c.Access)
	if err != nil {
		return nil, none, err
	}
	handed := false
	defer func() {
		if !handed {
			close(lost)
			r.Close()
		}
	}()
	p, q, err := x.Proof(id, token)
	if err != nil {
		return nil, q, err
	}
	defer p.Discard()
	req, err := p.Request()
	if err != nil {
		return nil, none, err
	}
	if err = writeFrame(ctx, r, req); err != nil {
		return nil, none, errors.Join(ErrOutcome, err)
	}
	f, err := readFrame(ctx, r)
	at := time.Now()
	if err != nil {
		return nil, none, errors.Join(ErrOutcome, err)
	}
	if refusal, ok := f.(relaywire.Refused); ok {
		return nil, none, &RefusalError{Reason: refusal.Reason}
	}
	ack, ok := f.(relaywire.Registered)
	if !ok {
		return nil, none, relaywire.ErrRegistration
	}
	g, err := p.Adopt(ack, at)
	if err != nil {
		return nil, none, err
	}
	if err = r.Registered(); err != nil {
		g.Close()
		return nil, none, err
	}
	if _, err = g.Check(); err != nil {
		g.Close()
		return nil, none, err
	}
	handed = true
	return newConn(ctx, r, g, lost, ack), none, nil
}
