//go:build kamune_v3_integration

package relayconn

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/admit"
	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/relayhub"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

type testRelay struct {
	service *V3TestService
	id      attest.PublicIdentity
	access  relayleg.ServiceAccess
}

func newTestRelay(t *testing.T, private bool) testRelay {
	t.Helper()
	a := require.New(t)
	d, err := peercred.DeploymentFromSeeds(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	a.NoError(err)
	t.Cleanup(d.Close)
	h, err := relayhub.New(relayhub.Limits{Sessions: 8, Queue: 8, TTLSecs: 60, SessionSecs: 300})
	a.NoError(err)
	t.Cleanup(h.Close)
	access := relayleg.PublicAccess()
	if private {
		access, err = relayleg.PrivateAccess("psk2-" + strings.Repeat("b", 51) + "a")
		a.NoError(err)
	}
	t.Cleanup(access.Close)
	s, err := V3TestNewService(h, access, d.Relay(), 8, admit.Rate{PerSecond: 20, Burst: 24})
	a.NoError(err)
	return testRelay{s, d.Identity(), access}
}

func (r testRelay) endpoint(t *testing.T, scheme string) (V3Client, engine.V3RelayTarget) {
	t.Helper()
	a := require.New(t)
	c := V3Client{Access: r.access}
	var address string
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	if scheme == "ws" || scheme == "wss" {
		s := httptest.NewUnstartedServer(r.service.WebSocket(ctx))
		if scheme == "wss" {
			s.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
			s.StartTLS()
			c.Certificate = s.Certificate()
		} else {
			s.Start()
		}
		address = "ws" + strings.TrimPrefix(s.URL, "http")
		t.Cleanup(s.Close)
	} else {
		ln, err := new(net.ListenConfig).Listen(ctx, "tcp4", "127.0.0.1:0")
		a.NoError(err)
		if scheme == "tls" {
			issuer := httptest.NewTLSServer(http.NotFoundHandler())
			c.Certificate = issuer.Certificate()
			ln = tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: issuer.TLS.Certificates})
			issuer.Close()
		}
		address = scheme + "://" + ln.Addr().String()
		var group sync.WaitGroup
		group.Go(func() {
			for {
				wire, err := ln.Accept()
				if err != nil {
					return
				}
				group.Go(func() { _ = r.service.Serve(ctx, wire) })
			}
		})
		t.Cleanup(func() { stop(); _ = ln.Close(); group.Wait() })
	}
	addr, err := serviceaddr.Parse(address, serviceaddr.Relay, serviceaddr.Manual)
	a.NoError(err)
	if c.Access.CheckClient(false) != nil {
		digest, err := r.id.DeploymentFingerprint()
		a.NoError(err)
		c.AccessEndpoint, err = addr.Shared(digest)
		a.NoError(err)
	}
	return c, engine.V3RelayTarget{Address: addr, Installation: servicepin.Installation{1}, Mode: relaywire.Create}
}

func v3User(t *testing.T) engine.V3Owner {
	t.Helper()
	o, err := engine.V3TestMemory()
	a := require.New(t)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(o.Close()) })
	return o
}

func v3Exchange(t *testing.T, from, to *V3Conn, body []byte) {
	t.Helper()
	a := require.New(t)
	a.NoError(to.SetDeadline(time.Now().Add(5 * time.Second)))
	a.NoError(from.WriteBytes(body))
	got, err := to.ReadBytes()
	a.NoError(err)
	a.Equal(body, got)
}

func TestV3RelayTwoStreams(t *testing.T) {
	for _, pair := range [][2]string{{"tcp", "ws"}, {"wss", "tls"}} {
		t.Run(pair[0]+"-"+pair[1], func(t *testing.T) {
			a := require.New(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			r := newTestRelay(t, pair[0] == "wss")
			left, listen := r.endpoint(t, pair[0])
			right, join := r.endpoint(t, pair[1])
			join.Mode = relaywire.Join
			one, two := v3User(t), v3User(t)
			id, err := r.id.RelayServiceID()
			a.NoError(err)
			calls := 0
			token := func(ctx context.Context, service [32]byte) (relaywire.Token, error) {
				a.NoError(ctx.Err())
				a.Equal(id, service)
				calls++
				return relaywire.Token{Value: [32]byte{9}}, nil
			}
			var none attest.PublicIdentity
			first, err := one.Relays().Begin(ctx, listen, none)
			a.NoError(err)
			_, q, err := left.Connect(first, token)
			var initial engine.V3RelaySetup
			if pair[0] == "wss" {
				a.ErrorIs(err, engine.ErrV3ServiceTrust)
				initial, err = one.Relays().Begin(ctx, listen, r.id)
			} else {
				a.ErrorIs(err, engine.ErrV3ApprovalRequired)
				a.Equal(r.id, q.Candidate())
				initial, err = one.Relays().Approve(q, r.id)
			}
			a.NoError(err)
			a.Zero(calls)
			open := func(c V3Client, x engine.V3RelaySetup) *V3Conn {
				t.Helper()
				leg, _, err := c.Connect(x, token)
				a.NoError(err)
				t.Cleanup(func() { a.NoError(leg.Close()) })
				a.Equal(5*time.Minute, leg.SessionTTL())
				return leg
			}
			l1 := open(left, initial)
			y, err := two.Relays().Begin(ctx, join, r.id)
			a.NoError(err)
			d1 := open(right, y)
			a.NoError(d1.WriteBytes([]byte("first")))
			at, err := l1.Accept(ctx)
			a.NoError(err)
			a.False(at.Before(l1.Registered()))
			// Register a successor before even reading the first payload.
			listen.Automatic, join.Automatic = true, true
			x, err := one.Relays().Begin(ctx, listen, none)
			a.NoError(err)
			l2 := open(left, x)
			y, err = two.Relays().Begin(ctx, join, none)
			a.NoError(err)
			d2 := open(right, y)
			a.NoError(d2.WriteBytes([]byte("second")))
			_, err = l2.Accept(ctx)
			a.NoError(err)
			cancel()
			a.Equal(4, calls)
			for l, v := range map[*V3Conn]string{l1: "first", l2: "second"} {
				a.NoError(l.SetDeadline(time.Now().Add(5 * time.Second)))
				body, err := l.ReadBytes()
				a.NoError(err)
				a.Equal(v, string(body))
			}
			v3Exchange(t, l1, d1, []byte("old"))
			v3Exchange(t, l2, d2, []byte("new"))
			a.NoError(d1.Err())
			a.NoError(l1.Close())
			select {
			case <-d1.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("old dialer still connected")
			}
			cause := d1.Err()
			a.Error(cause)
			a.ErrorIs(d1.WriteBytes([]byte("late")), cause)
			a.NoError(d1.Close())
			a.ErrorIs(d1.Err(), cause)
			a.NoError(l2.Err())
			a.NoError(l2.SetDeadline(time.Now()))
			_, err = l2.ReadBytes()
			a.ErrorIs(err, os.ErrDeadlineExceeded)
			a.NoError(l2.SetDeadline(time.Time{}))
			v3Exchange(t, d2, l2, bytes.Repeat([]byte{77}, relaywire.MaxMessage))
			v3Exchange(t, l2, d2, []byte("still live"))
		})
	}
}

func TestV3RelayInvitationLive(t *testing.T) {
	a := require.New(t)
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	r := newTestRelay(t, true)
	client, addr := r.endpoint(t, "tcp")
	one, two := v3User(t), v3User(t)
	x, err := one.Relays().Issue(ctx, addr, r.id, uint64(time.Now().Unix()+120))
	a.NoError(err)
	l, _, err := client.Connect(x, nil)
	a.NoError(err)
	defer l.Close()
	text, err := l.Share()
	a.NoError(err)
	addr.Mode = relaywire.Join
	redeem := func() (*V3Conn, error) {
		x, err := two.Relays().Redeem(ctx, addr, r.id, one.Key.Identity(), text)
		if err != nil {
			return nil, err
		}
		// The redemption ticket carries ctx and the earlier invitation deadline.
		//nolint:contextcheck // Connect uses the ticket's bounded context.
		d, _, err := client.Connect(x, nil)
		return d, err
	}
	d, err := redeem()
	a.NoError(err)
	defer d.Close()
	// Invitation handoff occurs without a peer Message or ping.
	at, err := l.Accept(ctx)
	a.NoError(err)
	a.False(at.Before(l.Registered()))
	_, err = l.Share()
	a.Error(err)
	_, err = redeem()
	var refusal *V3RefusalError
	a.ErrorAs(err, &refusal)
	a.Equal(relaywire.NotFound, refusal.Reason)
	v3Exchange(t, d, l, []byte("hello"))
	v3Exchange(t, l, d, []byte("reply"))
}

func TestV3RelayNoRelease(t *testing.T) {
	for _, scheme := range []string{"tls", "wss"} {
		t.Run(scheme, func(t *testing.T) {
			a := require.New(t)
			r := newTestRelay(t, true)
			o := v3User(t)
			client, target := r.endpoint(t, scheme)
			token := func(context.Context, [32]byte) (relaywire.Token, error) {
				t.Fatal("untrusted token request")
				return relaywire.Token{}, nil
			}
			for _, tc := range []string{"certificate", "binder", "pin"} {
				c, id := client, r.id
				switch tc {
				case "certificate":
					c.Certificate = &x509.Certificate{}
				case "binder":
					c.Access = relayleg.PublicAccess()
				case "pin":
					id = o.Key.Identity()
				}
				x, err := o.Relays().Begin(t.Context(), target, id)
				a.NoError(err)
				_, _, err = c.Connect(x, token)
				a.Error(err, tc)
				if tc == "certificate" {
					var invalid *tls.CertificateVerificationError
					a.ErrorAs(err, &invalid)
				}
				var refusal *V3RefusalError
				a.False(errors.As(err, &refusal))
			}
			target.Automatic = true
			_, err := o.Relays().Begin(t.Context(), target, attest.PublicIdentity{})
			a.ErrorIs(err, engine.ErrV3ServiceTrust)
		})
	}
}

func TestV3RelayCancelAccept(t *testing.T) {
	a := require.New(t)
	r := newTestRelay(t, false)
	c, target := r.endpoint(t, "ws")
	x, err := v3User(t).Relays().Issue(t.Context(), target, r.id, uint64(time.Now().Unix())+40)
	a.NoError(err)
	l, _, err := c.Connect(x, nil)
	a.NoError(err)
	defer l.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = l.Accept(ctx)
	a.ErrorIs(err, context.Canceled)
	select {
	case <-l.Done():
	default:
		t.Fatal("canceled listener still waiting")
	}
	_, err = l.Share()
	a.Error(err)
}

func TestV3RelayAccessEndpoint(t *testing.T) {
	a := require.New(t)
	key := func(raw string) serviceaddr.Key {
		k, err := serviceaddr.ParseKey(raw)
		a.NoError(err)
		return k
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // A missed check would reach transport setup with a canceled context.
	scope := func(s string) serviceaddr.Endpoint {
		ep, err := serviceaddr.ParseShared(s + "?dp=d1-" + strings.Repeat("a", 52))
		a.NoError(err)
		return ep
	}
	allowed := scope("wss://relay.example:443/a")
	for _, private := range []bool{false, true} {
		r := newTestRelay(t, private)
		c := V3Client{Access: r.access}
		if private {
			a.Error(c.Check())
			_, err := c.open(ctx, allowed.Address().Key())
			a.Error(err)
			a.NotErrorIs(err, context.Canceled)
		} else {
			a.NoError(c.Check())
		}
		c.AccessEndpoint = scope("udp://relay.example:443")
		a.ErrorIs(c.Check(), serviceaddr.ErrEndpoint)
		c.AccessEndpoint = allowed
		a.NoError(c.Check())
		for _, other := range []string{
			"ws://relay.example:443/a", "wss://relay.example:443/b",
			"wss://relay.example:444/a", "wss://other.example:443/a",
		} {
			_, err := c.open(ctx, key(other))
			a.ErrorIs(err, serviceaddr.ErrEndpoint, other)
		}
		c.Access.Close()
		a.Error(c.Check())
	}
	a.Error((V3Client{AccessEndpoint: allowed}).Check())
}
