//go:build kamune_v3_integration

package run

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/cmd/relay/internal/deployment"
	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

func TestRelayApplication(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	out := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	c, d := serviceFixture(t)
	id := d.Identity()
	s, stop := launch(t, c, d)
	cert, err := loadOrCreateSelfSigned(c.Server.DataDir)
	a.NoError(err)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	a.NoError(err)
	user := func() engine.Owner {
		o, err := engine.TestMemory()
		a.NoError(err)
		t.Cleanup(func() { a.NoError(o.Close()) })
		return o
	}
	endpoint := func(scheme string, mode relaywire.Mode) (relayconn.Client, engine.RelayTarget) {
		addr, err := serviceaddr.Parse(scheme+"://"+s.listeners[scheme].Addr().String(), serviceaddr.Relay, serviceaddr.Manual)
		a.NoError(err)
		digest, err := id.DeploymentFingerprint()
		a.NoError(err)
		scope, err := addr.Shared(digest)
		a.NoError(err)
		client := relayconn.Client{Access: c.Access, AccessEndpoint: scope}
		if scheme == "wss" || scheme == "tls" {
			client.Certificate = leaf
		}
		return client, engine.RelayTarget{Address: addr, Installation: servicepin.Installation{1}, Mode: mode}
	}
	exchange := func(from, to *relayconn.Conn, body string) {
		t.Helper()
		a.NoError(from.WriteBytes([]byte(body)))
		a.NoError(to.SetDeadline(time.Now().Add(3 * time.Second)))
		got, err := to.ReadBytes()
		a.NoError(err)
		a.Equal(body, string(got))
	}
	// The relay must authenticate before the client releases a token.
	serviceID, err := id.RelayServiceID()
	a.NoError(err)
	calls := 0
	var marker [32]byte
	copy(marker[:], "synthetic-relay-token-for-logs")
	token := func(ctx context.Context, service [32]byte) (relaywire.Token, error) {
		a.NoError(ctx.Err())
		a.Equal(serviceID, service)
		calls++
		return relaywire.Token{Value: marker}, nil
	}
	for _, pair := range [][2]string{{"ws", "tls"}, {"tcp", "wss"}} {
		one, two := user(), user()
		left, listen := endpoint(pair[0], relaywire.Create)
		right, join := endpoint(pair[1], relaywire.Join)
		before := calls
		setup, err := one.Relays().Begin(ctx, listen, id)
		a.NoError(err)
		bad := left
		bad.Access = relayleg.PublicAccess()
		_, _, err = bad.Connect(setup, token)
		bad.Access.Close()
		a.Error(err)
		a.Equal(before, calls)
		setup, err = one.Relays().Begin(ctx, listen, id)
		a.NoError(err)
		l, _, err := left.Connect(setup, token)
		a.NoError(err)
		t.Cleanup(func() { _ = l.Close() })
		setup, err = two.Relays().Begin(ctx, join, id)
		a.NoError(err)
		r, _, err := right.Connect(setup, token)
		a.NoError(err)
		t.Cleanup(func() { _ = r.Close() })
		a.Equal(before+2, calls)
		a.NoError(r.WriteBytes([]byte("join")))
		_, err = l.Accept(ctx)
		a.NoError(err)
		msg, err := l.ReadBytes()
		a.NoError(err)
		a.Equal("join", string(msg))
		exchange(l, r, "reply")
		exchange(r, l, "next")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+s.listeners["diagnose"].Addr().String()+"/health", nil)
	a.NoError(err)
	res, err := http.DefaultClient.Do(req)
	a.NoError(err)
	var health struct{ SessionCount int }
	a.NoError(json.NewDecoder(res.Body).Decode(&health))
	a.NoError(res.Body.Close())
	a.Equal(2, health.SessionCount)
	// Restart with live mixed-carrier sessions and issue an invitation
	// under the same deployment and local certificate.
	stop()
	a.Zero(s.hub.SessionCount())
	d.Close()
	fresh, err := deployment.Load(c.Server.DataDir)
	a.NoError(err)
	t.Cleanup(fresh.Close)
	a.Equal(id, fresh.Identity())
	s, stop = launch(t, c, fresh)
	one, two := user(), user()
	client, addr := endpoint("wss", relaywire.Create)
	setup, err := one.Relays().Issue(ctx, addr, id, uint64(time.Now().Unix()+120))
	a.NoError(err)
	l, _, err := client.Connect(setup, nil)
	a.NoError(err)
	defer l.Close()
	text, err := l.Share()
	a.NoError(err)
	addr.Mode = relaywire.Join
	redeem := func() (*relayconn.Conn, error) {
		setup, err := two.Relays().Redeem(ctx, addr, id, one.Key.Identity(), text)
		if err != nil {
			return nil, err
		}
		//nolint:contextcheck // The ticket carries the invitation deadline.
		r, _, err := client.Connect(setup, nil)
		return r, err
	}
	r, err := redeem()
	a.NoError(err)
	defer r.Close()
	_, err = l.Accept(ctx)
	a.NoError(err)
	_, err = redeem()
	var refusal *relayconn.RefusalError
	a.ErrorAs(err, &refusal)
	a.Equal(relaywire.NotFound, refusal.Reason)
	exchange(l, r, "invitation accepted")
	exchange(r, l, "confirmed")
	stop()
	logged := out.String()
	a.Contains(logged, "relay authentication failed")
	// The startup proxy warning names the configured listener.
	const local = `"address":"127.0.0.1:0"`
	a.NotContains(strings.ReplaceAll(logged, local, ""), "127.0.0.1")
	a.False(strings.Contains(logged, text), "invitation in log")
	a.False(strings.Contains(logged, "invitation accepted"), "message in log")
	// Check common diagnostic encodings and shortened correlation IDs
	// without reproducing the log or credential in failure messages.
	for _, value := range [][32]byte{marker, sha256.Sum256(marker[:])} {
		for _, prefix := range []string{
			string(value[:12]), hex.EncodeToString(value[:6]),
			base64.RawStdEncoding.EncodeToString(value[:9]),
			base64.RawURLEncoding.EncodeToString(value[:9]),
		} {
			a.False(strings.Contains(logged, prefix), "token-derived value in log")
		}
	}
}
