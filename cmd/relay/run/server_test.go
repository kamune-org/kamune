package run

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/cmd/relay/internal/config"
	"github.com/kamune-org/kamune/cmd/relay/internal/deployment"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

func serviceFixture(t *testing.T) (config.Config, peercred.Deployment) {
	t.Helper()
	a := require.New(t)
	key, err := relayleg.GenerateAccessKey()
	a.NoError(err)
	path := filepath.Join(t.TempDir(), "identity")
	a.NoError(deployment.Init(path))
	t.Setenv(config.EnvKey, fmt.Sprintf(`[server]
version=3
access="private"
access_key=%q
data_dir=%q
endpoints=["tcp://localhost:5001","tls://localhost:5002","ws://localhost:5003/ws","wss://localhost:5004/ws","udp://127.0.0.1:5005"]
[tcp]
enabled=true
address="127.0.0.1:0"
[tls]
enabled=true
address="127.0.0.1:0"
[ws]
enabled=true
address="127.0.0.1:0"
[wss]
enabled=true
address="127.0.0.1:0"
[broker]
enabled=true
address="127.0.0.1:0"
[diagnose]
enabled=true
address="127.0.0.1:0"
`, key, path))
	c, err := config.New("")
	a.NoError(err)
	t.Cleanup(c.Access.Close)
	d, err := deployment.Load(path)
	a.NoError(err)
	t.Cleanup(d.Close)
	return c, d
}

func launch(t *testing.T, c config.Config, d peercred.Deployment) (*server, func()) {
	t.Helper()
	a := require.New(t)
	ctx, stop := context.WithCancel(t.Context())
	s, err := bind(ctx, c, d)
	a.NoError(err)
	done := make(chan error, 1)
	go func() { done <- s.serve(); close(done) }()
	shutdown := func() {
		stop()
		select {
		case err := <-done:
			a.NoError(err)
		case <-time.After(5 * time.Second):
			t.Fatal("relay did not stop")
		}
	}
	t.Cleanup(shutdown)
	return s, shutdown
}

func TestServiceListeners(t *testing.T) {
	a := require.New(t)
	c, d := serviceFixture(t)
	s, stop := launch(t, c, d)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// A private relay must not impose a binder on the public broker.
	pc, err := new(net.Dialer).DialContext(ctx, "udp4", s.udp.LocalAddr().String())
	a.NoError(err)
	defer pc.Close()
	a.NoError(pc.SetDeadline(time.Now().Add(2 * time.Second)))
	var probe [87]byte
	copy(probe[:], "KBRK")
	probe[4], probe[5], probe[6], probe[22] = 3, 1, 1, 2
	_, err = pc.Write(probe[:])
	a.NoError(err)
	var buf [256]byte
	n, err := pc.Read(buf[:])
	a.NoError(err)
	a.Equal(60, n)
	a.Equal("KBRK\x03\x02", string(buf[:6]))
	a.Equal(probe[6:22], buf[6:22])

	url := "http://" + s.listeners["ws"].Addr().String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"/ws", nil)
	a.NoError(err)
	req.Header.Set("Origin", url)
	res, err := http.DefaultClient.Do(req)
	a.NoError(err)
	a.NoError(res.Body.Close())
	a.Equal(http.StatusForbidden, res.StatusCode)
	// Leave both a pre-upgrade HTTP request and an unregistered raw
	// socket blocked. Shutdown must interrupt both before their budgets.
	for _, scheme := range []string{"tcp", "wss"} {
		conn, err := new(net.Dialer).DialContext(ctx, "tcp", s.listeners[scheme].Addr().String())
		a.NoError(err)
		defer conn.Close()
	}
	stop()
	for _, ln := range s.listeners {
		reopened, err := new(net.ListenConfig).Listen(ctx, "tcp", ln.Addr().String())
		a.NoError(err)
		a.NoError(reopened.Close())
	}
}

func TestFailedBrokerBindReleasesRelay(t *testing.T) {
	a := require.New(t)
	c, d := serviceFixture(t)
	reserved, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	a.NoError(err)
	defer reserved.Close()
	c.Broker.Address = reserved.LocalAddr().String()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", c.TCP.Address)
	a.NoError(err)
	c.TCP.Address = ln.Addr().String()
	a.NoError(ln.Close())
	_, err = bind(t.Context(), c, d)
	a.ErrorContains(err, "bind broker")
	ln, err = lc.Listen(t.Context(), "tcp", c.TCP.Address)
	a.NoError(err)
	a.NoError(ln.Close())
}
