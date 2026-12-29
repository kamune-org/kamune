//go:build !kamune_v3_profile || kamune_v3_integration

package handlers

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

// Complete both handshake directions after the HTTP deadlines expire.
func TestWebSocketHandler_UpgradeOutlivesRequestTimeouts(t *testing.T) {
	a := require.New(t)
	srv := httptest.NewUnstartedServer(relayWS(t, testConfig(2)))
	const timeout = 300 * time.Millisecond
	srv.Config.ReadTimeout = timeout
	srv.Config.WriteTimeout = timeout
	srv.Start()
	defer srv.Close()
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	a.NoError(err)
	defer c.CloseNow()
	time.Sleep(2 * timeout)
	access := relayleg.PublicAccess()
	defer access.Close()
	records, _, err := relayleg.SocketCarrier(c).Begin(ctx, access)
	a.NoError(err)
	records.Close()
}
