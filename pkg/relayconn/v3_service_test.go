package relayconn

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/admit"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/relayhub"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

func TestServiceAdmission(t *testing.T) {
	a := require.New(t)
	d, err := peercred.DeploymentFromSeeds(make([]byte, 32), append([]byte{1}, make([]byte, 31)...))
	a.NoError(err)
	defer d.Close()
	hub, err := relayhub.New(relayhub.Limits{Sessions: 1, Queue: 1, TTLSecs: 10})
	a.NoError(err)
	defer hub.Close()
	policy := relayleg.PublicAccess()
	defer policy.Close()
	rate := admit.Rate{PerSecond: 1, Burst: 8}
	_, err = NewService(hub, relayleg.ServiceAccess{}, d.Relay(), 1, rate)
	a.ErrorIs(err, errV3Admission)
	_, err = NewService(hub, policy, d.Relay(), 1, admit.Rate{})
	a.ErrorIs(err, errV3Admission)
	service, err := NewService(hub, policy, d.Relay(), 1, rate)
	a.NoError(err)
	ws := service.WebSocket(t.Context())
	request := func(r *http.Request, code int) {
		w := httptest.NewRecorder()
		ws.ServeHTTP(w, r)
		a.Equal(code, w.Code)
	}
	for _, origin := range []string{"", "https://example.org"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.org/ws", nil)
		r.Header.Set("Origin", origin)
		request(r, http.StatusForbidden)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.org/ws", nil)
	stale := context.WithValue(t.Context(), acceptedAt{}, time.Now().Add(-30*time.Second))
	request(r.WithContext(stale), http.StatusRequestTimeout)
	a.Empty(service.pending)
	service.pending <- struct{}{}
	request(r, http.StatusServiceUnavailable)
	a.Len(service.pending, 1)
	<-service.pending
}
