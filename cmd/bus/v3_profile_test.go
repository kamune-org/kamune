//go:build kamune_v3_profile && !kamune_v3_integration && !server && !mcp

package main

import (
	_ "embed"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/kamune-org/kamune/cmd/bus/internal/window"
	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/pkg/client"
)

//go:embed frontend/tests/dist/profile-bindings/github.com/kamune-org/kamune/cmd/bus/internal/window/v3service.ts
var offlineBindings string

func TestV3ProfileWindow(t *testing.T) {
	a := require.New(t)
	daemon := clienttest.ProfileBinary(t, "daemon")
	old := clienttest.LegacyProfile(t)
	t.Setenv("KAMUNE_DB_PATH", old)
	t.Setenv("FRONTEND_DEVSERVER_URL", "http://localhost:6000")
	_, err := profileWindow(t.Context())
	a.Error(err)
	t.Setenv("FRONTEND_DEVSERVER_URL", "")
	opts, err := profileWindow(t.Context())
	a.NoError(err)
	a.Len(opts.Services, 1)
	service := opts.Services[0]
	v := service.Instance().(*window.V3Service)
	t.Cleanup(func() { a.NoError(v.ServiceShutdown()) })
	application.New(opts)
	page := httptest.NewRecorder()
	opts.Assets.Handler.ServeHTTP(page, httptest.NewRequestWithContext(t.Context(), "GET", "/", nil))
	a.Equal(200, page.Code)
	a.Contains(page.Body.String(), "Bus offline profile")
	a.Contains(page.Body.String(), "Content-Security-Policy")
	bindings := application.NewBindings(nil, nil)
	a.NoError(bindings.Add(service))
	calls := make(map[string]*application.BoundMethod)
	pattern := regexp.MustCompile(`export function (\w+)\([^{}]*\{\s*return \$Call.ByID\((\d+)`)
	for _, m := range pattern.FindAllStringSubmatch(offlineBindings, -1) {
		id, err := strconv.ParseUint(m[2], 10, 32)
		a.NoError(err)
		method := bindings.GetByID(uint32(id))
		a.NotNil(method)
		a.Equal(reflect.TypeOf(v).Elem().PkgPath()+".V3Service."+m[1], method.FQN)
		calls[m[1]] = method
	}
	a.Len(calls, 3)
	a.Equal(4, reflect.TypeOf(v).NumMethod()) // Includes ServiceShutdown.
	call := func(name string, args ...any) (any, error) {
		t.Helper()
		a.Contains(calls, name)
		raw := make([]json.RawMessage, len(args))
		for i, arg := range args {
			raw[i], err = json.Marshal(arg)
			a.NoError(err)
		}
		return calls[name].Call(t.Context(), raw)
	}
	for _, path := range []string{"", old} {
		_, err = call("Select", "reopen", path)
		a.Error(err)
	}
	const pass = "synthetic window password"
	path := filepath.Join(t.TempDir(), "profile")
	p := clienttest.StartProfile(t, daemon)
	first := p.Submit(p.Select("create", path), pass)
	p.Close()
	selectDB := func() string {
		value, err := call("Select", "reopen", path)
		a.NoError(err)
		return value.(window.V3Choice).ID
	}
	id := selectDB()
	_, err = call("Cancel", id)
	a.NoError(err)
	_, err = call("Submit", id, pass, false, false)
	a.Error(err)
	id = selectDB()
	_, err = call("Submit", id, "wrong", false, false)
	a.Error(err)
	value, err := call("Submit", id, pass, false, false)
	a.NoError(err)
	ready := value.(client.V3Ready)
	a.NotEqual(first.ProfileID, ready.ProfileID)
	a.Equal(first.OwnFingerprint, ready.OwnFingerprint)
	a.NoError(v.ServiceShutdown())
	p = clienttest.StartProfile(t, daemon)
	a.Equal(first.OwnFingerprint, p.Submit(p.Select("reopen", path), pass).OwnFingerprint)
	p.Close()
}
