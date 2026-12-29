//go:build kamune_v3_profile && !kamune_v3_integration

package client

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

func newClient(t *testing.T, keys Keychain) *Client {
	t.Helper()
	a := require.New(t)
	c, err := NewOffline(t.Context(), Terminal, keys)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(c.Close()) })
	return c
}

func TestClientOfflineSurface(t *testing.T) {
	a := require.New(t)
	check := func(value any, allowed ...string) {
		t.Helper()
		typ := reflect.TypeOf(value)
		var methods []string
		for i := range typ.NumMethod() {
			methods = append(methods, typ.Method(i).Name)
		}
		a.ElementsMatch(allowed, methods)
	}
	check((*Client)(nil), "Active", "Close", "Remember", "Select", "Selection", "Submit")
	check((*Profile)(nil), "Identity", "Ready")
	check((*Selection)(nil), "Cancel", "ID", "Path", "Unlock", "UnlockSaved")
}

func TestClientStorageBoundary(t *testing.T) {
	a := require.New(t)
	fresh := storageBoundary(t)
	ready, err := fresh.Ready()
	a.NoError(err)
	a.NotEmpty(ready.OwnFingerprint)
}
