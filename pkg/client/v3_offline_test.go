//go:build kamune_v3_profile && !kamune_v3_integration

package client

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

func newClient(t *testing.T, keys V3Keychain) *V3Client {
	t.Helper()
	a := require.New(t)
	c, err := NewV3Offline(t.Context(), Terminal, keys)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(c.Close()) })
	return c
}

func TestV3ClientOfflineSurface(t *testing.T) {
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
	check((*V3Client)(nil), "Active", "Close", "Remember", "Select", "Selection", "Submit")
	check((*V3Profile)(nil), "Identity", "Ready")
	check((*V3Selection)(nil), "Cancel", "ID", "Path", "Unlock", "UnlockSaved")
}

func TestV3ClientStorageBoundary(t *testing.T) {
	a := require.New(t)
	fresh := storageBoundary(t)
	ready, err := fresh.Ready()
	a.NoError(err)
	a.NotEmpty(ready.OwnFingerprint)
}
