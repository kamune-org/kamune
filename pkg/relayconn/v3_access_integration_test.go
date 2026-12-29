//go:build kamune_v3_integration && (darwin || linux || windows)

package relayconn

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

func TestV3RelayLocalAccess(t *testing.T) {
	a := require.New(t)
	root := t.TempDir()
	key, err := relayleg.GenerateAccessKey()
	a.NoError(err)
	path := filepath.Join(root, "key")
	write := func(text string) {
		a.NoError(os.WriteFile(path, []byte(text), 0600))
		secureKeyFile(t, path)
	}
	write(key)
	endpoint := "tcp://127.0.0.1:9999?dp=d1-" + strings.Repeat("a", 52)
	fail := func(mode, route, file string) {
		t.Helper()
		c, err := LoadV3Relay(mode, route, file)
		a.ErrorIs(err, ErrV3AccessConfig)
		a.NotContains(err.Error(), key)
		a.Error(c.Check())
	}
	for _, mode := range []string{"", "public", "PRIVATE", "auto"} {
		fail(mode, endpoint, path)
	}
	fail("private", endpoint, "")
	fail("private", endpoint, filepath.Join(root, "absent"))
	fail("private", endpoint, root)
	fail("private", "", path)
	fail("private", "tcp://127.0.0.1:9999", path)
	fail("private", strings.Replace(endpoint, "tcp", "udp", 1), path)
	fail("private", strings.Replace(endpoint, "tcp://127.0.0.1:9999", "ws://localhost:123/"+key, 1), path)
	for _, bad := range []string{"", "passphrase", "psk1-" + key[5:], "psk2-" + strings.Repeat("a", 52), key + " ", key + "\n\n", strings.Repeat("x", 2048)} {
		write(bad)
		fail("private", endpoint, path)
	}
	t.Setenv("KAMUNE_V3_RELAY_ACCESS", "private")
	t.Setenv("KAMUNE_V3_RELAY_ENDPOINT", endpoint)
	t.Setenv("KAMUNE_V3_RELAY_KEY_FILE", path)
	for _, suffix := range []string{"", "\n", "\r\n"} {
		write(key + suffix)
		c, err := LocalV3Relay()
		a.NoError(err)
		a.NoError(c.Check())
		a.Equal(endpoint, c.AccessEndpoint.String())
		a.NotContains(fmt.Sprintf("%+v", c), key)
		c.Access.Close()
		a.Error(c.Check())
	}
	if runtime.GOOS != "windows" {
		a.NoError(os.Chmod(path, 0644))
		fail("private", endpoint, path)
		a.NoError(os.Chmod(path, 0600))
		symlink := filepath.Join(root, "link")
		a.NoError(os.Symlink(path, symlink))
		fail("private", endpoint, symlink)
	}
	a.NoError(os.Link(path, filepath.Join(root, "alias")))
	fail("private", endpoint, path)
}

func TestV3RelayReplacementRequiresFreshAccess(t *testing.T) {
	a := require.New(t)
	o := v3User(t)
	r := newTestRelay(t, true)
	c, target := r.endpoint(t, "tcp")
	until := uint64(time.Now().Unix() + 60)
	issue, err := o.Relays().Issue(t.Context(), target, r.id, until)
	a.NoError(err)
	leg, _, err := c.Connect(issue, nil)
	a.NoError(err)
	defer leg.Close()
	pin := v3User(t).Key.Identity()
	q, err := o.Relays().Replace(t.Context(), target, pin, until)
	a.NoError(err)
	x, err := o.Relays().Approve(q, pin)
	a.NoError(err)
	_, _, err = c.Connect(x, nil)
	a.ErrorIs(err, engine.ErrV3ServiceTrust)
	a.NoError(leg.Err())
	current, err := o.ServiceSelection(t.Context(), target.Installation, target.Address.Key())
	a.NoError(err)
	a.True(current.Identity() == r.id)
}
