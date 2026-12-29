//go:build kamune_v3_integration && (darwin || linux)

package relayconn

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func secureKeyFile(*testing.T, string) {}

func TestV3RelayKeyPipe(t *testing.T) {
	a := require.New(t)
	p := filepath.Join(t.TempDir(), "pipe")
	a.NoError(unix.Mkfifo(p, 0600))
	_, err := LoadV3Relay("private", "tcp://localhost:80?dp=d1-"+strings.Repeat("a", 52), p)
	a.ErrorIs(err, ErrV3AccessConfig)
}
