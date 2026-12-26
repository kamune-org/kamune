//go:build unix

package kamune

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func ensureFloodFileLimit(t *testing.T, connections int) {
	t.Helper()
	a := require.New(t)
	var lim unix.Rlimit
	a.NoError(unix.Getrlimit(unix.RLIMIT_NOFILE, &lim))
	need := uint64(connections + 2048)
	if lim.Cur >= need {
		return
	}
	if lim.Max < need {
		t.Skipf("file limit %d cannot hold %d connections", lim.Max, connections)
	}
	lim.Cur = need
	a.NoError(unix.Setrlimit(unix.RLIMIT_NOFILE, &lim))
}
