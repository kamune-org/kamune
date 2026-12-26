//go:build !unix

package kamune

import "testing"

// The same TCP admission test runs without a Unix file descriptor limit.
func ensureFloodFileLimit(*testing.T, int) {}
