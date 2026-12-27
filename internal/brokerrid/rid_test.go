package brokerrid

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The peer and invitation suites check the frozen RFC010 vectors.
func TestDerive(t *testing.T) {
	a := require.New(t)
	id := [32]byte{3}
	for _, bad := range []*[32]byte{nil, {}} {
		got, ok := Derive(bad, id)
		a.False(ok)
		a.Zero(got)
	}
	token := [32]byte{1}
	rid, ok := Derive(&token, id)
	a.True(ok)
	a.NotZero(rid)
	a.Equal([32]byte{1}, token)
	token[31]++
	other, ok := Derive(&token, id)
	a.True(ok)
	a.NotEqual(rid, other)
	token[31]--
	id[31]++
	other, ok = Derive(&token, id)
	a.True(ok)
	a.NotEqual(rid, other)
}
