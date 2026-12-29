package engine

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValueAD_IsUnambiguous(t *testing.T) {
	cases := []struct {
		name         string
		path1, path2 [][]byte
		key1, key2   string
	}{
		{
			"name boundary",
			[][]byte{[]byte("ab"), []byte("c")},
			[][]byte{[]byte("a"), []byte("bc")}, "k", "k",
		},
		{
			"path and key boundary",
			[][]byte{[]byte("a"), []byte("b")},
			[][]byte{[]byte("a")}, "k", "bk",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			a.NotEqual(
				valueAD(tc.path1, []byte(tc.key1)),
				valueAD(tc.path2, []byte(tc.key2)),
			)
		})
	}
}
