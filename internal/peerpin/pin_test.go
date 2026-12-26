package peerpin

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
)

func TestEnrollmentRevisions(t *testing.T) {
	a := require.New(t)
	local, err := peercred.Generate()
	a.NoError(err)
	defer local.Close()
	remote, err := peercred.Generate()
	a.NoError(err)
	defer remote.Close()
	empty := Revision{Scope: NewScope(local), Contact: Contact{1}}
	a.True(empty.ValidFor(local))
	a.False(empty.ValidFor(remote))
	a.NotEqual(empty.Scope, (*Scope)(nil))
	a.False(empty.Scope == NewScope(local))
	present := empty
	present.Identity, present.Number = remote.Identity(), 1
	a.True(present.ValidFor(local))
	for _, r := range []Revision{
		{}, {Scope: empty.Scope}, {Contact: empty.Contact},
		{Scope: empty.Scope, Contact: empty.Contact, Number: 1},
		{Scope: empty.Scope, Contact: empty.Contact, Identity: remote.Identity()},
		{Scope: empty.Scope, Contact: empty.Contact, Identity: remote.Identity(), Number: 2},
		{Scope: empty.Scope, Contact: empty.Contact, Identity: local.Identity(), Number: 1},
	} {
		a.False(r.ValidFor(local))
	}
	local.Close()
	a.False(empty.ValidFor(local))
	a.False(present.ValidFor(local))
}
