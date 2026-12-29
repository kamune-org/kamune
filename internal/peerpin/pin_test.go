package peerpin

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
)

type delayedDeadline struct {
	context.Context
	end time.Time
}

func (c delayedDeadline) Deadline() (time.Time, bool) { return c.end, true }

func TestCheckContextAtDeadlineBeforeCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		ctx := delayedDeadline{t.Context(), time.Now().Add(time.Second)}
		time.Sleep(time.Second - time.Nanosecond)
		a.NoError(CheckContext(ctx))
		time.Sleep(time.Nanosecond)
		a.NoError(ctx.Err())
		a.ErrorIs(CheckContext(ctx), context.DeadlineExceeded)
		time.Sleep(time.Nanosecond)
		a.ErrorIs(CheckContext(ctx), context.DeadlineExceeded)
	})
}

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
	present.Number = 2
	a.True(present.ValidFor(local))
	for _, r := range []Revision{
		{}, {Scope: empty.Scope}, {Contact: empty.Contact},
		{Scope: empty.Scope, Contact: empty.Contact, Number: 1},
		{Scope: empty.Scope, Contact: empty.Contact, Identity: remote.Identity()},
		{Scope: empty.Scope, Contact: empty.Contact, Identity: remote.Identity(), Number: 0},
		{Scope: empty.Scope, Contact: empty.Contact, Identity: local.Identity(), Number: 1},
	} {
		a.False(r.ValidFor(local))
	}
	local.Close()
	a.False(empty.ValidFor(local))
	a.False(present.ValidFor(local))
}
