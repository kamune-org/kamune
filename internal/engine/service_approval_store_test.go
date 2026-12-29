//go:build darwin || linux || windows

package engine

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
)

type failedServiceRead struct{ database }

func (d failedServiceRead) View(f func(*bolt.Tx) error) error {
	// Even a read that found and validated the pin can fail on return.
	if err := d.database.View(f); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

func TestSealedTrustPreflight(t *testing.T) {
	a := require.New(t)
	s, path, pass := testWriter(t)
	id := syntheticPeer(t, 3)
	goal := testTarget(t, serviceaddr.Broker)
	start, _ := readTable(t, s)
	empty := readLeaf(t, s, "services")
	question := discover(t, t.Context(), s, goal, id)
	discovery, err := s.startService(t.Context(), goal, provision{})
	a.NoError(err)
	approved, err := s.startService(t.Context(), goal, provision{expectation{pin: id}})
	a.NoError(err)

	db := s.db
	s.db = failedServiceRead{db}
	got, err := s.startService(t.Context(), goal, provision{})
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Nil(got)
	got, err = s.approveService(question, id)
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Nil(got)
	requestDone(t, question.ticket, true)
	for _, ticket := range []*serviceTicket{discovery, approved} {
		q, err := s.proveService(ticket, serviceProof{ticket, id, goal.role})
		a.ErrorIs(err, io.ErrUnexpectedEOF)
		a.Zero(q)
		requestDone(t, ticket, true)
	}
	s.db = db
	a.Equal(empty, readLeaf(t, s, "services"))
	n, _ := readTable(t, s)
	a.Equal(start, n)

	question = discover(t, t.Context(), s, goal, id)
	ticket, err := s.approveService(question, id)
	a.NoError(err)
	_, err = s.proveService(ticket, serviceProof{ticket, id, goal.role})
	a.NoError(err)
	waiting := discover(t, t.Context(), s, goal, id)
	a.NoError(s.Close())
	requestDone(t, waiting.ticket, true)
	requestDone(t, ticket, true)
	next, err := reopen(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	_, err = next.approveService(waiting, id)
	a.ErrorIs(err, ErrRequest)
	_, err = next.proveService(ticket, serviceProof{ticket, id, goal.role})
	a.ErrorIs(err, ErrRequest)
	view := serviceRead(t, next, goal.ref, goal.address.Key())
	a.False(view.Associated())
	a.Zero(view.Identity())
	a.Equal(empty, readLeaf(t, next, "services"))
	serviceEdit(t, next, view, servicepin.Enroll, id)
	for _, role := range []serviceaddr.Role{serviceaddr.Relay, serviceaddr.Broker} {
		target := testTarget(t, role)
		target.operation = roleDial
		current, err := next.startService(t.Context(), target, provision{})
		a.NoError(err)
		_, err = next.proveService(current, serviceProof{current, id, role})
		a.NoError(err)
		next.cancelRequest(current)
	}
	// A successful proof on the other role did not associate it yet.
	ref, err := next.lookupService(t.Context(), testTarget(t, serviceaddr.Relay).address.Key())
	a.NoError(err)
	a.Zero(ref)
}
