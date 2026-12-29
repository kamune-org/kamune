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

type failedServiceReadV3 struct{ v3Database }

func (d failedServiceReadV3) View(f func(*bolt.Tx) error) error {
	// Even a read that found and validated the pin can fail on return.
	if err := d.v3Database.View(f); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

func TestV3SealedTrustPreflight(t *testing.T) {
	a := require.New(t)
	s, path, pass := testV3Writer(t)
	id := syntheticV3Peer(t, 3)
	goal := targetV3(t, serviceaddr.Broker)
	start, _ := readV3Table(t, s)
	empty := readV3Leaf(t, s, "services")
	question := discoverV3(t, t.Context(), s, goal, id)
	discovery, err := s.startService(t.Context(), goal, v3Provision{})
	a.NoError(err)
	approved, err := s.startService(t.Context(), goal, v3Provision{v3Expectation{pin: id}})
	a.NoError(err)

	db := s.db
	s.db = failedServiceReadV3{db}
	got, err := s.startService(t.Context(), goal, v3Provision{})
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Nil(got)
	got, err = s.approveService(question, id)
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Nil(got)
	requestDoneV3(t, question.ticket, true)
	for _, ticket := range []*v3Ticket{discovery, approved} {
		q, err := s.proveService(ticket, v3Proof{ticket, id, goal.role})
		a.ErrorIs(err, io.ErrUnexpectedEOF)
		a.Zero(q)
		requestDoneV3(t, ticket, true)
	}
	s.db = db
	a.Equal(empty, readV3Leaf(t, s, "services"))
	n, _ := readV3Table(t, s)
	a.Equal(start, n)

	question = discoverV3(t, t.Context(), s, goal, id)
	ticket, err := s.approveService(question, id)
	a.NoError(err)
	_, err = s.proveService(ticket, v3Proof{ticket, id, goal.role})
	a.NoError(err)
	waiting := discoverV3(t, t.Context(), s, goal, id)
	a.NoError(s.Close())
	requestDoneV3(t, waiting.ticket, true)
	requestDoneV3(t, ticket, true)
	next, err := reopenV3(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	_, err = next.approveService(waiting, id)
	a.ErrorIs(err, ErrV3Request)
	_, err = next.proveService(ticket, v3Proof{ticket, id, goal.role})
	a.ErrorIs(err, ErrV3Request)
	view := serviceReadV3(t, next, goal.ref, goal.address.Key())
	a.False(view.Associated())
	a.Zero(view.Identity())
	a.Equal(empty, readV3Leaf(t, next, "services"))
	serviceEditV3(t, next, view, servicepin.Enroll, id)
	for _, role := range []serviceaddr.Role{serviceaddr.Relay, serviceaddr.Broker} {
		target := targetV3(t, role)
		target.operation = v3Dial
		current, err := next.startService(t.Context(), target, v3Provision{})
		a.NoError(err)
		_, err = next.proveService(current, v3Proof{current, id, role})
		a.NoError(err)
		next.cancelRequest(current)
	}
	// A successful proof on the other role did not associate it yet.
	ref, err := next.lookupService(t.Context(), targetV3(t, serviceaddr.Relay).address.Key())
	a.NoError(err)
	a.Zero(ref)
}
