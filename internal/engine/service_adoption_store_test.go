//go:build darwin || linux || windows

package engine

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/serviceaddr"
)

func TestSealedTrustAdoption(t *testing.T) {
	for _, tc := range []struct {
		name              string
		want              error
		committed, fenced bool
	}{
		{"success", nil, true, false},
		{"before", context.Canceled, false, false},
		{"after", context.Canceled, true, false},
		{"signer closed", ErrClosed, true, true},
		{"rollback uncertain", ErrUncertain, false, true},
		{"durable uncertain", ErrUncertain, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, path, pass := testWriter(t)
			a := require.New(t)
			alias := *s
			pin := enrollTest(t, s, 10)
			a.NoError(editTest(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				_, err := testPair(l, pin)
				return err
			}))
			old, fresh := syntheticPeer(t, 65), syntheticPeer(t, 66)
			relay, broker := testTarget(t, serviceaddr.Relay), testTarget(t, serviceaddr.Broker)
			first := testGrant(t, s, relay, old)
			other := broker
			var err error
			other.address, err = serviceaddr.Parse("udp://old:1900", serviceaddr.Broker, serviceaddr.Manual)
			a.NoError(err)
			second := testGrant(t, s, other, old)
			prior := serviceRead(t, s, broker.ref, broker.address.Key())
			a.False(prior.Associated())
			wait := testRelease(t, t.Context(), s, relay, old, false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			permit := testRelease(t, ctx, &alias, broker, fresh, true)
			n, peers := readTable(t, s)
			tx := pinTransaction{database: s.db}
			switch tc.name {
			case "before":
				tx.before = cancel
			case "after":
				tx.after = cancel
			case "signer closed":
				tx.after = s.key.Close
			case "rollback uncertain":
				tx.abort = io.ErrUnexpectedEOF
			case "durable uncertain":
				tx.errorAfterCommit = io.ErrUnexpectedEOF
			}
			s.db = tx
			g, err := s.adoptBroker(permit, testReady())
			a.ErrorIs(err, tc.want)
			requestDone(t, permit.setup, true)
			if tc.want != nil {
				a.Nil(g)
			} else {
				now, sealed := readTable(t, s)
				a.Equal(n+1, now)
				a.Equal(peers, sealed)
				active := testAuthorization(t, &alias, g, broker)
				a.Equal(permit, active.permit)
				a.Equal(fresh, active.current.Identity())
				got, err := alias.brokerServiceID(t.Context(), g, broker)
				a.NoError(err)
				want, err := fresh.BrokerServiceID()
				a.NoError(err)
				a.Equal(want, got)
			}
			for _, grant := range []*serviceGrant{first, second} {
				grantDone(t, grant, tc.fenced || tc.committed)
			}
			requestDone(t, wait.setup, tc.fenced || tc.committed)
			if tc.fenced {
				_, err = alias.brokerServiceID(t.Context(), second, other)
				a.ErrorIs(err, ErrClosed)
			} else if !tc.committed {
				a.NoError(alias.checkRelease(t.Context(), wait, relay.role))
				testAuthorization(t, &alias, first, relay)
				testAuthorization(t, &alias, second, other)
			}
			a.NoError(alias.Close())
			if g != nil {
				grantDone(t, g, true)
			}
			requestDone(t, wait.setup, true)
			next, err := reopen(path, pass)
			a.NoError(err)
			defer func() { a.NoError(next.Close()) }()
			a.Empty(next.trust.live)
			a.Empty(next.trust.pending)
			a.NotNil(next.ledger.Peers[pin.Identity])
			_, err = next.adoptBroker(permit, testReady())
			a.ErrorIs(err, ErrRequest)
			_, err = next.brokerServiceID(t.Context(), g, broker)
			a.ErrorIs(err, ErrGrant)
			attached := serviceRead(t, next, broker.ref, broker.address.Key())
			a.Equal(tc.committed, attached.Associated())
			if tc.committed {
				a.Equal(fresh, attached.Identity())
				a.EqualValues(2, attached.Number())
			} else {
				a.Equal(prior.Snapshot, attached.Snapshot)
			}
			for _, target := range []serviceTarget{relay, other} {
				v := serviceRead(t, next, target.ref, target.address.Key())
				a.True(v.Associated())
				a.Equal(attached.Number(), v.Number())
				a.Equal(attached.Identity(), v.Identity())
			}
		})
	}
}

func TestSealedTrustInterruptedHandoff(t *testing.T) {
	s, _, _ := testWriter(t)
	a := require.New(t)
	id := syntheticPeer(t, 55)
	relay, broker := testTarget(t, serviceaddr.Relay), testTarget(t, serviceaddr.Broker)
	live := testGrant(t, s, relay, id)
	current := testGrant(t, s, broker, id)
	prior := testAuthorization(t, s, live, relay).current
	check := testProven(t, t.Context(), s, broker, id, false)
	order := testProven(t, t.Context(), s, relay, id, false)
	r := testRelease(t, t.Context(), s, relay, id, false)
	b := testRelease(t, t.Context(), s, broker, id, false)
	retry := testRelease(t, t.Context(), s, broker, id, false)
	s.db = failedServiceRead{s.db}
	_, err := s.confirmBroker(check)
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	_, scope, err := s.registerRelay(order, relayOrder{})
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Zero(scope)
	a.ErrorIs(s.checkRelease(t.Context(), retry, broker.role), io.ErrUnexpectedEOF)
	g, err := s.adoptRelay(r, serviceRegistered{at: time.Now()})
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Nil(g)
	g, err = s.adoptBroker(b, testReady())
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Nil(g)
	for _, ticket := range []*serviceTicket{check, order, r.setup, b.setup, retry.setup} {
		requestDone(t, ticket, true)
	}
	s.db = s.db.(failedServiceRead).database
	a.Equal(prior, serviceRead(t, s, relay.ref, relay.address.Key()))
	testAuthorization(t, s, live, relay)
	testAuthorization(t, s, current, broker)
	// A peer transaction can fence the very same context.
	next := testRelease(t, t.Context(), s, broker, id, false)
	p := s.pinsFor(peerpin.Contact{4})
	before := pinSnapshot(t, p)
	s.db = pinTransaction{database: s.db, errorAfterCommit: io.ErrUnexpectedEOF}
	_, err = p.Commit(t.Context(), before, syntheticPeer(t, 7))
	a.ErrorIs(err, ErrUncertain)
	requestDone(t, next.setup, true)
	grantDone(t, live, true)
	grantDone(t, current, true)
	a.Empty(s.trust.pending)
	a.Empty(s.trust.live)
}
