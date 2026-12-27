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

func TestV3SealedTrustAdoption(t *testing.T) {
	for _, tc := range []struct {
		name              string
		want              error
		committed, fenced bool
	}{
		{"success", nil, true, false},
		{"before", context.Canceled, false, false},
		{"after", context.Canceled, true, false},
		{"signer closed", ErrV3Closed, true, true},
		{"rollback uncertain", ErrV3Uncertain, false, true},
		{"durable uncertain", ErrV3Uncertain, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, path, pass := testV3Writer(t)
			a := require.New(t)
			alias := *s
			pin := enrollV3Test(t, s, 10)
			a.NoError(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
				_, err := v3TestPair(l, pin)
				return err
			}))
			old, fresh := syntheticV3Peer(t, 65), syntheticV3Peer(t, 66)
			relay, broker := targetV3(t, serviceaddr.Relay), targetV3(t, serviceaddr.Broker)
			first := grantV3(t, s, relay, old)
			other := broker
			var err error
			other.address, err = serviceaddr.Parse("udp://old:1900", serviceaddr.Broker, serviceaddr.Manual)
			a.NoError(err)
			second := grantV3(t, s, other, old)
			prior := serviceReadV3(t, s, broker.ref, broker.address.Key())
			a.False(prior.Associated())
			wait := releaseV3(t, t.Context(), s, relay, old, false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			permit := releaseV3(t, ctx, &alias, broker, fresh, true)
			n, peers := readV3Table(t, s)
			tx := pinTransaction{v3Database: s.db}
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
			g, err := s.adoptBroker(permit, readyV3())
			a.ErrorIs(err, tc.want)
			requestDoneV3(t, permit.setup, true)
			if tc.want != nil {
				a.Nil(g)
			} else {
				now, sealed := readV3Table(t, s)
				a.Equal(n+1, now)
				a.Equal(peers, sealed)
				active := activeV3(t, &alias, g, broker)
				a.Equal(permit, active.permit)
				a.Equal(fresh, active.current.Identity())
				got, err := alias.brokerServiceID(t.Context(), g, broker)
				a.NoError(err)
				want, err := fresh.BrokerServiceID()
				a.NoError(err)
				a.Equal(want, got)
			}
			for _, grant := range []*v3Grant{first, second} {
				grantDoneV3(t, grant, tc.fenced || tc.committed)
			}
			requestDoneV3(t, wait.setup, tc.fenced || tc.committed)
			if tc.fenced {
				_, err = alias.brokerServiceID(t.Context(), second, other)
				a.ErrorIs(err, ErrV3Closed)
			} else if !tc.committed {
				a.NoError(alias.checkRelease(t.Context(), wait, relay.role))
				activeV3(t, &alias, first, relay)
				activeV3(t, &alias, second, other)
			}
			a.NoError(alias.Close())
			if g != nil {
				grantDoneV3(t, g, true)
			}
			requestDoneV3(t, wait.setup, true)
			next, err := reopenV3(path, pass)
			a.NoError(err)
			defer func() { a.NoError(next.Close()) }()
			a.Empty(next.trust.live)
			a.Empty(next.trust.pending)
			a.NotNil(next.ledger.Peers[pin.Identity])
			_, err = next.adoptBroker(permit, readyV3())
			a.ErrorIs(err, ErrV3Request)
			_, err = next.brokerServiceID(t.Context(), g, broker)
			a.ErrorIs(err, ErrV3Grant)
			attached := serviceReadV3(t, next, broker.ref, broker.address.Key())
			a.Equal(tc.committed, attached.Associated())
			if tc.committed {
				a.Equal(fresh, attached.Identity())
				a.EqualValues(2, attached.Number())
			} else {
				a.Equal(prior.Snapshot, attached.Snapshot)
			}
			for _, target := range []v3ServiceTarget{relay, other} {
				v := serviceReadV3(t, next, target.ref, target.address.Key())
				a.True(v.Associated())
				a.Equal(attached.Number(), v.Number())
				a.Equal(attached.Identity(), v.Identity())
			}
		})
	}
}

func TestV3SealedTrustInterruptedHandoff(t *testing.T) {
	s, _, _ := testV3Writer(t)
	a := require.New(t)
	id := syntheticV3Peer(t, 55)
	relay, broker := targetV3(t, serviceaddr.Relay), targetV3(t, serviceaddr.Broker)
	live := grantV3(t, s, relay, id)
	current := grantV3(t, s, broker, id)
	prior := activeV3(t, s, live, relay).current
	check := provenV3(t, t.Context(), s, broker, id, false)
	order := provenV3(t, t.Context(), s, relay, id, false)
	r := releaseV3(t, t.Context(), s, relay, id, false)
	b := releaseV3(t, t.Context(), s, broker, id, false)
	retry := releaseV3(t, t.Context(), s, broker, id, false)
	s.db = failedServiceReadV3{s.db}
	_, err := s.confirmBroker(check)
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	_, scope, err := s.registerRelay(order, v3RelayOrder{})
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Zero(scope)
	a.ErrorIs(s.checkRelease(t.Context(), retry, broker.role), io.ErrUnexpectedEOF)
	g, err := s.adoptRelay(r, v3Registered{at: time.Now()})
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Nil(g)
	g, err = s.adoptBroker(b, readyV3())
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Nil(g)
	for _, ticket := range []*v3Ticket{check, order, r.setup, b.setup, retry.setup} {
		requestDoneV3(t, ticket, true)
	}
	s.db = s.db.(failedServiceReadV3).v3Database
	a.Equal(prior, serviceReadV3(t, s, relay.ref, relay.address.Key()))
	activeV3(t, s, live, relay)
	activeV3(t, s, current, broker)
	// A peer transaction can fence the very same context.
	next := releaseV3(t, t.Context(), s, broker, id, false)
	p := s.pinsFor(peerpin.Contact{4})
	before := pinSnapshot(t, p)
	s.db = pinTransaction{v3Database: s.db, errorAfterCommit: io.ErrUnexpectedEOF}
	_, err = p.Commit(t.Context(), before, syntheticV3Peer(t, 7))
	a.ErrorIs(err, ErrV3Uncertain)
	requestDoneV3(t, next.setup, true)
	grantDoneV3(t, live, true)
	grantDoneV3(t, current, true)
	a.Empty(s.trust.pending)
	a.Empty(s.trust.live)
}
