package engine

import (
	"context"
	"encoding/base32"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

func testTarget(t testing.TB, role serviceaddr.Role) serviceTarget {
	t.Helper()
	text := "wss://relay.example:443/a%20b"
	if role == serviceaddr.Broker {
		text = "udp://broker.example:1900"
	}
	addr, err := serviceaddr.Parse(text, role, serviceaddr.Manual)
	require.New(t).NoError(err)
	return serviceTarget{
		role: role, address: addr, operation: roleListen, ref: servicepin.Installation{1},
	}
}

func constrain(t testing.TB, target serviceTarget, fp [32]byte) serviceTarget {
	t.Helper()
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(fp[:])
	text := target.address.Key().String() + "?dp=d1-" + strings.ToLower(encoded)
	address, err := serviceaddr.Parse(text, target.role, serviceaddr.Imported)
	require.New(t).NoError(err)
	target.address = address
	return target
}

func fingerprint(t testing.TB, id attest.PublicIdentity) [32]byte {
	t.Helper()
	fp, err := id.DeploymentFingerprint()
	require.New(t).NoError(err)
	return fp
}

func requestDone(t testing.TB, ticket *serviceTicket, want bool) {
	t.Helper()
	select {
	case <-ticket.done:
		require.New(t).True(want)
	default:
		require.New(t).False(want)
	}
}

func discover(t testing.TB, ctx context.Context, s *profileStore, target serviceTarget, id attest.PublicIdentity) serviceQuestion {
	t.Helper()
	a := require.New(t)
	discovery, err := s.startService(ctx, target, provision{})
	a.NoError(err)
	q, err := s.proveService(discovery, serviceProof{discovery, id, target.role})
	a.ErrorIs(err, ErrApprovalRequired)
	requestDone(t, discovery, true)
	a.NotSame(discovery, q.ticket)
	a.Equal(target, q.target)
	a.Equal(id, q.candidate)
	a.Equal(servicepin.Enroll, q.action)
	a.Zero(q.Number())
	s.cancelRequest(discovery)
	requestDone(t, q.ticket, false)
	return q
}

func TestTrustFirstContact(t *testing.T) {
	a := require.New(t)
	s := memoryServices(t)
	id := syntheticPeer(t, 23)
	fp := fingerprint(t, id)
	for _, role := range []serviceaddr.Role{serviceaddr.Broker, serviceaddr.Relay} {
		target := constrain(t, testTarget(t, role), fp)
		target.required = expectation{pin: id}
		// A supplied full pin and matching imported digest together
		// still supply only constraints on this unknown installation.
		q := discover(t, t.Context(), s, target, id)
		_, err := s.proveService(q.ticket, serviceProof{q.ticket, id, role})
		a.ErrorIs(err, ErrRequest)
		fresh, err := s.approveService(q, id)
		a.NoError(err)
		a.NotSame(q.ticket, fresh)
		requestDone(t, q.ticket, true)
		_, err = s.approveService(q, id)
		a.ErrorIs(err, ErrRequest)
		s.cancelRequest(q.ticket)
		_, err = s.proveService(fresh, serviceProof{q.ticket, id, role})
		a.ErrorIs(err, ErrRequest)
		requestDone(t, fresh, false)
		out, err := s.proveService(fresh, serviceProof{fresh, id, role})
		a.NoError(err)
		a.Zero(out)
		_, err = s.proveService(fresh, serviceProof{fresh, id, role})
		a.ErrorIs(err, ErrRequest)
		a.Zero(serviceRead(t, s, target.ref, target.address.Key()).Number())
		s.cancelRequest(fresh)

		// The same digest from independent provisioning permits a
		// direct proof. No second channel can borrow that decision.
		for _, source := range []expectation{{pin: id}, {constrained: true, digest: fp}} {
			ticket, err := s.startService(t.Context(), target, provision{source})
			a.NoError(err)
			_, err = s.proveService(ticket, serviceProof{ticket, id, role})
			a.NoError(err)
			s.cancelRequest(ticket)
		}
		discover(t, t.Context(), s, target, id)
	}
	a.NoError(s.Close())
}

func TestTrustConstraints(t *testing.T) {
	a := require.New(t)
	s := memoryServices(t)
	id, other := syntheticPeer(t, 21), syntheticPeer(t, 22)
	target := testTarget(t, serviceaddr.Broker)
	fp, different := fingerprint(t, id), fingerprint(t, other)
	key := target.address.Key()
	zero := constrain(t, target, [32]byte{})
	active, err := s.startService(t.Context(), zero, provision{})
	a.NoError(err)
	_, err = s.proveService(active, serviceProof{active, id, target.role})
	a.ErrorIs(err, ErrServiceTrust)
	requestDone(t, active, true)
	for _, edit := range []func(*serviceTarget){
		func(g *serviceTarget) { g.role = serviceaddr.Relay },
		func(g *serviceTarget) { g.role = 0 },
		func(g *serviceTarget) { g.operation = 0 },
		func(g *serviceTarget) { g.address = serviceaddr.Address{} },
		func(g *serviceTarget) { g.ref = servicepin.Installation{} },
		func(g *serviceTarget) { g.required.digest = fp },
		func(g *serviceTarget) { g.required = expectation{digest: different, constrained: true} },
		func(g *serviceTarget) { g.required.pin = other },
		func(g *serviceTarget) { g.automatic = true },
	} {
		candidate := constrain(t, target, fp)
		edit(&candidate)
		got, err := s.startService(t.Context(), candidate, provision{expectation{pin: id}})
		a.ErrorIs(err, ErrServiceTrust)
		a.Nil(got)
	}
	_, err = s.startService(t.Context(), zero, provision{expectation{digest: fp, constrained: true}})
	a.ErrorIs(err, ErrServiceTrust)
	before := serviceRead(t, s, target.ref, key)
	serviceEdit(t, s, before, servicepin.Enroll, id)
	for _, expected := range []expectation{{pin: other}, {constrained: true, digest: different}, {constrained: true}} {
		_, err := s.startService(t.Context(), target, provision{expected})
		a.ErrorIs(err, ErrServiceTrust)
	}
	_, err = s.startService(t.Context(), zero, provision{})
	a.ErrorIs(err, ErrServiceTrust)
	target.automatic = true
	_, err = s.askReplacement(t.Context(), target, other)
	a.ErrorIs(err, ErrServiceTrust)
	for _, proof := range []serviceProof{{identity: other, role: serviceaddr.Broker}, {identity: id, role: serviceaddr.Relay}, {role: serviceaddr.Broker}} {
		ticket, err := s.startService(t.Context(), target, provision{})
		a.NoError(err)
		proof.setup = ticket
		q, err := s.proveService(ticket, proof)
		a.ErrorIs(err, ErrServiceTrust)
		a.Zero(q)
		requestDone(t, ticket, true)
	}
	a.Equal(id, serviceRead(t, s, target.ref, key).Identity())
}

func TestTrustPromptLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		s := memoryServices(t)
		id := syntheticPeer(t, 45)
		target := testTarget(t, serviceaddr.Broker)
		q := discover(t, t.Context(), s, target, id)
		// No socket or handshake is held during the local comparison.
		time.Sleep(90 * time.Second)
		fresh, err := s.approveService(q, id)
		a.NoError(err)
		time.Sleep(10*time.Second - 1)
		requestDone(t, fresh, false)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		requestDone(t, fresh, true)
		_, err = s.proveService(fresh, serviceProof{fresh, id, target.role})
		a.ErrorIs(err, ErrRequest)

		q = discover(t, t.Context(), s, target, id)
		time.Sleep(promptLimit)
		synctest.Wait()
		requestDone(t, q.ticket, true)
		_, err = s.approveService(q, id)
		a.ErrorIs(err, ErrRequest)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		q = discover(t, ctx, s, target, id)
		time.Sleep(900 * time.Millisecond)
		fresh, err = s.approveService(q, id)
		a.NoError(err)
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		requestDone(t, fresh, true)
		ctx, stop := context.WithCancel(t.Context())
		q = discover(t, ctx, s, target, id)
		stop()
		synctest.Wait()
		_, err = s.approveService(q, id)
		a.ErrorIs(err, ErrRequest)
		target = testTarget(t, serviceaddr.Relay)
		ticket, err := s.startService(t.Context(), target, provision{})
		a.NoError(err)
		time.Sleep(30*time.Second - 1)
		requestDone(t, ticket, false)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		requestDone(t, ticket, true)
		a.Empty(s.trust.pending)
	})
}

func TestTrustSingleDecision(t *testing.T) {
	a := require.New(t)
	s := memoryServices(t)
	id, other := syntheticPeer(t, 45), syntheticPeer(t, 46)
	target := testTarget(t, serviceaddr.Broker)
	for _, mutate := range []func(*serviceQuestion){
		func(q *serviceQuestion) { q.candidate = other },
		func(q *serviceQuestion) { q.target.ref[0]++ },
		func(q *serviceQuestion) { q.target.role = serviceaddr.Relay },
		func(q *serviceQuestion) { q.target.operation = roleDial },
		func(q *serviceQuestion) { q.target = constrain(t, q.target, [32]byte{}) },
		func(q *serviceQuestion) { q.action = servicepin.Replace },
		func(q *serviceQuestion) { q.scope = nil },
	} {
		q := discover(t, t.Context(), s, target, id)
		bad := q
		mutate(&bad)
		_, err := s.approveService(bad, id)
		a.ErrorIs(err, ErrServiceTrust)
		_, err = s.approveService(q, id)
		a.ErrorIs(err, ErrRequest)
	}
	q := discover(t, t.Context(), s, target, id)
	_, err := s.approveService(q, other)
	a.ErrorIs(err, ErrServiceTrust)
	q = discover(t, t.Context(), s, target, id)
	alias := *s
	results := make(chan error, 2)
	for _, owner := range []*profileStore{s, &alias} {
		go func() {
			fresh, err := owner.approveService(q, id)
			if fresh != nil {
				owner.cancelRequest(fresh)
			}
			results <- err
		}()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	a.NoError(first)
	a.ErrorIs(second, ErrRequest)
	a.Zero(serviceRead(t, s, target.ref, target.address.Key()).Number())
}

func TestTrustPendingCapacity(t *testing.T) {
	s := memoryServices(t)
	a := require.New(t)
	target := testTarget(t, serviceaddr.Broker)
	id := syntheticPeer(t, 23)
	var pending []*serviceTicket
	for range requestLimit {
		q := discover(t, t.Context(), s, target, id)
		pending = append(pending, q.ticket)
	}
	_, err := s.startService(t.Context(), target, provision{})
	a.ErrorIs(err, ErrRequestLimit)
	s.cancelRequest(pending[0])
	ticket, err := s.startService(t.Context(), target, provision{})
	a.NoError(err)
	a.NoError(s.Close())
	for _, original := range append(pending, ticket) {
		requestDone(t, original, true)
	}
	_, err = s.startService(t.Context(), target, provision{})
	a.ErrorIs(err, ErrClosed)
}

func TestTrustReplacementPreflight(t *testing.T) {
	a := require.New(t)
	s := memoryServices(t)
	relay, broker := testTarget(t, serviceaddr.Relay), testTarget(t, serviceaddr.Broker)
	old, candidate := syntheticPeer(t, 15), syntheticPeer(t, 16)
	_, err := s.askReplacement(t.Context(), broker, candidate)
	a.ErrorIs(err, servicepin.ErrChanged)
	oldView := serviceEdit(t, s, serviceRead(t, s, relay.ref, relay.address.Key()), servicepin.Enroll, old)
	_, err = s.askReplacement(t.Context(), broker, old)
	a.ErrorIs(err, servicepin.ErrChanged)
	_, err = s.askReplacement(t.Context(), constrain(t, broker, fingerprint(t, old)), candidate)
	a.ErrorIs(err, ErrServiceTrust)
	manual := constrain(t, broker, fingerprint(t, candidate))
	_, err = s.startService(t.Context(), manual, provision{})
	a.ErrorIs(err, ErrServiceTrust)
	q, err := s.askReplacement(t.Context(), manual, candidate)
	a.NoError(err)
	a.Equal(servicepin.Replace, q.action)
	a.Equal(oldView.Identity(), q.Identity())
	a.Equal(oldView.Number(), q.Number())
	a.False(q.Associated())
	_, err = s.approveService(q, old)
	a.ErrorIs(err, ErrServiceTrust)
	q, err = s.askReplacement(t.Context(), manual, candidate)
	a.NoError(err)
	ticket, err := s.approveService(q, candidate)
	a.NoError(err)
	_, err = s.proveService(ticket, serviceProof{ticket, old, manual.role})
	a.ErrorIs(err, ErrServiceTrust)
	q, err = s.askReplacement(t.Context(), manual, candidate)
	a.NoError(err)
	ticket, err = s.approveService(q, candidate)
	a.NoError(err)
	_, err = s.proveService(ticket, serviceProof{ticket, candidate, manual.role})
	a.NoError(err)
	a.Equal(oldView, serviceRead(t, s, relay.ref, relay.address.Key()))
	// A successful ordinary association on the previously unbound
	// broker endpoint wins. The approved but incomplete attempt loses.
	pending := serviceRead(t, s, broker.ref, broker.address.Key())
	serviceEdit(t, s, pending, servicepin.Use, old)
	requestDone(t, ticket, true)
	q, err = s.askReplacement(t.Context(), manual, candidate)
	a.NoError(err)
	next := serviceEdit(t, s, oldView, servicepin.Replace, candidate)
	serviceEdit(t, s, next, servicepin.Replace, old)
	_, err = s.approveService(q, candidate)
	a.ErrorIs(err, ErrRequest)
	requestDone(t, q.ticket, true)
}

func TestTrustCandidateConflict(t *testing.T) {
	a := require.New(t)
	s := memoryServices(t)
	relay, broker := testTarget(t, serviceaddr.Relay), testTarget(t, serviceaddr.Broker)
	broker.ref[0]++
	id, other := syntheticPeer(t, 57), syntheticPeer(t, 58)
	q := discover(t, t.Context(), s, broker, id)
	active, err := s.startService(t.Context(), broker, provision{expectation{digest: fingerprint(t, id), constrained: true}})
	a.NoError(err)
	independent, err := s.startService(t.Context(), broker, provision{expectation{pin: other}})
	a.NoError(err)
	view := serviceEdit(t, s, serviceRead(t, s, relay.ref, relay.address.Key()), servicepin.Enroll, id)
	requestDone(t, q.ticket, true)
	requestDone(t, active, true)
	requestDone(t, independent, false)
	clash, err := s.startService(t.Context(), broker, provision{expectation{pin: id}})
	a.NoError(err)
	_, err = s.proveService(clash, serviceProof{clash, id, broker.role})
	a.ErrorIs(err, servicepin.ErrChanged)
	serviceEdit(t, s, view, servicepin.Replace, syntheticPeer(t, 59))
	_, err = s.approveService(q, id)
	a.ErrorIs(err, ErrRequest)
	_, err = s.proveService(active, serviceProof{active, id, broker.role})
	a.ErrorIs(err, ErrRequest)
	_, err = s.proveService(independent, serviceProof{independent, other, broker.role})
	a.NoError(err)
	s.key.Close()
	_, err = s.startService(t.Context(), broker, provision{})
	a.ErrorIs(err, ErrClosed)
	requestDone(t, independent, true)
}

func BenchmarkTrustDiscovery(b *testing.B) {
	s := memoryServices(b)
	target := testTarget(b, serviceaddr.Broker)
	id := syntheticPeer(b, 22)
	b.ReportAllocs()
	for b.Loop() {
		ticket, err := s.startService(b.Context(), target, provision{})
		if err != nil {
			b.Fatal(err)
		}
		q, err := s.proveService(ticket, serviceProof{ticket, id, target.role})
		if !errors.Is(err, ErrApprovalRequired) {
			b.Fatal(err)
		}
		fresh, err := s.approveService(q, id)
		if err != nil {
			b.Fatal(err)
		}
		s.cancelRequest(fresh)
	}
}
