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

func targetV3(t testing.TB, role serviceaddr.Role) v3ServiceTarget {
	t.Helper()
	text := "wss://relay.example:443/a%20b"
	if role == serviceaddr.Broker {
		text = "udp://broker.example:1900"
	}
	addr, err := serviceaddr.Parse(text, role, serviceaddr.Manual)
	require.New(t).NoError(err)
	return v3ServiceTarget{
		role: role, address: addr, operation: v3Listen, ref: servicepin.Installation{1},
	}
}

func constrainV3(t testing.TB, target v3ServiceTarget, fp [32]byte) v3ServiceTarget {
	t.Helper()
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(fp[:])
	text := target.address.Key().String() + "?dp=d1-" + strings.ToLower(encoded)
	address, err := serviceaddr.Parse(text, target.role, serviceaddr.Imported)
	require.New(t).NoError(err)
	target.address = address
	return target
}

func fingerprintV3(t testing.TB, id attest.PublicIdentity) [32]byte {
	t.Helper()
	fp, err := id.DeploymentFingerprint()
	require.New(t).NoError(err)
	return fp
}

func requestDoneV3(t testing.TB, ticket *v3Ticket, want bool) {
	t.Helper()
	select {
	case <-ticket.done:
		require.New(t).True(want)
	default:
		require.New(t).False(want)
	}
}

func discoverV3(t testing.TB, ctx context.Context, s *v3Store, target v3ServiceTarget, id attest.PublicIdentity) v3Question {
	t.Helper()
	a := require.New(t)
	discovery, err := s.startService(ctx, target, v3Provision{})
	a.NoError(err)
	q, err := s.proveService(discovery, v3Proof{discovery, id, target.role})
	a.ErrorIs(err, ErrV3ApprovalRequired)
	requestDoneV3(t, discovery, true)
	a.NotSame(discovery, q.ticket)
	a.Equal(target, q.target)
	a.Equal(id, q.candidate)
	a.Equal(servicepin.Enroll, q.action)
	a.Zero(q.Number())
	s.cancelRequest(discovery)
	requestDoneV3(t, q.ticket, false)
	return q
}

func TestV3TrustFirstContact(t *testing.T) {
	a := require.New(t)
	s := memoryServicesV3(t)
	id := syntheticV3Peer(t, 23)
	fp := fingerprintV3(t, id)
	for _, role := range []serviceaddr.Role{serviceaddr.Broker, serviceaddr.Relay} {
		target := constrainV3(t, targetV3(t, role), fp)
		target.required = v3Expectation{pin: id}
		// A supplied full pin and matching imported digest together
		// still supply only constraints on this unknown installation.
		q := discoverV3(t, t.Context(), s, target, id)
		_, err := s.proveService(q.ticket, v3Proof{q.ticket, id, role})
		a.ErrorIs(err, ErrV3Request)
		fresh, err := s.approveService(q, id)
		a.NoError(err)
		a.NotSame(q.ticket, fresh)
		requestDoneV3(t, q.ticket, true)
		_, err = s.approveService(q, id)
		a.ErrorIs(err, ErrV3Request)
		s.cancelRequest(q.ticket)
		_, err = s.proveService(fresh, v3Proof{q.ticket, id, role})
		a.ErrorIs(err, ErrV3Request)
		requestDoneV3(t, fresh, false)
		out, err := s.proveService(fresh, v3Proof{fresh, id, role})
		a.NoError(err)
		a.Zero(out)
		_, err = s.proveService(fresh, v3Proof{fresh, id, role})
		a.ErrorIs(err, ErrV3Request)
		a.Zero(serviceReadV3(t, s, target.ref, target.address.Key()).Number())
		s.cancelRequest(fresh)

		// The same digest from independent provisioning permits a
		// direct proof. No second channel can borrow that decision.
		for _, source := range []v3Expectation{{pin: id}, {constrained: true, digest: fp}} {
			ticket, err := s.startService(t.Context(), target, v3Provision{source})
			a.NoError(err)
			_, err = s.proveService(ticket, v3Proof{ticket, id, role})
			a.NoError(err)
			s.cancelRequest(ticket)
		}
		discoverV3(t, t.Context(), s, target, id)
	}
	a.NoError(s.Close())
}

func TestV3TrustConstraints(t *testing.T) {
	a := require.New(t)
	s := memoryServicesV3(t)
	id, other := syntheticV3Peer(t, 21), syntheticV3Peer(t, 22)
	target := targetV3(t, serviceaddr.Broker)
	fp, different := fingerprintV3(t, id), fingerprintV3(t, other)
	key := target.address.Key()
	zero := constrainV3(t, target, [32]byte{})
	active, err := s.startService(t.Context(), zero, v3Provision{})
	a.NoError(err)
	_, err = s.proveService(active, v3Proof{active, id, target.role})
	a.ErrorIs(err, ErrV3ServiceTrust)
	requestDoneV3(t, active, true)
	for _, edit := range []func(*v3ServiceTarget){
		func(g *v3ServiceTarget) { g.role = serviceaddr.Relay },
		func(g *v3ServiceTarget) { g.role = 0 },
		func(g *v3ServiceTarget) { g.operation = 0 },
		func(g *v3ServiceTarget) { g.address = serviceaddr.Address{} },
		func(g *v3ServiceTarget) { g.ref = servicepin.Installation{} },
		func(g *v3ServiceTarget) { g.required.digest = fp },
		func(g *v3ServiceTarget) { g.required = v3Expectation{digest: different, constrained: true} },
		func(g *v3ServiceTarget) { g.required.pin = other },
		func(g *v3ServiceTarget) { g.automatic = true },
	} {
		candidate := constrainV3(t, target, fp)
		edit(&candidate)
		got, err := s.startService(t.Context(), candidate, v3Provision{v3Expectation{pin: id}})
		a.ErrorIs(err, ErrV3ServiceTrust)
		a.Nil(got)
	}
	_, err = s.startService(t.Context(), zero, v3Provision{v3Expectation{digest: fp, constrained: true}})
	a.ErrorIs(err, ErrV3ServiceTrust)
	before := serviceReadV3(t, s, target.ref, key)
	serviceEditV3(t, s, before, servicepin.Enroll, id)
	for _, expected := range []v3Expectation{{pin: other}, {constrained: true, digest: different}, {constrained: true}} {
		_, err := s.startService(t.Context(), target, v3Provision{expected})
		a.ErrorIs(err, ErrV3ServiceTrust)
	}
	_, err = s.startService(t.Context(), zero, v3Provision{})
	a.ErrorIs(err, ErrV3ServiceTrust)
	target.automatic = true
	_, err = s.askReplacement(t.Context(), target, other)
	a.ErrorIs(err, ErrV3ServiceTrust)
	for _, proof := range []v3Proof{{identity: other, role: serviceaddr.Broker}, {identity: id, role: serviceaddr.Relay}, {role: serviceaddr.Broker}} {
		ticket, err := s.startService(t.Context(), target, v3Provision{})
		a.NoError(err)
		proof.setup = ticket
		q, err := s.proveService(ticket, proof)
		a.ErrorIs(err, ErrV3ServiceTrust)
		a.Zero(q)
		requestDoneV3(t, ticket, true)
	}
	a.Equal(id, serviceReadV3(t, s, target.ref, key).Identity())
}

func TestV3TrustPromptLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		s := memoryServicesV3(t)
		id := syntheticV3Peer(t, 45)
		target := targetV3(t, serviceaddr.Broker)
		q := discoverV3(t, t.Context(), s, target, id)
		// No socket or handshake is held during the local comparison.
		time.Sleep(90 * time.Second)
		fresh, err := s.approveService(q, id)
		a.NoError(err)
		time.Sleep(10*time.Second - 1)
		requestDoneV3(t, fresh, false)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		requestDoneV3(t, fresh, true)
		_, err = s.proveService(fresh, v3Proof{fresh, id, target.role})
		a.ErrorIs(err, ErrV3Request)

		q = discoverV3(t, t.Context(), s, target, id)
		time.Sleep(v3PromptLimit)
		synctest.Wait()
		requestDoneV3(t, q.ticket, true)
		_, err = s.approveService(q, id)
		a.ErrorIs(err, ErrV3Request)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		q = discoverV3(t, ctx, s, target, id)
		time.Sleep(900 * time.Millisecond)
		fresh, err = s.approveService(q, id)
		a.NoError(err)
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		requestDoneV3(t, fresh, true)
		ctx, stop := context.WithCancel(t.Context())
		q = discoverV3(t, ctx, s, target, id)
		stop()
		synctest.Wait()
		_, err = s.approveService(q, id)
		a.ErrorIs(err, ErrV3Request)
		target = targetV3(t, serviceaddr.Relay)
		ticket, err := s.startService(t.Context(), target, v3Provision{})
		a.NoError(err)
		time.Sleep(30*time.Second - 1)
		requestDoneV3(t, ticket, false)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		requestDoneV3(t, ticket, true)
		a.Empty(s.trust.pending)
	})
}

func TestV3TrustSingleDecision(t *testing.T) {
	a := require.New(t)
	s := memoryServicesV3(t)
	id, other := syntheticV3Peer(t, 45), syntheticV3Peer(t, 46)
	target := targetV3(t, serviceaddr.Broker)
	for _, mutate := range []func(*v3Question){
		func(q *v3Question) { q.candidate = other },
		func(q *v3Question) { q.target.ref[0]++ },
		func(q *v3Question) { q.target.role = serviceaddr.Relay },
		func(q *v3Question) { q.target.operation = v3Dial },
		func(q *v3Question) { q.target = constrainV3(t, q.target, [32]byte{}) },
		func(q *v3Question) { q.action = servicepin.Replace },
		func(q *v3Question) { q.scope = nil },
	} {
		q := discoverV3(t, t.Context(), s, target, id)
		bad := q
		mutate(&bad)
		_, err := s.approveService(bad, id)
		a.ErrorIs(err, ErrV3ServiceTrust)
		_, err = s.approveService(q, id)
		a.ErrorIs(err, ErrV3Request)
	}
	q := discoverV3(t, t.Context(), s, target, id)
	_, err := s.approveService(q, other)
	a.ErrorIs(err, ErrV3ServiceTrust)
	q = discoverV3(t, t.Context(), s, target, id)
	alias := *s
	results := make(chan error, 2)
	for _, owner := range []*v3Store{s, &alias} {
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
	a.ErrorIs(second, ErrV3Request)
	a.Zero(serviceReadV3(t, s, target.ref, target.address.Key()).Number())
}

func TestV3TrustPendingCapacity(t *testing.T) {
	s := memoryServicesV3(t)
	a := require.New(t)
	target := targetV3(t, serviceaddr.Broker)
	id := syntheticV3Peer(t, 23)
	var pending []*v3Ticket
	for range v3RequestLimit {
		q := discoverV3(t, t.Context(), s, target, id)
		pending = append(pending, q.ticket)
	}
	_, err := s.startService(t.Context(), target, v3Provision{})
	a.ErrorIs(err, ErrV3RequestLimit)
	s.cancelRequest(pending[0])
	ticket, err := s.startService(t.Context(), target, v3Provision{})
	a.NoError(err)
	a.NoError(s.Close())
	for _, original := range append(pending, ticket) {
		requestDoneV3(t, original, true)
	}
	_, err = s.startService(t.Context(), target, v3Provision{})
	a.ErrorIs(err, ErrV3Closed)
}

func TestV3TrustReplacementPreflight(t *testing.T) {
	a := require.New(t)
	s := memoryServicesV3(t)
	relay, broker := targetV3(t, serviceaddr.Relay), targetV3(t, serviceaddr.Broker)
	old, candidate := syntheticV3Peer(t, 15), syntheticV3Peer(t, 16)
	_, err := s.askReplacement(t.Context(), broker, candidate)
	a.ErrorIs(err, servicepin.ErrChanged)
	oldView := serviceEditV3(t, s, serviceReadV3(t, s, relay.ref, relay.address.Key()), servicepin.Enroll, old)
	_, err = s.askReplacement(t.Context(), broker, old)
	a.ErrorIs(err, servicepin.ErrChanged)
	_, err = s.askReplacement(t.Context(), constrainV3(t, broker, fingerprintV3(t, old)), candidate)
	a.ErrorIs(err, ErrV3ServiceTrust)
	manual := constrainV3(t, broker, fingerprintV3(t, candidate))
	_, err = s.startService(t.Context(), manual, v3Provision{})
	a.ErrorIs(err, ErrV3ServiceTrust)
	q, err := s.askReplacement(t.Context(), manual, candidate)
	a.NoError(err)
	a.Equal(servicepin.Replace, q.action)
	a.Equal(oldView.Identity(), q.Identity())
	a.Equal(oldView.Number(), q.Number())
	a.False(q.Associated())
	_, err = s.approveService(q, old)
	a.ErrorIs(err, ErrV3ServiceTrust)
	q, err = s.askReplacement(t.Context(), manual, candidate)
	a.NoError(err)
	ticket, err := s.approveService(q, candidate)
	a.NoError(err)
	_, err = s.proveService(ticket, v3Proof{ticket, old, manual.role})
	a.ErrorIs(err, ErrV3ServiceTrust)
	q, err = s.askReplacement(t.Context(), manual, candidate)
	a.NoError(err)
	ticket, err = s.approveService(q, candidate)
	a.NoError(err)
	_, err = s.proveService(ticket, v3Proof{ticket, candidate, manual.role})
	a.NoError(err)
	a.Equal(oldView, serviceReadV3(t, s, relay.ref, relay.address.Key()))
	// A successful ordinary association on the previously unbound
	// broker endpoint wins. The approved but incomplete attempt loses.
	pending := serviceReadV3(t, s, broker.ref, broker.address.Key())
	serviceEditV3(t, s, pending, servicepin.Use, old)
	requestDoneV3(t, ticket, true)
	q, err = s.askReplacement(t.Context(), manual, candidate)
	a.NoError(err)
	next := serviceEditV3(t, s, oldView, servicepin.Replace, candidate)
	serviceEditV3(t, s, next, servicepin.Replace, old)
	_, err = s.approveService(q, candidate)
	a.ErrorIs(err, ErrV3Request)
	requestDoneV3(t, q.ticket, true)
}

func TestV3TrustCandidateConflict(t *testing.T) {
	a := require.New(t)
	s := memoryServicesV3(t)
	relay, broker := targetV3(t, serviceaddr.Relay), targetV3(t, serviceaddr.Broker)
	broker.ref[0]++
	id, other := syntheticV3Peer(t, 57), syntheticV3Peer(t, 58)
	q := discoverV3(t, t.Context(), s, broker, id)
	active, err := s.startService(t.Context(), broker, v3Provision{v3Expectation{digest: fingerprintV3(t, id), constrained: true}})
	a.NoError(err)
	independent, err := s.startService(t.Context(), broker, v3Provision{v3Expectation{pin: other}})
	a.NoError(err)
	view := serviceEditV3(t, s, serviceReadV3(t, s, relay.ref, relay.address.Key()), servicepin.Enroll, id)
	requestDoneV3(t, q.ticket, true)
	requestDoneV3(t, active, true)
	requestDoneV3(t, independent, false)
	clash, err := s.startService(t.Context(), broker, v3Provision{v3Expectation{pin: id}})
	a.NoError(err)
	_, err = s.proveService(clash, v3Proof{clash, id, broker.role})
	a.ErrorIs(err, servicepin.ErrChanged)
	serviceEditV3(t, s, view, servicepin.Replace, syntheticV3Peer(t, 59))
	_, err = s.approveService(q, id)
	a.ErrorIs(err, ErrV3Request)
	_, err = s.proveService(active, v3Proof{active, id, broker.role})
	a.ErrorIs(err, ErrV3Request)
	_, err = s.proveService(independent, v3Proof{independent, other, broker.role})
	a.NoError(err)
	s.key.Close()
	_, err = s.startService(t.Context(), broker, v3Provision{})
	a.ErrorIs(err, ErrV3Closed)
	requestDoneV3(t, independent, true)
}

func BenchmarkV3TrustDiscovery(b *testing.B) {
	s := memoryServicesV3(b)
	target := targetV3(b, serviceaddr.Broker)
	id := syntheticV3Peer(b, 22)
	b.ReportAllocs()
	for b.Loop() {
		ticket, err := s.startService(b.Context(), target, v3Provision{})
		if err != nil {
			b.Fatal(err)
		}
		q, err := s.proveService(ticket, v3Proof{ticket, id, target.role})
		if !errors.Is(err, ErrV3ApprovalRequired) {
			b.Fatal(err)
		}
		fresh, err := s.approveService(q, id)
		if err != nil {
			b.Fatal(err)
		}
		s.cancelRequest(fresh)
	}
}
