package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Test-only transactional pin owner. All revisions, including absence,
// belong to one contact in one store lifetime. No production fallback.
type memoryPins struct {
	mu                    sync.Mutex
	state                 peerpin.Revision
	readsFail, writesFail bool
	writes                int
	waitForCommit         <-chan struct{}
}

func testPins(local peercred.Key) *memoryPins {
	return &memoryPins{state: peerpin.Revision{Scope: peerpin.NewScope(local), Contact: peerpin.Contact{1}}}
}

func (m *memoryPins) Snapshot(ctx context.Context) (peerpin.Revision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readsFail {
		return peerpin.Revision{}, io.ErrUnexpectedEOF
	}
	return m.state, ctx.Err()
}

func (m *memoryPins) Commit(ctx context.Context, before peerpin.Revision, id attest.PublicIdentity) (peerpin.Revision, error) {
	if m.waitForCommit != nil {
		<-m.waitForCommit
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return peerpin.Revision{}, err
	}
	if before != m.state {
		return peerpin.Revision{}, ErrPinChanged
	}
	if before.Identity == id {
		return before, nil
	}
	if before.Identity != (attest.PublicIdentity{}) || id == (attest.PublicIdentity{}) {
		return peerpin.Revision{}, ErrPeerKeyMismatch
	}
	if m.writesFail {
		return peerpin.Revision{}, io.ErrShortWrite
	}
	m.state.Number++
	m.state.Identity = id
	m.writes++
	return m.state, nil
}

func (m *memoryPins) change(fn func(*peerpin.Revision)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fn(&m.state)
}

func testPolicy(k peercred.Key, accept attest.PublicIdentity) policy {
	return policy{
		key: k, pins: testPins(k),
		verify: func(_ context.Context, q comparison) error {
			if q.candidate != accept {
				return ErrVerification
			}
			return nil
		},
	}
}

func flights(t testing.TB, ctx context.Context, c, s policy) (*pending, *pending, []byte, []byte) {
	t.Helper()
	a := require.New(t)
	dial, first, err := c.start(ctx)
	a.NoError(err)
	t.Cleanup(dial.discard)
	hello, err := parseHello(first)
	a.NoError(err)
	listen, second, proof, err := s.respond(ctx, hello)
	a.NoError(err)
	t.Cleanup(listen.discard)
	return dial, listen, second, proof
}

// Return a pending verifier invocation in the requested role.
func pendingApproval(t testing.TB, ctx context.Context, p policy, other peercred.Key, side role) func() (*verified, error) {
	t.Helper()
	a := require.New(t)
	remote := testPolicy(other, p.key.Identity())
	if side == dialer {
		c, _, second, proof := flights(t, ctx, p, remote)
		return func() (*verified, error) { return c.acceptResponder(second, proof) }
	}
	c, s, second, proof := flights(t, ctx, remote, p)
	v, err := c.acceptResponder(second, proof)
	a.NoError(err)
	t.Cleanup(v.h.discard)
	wire, err := v.initiate(request{mode: wantNew})
	a.NoError(err)
	return func() (*verified, error) { return s.acceptInitiator(wire) }
}

func TestVerificationBeforePin(t *testing.T) {
	a := require.New(t)
	local, remote := freshKey(t), freshKey(t)
	for _, side := range []role{dialer, listener} {
		p := testPolicy(local, remote.Identity())
		pins := p.pins.(*memoryPins)
		calls := 0
		p.verify = func(ctx context.Context, q comparison) error {
			state, err := pins.Snapshot(ctx)
			a.NoError(err)
			a.Equal(calls > 0, q.pinned)
			a.Equal(calls > 0, state.Identity == remote.Identity())
			a.Equal(side, q.side)
			a.Equal(local.Identity(), q.local)
			a.Equal(remote.Identity(), q.candidate)
			calls++
			return nil
		}
		for round := range 2 {
			if round == 1 {
				pins.writesFail = true // current pin must require no write
			}
			accept := pendingApproval(t, t.Context(), p, remote, side)
			v, err := accept()
			a.NoError(err)
			a.Equal(pins.state, v.pin)
			a.Equal(remote.Identity(), v.pin.Identity)
			a.Equal(1, pins.writes)
			a.Equal(round+1, calls)
			v.h.discard()
			again, err := accept()
			a.ErrorIs(err, ErrState)
			a.Nil(again)
		}
	}
}

func TestPolicyDenial(t *testing.T) {
	a := require.New(t)
	local, other, unknown := freshKey(t), freshKey(t), freshKey(t)
	for _, side := range []role{dialer, listener} {
		for _, tc := range []struct {
			name   string
			expect error
			calls  int
		}{
			{"mismatch", ErrPeerKeyMismatch, 0},
			{"self", ErrSelfConnection, 0},
			{"invalid-proof", ErrAuthentication, 0},
			{"failed-read", io.ErrUnexpectedEOF, 0},
			{"failed-write", io.ErrShortWrite, 1},
			{"denied", ErrVerification, 1},
			{"cancelled", context.Canceled, 1},
			{"reopened", ErrPinChanged, 1},
			{"enrolled-and-deleted", ErrPinChanged, 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				a := require.New(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				p := testPolicy(local, other.Identity())
				pins := p.pins.(*memoryPins)
				calls := 0
				p.verify = func(context.Context, comparison) error {
					calls++
					switch tc.name {
					case "denied":
						return errors.New("not approved")
					case "cancelled":
						cancel()
					case "reopened":
						pins.change(func(state *peerpin.Revision) {
							state.Scope = peerpin.NewScope(local)
						})
					case "enrolled-and-deleted":
						pins.change(func(state *peerpin.Revision) {
							state.Identity = unknown.Identity()
							state.Number++
							state.Identity = attest.PublicIdentity{}
							state.Number++
						})
					}
					return nil
				}
				remote := other
				if tc.name == "mismatch" {
					p.path = p.path.withPeers(unknown.Identity())
				}
				if tc.name == "self" {
					remote = local
				}
				// A self connection cannot reach a real remote verifier.
				// Seal the incoming test frame directly in that case.
				var accept func() (*verified, error)
				if side == dialer {
					c, _, hello, proof := flights(t, ctx, p, testPolicy(remote, local.Identity()))
					if tc.name == "invalid-proof" {
						proof[26] ^= 1
					}
					accept = func() (*verified, error) { return c.acceptResponder(hello, proof) }
				} else {
					c, s, hello, proof := flights(t, ctx, testPolicy(remote, local.Identity()), p)
					h, err := c.client.complete(hello)
					a.NoError(err)
					defer h.discard()
					_, err = h.open(responderAuth, proof)
					a.NoError(err)
					wire, err := h.seal(initiatorAuth, remote, request{mode: wantNew}, decision{})
					a.NoError(err)
					if tc.name == "invalid-proof" {
						wire[26] ^= 1
					}
					accept = func() (*verified, error) { return s.acceptInitiator(wire) }
				}
				pins.readsFail = tc.name == "failed-read"
				pins.writesFail = tc.name == "failed-write"
				verified, err := accept()
				a.ErrorIs(err, tc.expect)
				a.Nil(verified)
				a.Equal(tc.calls, calls)
				a.Zero(pins.writes)
				a.Zero(pins.state.Identity)
				_, err = accept()
				a.ErrorIs(err, ErrState)
			})
		}
		p := testPolicy(local, other.Identity())
		p.verify = nil
		_, err := p.prepare(t.Context(), side)
		a.ErrorIs(err, ErrVerification)
	}
}

func TestPreflightBlocksBeforeHello(t *testing.T) {
	a := require.New(t)
	local, remote := freshKey(t), freshKey(t)
	p := testPolicy(local, remote.Identity())
	pins := p.pins.(*memoryPins)
	pins.state.Identity = remote.Identity()
	pins.state.Number = 1
	p.path = p.path.withPeers(freshKey(t).Identity())
	c, wire, err := p.start(t.Context())
	a.ErrorIs(err, ErrPeerKeyMismatch)
	a.Nil(c)
	a.Nil(wire)
	p.path = path{broker: true}
	_, wire, err = p.start(t.Context())
	a.ErrorIs(err, ErrAssociation)
	a.Nil(wire)
	p.path = path{}
	p.pins = testPins(remote)
	_, wire, err = p.start(t.Context())
	a.ErrorIs(err, ErrPinChanged)
	a.Nil(wire)
}

func TestPinSurvivesRefusalAndLostConfirm(t *testing.T) {
	a := require.New(t)
	local, remote := freshKey(t), freshKey(t)
	for _, refusal := range []bool{true, false} {
		cp := testPolicy(local, remote.Identity())
		sp := testPolicy(remote, local.Identity())
		c, s, hello, proof := flights(t, t.Context(), cp, sp)
		left, err := c.acceptResponder(hello, proof)
		a.NoError(err)
		wire, err := left.initiate(request{mode: wantNew})
		a.NoError(err)
		right, err := s.acceptInitiator(wire)
		a.NoError(err)
		if refusal {
			var out bytes.Buffer
			a.NoError(right.reply(decision{outcome: stop, reason: policyRefusal}, nil, out.Write))
			_, err := left.h.open(confirm, out.Bytes())
			a.NoError(err)
		} else {
			err = right.reply(decision{outcome: newSession}, func(sessionID) error { return nil },
				func([]byte) (int, error) { return 0, io.ErrClosedPipe })
			a.ErrorIs(err, io.ErrClosedPipe)
		}
		left.h.discard()
		right.h.discard()
		a.Equal(remote.Identity(), cp.pins.(*memoryPins).state.Identity)
		a.Equal(local.Identity(), sp.pins.(*memoryPins).state.Identity)
	}
}

func TestCancelledPinCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		local, remote := freshKey(t), freshKey(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		p := testPolicy(local, remote.Identity())
		pins := p.pins.(*memoryPins)
		release := make(chan struct{})
		pins.waitForCommit = release
		accept := pendingApproval(t, ctx, p, remote, dialer)
		done := make(chan error, 1)
		go func() {
			_, err := accept()
			done <- err
		}()
		synctest.Wait()
		cancel()
		close(release)
		a.ErrorIs(<-done, context.Canceled)
		a.Zero(pins.writes)
	})
}

func TestConcurrentPinDecisions(t *testing.T) {
	for _, same := range []bool{false, true} {
		a := require.New(t)
		local, left, right := freshKey(t), freshKey(t), freshKey(t)
		if same {
			right = left
		}
		p := testPolicy(local, left.Identity())
		ready := make(chan struct{}, 2)
		release := make(chan struct{})
		p.verify = func(ctx context.Context, q comparison) error {
			if q.candidate != left.Identity() && q.candidate != right.Identity() {
				return ErrVerification
			}
			ready <- struct{}{}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		type result struct {
			v   *verified
			err error
		}
		snapshot := p.pins.(*memoryPins)
		first := pendingApproval(t, t.Context(), p, left, dialer)
		second := pendingApproval(t, t.Context(), p, right, listener)
		done := make(chan result, 2)
		for _, approve := range []func() (*verified, error){first, second} {
			go func() {
				v, err := approve()
				done <- result{v, err}
			}()
		}
		<-ready
		<-ready
		close(release)
		winner, loser := <-done, <-done
		if winner.err != nil {
			winner, loser = loser, winner
		}
		a.NoError(winner.err)
		a.ErrorIs(loser.err, ErrPinChanged)
		a.Nil(loser.v)
		a.Equal(winner.v.pin, snapshot.state)
		a.Equal(1, snapshot.writes)
		winner.v.h.discard()
	}
}

func TestVerificationDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		local, remote := freshKey(t), freshKey(t)
		p := testPolicy(local, remote.Identity())
		p.verify = func(ctx context.Context, _ comparison) error {
			<-ctx.Done()
			return nil
		}
		v, err := pendingApproval(t, t.Context(), p, remote, dialer)()
		a.ErrorIs(err, context.DeadlineExceeded)
		a.Nil(v)
		a.Zero(p.pins.(*memoryPins).writes)
	})
}

func TestRecheckBeforeInitiatorDisclosure(t *testing.T) {
	a := require.New(t)
	local, remote := freshKey(t), freshKey(t)
	p := testPolicy(local, remote.Identity())
	v, err := pendingApproval(t, t.Context(), p, remote, dialer)()
	a.NoError(err)
	p.pins.(*memoryPins).change(func(state *peerpin.Revision) { state.Number++ })
	wire, err := v.initiate(request{mode: wantNew})
	a.ErrorIs(err, ErrPinChanged)
	a.Nil(wire)
	a.Nil(v.h.secret)
}

func TestRecheckBeforeConfirm(t *testing.T) {
	a := require.New(t)
	local, remote := freshKey(t), freshKey(t)
	p := testPolicy(local, remote.Identity())
	v, err := pendingApproval(t, t.Context(), p, remote, listener)()
	a.NoError(err)
	var out bytes.Buffer
	err = v.reply(decision{outcome: newSession}, func(id sessionID) error {
		p.pins.(*memoryPins).change(func(state *peerpin.Revision) { state.Number++ })
		return nil
	}, out.Write)
	a.ErrorIs(err, ErrPinChanged)
	a.Zero(out.Len())
	a.Nil(v.h.secret)
}

func TestSignerScopeMismatch(t *testing.T) {
	a := require.New(t)
	v := recorded(t)
	one := v.key(t, "initiator")
	two := v.key(t, "initiator")
	a.Equal(one.Identity(), two.Identity())
	p := testPolicy(one, freshKey(t).Identity())
	p.key = two
	_, wire, err := p.start(t.Context())
	a.ErrorIs(err, ErrPinChanged)
	a.Nil(wire)
	p.key = one
	_, err = p.prepare(t.Context(), dialer)
	a.NoError(err)
	one.Close()
	_, err = p.prepare(t.Context(), dialer)
	a.ErrorIs(err, ErrPinChanged)
}
