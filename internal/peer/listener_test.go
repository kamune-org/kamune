package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

type testLeg struct {
	from, to       carrier
	client, server policy
}

func warmLeg(t testing.TB, connect func(testing.TB) (carrier, func() carrier)) testLeg {
	t.Helper()
	a := require.New(t)
	from, accept := connect(t)
	// KCP queues an accepted path on its first DATA. Warm the other
	// carriers identically and exclude setup from handshake timings.
	a.NoError(writeFrame(from, make([]byte, clientSize)))
	to := accept()
	_, err := to.readFrame(exactFrame(clientSize))
	a.NoError(err)
	t.Cleanup(func() { _ = from.Close(); _ = to.Close() })
	l, r := freshKey(t), freshKey(t)
	client, server := testPolicy(l, r.Identity()), testPolicy(r, l.Identity())
	if _, ok := to.(stream); ok {
		server.path.remote = netip.MustParseAddrPort("127.0.0.1:1")
		server.path.returnRoutable = true
	}
	return testLeg{from, to, client, server}
}

func readAuth(c carrier, kind byte) ([]byte, error) {
	l, err := frameLayout(kind)
	if err != nil {
		return nil, err
	}
	return c.readFrame(exactFrame(l.wireSize()))
}

func authenticateServer(c carrier, p *pending) (*verified, error) {
	defer p.discard()
	second, err := c.readFrame(exactFrame(serverSize))
	if err != nil {
		return nil, err
	}
	proof, err := readAuth(c, responderAuth)
	if err != nil {
		return nil, err
	}
	return p.acceptResponder(second, proof)
}

type liveResult struct {
	keys *connectionKeys
	err  error
}

// The harness uses a synthetic reservation and discards the resulting
// material. It does not authorize or publish a logical session.
func (s *slot) listenOnce(req request, d decision) (result liveResult) {
	defer func() {
		err := s.release(result.err == nil)
		if err != nil {
			if result.keys != nil {
				result.keys.discard()
			}
			result = liveResult{err: err}
		}
	}()
	v, err := s.accept()
	if err != nil {
		return liveResult{err: err}
	}
	defer v.h.discard()
	if v.req != req || v.path.match != s.policy.path.match {
		return liveResult{err: ErrState}
	}
	var reserved sessionID
	if err := s.reply(v, d, func(id sessionID) error { reserved = id; return nil }); err != nil {
		return liveResult{err: err}
	}
	keys, err := v.h.derive()
	if err == nil && keys.id != reserved {
		keys.discard()
		return liveResult{err: ErrState}
	}
	return liveResult{keys, err}
}

func (leg testLeg) dialOnce(ctx context.Context, req request, d decision) (*connectionKeys, error) {
	c, first, err := leg.client.start(ctx)
	if err != nil {
		return nil, err
	}
	defer c.discard()
	if err := writeFrame(leg.from, first); err != nil {
		return nil, err
	}
	v, err := authenticateServer(leg.from, c)
	if err != nil {
		return nil, err
	}
	defer v.h.discard()
	auth, err := v.initiate(req)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(leg.from, auth); err != nil {
		return nil, err
	}
	wire, err := readAuth(leg.from, confirm)
	if err != nil {
		return nil, err
	}
	got, err := v.h.open(confirm, wire)
	if err != nil {
		return nil, err
	}
	if got.decision != d {
		return nil, ErrState
	}
	return v.h.derive()
}

type sample struct {
	queue, hello, elapsed time.Duration
	err                   error
}

func (leg testLeg) exchange(ctx context.Context, pool *admission, req request, d decision) sample {
	start := time.Now()
	s, err := pool.enter(ctx, incoming{wire: leg.to, policy: leg.server, start: start})
	admitted := time.Since(start)
	if err != nil {
		return sample{queue: admitted, elapsed: time.Since(start), err: err}
	}
	done := make(chan liveResult, 1)
	go func() { done <- s.listenOnce(req, d) }()
	keys, err := leg.dialOnce(ctx, req, d)
	if err != nil {
		_ = leg.from.Close()
	} else {
		defer keys.discard()
	}
	server := <-done
	if server.keys != nil {
		defer server.keys.discard()
	}
	if err = errors.Join(err, server.err); err == nil {
		r := server.keys
		if keys.id != r.id || keys.final != r.final || !bytes.Equal(keys.c2s, r.c2s) ||
			!bytes.Equal(keys.s2c, r.s2c) || !bytes.Equal(keys.exporter, r.exporter) {
			err = ErrState
		}
	}
	return sample{admitted, s.handoff.Sub(start), time.Since(start), err}
}

func TestLiveAdmission(t *testing.T) {
	for name, connect := range map[string]func(testing.TB) (carrier, func() carrier){
		"tcp": tcpStreams, "kcp": kcpStreams, "relay-Message": relayMessages,
	} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			pool := newAdmission(initialBudgets())
			defer pool.shutdown()
			leg := warmLeg(t, connect)
			if name == "kcp" {
				leg.server.path = brokerPath(leg.server.path.remote, true, association{
					origin:   brokerOrigin{create: 1, channel: [16]byte{3}, instance: [16]byte{4}},
					expected: expectations{}.withPeers(leg.client.key.Identity()),
					match:    [16]byte{1}, registration: [16]byte{2}, side: listener,
				})
			}
			for _, continuing := range []bool{false, true} {
				for _, versions := range [][2]string{{"0.1", "3.2"}, {"", "4"}, {"2", ""}, {"", ""}} {
					req := request{mode: wantNew, display: display{"Sam", versions[0]}}
					d := decision{outcome: newSession, display: display{"Robin", versions[1]}}
					if continuing {
						req.mode, req.generation, req.id = continueOnly, generation{1}, exampleID
						d.outcome, d.generation = continued, req.generation
					}
					got := leg.exchange(t.Context(), pool, req, d)
					a.NoError(got.err)
					checkDrained(t, pool)
				}
			}
			pool.shutdown()
			// A late timer or shutdown cannot close a transferred carrier.
			a.NoError(writeFrame(leg.from, []byte{1}))
			got, err := leg.to.readFrame(exactFrame(1))
			a.NoError(err)
			a.Equal([]byte{1}, got)
		})
	}
}

func TestInvalidProofGetsNoAuthenticatedAdmission(t *testing.T) {
	a := require.New(t)
	pool := newAdmission(initialBudgets())
	defer pool.shutdown()
	leg := warmLeg(t, relayMessages)
	prompted := false
	leg.server.verify = func(context.Context, comparison) error { prompted = true; return nil }
	s := admitted(t, pool, incoming{wire: leg.to, policy: leg.server, start: time.Now()})
	done := asyncSend(func() error { _, err := s.accept(); return err })
	c, first, err := leg.client.start(t.Context())
	a.NoError(err)
	a.NoError(writeFrame(leg.from, first))
	v, err := authenticateServer(leg.from, c)
	a.NoError(err)
	defer v.h.discard()
	auth, err := v.initiate(request{mode: wantNew})
	a.NoError(err)
	auth[len(auth)-1] ^= 1
	a.NoError(writeFrame(leg.from, auth))
	a.ErrorIs(<-done, ErrAuthentication)
	a.False(prompted)
	a.Zero(pool.auth)
	a.NoError(s.live(helloStage))
	a.NoError(s.release(false))
	checkDrained(t, pool)
}

func TestShutdownDuringApproval(t *testing.T) {
	for _, action := range []string{"cancel", "shutdown", "timeout"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				pool := newAdmission(initialBudgets())
				leg := warmLeg(t, relayMessages)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				waiting := make(chan context.Context, 1)
				leg.server.verify = func(ctx context.Context, _ comparison) error {
					waiting <- ctx
					<-ctx.Done()
					return nil // delayed approval must not save a pin
				}
				done := asyncSend(func() error {
					return leg.exchange(ctx, pool, request{mode: wantNew}, decision{outcome: newSession}).err
				})
				approval := <-waiting
				deadline, ok := approval.Deadline()
				a.True(ok)
				a.Equal(verifyBudget, time.Until(deadline))
				synctest.Wait()
				pool.mu.Lock()
				auth, hello, workers := pool.auth, len(pool.hello), len(pool.workers)
				pool.mu.Unlock()
				a.Equal(1, auth)
				a.Zero(hello)
				a.Zero(workers)
				switch action {
				case "cancel":
					cancel()
				case "shutdown":
					pool.shutdown()
				case "timeout":
					time.Sleep(verifyBudget)
				}
				err := <-done
				a.Error(err)
				a.ErrorIs(err, io.ErrClosedPipe)
				checkDrained(t, pool)
				rev, err := leg.server.pins.Snapshot(t.Context())
				a.NoError(err)
				a.Zero(rev.Identity)
				if action == "shutdown" {
					_, err = pool.enter(t.Context(), newArrival(t, "", false))
					a.ErrorIs(err, ErrShutdown)
				}
			})
		})
	}
}

func TestInterruptedMessageCarrier(t *testing.T) {
	for _, write := range []bool{false, true} {
		a := require.New(t)
		client, accept := relayMessages(t)
		server := accept()
		if write {
			a.NoError(writeFrame(client, []byte{1}))
		}
		done := asyncSend(func() error {
			if write {
				return writeFrame(client, []byte{2})
			}
			_, err := client.readFrame(exactFrame(1))
			return err
		})
		a.NoError(server.Close())
		a.ErrorIs(<-done, io.ErrClosedPipe)
	}
}

func TestAdmissionFinishDeadline(t *testing.T) {
	for _, delta := range []time.Duration{-1, 0, 1} {
		synctest.Test(t, func(t *testing.T) {
			a := require.New(t)
			pool := newAdmission(initialBudgets())
			defer pool.shutdown()
			leg := warmLeg(t, relayMessages)
			s := admitted(t, pool, incoming{wire: leg.to, policy: leg.server, start: time.Now()})
			done := asyncSend(func() error {
				keys, err := leg.dialOnce(t.Context(), request{mode: wantNew}, decision{outcome: newSession})
				if keys != nil {
					keys.discard()
				}
				return err
			})
			v, err := s.accept()
			a.NoError(err)
			defer v.h.discard()
			a.Equal(finishBudget, time.Until(s.deadline))
			err = s.reply(v, decision{outcome: newSession}, func(sessionID) error {
				time.Sleep(finishBudget + delta)
				return nil
			})
			if delta < 0 {
				a.NoError(err)
				a.NoError(s.release(true))
				a.NoError(<-done)
			} else {
				a.Error(err)
				a.Zero(*v.h)
				a.ErrorIs(s.release(true), context.DeadlineExceeded)
				a.ErrorIs(<-done, io.ErrClosedPipe)
			}
			checkDrained(t, pool)
		})
	}
}

func TestAdmissionShutdownBeforeTransfer(t *testing.T) {
	a := require.New(t)
	pool := newAdmission(initialBudgets())
	leg := warmLeg(t, relayMessages)
	s := admitted(t, pool, incoming{wire: leg.to, policy: leg.server, start: time.Now()})
	done := asyncSend(func() error {
		keys, err := leg.dialOnce(t.Context(), request{mode: wantNew}, decision{outcome: newSession})
		if keys != nil {
			keys.discard()
		}
		return err
	})
	v, err := s.accept()
	a.NoError(err)
	defer v.h.discard()
	a.NoError(s.reply(v, decision{outcome: newSession}, func(sessionID) error { return nil }))
	a.NoError(<-done)
	pool.shutdown()
	a.ErrorIs(s.release(true), ErrShutdown)
	a.ErrorIs(s.release(true), ErrState)
	_, err = leg.from.readFrame(exactFrame(1))
	a.ErrorIs(err, io.ErrClosedPipe)
	checkDrained(t, pool)
}
