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

// Observe the peer frames a carrier actually receives. The two directions
// each have one writer and exchange waits for both before inspecting them.
type tracedFrames struct {
	carrier
	frames [][]byte
}

func (w *tracedFrames) writeFrame(raw []byte) (int, error) {
	w.frames = append(w.frames, bytes.Clone(raw))
	return w.carrier.writeFrame(raw)
}

func warmBrokerLeg(t testing.TB) testLeg {
	t.Helper()
	a := require.New(t)
	client, server := freshKey(t), freshKey(t)
	match := listenerMatch(expectations{}.withPeers(client.Identity()))
	from, accept := brokerKCPPair(t, match)
	a.NoError(writeFrame(from, make([]byte, clientSize)))
	to := accept()
	_, err := to.wire.readFrame(exactFrame(clientSize))
	a.NoError(err)
	listen := testPolicy(server, client.Identity())
	listen.path = to.path
	return testLeg{from, to.wire, testPolicy(client, server.Identity()), listen}
}

// Read the outbound writes before closing either carrier. A read after
// disconnect could miss a queued frame and hide an early InitiatorAuth.
func checkResponderChange(t *testing.T, leg testLeg) {
	t.Helper()
	a := require.New(t)
	trace := &tracedFrames{carrier: leg.from}
	leg.from = trace
	calls := 0
	leg.client.verify = func(context.Context, comparison) error {
		calls++
		return nil
	}
	done := asyncSend(func() error {
		keys, err := leg.dialOnce(t.Context(), request{mode: wantNew}, decision{outcome: newSession})
		if keys != nil {
			keys.discard()
		}
		return err
	})
	raw := answerAsNewPeer(t, leg.to)
	select {
	case err := <-done:
		a.ErrorIs(err, ErrPeerKeyMismatch)
	case <-time.After(5 * time.Second):
		t.Fatal("dialer did not reject the new identity")
	}
	a.Zero(calls)
	a.Len(trace.frames, 1)
	a.Equal(raw, trace.frames[0])
}

func answerAsNewPeer(t *testing.T, w carrier) []byte {
	t.Helper()
	a := require.New(t)
	raw, err := w.readFrame(exactFrame(clientSize))
	a.NoError(err)
	hello, err := parseHello(raw)
	a.NoError(err)
	server, second, err := hello.respond()
	a.NoError(err)
	defer server.discard()
	proof, err := server.seal(responderAuth, freshKey(t), request{}, decision{})
	a.NoError(err)
	a.NoError(writeFrame(w, second))
	a.NoError(writeFrame(w, proof))
	return raw
}

func TestLiveAdmission(t *testing.T) {
	for name, warm := range map[string]func(testing.TB) testLeg{
		"tcp":           func(t testing.TB) testLeg { return warmLeg(t, tcpStreams) },
		"kcp":           func(t testing.TB) testLeg { return warmLeg(t, kcpStreams) },
		"relay-Message": func(t testing.TB) testLeg { return warmLeg(t, relayMessages) },
		"broker-KCP":    warmBrokerLeg,
	} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			pool := newAdmission(initialBudgets())
			defer pool.shutdown()
			leg := warm(t)
			client, err := leg.client.key.Identity().MarshalBinary()
			a.NoError(err)
			server, err := leg.server.key.Identity().MarshalBinary()
			a.NoError(err)
			const dialName, listenName = "dialer-display-name", "listener-display-name"
			const dialApp, listenApp = "dialer-release-0.1", "listener-release-3.2"
			gen := generation(bytes.Repeat([]byte{0xab}, 32))
			private := [][]byte{client[2:34], server[2:34], client[34:], server[34:],
				[]byte(dialName), []byte(listenName), []byte(dialApp), []byte(listenApp),
				[]byte(exampleID), gen[:]}
			nonces := make(map[[24]byte]bool)
			for _, mode := range []requestMode{wantNew, continueOnly, wantRecovery} {
				for _, versions := range [][2]string{{dialApp, listenApp}, {"", listenApp}, {dialApp, ""}, {"", ""}} {
					req := request{mode: mode, display: display{dialName, versions[0]}}
					d := decision{outcome: newSession, display: display{listenName, versions[1]}}
					switch mode {
					case continueOnly:
						req.generation, req.id = gen, exampleID
						d.outcome, d.generation = continued, req.generation
					case wantRecovery:
						req.generation = gen
						d.outcome = recovery
					}
					dial := &tracedFrames{carrier: leg.from}
					listen := &tracedFrames{carrier: leg.to}
					traced := leg
					traced.from, traced.to = dial, listen
					got := traced.exchange(t.Context(), pool, req, d)
					a.NoError(got.err)
					checkDrained(t, pool)
					a.Len(dial.frames, 2)
					a.Len(listen.frames, 3)
					frames := [][]byte{
						dial.frames[0], listen.frames[0], listen.frames[1],
						dial.frames[1], listen.frames[2],
					}
					for i, size := range []int{1282, 1154, 5465, 5620, 238} {
						frame := frames[i]
						a.Len(frame, size)
						a.Equal([]byte{3, byte(i + 1)}, frame[:2])
						for _, field := range private {
							a.False(bytes.Contains(frame, field), "clear peer field in frame %d", i+1)
						}
						if i >= 2 {
							nonce := [24]byte(frame[2:26])
							a.False(nonces[nonce])
							nonces[nonce] = true
						}
					}
				}
			}
			pool.shutdown()
			// A late timer or shutdown cannot close a transferred carrier.
			a.NoError(writeFrame(leg.from, []byte{1}))
			got, err := leg.to.readFrame(exactFrame(1))
			a.NoError(err)
			a.Equal([]byte{1}, got)
			checkResponderChange(t, leg)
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
