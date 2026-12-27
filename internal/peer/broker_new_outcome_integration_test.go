//go:build kamune_v3_integration

package peer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

// Use a separate authenticated driver on the opposite end. A paired
// New caller cannot request prior history or opt into Recovery.
func TestBrokerNewRequestPolicy(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     requestMode
		mismatch bool
		want     reason
	}{
		{"continue", continueOnly, false, policyRefusal},
		{"either", continueOrNew, false, policyRefusal},
		{"fallback", wantFallback, false, policyRefusal},
		{"recovery", wantRecovery, false, recoveryDeclined},
		{"different", continueOnly, true, pairingMismatch},
		{"absent", wantNew, true, pairingMismatch},
		{"declined recovery", wantRecovery, true, recoveryDeclined},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			left, right := confirmedBrokerEndpoints(t)
			d, l := newPairedWire(t, left, right)
			before := l.state(t)
			a.Len(before.Sessions, 1)
			gen := generation(before.Peers[left.id].Generation)
			req := request{mode: tc.mode, generation: gen}
			if tc.mode != wantNew && tc.mode != wantRecovery {
				for id := range before.Sessions {
					req.id = sessionID(id)
				}
			}
			if tc.mismatch {
				if req.id != "" {
					req.generation[0] ^= 1
				} else {
					req.generation = generation{}
				}
			}

			done := l.start()
			p, hello, err := testPolicy(left.store.Key, right.id).start(d.ctx)
			a.NoError(err)
			defer p.discard()
			end, _ := d.ctx.Deadline()
			v, err := directResponder(p, d.wire, hello, time.Now(), end)
			a.NoError(err)
			defer v.h.discard()
			raw, err := v.initiate(req)
			a.NoError(err)
			w := stream{d.wire}
			a.NoError(writeFrame(w, raw))
			reply, err := readAuth(w, confirm)
			a.NoError(err)
			got, err := v.h.open(confirm, reply)
			a.NoError(err)
			a.True(got.decision == (decision{outcome: stop, reason: tc.want, generation: gen}))
			r := <-done
			a.ErrorIs(r.err, ErrOutcome)
			a.Zero(r.chat)
			a.Equal(int32(1), l.calls.Load())
			l.idle(t)
			after := l.state(t)
			a.Len(after.Sessions, 1)
			for id, entry := range before.Sessions {
				a.True(*entry == *after.Sessions[id])
			}
			s := after.Peers[left.id]
			a.True(s.Root == before.Peers[left.id].Root && s.Generation == peerstate.Generation(gen))
			a.Equal(tc.mismatch, s.Suspended)
			a.Zero(s.Markers)
		})
	}
}

func TestBrokerNewConfirmPolicy(t *testing.T) {
	for _, what := range []string{"busy", "different busy", "stop", "absent stop", "generic", "silence", "reserved id"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			left, right := brokerPeerWithPairing(t, true), brokerPeerWithPairing(t, true)
			installPairs(t, left, right, true)
			d, l := newPairedWire(t, left, right)
			before := d.state(t).Peers[right.id]
			pool := newAdmission(initialBudgets())
			defer pool.shutdown()
			done := d.start()
			s, err := pool.enter(l.ctx, incoming{
				wire: stream{l.wire}, start: time.Now(), policy: testPolicy(right.store.Key, left.id),
			})
			a.NoError(err)
			defer func() { _ = s.release(false) }()
			v, err := s.accept()
			a.NoError(err)
			defer v.h.discard()
			a.True(v.req == (request{mode: wantNew, generation: generation(before.Generation)}))
			reply := decision{outcome: stop, reason: policyRefusal, generation: v.req.generation}
			want := ErrOutcome
			switch what {
			case "different busy", "busy":
				want = peerstate.ErrBusy
				reply.outcome, reply.reason = busy, 0
				if what == "different busy" {
					reply.generation[0] ^= 1
				}
			case "absent stop":
				reply.generation = generation{}
			case "generic":
				reply = decision{outcome: stop, reason: genericRejection}
			case "reserved id":
				want = peerstate.ErrBusy
				reply.outcome, reply.reason = newSession, 0
			}
			var occupied sessionID
			holder := &setup{}
			o := left.peers.owner
			if what == "silence" {
				a.NoError(l.wire.Close())
			} else {
				a.NoError(s.reply(v, reply, func(id sessionID) error {
					o.book.mu.Lock()
					defer o.book.mu.Unlock()
					occupied = id
					o.held[id] = holder
					return nil
				}))
			}
			r := <-done
			a.Error(r.err)
			if what != "silence" {
				a.ErrorIs(r.err, want)
			}
			a.Zero(r.chat)
			if what == "reserved id" {
				a.True(occupied.valid())
				o.book.mu.Lock()
				kept := o.held[occupied] == holder
				delete(o.held, occupied)
				o.book.mu.Unlock()
				a.True(kept)
			}
			d.idle(t)
			a.Equal(int32(1), d.calls.Load())
			after := d.state(t)
			a.Empty(after.Sessions)
			pair := after.Peers[right.id]
			a.Equal(what == "different busy" || what == "absent stop", pair.Suspended)
			a.Zero(pair.Markers)
			a.Equal(before.Attempts+1, pair.Attempts)
			a.True(pair.Generation == before.Generation && pair.Root == before.Root)
		})
	}
}
