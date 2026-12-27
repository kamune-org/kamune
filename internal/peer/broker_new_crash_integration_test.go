//go:build kamune_v3_integration && (darwin || linux || windows)

package peer

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func reopenNewPeer(t *testing.T, file string) brokerPeerFixture {
	t.Helper()
	a := require.New(t)
	s, err := engine.V3TestReopen(file, []byte("test"))
	a.NoError(err)
	t.Cleanup(func() { a.NoError(s.Close()) })
	return storedBrokerPeer(t, s, true, nil)
}

func checkNewSelection(t *testing.T, f brokerPeerFixture, blocked bool) {
	t.Helper()
	a := require.New(t)
	b := routeGrant(t, f, engine.V3TestDial, 4)
	defer b.grant.Close()
	r, err := f.SelectBrokerRoute(t.Context(), f.pin(t).Identity, b.target, b.a, b.ch, b.id)
	if blocked {
		a.ErrorIs(err, peerstate.ErrEligibility)
		a.Zero(r)
	} else {
		a.NoError(err)
		defer r.Close()
		_, err := r.Order(brokerPeerCtx(t))
		a.NoError(err)
	}
}

// Exit with two real InitiatorAuth flights delivered and neither
// verifier decided. No setup cancellation, detach or store close.
func TestBrokerNewProcessExit(t *testing.T) {
	const stopped = 45
	a := require.New(t)
	if args := flag.Args(); len(args) == 3 && args[0] == "paired-new-exit" {
		left, right := reopenNewPeer(t, args[1]), reopenNewPeer(t, args[2])
		installPairs(t, left, right, true)
		for i := range 2 {
			d, l := newPairedWire(t, left, right)
			seen := make(chan struct{})
			verify := l.verify
			l.verify = func(ctx context.Context, c V3TestBrokerComparison) error {
				if err := verify(ctx, c); err != nil {
					return err
				}
				close(seen)
				<-ctx.Done()
				return ctx.Err()
			}
			listen, dial := l.start(), d.start()
			select {
			case <-seen:
			case r := <-listen:
				t.Fatalf("early listener return: %v", r.err)
			case r := <-dial:
				t.Fatalf("early dial return: %v", r.err)
			case <-d.ctx.Done():
				t.Fatal("peer approval never started")
			}
			live := d.state(t).Peers[right.id]
			a.Equal(uint64(i+1), live.Markers[i])
			a.True(live.Automatic(live.PairRevision))
		}
		os.Exit(stopped)
	}
	exe, err := os.Executable()
	a.NoError(err)
	folder := t.TempDir()
	first, second := filepath.Join(folder, "first"), filepath.Join(folder, "second")
	for _, file := range []string{first, second} {
		a.NoError(engine.V3TestCreate(file, []byte("test")))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestBrokerNewProcessExit$", "--", "paired-new-exit", first, second)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	a.ErrorAs(err, &exit, "%s", out)
	a.Equal(stopped, exit.ExitCode(), "%s", out)
	right := reopenNewPeer(t, second)
	o := right.peers.owner
	a.Empty(localState(t, o).Sessions)
	checkNewSelection(t, right, false)
	var old peerstate.PairRevision
	for i := range 2 {
		left := reopenNewPeer(t, first)
		a.True(left.pin(t).Identity == right.id && right.pin(t).Identity == left.id)
		local := left.peers.owner
		before := localState(t, local)
		a.Empty(before.Sessions)
		r := before.Peers[right.id]
		a.NotNil(r)
		a.True(r.Blocked() && !r.Suspended)
		a.Equal([peerstate.CheckLimit]uint64{1, 2}, r.Markers)
		checkNewSelection(t, left, true)
		opt := directPolicy(o)
		opt.recheck = true
		var calls int
		opt.approve = func(ctx context.Context, c comparison, k approvalKind) error {
			calls++
			if k != clearSuspension || c.candidate != right.id || i == 0 {
				return ErrOutcome
			}
			return ctx.Err()
		}
		x, y := directExchange(t, local, o, opt, directPolicy(local))
		a.Equal(1, calls)
		after := localState(t, local)
		next := after.Peers[right.id]
		a.True(r.Root == next.Root && r.Generation == next.Generation)
		if i == 0 {
			a.ErrorIs(x.err, ErrOutcome)
			a.Error(y.err)
			a.Empty(after.Sessions)
			a.Equal(r.Markers, next.Markers)
			old = r.PairRevision
			checkNewSelection(t, left, true)
			a.NoError(left.Close())
			a.NoError(left.store.Close())
			continue
		}
		a.NoError(x.err)
		a.NoError(y.err)
		a.True(old == r.PairRevision)
		a.True(next.Automatic(next.PairRevision))
		a.Equal(old.Authority+1, next.Authority)
		a.Zero(next.Markers)
		a.Len(after.Sessions, 1)
		entry := after.Sessions[peerstate.ID(x.id)]
		a.NotNil(entry)
		a.True(entry.Pool != (peerstate.Root{}) && entry.Generation == old.Generation)
		checkNewSelection(t, left, false)

		// Newly selected routes can now create a separate conversation.
		d, l := newPairedWire(t, right, left)
		dial, listen := exchangeNew(t, d, l)
		a.NoError(dial.err)
		a.NoError(listen.err)
		a.True(dial.chat.SameSession(listen.chat) && dial.chat.id != x.id)
	}
}

func TestBrokerNewJournalReopen(t *testing.T) {
	newFaultCases(t, func(t *testing.T, tc newWriteFault) {
		a := require.New(t)
		open := v3Owners(t, true)
		self := storedBrokerPeer(t, open(), true, errNewWrite)
		saved := tc.run(t, self)
		pin := self.pin(t)
		a.ErrorIs(self.Close(), errNewWrite)
		a.NoError(self.store.Close())
		saved.Restart()
		before := saved.Peers[pin.Identity]
		for range 2 {
			f := storedBrokerPeer(t, open(), true, nil)
			current := f.pin(t)
			a.True(f.id == self.id && pin.Identity == current.Identity && pin.Number == current.Number && pin.Scope != current.Scope)
			state := localState(t, f.peers.owner)
			a.True(*before == *state.Peers[pin.Identity])
			a.Len(state.Sessions, len(saved.Sessions))
			for id, want := range saved.Sessions {
				got := state.Sessions[id]
				a.NotNil(got)
				a.True(*want == *got)
				if got.LastRole == localRole(tc.side) {
					a.Equal(peerstate.Unclean, got.State)
					a.Zero(got.Ended)
				} else {
					a.Equal(peerstate.Detached, got.State)
				}
			}
			checkNewSelection(t, f, before.Blocked())
			a.NoError(f.Close())
			a.NoError(f.store.Close())
		}
	})
}
