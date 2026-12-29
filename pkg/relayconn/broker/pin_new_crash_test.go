//go:build kamune_v3_integration && (darwin || linux || windows)

package broker

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

func restartNew(t *testing.T, n *udptest.Net, l, d chatLocal) (*pinned, *pinned) {
	t.Helper()
	serve(t, testSocket(t, n, serverAddr))
	return newChannel(t, testSocket(t, n, clientAddr), l, engine.V3Listen),
		newChannel(t, testSocket(t, n, otherAddr), d, engine.V3Dial)
}

// Exit during a reversed-role exchange, without closing either store
// or canceling the dialer. The listener has committed but the dialer
// has received no authenticated Confirm.
func TestPinnedNewProcessExit(t *testing.T) {
	const stopped = 46
	a := require.New(t)
	if args := flag.Args(); len(args) == 3 && args[0] == "paired-new-confirm-exit" {
		left := diskPairOwner(t, args[1], []byte("test"))
		right := diskPairOwner(t, args[2], []byte("test"))
		n := udptest.New()
		lp, dp := restartNew(t, n, left, right)
		l, d := lp.pairedContact(t, left, right), dp.pairedContact(t, right, left)
		before := left.state(t)
		ctx := timedPairCtx(t)
		matchNew(t, ctx, l, d)
		_, pending := dropNewConfirm(t, ctx, ctx, n, l, d)
		a.Equal(peerstate.Listener, l.attached(t, before).LastRole)
		d.drained(t)
		a.Empty(pending)
		a.NoError(ctx.Err())
		if t.Failed() {
			t.FailNow()
		}
		os.Exit(stopped)
	}
	first, second := saveNewPair(t)
	exe, err := os.Executable()
	a.NoError(err)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPinnedNewProcessExit$", "--", "paired-new-confirm-exit", first.path, second.path)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	a.ErrorAs(err, &exit, "%s", out)
	a.Equal(stopped, exit.ExitCode(), "%s", out)

	var unclean *peerstate.Entry
	for range 2 {
		left, right := first.reopen(t), second.reopen(t)
		lp, dp := restartNew(t, udptest.New(), left, right)
		// Use valid fresh signaling on both sides. A dialer's orphan
		// blocks selection itself, before registration can emit an RID.
		goal := pinTarget(t, serverAddr, engine.V3Dial)
		route, err := dp.selectRoute(t.Context(), right.peers, left.id, goal)
		a.ErrorIs(err, peerstate.ErrEligibility)
		a.Zero(route)
		lp.routeFor(t, left, right).Close()
		for _, p := range []*pinned{lp, dp} {
			p.noRouteTraffic(t)
			p.close()
		}
		fresh := first.checkRestart(t, left, peerstate.Listener)
		a.Nil(second.checkRestart(t, right, peerstate.Dialer))
		if unclean != nil {
			a.True(*fresh == *unclean)
		}
		unclean = fresh
	}
}

// Only the listener has a new session. Its first recovered checkpoint
// and routing pool must survive the second reopen unchanged.
func (saved savedNewPeer) checkRestart(t *testing.T, local chatLocal, role peerstate.Role) *peerstate.Entry {
	t.Helper()
	a := require.New(t)
	state := local.state(t)
	other := local.pin(t)
	a.NoError(local.peers.Close())
	a.NoError(local.store.Close())
	want := *saved.before.Peers[other]
	want.Attempts++
	if role == peerstate.Dialer {
		want.Markers[0] = want.Attempts
	}
	pair := state.Peers[other]
	a.NotNil(pair)
	a.True(*pair == want)
	a.False(pair.Suspended)
	a.Equal(role == peerstate.Dialer, pair.Blocked())
	for id, old := range saved.before.Sessions {
		a.NotNil(state.Sessions[id])
		a.True(*old == *state.Sessions[id])
	}
	if role == peerstate.Dialer {
		a.Len(state.Sessions, 1)
		return nil
	}
	a.Len(state.Sessions, 2)
	var fresh *peerstate.Entry
	for id, s := range state.Sessions {
		if saved.before.Sessions[id] == nil {
			fresh = s
		}
	}
	a.NotNil(fresh)
	a.Equal(peerstate.Unclean, fresh.State)
	a.Equal(peerstate.Listener, fresh.LastRole)
	a.EqualValues(1, fresh.Owner)
	a.True(fresh.Local == local.id && fresh.Remote == other && fresh.Generation == pair.Generation)
	a.True(fresh.DenyFallback && fresh.Created == fresh.Attached && fresh.Created == fresh.Checkpoint)
	a.Zero(fresh.Ended)
	a.True(fresh.Pool != (peerstate.Root{}) && fresh.Pool != pair.Root)
	for _, old := range saved.before.Sessions {
		a.True(fresh.Pool != old.Pool)
	}
	return fresh
}
