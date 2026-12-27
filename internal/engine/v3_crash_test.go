//go:build darwin || linux || windows

package engine

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/servicepin"
)

// Exit without running any cleanup, with the relevant handles still live.
func TestV3ReopenProcessExit(t *testing.T) {
	const stopped = 42
	pass := []byte("test")
	a := require.New(t)
	if args := flag.Args(); len(args) == 3 && args[0] == "v3-exit" {
		stage, path := args[1], args[2]
		if stage == "writer" {
			db, err := reopenV3(path, pass)
			a.NoError(err)
			defer runtime.KeepAlive(db)
			os.Exit(stopped)
		}
		_, err := prepareV3(path, pass, func(l *v3Location, f *os.File) (*os.File, error) {
			if stage == "validated" {
				os.Exit(stopped)
			}
			a.Equal("promoted", stage)
			w, err := promoteV3(l, f)
			a.NoError(err)
			defer runtime.KeepAlive(w)
			os.Exit(stopped)
			return w, nil
		})
		t.Fatalf("missed exit point: %v", err)
	}

	exe, err := os.Executable()
	a.NoError(err)
	for _, stage := range []string{"validated", "promoted", "writer"} {
		t.Run(stage, func(t *testing.T) {
			a := require.New(t)
			path := filepath.Join(t.TempDir(), "db")
			id, err := createV3Store(path, pass)
			a.NoError(err)
			file := testV3File(path)
			// File.Stat records the file ID immediately, even on Windows.
			f, err := os.Open(file)
			a.NoError(err)
			before, err := f.Stat()
			a.NoError(err)
			a.NoError(f.Close())
			data, err := os.ReadFile(file)
			a.NoError(err)
			check := checkV3ExitMetadata(t, path)

			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestV3ReopenProcessExit$",
				"--", "v3-exit", stage, path)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			a.ErrorAs(err, &exit, "%s", out)
			a.Equal(stopped, exit.ExitCode(), "%s", out)

			check(stage == "writer")
			after, err := os.Stat(file)
			a.NoError(err)
			a.True(os.SameFile(before, after))
			a.Equal(before.Mode(), after.Mode())
			got, err := os.ReadFile(file)
			a.NoError(err)
			a.Equal(data, got)
			db, err := reopenV3(path, pass)
			a.NoError(err)
			a.Equal(id, db.key.Identity())
			a.NoError(db.Close())
			check(true)
		})
	}
}

func TestV3EnrollmentProcessExit(t *testing.T) {
	const stopped = 43
	pass := []byte("test")
	a := require.New(t)
	contact := peerpin.Contact{5}
	id := syntheticV3Peer(t, 5)
	if args := flag.Args(); len(args) == 3 && args[0] == "v3-pin-exit" {
		s, err := reopenV3(args[2], pass)
		a.NoError(err)
		defer runtime.KeepAlive(s)
		if args[1] == "before" {
			// Exit after staging the Put and before Bolt can commit.
			s.db = pinTransaction{v3Database: s.db, after: func() {
				os.Exit(stopped)
			}}
		}
		p := s.pinsFor(contact)
		got, err := p.Commit(t.Context(), pinSnapshot(t, p), id)
		a.NoError(err)
		a.Equal(id, got.Identity)
		a.Equal("after", args[1])
		os.Exit(stopped)
	}

	exe, err := os.Executable()
	a.NoError(err)
	for _, stage := range []string{"before", "after"} {
		t.Run(stage, func(t *testing.T) {
			a := require.New(t)
			path := filepath.Join(t.TempDir(), "db")
			local, err := createV3Store(path, pass)
			a.NoError(err)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestV3EnrollmentProcessExit$",
				"--", "v3-pin-exit", stage, path)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			a.ErrorAs(err, &exit, "%s", out)
			a.Equal(stopped, exit.ExitCode(), "%s", out)
			for range 2 {
				s, err := reopenV3(path, pass)
				a.NoError(err)
				a.Equal(local, s.key.Identity())
				got := pinSnapshot(t, s.pinsFor(contact))
				if stage == "before" {
					a.Zero(got.Identity)
					a.Zero(got.Number)
				} else {
					a.Equal(id, got.Identity)
					a.EqualValues(1, got.Number)
				}
				a.NoError(s.Close())
			}
		})
	}
}

func TestV3ServiceProcessExit(t *testing.T) {
	const stopped = 45
	pass := []byte("test")
	a := require.New(t)
	ref := servicepin.Installation{1}
	saved := serviceKeyV3(t, "wss://first:443")
	target := serviceKeyV3(t, "udp://second:2")
	old, replacement := syntheticV3Peer(t, 91), syntheticV3Peer(t, 92)
	if args := flag.Args(); len(args) == 3 && args[0] == "v3-service-exit" {
		s, err := reopenV3(args[2], pass)
		a.NoError(err)
		defer runtime.KeepAlive(s)
		snap := serviceReadV3(t, s, ref, target)
		a.Equal(old, snap.Identity())
		a.False(snap.Associated())
		if args[1] == "before" {
			s.db = pinTransaction{v3Database: s.db, after: func() { os.Exit(stopped) }}
		}
		result, err := s.commitService(t.Context(), snap, servicepin.Replace, replacement)
		a.NoError(err)
		a.EqualValues(2, result.Number())
		a.Equal("after", args[1])
		os.Exit(stopped)
	}
	exe, err := os.Executable()
	a.NoError(err)
	for _, stage := range []string{"before", "after"} {
		t.Run(stage, func(t *testing.T) {
			a := require.New(t)
			path := filepath.Join(t.TempDir(), "services")
			local, err := createV3Store(path, pass)
			a.NoError(err)
			s, err := reopenV3(path, pass)
			a.NoError(err)
			serviceEditV3(t, s, serviceReadV3(t, s, ref, saved), servicepin.Enroll, old)
			a.NoError(s.Close())
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestV3ServiceProcessExit$",
				"--", "v3-service-exit", stage, path)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			a.ErrorAs(err, &exit, "%s", out)
			a.Equal(stopped, exit.ExitCode(), "%s", out)
			for range 2 {
				next, err := reopenV3(path, pass)
				a.NoError(err)
				a.Equal(local, next.key.Identity())
				previous := serviceReadV3(t, next, ref, saved)
				fresh := serviceReadV3(t, next, ref, target)
				a.True(previous.Associated())
				a.Equal(previous.Identity(), fresh.Identity())
				a.Equal(previous.Number(), fresh.Number())
				if stage == "before" {
					a.False(fresh.Associated())
					a.Equal(old, fresh.Identity())
					a.EqualValues(1, fresh.Number())
				} else {
					a.True(fresh.Associated())
					a.Equal(replacement, fresh.Identity())
					a.EqualValues(2, fresh.Number())
				}
				a.NoError(next.Close())
			}
		})
	}
}

func TestV3PeerProcessExit(t *testing.T) {
	const stopped = 44
	pass := []byte("test")
	a := require.New(t)
	if args := flag.Args(); len(args) == 3 && args[0] == "v3-peer-exit" {
		s, err := reopenV3(args[2], pass)
		a.NoError(err)
		defer runtime.KeepAlive(s)
		pin := enrollV3Test(t, s, 5)
		if args[1] == "before" {
			s.db = pinTransaction{v3Database: s.db, after: func() { os.Exit(stopped) }}
		}
		c, err := peerstate.NewClock(v3TestStart, 0)
		a.NoError(err)
		now, err := c.Observe(v3TestStart)
		a.NoError(err)
		a.NoError(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
			r, err := v3TestPair(l, pin)
			if err != nil {
				return err
			}
			if _, err = r.Arm(r.PairRevision); err != nil {
				return err
			}
			_, err = v3TestSession(l, r, 7, now)
			return err
		}))
		a.Equal("after", args[1])
		os.Exit(stopped)
	}
	exe, err := os.Executable()
	a.NoError(err)
	for _, stage := range []string{"before", "after"} {
		t.Run(stage, func(t *testing.T) {
			a := require.New(t)
			path := filepath.Join(t.TempDir(), "peer")
			id, err := createV3Store(path, pass)
			a.NoError(err)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestV3PeerProcessExit$",
				"--", "v3-peer-exit", stage, path)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			a.ErrorAs(err, &exit, "%s", out)
			a.Equal(stopped, exit.ExitCode(), "%s", out)
			for i := range 2 {
				s, err := reopenV3(path, pass)
				a.NoError(err)
				a.Equal(id, s.key.Identity())
				pin := pinSnapshot(t, s.pinsFor(peerpin.Contact{5}))
				a.Equal(syntheticV3Peer(t, 5), pin.Identity)
				if stage == "before" {
					a.Empty(s.ledger.Sessions)
					a.Empty(s.ledger.Peers)
					a.Zero(s.ledger.Floor)
				} else {
					a.Equal(v3TestStart.UnixNano(), s.ledger.Floor)
					r := s.ledger.Peers[pin.Identity]
					a.NotNil(r)
					a.True(r.Blocked())
					a.False(r.Suspended)
					a.Equal(uint64(1), r.Markers[0])
					a.True(r.Root != (peerstate.Root{}))
					e := s.ledger.Sessions[v3TestID(7)]
					a.NotNil(e)
					a.Equal(peerstate.Unclean, e.State)
					a.Equal(r.Generation, e.Generation)
					a.Equal(s.ledger.Floor, e.Checkpoint.UTC())
					a.Zero(e.Ended)
					a.True(e.Pool != (peerstate.Root{}))
				}
				if i == 0 {
					// A pin-only commit must preserve crash evidence.
					enrollV3Test(t, s, 6)
				}
				a.NoError(s.Close())
			}
		})
	}
}
