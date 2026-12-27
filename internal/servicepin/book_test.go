package servicepin

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

func identity(t testing.TB, ed, ml byte) attest.PublicIdentity {
	t.Helper()
	d, err := peercred.DeploymentFromSeeds(bytes.Repeat([]byte{ed}, 32), bytes.Repeat([]byte{ml}, 32))
	require.New(t).NoError(err)
	defer d.Close()
	return d.Identity()
}

func endpoint(t testing.TB, raw string) serviceaddr.Key {
	t.Helper()
	key, err := serviceaddr.ParseKey(raw)
	require.New(t).NoError(err)
	return key
}

func read(t testing.TB, b Book, ref Installation, key serviceaddr.Key) Snapshot {
	t.Helper()
	view, err := b.Snapshot(ref, key)
	a := require.New(t)
	a.NoError(err)
	a.Equal(ref, view.Installation())
	a.Equal(key, view.Key())
	return view
}

func update(t testing.TB, b Book, before Snapshot, op Action, id attest.PublicIdentity) (Book, Snapshot) {
	t.Helper()
	next, after, err := b.Apply(before, op, id)
	a := require.New(t)
	a.NoError(err)
	a.Equal(id, after.Identity())
	a.True(after.Associated())
	a.Equal(before, read(t, b, before.Installation(), before.Key()))
	a.Equal(after, read(t, next, before.Installation(), before.Key()))
	return next, after
}

func TestSharedDeployment(t *testing.T) {
	a := require.New(t)
	first, err := NewInstallation()
	a.NoError(err)
	second, err := NewInstallation()
	a.NoError(err)
	a.NotZero(first)
	a.NotEqual(first, second)
	relay := endpoint(t, "tls://a:443")
	broker := endpoint(t, "udp://a:443")
	other := endpoint(t, "wss://a:443")
	id := identity(t, 1, 2)
	unrelated := identity(t, 3, 4)
	b := New()
	absent := read(t, b, first, relay)
	a.Zero(absent.Identity())
	a.Zero(absent.Number())
	a.False(absent.Associated())
	b, initial := update(t, b, absent, Enroll, id)
	a.EqualValues(1, initial.Number())
	pending := read(t, b, first, broker)
	a.False(pending.Associated())
	a.Equal(id, pending.Identity())
	a.Equal(initial.Number(), pending.Number())

	// Enrollment on a different installation must survive the earlier
	// snapshot's eventual use. No role selection follows from a pin.
	b, want := update(t, b, read(t, b, second, other), Enroll, unrelated)
	b, joined := update(t, b, pending, Use, id)
	a.Equal(initial.Number(), joined.Number())
	_, unchanged := update(t, b, initial, Use, id)
	a.Equal(initial, unchanged)
	a.Equal(want, read(t, b, second, other))

	for _, changed := range []attest.PublicIdentity{
		identity(t, 1, 5), identity(t, 6, 2),
	} {
		// Either key change requires replacement. A return to the
		// original identity must never restore an earlier revision.
		_, _, err := b.Apply(joined, Use, changed)
		a.ErrorIs(err, ErrChanged)
		next, approved := update(t, b, joined, Replace, changed)
		a.EqualValues(2, approved.Number())
		current := read(t, next, first, relay)
		a.Equal(changed, current.Identity())
		a.Equal(approved.Number(), current.Number())
		a.Equal(want, read(t, next, second, other))
		again, restored := update(t, next, current, Replace, id)
		a.EqualValues(3, restored.Number())
		a.Equal(id, read(t, again, first, broker).Identity())
		for _, stale := range []Snapshot{initial, joined, pending, absent} {
			_, _, err = again.Apply(stale, Use, id)
			a.ErrorIs(err, ErrChanged)
			_, _, err = again.Apply(stale, Replace, changed)
			a.ErrorIs(err, ErrChanged)
		}
	}
}

func TestReplacementOnNewEndpoint(t *testing.T) {
	a := require.New(t)
	for _, endpointText := range []string{"udp://new:1", "wss://new:443/a%20b"} {
		selected, other := Installation{1}, Installation{2}
		saved := endpoint(t, "tls://existing:443")
		fresh := endpoint(t, endpointText)
		old, replacement, foreign := identity(t, 1, 2), identity(t, 3, 4), identity(t, 5, 6)
		b := New()
		b, current := update(t, b, read(t, b, selected, saved), Enroll, old)
		before := read(t, b, selected, fresh)
		racing := read(t, b, other, fresh)
		a.False(before.Associated())
		a.Equal(current.Identity(), before.Identity())
		after, won := update(t, b, before, Replace, replacement)
		a.EqualValues(2, won.Number())
		a.Equal(replacement, read(t, after, selected, saved).Identity())
		for _, k := range []serviceaddr.Key{saved, fresh} {
			ref, err := after.Lookup(k)
			a.NoError(err)
			a.Equal(selected, ref)
			_, err = after.Snapshot(other, k)
			a.ErrorIs(err, ErrChanged)
		}
		_, _, err := after.Apply(racing, Enroll, foreign)
		a.ErrorIs(err, ErrChanged)

		// The competing enrollment or even an ordinary successful
		// attachment changes the absence observed by this attempt.
		for _, winner := range []struct {
			view   Snapshot
			action Action
			id     attest.PublicIdentity
		}{{racing, Enroll, foreign}, {before, Use, old}} {
			now, winnerView := update(t, b, winner.view, winner.action, winner.id)
			_, _, err := now.Apply(before, Replace, replacement)
			a.ErrorIs(err, ErrChanged)
			a.Equal(current, read(t, now, selected, saved))
			a.Equal(winnerView, read(t, now, winner.view.Installation(), fresh))
			_, _, err = now.Apply(before, Use, old)
			a.ErrorIs(err, ErrChanged)
		}
		// An unrelated association to the same installation survives.
		extra := endpoint(t, "tcp://other:1")
		now, _ := update(t, b, read(t, b, selected, extra), Use, old)
		now, _ = update(t, now, before, Replace, replacement)
		a.Equal(replacement, read(t, now, selected, extra).Identity())
	}
}

func TestRejectPinChanges(t *testing.T) {
	a := require.New(t)
	b := New()
	ref := Installation{1}
	relay := endpoint(t, "tcp://relay:2")
	other := endpoint(t, "udp://broker:2")
	id := identity(t, 1, 2)
	second := identity(t, 3, 4)
	empty := read(t, b, ref, relay)
	b, current := update(t, b, empty, Enroll, id)
	absent := read(t, b, Installation{2}, other)
	both, another := update(t, b, absent, Enroll, second)
	a.NotEqual(another.Installation(), current.Installation())
	a.Equal(id, read(t, both, ref, relay).Identity())
	var missing Book
	_, err := missing.Lookup(relay)
	a.ErrorIs(err, ErrTable)
	_, err = b.Snapshot(Installation{}, relay)
	a.ErrorIs(err, ErrTable)
	_, err = b.Snapshot(ref, serviceaddr.Key{})
	a.ErrorIs(err, ErrTable)
	for _, tt := range []struct {
		book     Book
		snap     Snapshot
		action   Action
		identity attest.PublicIdentity
		why      error
	}{
		{missing, empty, Enroll, id, ErrTable},
		{b, Snapshot{}, Use, id, ErrTable},
		{b, empty, Enroll, id, ErrChanged},
		{b, current, Enroll, id, ErrChanged},
		{b, absent, Use, second, ErrChanged},
		{b, absent, Replace, second, ErrChanged},
		{b, absent, Enroll, id, ErrChanged},
		{b, current, Replace, id, ErrChanged},
		{b, current, Replace, attest.PublicIdentity{}, ErrChanged},
		{b, current, 0, id, ErrChanged},
		{b, current, 255, id, ErrChanged},
		{both, current, Replace, second, ErrChanged},
	} {
		out, snap, err := tt.book.Apply(tt.snap, tt.action, tt.identity)
		a.ErrorIs(err, tt.why)
		a.Zero(out)
		a.Zero(snap)
	}
	b.pins[ref] = pin{identity: id, number: math.MaxUint64}
	last := read(t, b, ref, relay)
	_, _, err = b.Apply(last, Replace, second)
	a.ErrorIs(err, ErrRevision)
	a.Equal(last, read(t, b, ref, relay))
	update(t, b, last, Use, id)
}

func TestPinRedaction(t *testing.T) {
	a := require.New(t)
	b := New()
	k := endpoint(t, "wss://private:443")
	b, s := update(t, b, read(t, b, Installation{1}, k), Enroll, identity(t, 1, 2))
	for _, value := range []any{b, s} {
		a.Equal("[redacted]", fmt.Sprintf("%+v", value))
		raw, err := json.Marshal(value)
		a.NoError(err)
		a.JSONEq(`"[redacted]"`, string(raw))
		var buf strings.Builder
		log := slog.New(slog.NewTextHandler(&buf, nil))
		log.Info("service", slog.Any("value", value))
		a.Contains(buf.String(), "[redacted]")
		a.NotContains(buf.String(), "private")
	}
}
