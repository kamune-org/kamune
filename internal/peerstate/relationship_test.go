package peerstate

import (
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/attest"
)

func confirmed(t *testing.T) Relationship {
	t.Helper()
	b := testBinding(t)
	r := Relationship{PairRevision: PairRevision{PairID: b.Pair()}}
	root := Root{7}
	require.New(t).NoError(r.Install(r.PairRevision, Generation{}, b.Generation, root[:]))
	return r
}

func arm(t *testing.T, r *Relationship) Check {
	t.Helper()
	a := require.New(t)
	c, err := r.Arm(r.PairRevision)
	a.NoError(err)
	a.NoError(r.Validate())
	return c
}

func compare(t *testing.T, r *Relationship, c Check, remote Generation, approved bool, expected Resolution) Clearance {
	t.Helper()
	a := require.New(t)
	got, grant, err := r.Compare(c, remote, approved)
	a.NoError(err)
	a.Equal(expected, got)
	a.Equal(expected == AwaitAttachment, grant != (Clearance{}))
	a.NoError(r.Validate())
	return grant
}

func TestConfirmedPair(t *testing.T) {
	a := require.New(t)
	b := testBinding(t)
	r := Relationship{PairRevision: PairRevision{PairID: b.Pair()}}
	initial := r.PairRevision
	a.NoError(r.Validate())
	a.False(r.Automatic(initial))
	_, err := r.Arm(initial)
	a.ErrorIs(err, ErrPair)
	root := Root{5}
	for _, raw := range [][]byte{nil, root[:63], make([]byte, 64), make([]byte, 65)} {
		a.ErrorIs(r.Install(initial, Generation{}, b.Generation, raw), ErrPair)
		a.Equal(initial, r.PairRevision)
	}
	for _, candidate := range []Generation{{}, {3}} {
		a.ErrorIs(r.Install(initial, Generation{3}, candidate, root[:]), ErrGeneration)
	}
	a.NoError(r.Install(initial, Generation{}, b.Generation, root[:]))
	clear(root[:])
	a.True(r.Root == (Root{5}))
	a.Equal(uint64(1), r.Number)
	a.True(r.Automatic(r.PairRevision))
	a.False(r.Automatic(initial))
	pair := r
	a.ErrorIs(r.Install(initial, Generation{}, Generation{2}, r.Root[:]), ErrStale)
	a.ErrorIs(r.Revoke(initial), ErrStale)
	_, err = r.Arm(initial)
	a.ErrorIs(err, ErrStale)
	a.ErrorIs(r.Install(r.PairRevision, Generation{}, Generation{2}, r.Root[:]), ErrPair)
	a.ErrorIs(r.Fresh(b.Generation, Generation{}), ErrGeneration)
	a.ErrorIs(r.Fresh(Generation{2}, Generation{2}), ErrGeneration)
	a.NoError(r.Fresh(Generation{2}, Generation{}))
	a.True(pair == r)
}

func TestRootDiagnostics(t *testing.T) {
	a := require.New(t)
	r := confirmed(t)
	for _, format := range []string{"%s", "%x", "%d", "%v", "%+v", "%#v"} {
		a.Equal("[redacted]", fmt.Sprintf(format, r.Root))
	}
	a.Contains(fmt.Sprintf("%+v", r), "Root:[redacted]")
	a.Contains(fmt.Sprintf("%#v", r), "Root:[redacted]")
	wire, err := json.Marshal(r.Root)
	a.NoError(err)
	a.Equal(`"[redacted]"`, string(wire))
	a.Equal("[redacted]", slog.AnyValue(r.Root).Resolve().String())
}

func TestReplacementAfterDisagreement(t *testing.T) {
	a := require.New(t)
	r := confirmed(t)
	old := r.PairRevision
	other := arm(t, &r)
	compare(t, &r, arm(t, &r), Generation{2}, false, Disagreement)
	a.True(r.Suspended)
	a.Equal(old.Number, r.Number)
	a.Equal(uint64(1), r.Authority)
	a.True(r.Root == (Root{7}))
	a.False(r.Automatic(old))
	a.False(r.Automatic(r.PairRevision))
	candidate := Generation{3}
	root := Root{9}
	a.ErrorIs(r.Install(old, Generation{2}, candidate, root[:]), ErrStale)
	a.ErrorIs(r.Install(r.PairRevision, old.Generation, candidate, root[:]), ErrPair)
	a.ErrorIs(r.Install(r.PairRevision, Generation{2}, Generation{2}, root[:]), ErrGeneration)
	a.ErrorIs(r.Install(r.PairRevision, Generation{2}, old.Generation, root[:]), ErrGeneration)
	a.NoError(r.Install(r.PairRevision, Generation{2}, candidate, root[:]))
	a.NoError(r.Validate())
	a.Equal(old.Number+1, r.Number)
	a.Equal(candidate, r.Generation)
	a.True(root == r.Root)
	a.Zero(r.Authority)
	a.Zero(r.Attempts)
	a.Zero(r.Markers)
	a.False(r.Blocked())
	a.True(r.Automatic(r.PairRevision))
	first := arm(t, &r)
	// The new generation can have the same first marker number.
	a.Equal(first.lease.attempt, other.lease.attempt)
	a.ErrorIs(r.Cancel(other), ErrStale)
	a.ErrorIs(r.Lose(other), ErrStale)
	_, _, err := r.Compare(other, Generation{}, true)
	a.ErrorIs(err, ErrStale)
	a.NoError(r.Cancel(first))
}

func TestOfflineRevocation(t *testing.T) {
	a := require.New(t)
	r := confirmed(t)
	armed := arm(t, &r)
	compare(t, &r, arm(t, &r), Generation{}, false, Disagreement)
	before := r.PairRevision
	a.NoError(r.Revoke(before))
	a.NoError(r.Validate())
	a.Equal(before.PairID, r.PairID)
	a.Equal(before.Number+1, r.Number)
	a.Zero(r.Root)
	a.Zero(r.Generation)
	a.Zero(r.Markers)
	a.Zero(r.Attempts)
	a.False(r.Automatic(r.PairRevision))
	a.ErrorIs(r.Cancel(armed), ErrStale)
	a.ErrorIs(r.Revoke(before), ErrStale)
	// Only the independent pin and local revision remain. Collision
	// detection cannot infer discarded state. Retained sessions are
	// checked separately by the owning transaction.
	a.Equal(Relationship{PairRevision: PairRevision{PairID: before.PairID, Number: before.Number + 1}}, r)
	a.NoError(r.Fresh(before.Generation, Generation{}))
	a.NoError(r.Install(r.PairRevision, before.Generation, Generation{4}, makeRoot(8)))
	a.True(r.Automatic(r.PairRevision))
}

func makeRoot(n byte) []byte {
	root := Root{n}
	return root[:]
}

func TestPairCountersNeverWrap(t *testing.T) {
	a := require.New(t)
	r := confirmed(t)
	r.Number = math.MaxUint64 - 1
	r.Attempts, r.Authority = math.MaxUint64-1, math.MaxUint64-1
	last := arm(t, &r)
	a.Equal(uint64(math.MaxUint64), last.lease.attempt)
	_, err := r.Arm(r.PairRevision)
	a.ErrorIs(err, ErrRevision)
	compare(t, &r, last, Generation{}, false, Disagreement)
	a.Equal(uint64(math.MaxUint64), r.Authority)
	a.ErrorIs(r.Install(r.PairRevision, Generation{}, Generation{2}, makeRoot(2)), ErrRevision)
	a.NoError(r.Revoke(r.PairRevision))
	a.NoError(r.Validate())
	a.Equal(uint64(math.MaxUint64), r.Number)
	a.Zero(r.Root)
	a.ErrorIs(r.Install(r.PairRevision, Generation{}, Generation{3}, makeRoot(3)), ErrRevision)
	a.ErrorIs(r.Revoke(r.PairRevision), ErrRevision)
	a.Equal(uint64(math.MaxUint64), r.Number)
	a.False(r.Automatic(r.PairRevision))
}

func TestPairCorruptionFailsClosed(t *testing.T) {
	base := confirmed(t)
	for name, change := range map[string]func(*Relationship){
		"local absent":           func(r *Relationship) { r.Local = attest.PublicIdentity{} },
		"remote absent":          func(r *Relationship) { r.Remote = attest.PublicIdentity{} },
		"self":                   func(r *Relationship) { r.Remote = r.Local },
		"version":                func(r *Relationship) { r.Version = 2 },
		"generation":             func(r *Relationship) { r.Generation = Generation{} },
		"root":                   func(r *Relationship) { r.Root = Root{} },
		"revision":               func(r *Relationship) { r.Number = 0 },
		"terminal":               func(r *Relationship) { r.Number = math.MaxUint64 },
		"authority":              func(r *Relationship) { r.Authority = 1 },
		"unaccounted suspension": func(r *Relationship) { r.Suspended = true },
		"out of order":           func(r *Relationship) { r.Attempts = 2; r.Markers[0], r.Markers[1] = 2, 1 },
		"repeated":               func(r *Relationship) { r.Attempts = 2; r.Markers[0], r.Markers[1] = 1, 1 },
		"gap":                    func(r *Relationship) { r.Attempts = 1; r.Markers[1] = 1 },
		"future":                 func(r *Relationship) { r.Markers[0] = 1 },
		"double counted":         func(r *Relationship) { r.Attempts, r.Authority, r.Markers[0] = 1, 1, 1 },
		"missing marker":         func(r *Relationship) { r.live[0] = new(checkLease) },
		"wrong witness":          func(r *Relationship) { r.Attempts, r.Markers[0] = 1, 1; r.live[0] = new(checkLease) },
		"ownerless grant":        func(r *Relationship) { r.Attempts, r.Markers[0] = 1, 1; r.awaiting[0] = true },
	} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			r := base
			change(&r)
			before := r
			a.ErrorIs(r.Validate(), ErrPair)
			a.False(r.Automatic(r.PairRevision))
			_, err := r.Arm(r.PairRevision)
			a.ErrorIs(err, ErrPair)
			a.ErrorIs(r.Cancel(Check{}), ErrPair)
			a.ErrorIs(r.Fresh(Generation{4}, Generation{}), ErrPair)
			a.ErrorIs(r.Revoke(r.PairRevision), ErrPair)
			a.True(before == r)
		})
	}
}
