package peer

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/attest"
)

func TestReconnectRootInputs(t *testing.T) {
	a := require.New(t)
	x, y := sortedKeys(t)
	l, r := x.Identity(), y.Identity()
	g := generation{1}
	id := sessionID("AAAAAAAAAAAAAAAAAAAAAAAA")
	exporter := bytes.Repeat([]byte{3}, 64)
	derive := func(e []byte, left, right attest.PublicIdentity, gen generation, s sessionID) []byte {
		z, err := reconnectRoot(e, left, right, gen, s)
		a.NoError(err)
		a.Len(z, 64)
		a.NotEqual(make([]byte, 64), z)
		t.Cleanup(func() { clear(z) })
		return z
	}
	want := derive(exporter, l, r, g, id)
	a.Equal(want, derive(exporter, r, l, g, id))
	a.NotEqual(want, derive(exporter, l, r, g, exampleID))
	a.NotEqual(want, derive(exporter, l, r, generation{2}, id))
	a.NotEqual(want, derive(exporter, l, freshKey(t).Identity(), g, id))
	a.NotEqual(want, derive(bytes.Repeat([]byte{4}, 64), l, r, g, id))
	for _, tc := range []struct {
		e    []byte
		l, r attest.PublicIdentity
		g    generation
		id   sessionID
	}{
		{nil, l, r, g, id}, {exporter[:63], l, r, g, id},
		{append(bytes.Clone(exporter), 1), l, r, g, id}, {make([]byte, 64), l, r, g, id},
		{exporter, l, l, g, id}, {exporter, attest.PublicIdentity{}, r, g, id},
		{exporter, l, attest.PublicIdentity{}, g, id}, {exporter, l, r, generation{}, id},
		{exporter, l, r, g, ""}, {exporter, l, r, g, id[:23]}, {exporter, l, r, g, id + "A"},
		{exporter, l, r, g, id[:23] + "1"}, {exporter, l, r, g, id[:23] + "a"},
	} {
		root, err := reconnectRoot(tc.e, tc.l, tc.r, tc.g, tc.id)
		a.Error(err)
		a.Nil(root)
	}
}

func TestReconnectRootAtAttachment(t *testing.T) {
	a := require.New(t)
	first, second := sortedKeys(t)
	l, r := testPolicy(first, second.Identity()), testPolicy(second, first.Identity())
	g := generation{5}
	connect := func(left, right policy, req request, result decision) ([]byte, sessionID) {
		c, s := confirmed(t, t.Context(), left, right, req, result)
		x, y := pipe(t)
		one, o := install(t, c, stream{x})
		two, p := install(t, s, stream{y})
		a.Equal(o.route, p.route)
		id := one.attached.id
		a.Equal(id, two.attached.id)
		if result.outcome == recovery || req.generation == (generation{}) {
			a.Nil(o.route)
		} else {
			expected, err := reconnectRoot(one.exporter, first.Identity(), second.Identity(), g, id)
			a.NoError(err)
			a.Equal(expected, o.route)
			a.NotEqual(one.exporter, o.route)
			clear(expected)
		}
		one.interrupt()
		two.interrupt()
		a.Nil(one.exporter)
		a.Nil(two.exporter)
		return o.route, id
	}
	connect(l, r, request{mode: wantNew}, decision{outcome: newSession})
	connect(l, r, request{mode: wantRecovery, generation: g}, decision{outcome: recovery})
	connect(l, r, request{mode: wantRecovery}, decision{outcome: recovery, generation: g})
	connect(l, r, request{mode: wantRecovery, generation: g}, decision{outcome: recovery, generation: generation{9}})
	fresh := decision{outcome: newSession, generation: g}
	firstRoot, id := connect(l, r, request{mode: wantNew, generation: g}, fresh)
	next, again := connect(r, l, request{mode: continueOnly, id: id, generation: g}, decision{outcome: continued, generation: g})
	a.Equal(id, again)
	a.NotEqual(firstRoot, next)
	fallback, distinct := connect(l, r, request{mode: wantFallback, id: id, generation: g}, fresh)
	a.NotEqual(id, distinct)
	a.NotEqual(next, fallback)
}

type rootTestOwner struct {
	*reservation
	install func(rootBorrow) error
}

func (o rootTestOwner) attach(ctx context.Context, got attachment, life recordLifetime, borrow rootBorrow) error {
	o.Lock()
	defer o.Unlock()
	if got != o.want || o.commits != 0 {
		return ErrState
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := o.install(borrow); err != nil {
		return err
	}
	o.commits++
	o.invalidate, o.done = life.invalidate, life.done
	return nil
}

func TestReconnectRootLoan(t *testing.T) {
	for _, name := range []string{"commit", "precheck", "staging", "rollback", "missing", "duplicate", "nil", "reentrant"} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			lo, hi := sortedKeys(t)
			g := generation{1}
			c, _ := confirmed(t, t.Context(), testPolicy(lo, hi.Identity()), testPolicy(hi, lo.Identity()),
				request{mode: wantNew, generation: g}, decision{outcome: newSession, generation: g})
			x, _ := pipe(t)
			o := rootTestOwner{reservation: reserve(t, c)}
			var held rootBorrow
			var temporary []byte
			var calls int
			stage := func(root []byte) error {
				calls++
				a.Len(root, 64)
				a.NotEqual(make([]byte, 64), root)
				temporary = root
				if name == "staging" {
					return io.ErrShortWrite
				}
				return nil
			}
			o.install = func(borrow rootBorrow) error {
				a.NotNil(borrow)
				held = borrow
				switch name {
				case "precheck":
					return ErrPairStale
				case "missing":
					// A faulty owner returning success cannot activate a
					// connection when it omitted the mandatory root.
					return nil
				case "nil":
					return borrow(nil)
				case "duplicate":
					a.NoError(borrow(stage))
					return borrow(stage)
				case "reentrant":
					return borrow(func(root []byte) error {
						a.NoError(stage(root))
						return borrow(stage)
					})
				case "rollback":
					a.NoError(borrow(stage))
					return io.ErrUnexpectedEOF
				default:
					return borrow(stage)
				}
			}
			r, err := c.activate(stream{x}, o)
			if name == "commit" {
				a.NoError(err)
				a.Equal(1, o.commits)
				r.interrupt()
			} else {
				a.Error(err)
				a.Zero(r)
				if name != "missing" {
					a.Zero(o.commits)
				}
			}
			a.NotNil(held)
			a.ErrorIs(held(stage), ErrReconnectRoot)
			switch name {
			case "precheck", "nil", "missing":
				a.Zero(calls)
				a.Nil(temporary)
			default:
				a.Equal(1, calls)
				a.Equal(make([]byte, 64), temporary)
			}
		})
	}
}
