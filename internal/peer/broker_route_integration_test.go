//go:build kamune_v3_integration

package peer

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Reuse the complete published routing corpus. Ordering and the
// expected direction come from canonical bytes, independently of the
// role mapping in the new adapter.
func TestBrokerRouteVectors(t *testing.T) {
	a := require.New(t)
	service := routingDeployment(t)
	id, err := service.BrokerServiceID()
	a.NoError(err)
	vectors := readVectors[routingVector](t, "routing", nil)
	sources := rootExamples(t)
	a.Len(vectors, len(sources)+1)
	var pairs int
	for i, e := range sources {
		frozen := vectors[i+1]
		a.Equal(e.source, frozen.Input.Source)
		p := frozen.Expected.Routes.Pair
		if p == nil {
			continue
		}
		pairs++
		root := peerstate.Root(fromHex(t, p.Root))
		identities := [2]attest.PublicIdentity{e.roles[0].Identity(), e.roles[1].Identity()}
		x, err := identities[0].MarshalBinary()
		a.NoError(err)
		y, err := identities[1].MarshalBinary()
		a.NoError(err)
		if bytes.Compare(x, y) > 0 {
			identities[0], identities[1] = identities[1], identities[0]
		}
		for listener, expected := range p.Directions {
			for side, local := range identities {
				ch := engine.V3TestBrokerChannel{Identity: service}
				ch.Role = engine.V3TestDial
				if side == listener {
					ch.Role = engine.V3TestListen
				}
				got, err := pairedBrokerRID(local, identities[1-side], &root, ch, id)
				a.NoError(err)
				a.True(bytes.Equal(fromHex(t, expected.RID), got.value[:]))
				got.discard()
				_, err = pairedBrokerRID(local, identities[1-side], &root, ch, [32]byte{})
				a.ErrorIs(err, ErrRouting)
				ch.Role = 0
				_, err = pairedBrokerRID(local, identities[1-side], &root, ch, id)
				a.ErrorIs(err, ErrRouting)
			}
		}
		clear(root[:])
	}
	a.Positive(pairs)
}

type routeBinding struct {
	routingSecret
	a      engine.V3TestBrokerAuthority
	ch     engine.V3TestBrokerChannel
	grant  engine.V3TestBrokerGrant
	id     [32]byte
	target engine.V3TestBrokerTarget
	lost   chan struct{}
}

// Isolate the adapter with synthetic verified flight outcomes. The
// broker integration fixture supplies the real deployment handshake.
func routeGrant(t testing.TB, p brokerPeerFixture, role engine.V3TestBrokerRole, attempt byte) routeBinding {
	t.Helper()
	a := require.New(t)
	dep := routingDeployment(t)
	addr, err := serviceaddr.Parse("udp://192.0.2.5:7000", serviceaddr.Broker, serviceaddr.Manual)
	a.NoError(err)
	target := engine.V3TestBrokerTarget{Address: addr, Installation: servicepin.Installation{5}, Role: role}
	setup, err := p.store.Brokers.Begin(t.Context(), target, dep)
	a.NoError(err)
	defer setup.Cancel()
	return grantBrokerSetup(t, t.Context(), setup, target, attempt)
}

func grantBrokerSetup(t testing.TB, ctx context.Context, setup engine.V3TestBrokerSetup, target engine.V3TestBrokerTarget, attempt byte) routeBinding {
	t.Helper()
	a := require.New(t)
	dep := routingDeployment(t)
	path := engine.V3TestBrokerAttempt{Role: target.Role, Socket: uint64(attempt), Attempt: [16]byte{attempt}, Local: netip.MustParseAddrPort("192.0.2.8:7101"), Remote: netip.MustParseAddrPort("192.0.2.5:7000")}
	lost := make(chan struct{})
	flight, err := setup.Claim(path, lost)
	a.NoError(err)
	observed := netip.MustParseAddrPort("192.0.2.10:8001")
	permit, _, err := flight.Proof(path, dep, observed)
	a.NoError(err)
	ch := engine.V3TestBrokerChannel{V3TestBrokerAttempt: path, Channel: [16]byte{attempt}, Identity: dep, Observed: observed, First: permit.First(), Age: 3600, Idle: 120, Records: 1 << 20, Bytes: 1 << 30}
	grant, err := permit.Ready(ch)
	a.NoError(err)
	t.Cleanup(grant.Close)
	auth, id, err := grant.Activate(ctx, ch)
	a.NoError(err)
	return routeBinding{a: auth, ch: ch, id: id, grant: grant, target: target, lost: lost}
}

func (b routeBinding) selectFor(t testing.TB, p brokerPeerFixture, id attest.PublicIdentity) V3TestBrokerRoute {
	t.Helper()
	r, err := p.SelectBrokerRoute(t.Context(), id, b.target, b.a, b.ch, b.id)
	require.New(t).NoError(err)
	t.Cleanup(r.Close)
	return r
}

func (b routeBinding) prepare(t testing.TB, r V3TestBrokerRoute) V3TestBrokerRelease {
	t.Helper()
	a := require.New(t)
	order, err := r.Order(brokerPeerCtx(t))
	a.NoError(err)
	release, err := order.Prepare(b.a, b.ch, b.id)
	a.NoError(err)
	t.Cleanup(release.Discard)
	return release
}

func (b routeBinding) use(t testing.TB, r V3TestBrokerRoute) V3TestBrokerRID {
	t.Helper()
	release := b.prepare(t, r)
	got, err := release.Take(b.a, b.ch, b.id)
	a := require.New(t)
	a.NoError(err)
	a.True(got.RID != ([32]byte{}))
	a.True(release.pending.rid.value == ([32]byte{}))
	return got
}

func TestBrokerRouteOriginalSelection(t *testing.T) {
	a := require.New(t)
	x, left, right := brokerPairPipe(t, "pair")
	b := routeGrant(t, x.left, engine.V3TestListen, 1)
	selectLeft := func(id attest.PublicIdentity) error {
		r, err := x.left.SelectBrokerRoute(t.Context(), id, b.target, b.a, b.ch, b.id)
		r.Close()
		return err
	}
	a.ErrorIs(selectLeft(x.right.id), peerstate.ErrEligibility)
	local, remote := mutualBrokerPair(t, left, right)
	a.ErrorIs(selectLeft(x.right.id), peerstate.ErrEligibility)
	a.NoError(left.CommitPair(local))
	a.NoError(right.CommitPair(remote))
	a.ErrorIs(selectLeft(attest.PublicIdentity{}), ErrRouting)
	a.ErrorIs(selectLeft(x.left.id), ErrPeerKeyMismatch)
	a.ErrorIs(selectLeft(freshKey(t).Identity()), ErrPeerKeyMismatch)
	route := b.selectFor(t, x.left, x.right.id)
	alias := route
	_, err := alias.Order(t.Context())
	a.ErrorIs(err, ErrState)
	ctx := brokerPeerCtx(t)
	alien := routeGrant(t, x.left, engine.V3TestListen, 2)
	order, err := alias.Order(ctx)
	a.NoError(err)
	copyOfOrder := order
	_, err = order.Prepare(alien.a, alien.ch, alien.id)
	a.ErrorIs(err, engine.ErrV3Grant)
	_, err = copyOfOrder.Prepare(b.a, b.ch, b.id)
	a.ErrorIs(err, ErrRouting)
	before := b.prepare(t, route)
	_, err = before.Take(alien.a, alien.ch, alien.id)
	a.ErrorIs(err, engine.ErrV3Grant)
	a.True(before.pending.rid.value == ([32]byte{}))
	_, err = before.Take(b.a, b.ch, b.id)
	a.ErrorIs(err, ErrRouting)
	used := b.use(t, route)
	defer clear(used.RID[:])
	held := b.prepare(t, route)
	for _, v := range []any{route, order, held, used, used.Life, used.Life.Watch(), &used} {
		a.Equal("[redacted]", fmt.Sprintf("%#v", v))
		a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
		raw, err := json.Marshal(v)
		a.NoError(err)
		a.Equal(`"[redacted]"`, string(raw))
	}
	second := b.selectFor(t, x.left, x.right.id)
	current := b.use(t, second)
	defer clear(current.RID[:])
	a.True(used.RID == current.RID && used.Life != current.Life)
	watch := used.Life.Watch()
	a.NoError(watch.CheckAt(time.Now()))
	alias.Close()
	a.ErrorIs(watch.CheckAt(time.Now()), ErrRouting)
	_, err = held.Take(b.a, b.ch, b.id)
	a.ErrorIs(err, ErrRouting)
	a.True(held.pending.rid.value == ([32]byte{}))
	_, err = used.Life.Decide(b.a, b.ch, b.id)
	a.ErrorIs(err, ErrRouting)
	_, err = current.Life.Decide(b.a, b.ch, b.id)
	a.NoError(err)
	b.grant.Close()
	_, err = second.Order(ctx)
	a.ErrorIs(err, engine.ErrV3Grant)
	_, err = current.Life.Decide(b.a, b.ch, b.id)
	a.ErrorIs(err, engine.ErrV3Grant)
	brokerPairMessage(t, left, right)
}

func TestBrokerRouteCopies(t *testing.T) {
	a := require.New(t)
	x, left, right := brokerPairPipe(t, "pair")
	local, remote := mutualBrokerPair(t, left, right)
	left.Interrupt()
	right.Interrupt()
	a.NoError(left.CommitPair(local))
	a.NoError(right.CommitPair(remote))
	b := routeGrant(t, x.left, engine.V3TestDial, 1)
	r := b.selectFor(t, x.left, x.right.id)
	q, err := r.Order(brokerPeerCtx(t))
	a.NoError(err)
	var wg sync.WaitGroup
	var prepared [16]V3TestBrokerRelease
	var used [16]V3TestBrokerRID
	for i := range prepared {
		wg.Go(func() { prepared[i], _ = q.Prepare(b.a, b.ch, b.id) })
	}
	wg.Wait()
	var w V3TestBrokerRelease
	for _, p := range prepared {
		if p.pending != nil {
			a.Nil(w.pending)
			w = p
		}
	}
	a.NotNil(w.pending)
	for i := range used {
		wg.Go(func() { used[i], _ = w.Take(b.a, b.ch, b.id) })
	}
	wg.Wait()
	successes := 0
	for i := range used {
		if used[i].RID != ([32]byte{}) {
			successes++
			clear(used[i].RID[:])
		}
	}
	a.Equal(1, successes)
	a.True(w.pending.rid.value == ([32]byte{}))
	p := b.prepare(t, r)
	p.Discard()
	_, err = p.Take(b.a, b.ch, b.id)
	a.ErrorIs(err, ErrRouting)
	a.True(p.pending.rid.value == ([32]byte{}))
}

func TestBrokerRouteCancellation(t *testing.T) {
	a := require.New(t)
	x, left, right := brokerPairPipe(t, "pair")
	local, remote := mutualBrokerPair(t, left, right)
	a.NoError(left.CommitPair(local))
	a.NoError(right.CommitPair(remote))
	b := routeGrant(t, x.left, engine.V3TestListen, 1)
	r := b.selectFor(t, x.left, x.right.id)
	ctx, cancel := context.WithCancel(brokerPeerCtx(t))
	q, err := r.Order(ctx)
	a.NoError(err)
	o := x.left.peers.owner
	o.book.mu.Lock()
	done := asyncSend(func() error {
		release, err := q.Prepare(b.a, b.ch, b.id)
		release.Discard()
		return err
	})
	for !q.order.spent.Load() && ctx.Err() == nil {
		time.Sleep(time.Microsecond)
	}
	cancel()
	o.book.mu.Unlock()
	a.ErrorIs(<-done, context.Canceled)
	q, err = r.Order(brokerPeerCtx(t))
	a.NoError(err)
	q.Discard()
	_, err = q.Prepare(b.a, b.ch, b.id)
	a.ErrorIs(err, ErrRouting)
	held := b.prepare(t, r)
	used := b.use(t, r)
	defer clear(used.RID[:])
	pin := x.left.pin(t)
	rel := localState(t, o).Peers[pin.Identity]
	a.NoError(o.revoke(pin, rel.PairRevision))
	_, err = used.Life.Decide(b.a, b.ch, b.id)
	a.ErrorIs(err, peerstate.ErrStale)
	a.ErrorIs(used.Life.Watch().CheckAt(time.Now()), peerstate.ErrStale)
	_, err = held.Take(b.a, b.ch, b.id)
	a.ErrorIs(err, peerstate.ErrStale)
	a.True(held.pending.rid.value == ([32]byte{}))
	_, err = b.a.Decide(b.ch, b.id)
	a.NoError(err)
}

func TestBrokerRouteDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		x, left, right := brokerPairPipe(t, "pair")
		local, remote := mutualBrokerPair(t, left, right)
		a.NoError(left.CommitPair(local))
		a.NoError(right.CommitPair(remote))
		b := routeGrant(t, x.left, engine.V3TestListen, 1)
		r := b.selectFor(t, x.left, x.right.id)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		order := func() V3TestBrokerRouteOrder {
			q, err := r.Order(ctx)
			a.NoError(err)
			return q
		}
		delayed := order()
		held, err := order().Prepare(b.a, b.ch, b.id)
		a.NoError(err)
		defer held.Discard()
		copyOfRelease, err := order().Prepare(b.a, b.ch, b.id)
		a.NoError(err)
		defer copyOfRelease.Discard()
		time.Sleep(time.Second - time.Nanosecond)
		use, err := copyOfRelease.Take(b.a, b.ch, b.id)
		a.NoError(err)
		defer clear(use.RID[:])
		o := x.left.peers.owner
		o.book.mu.Lock()
		_, err = use.Life.Decide(b.a, b.ch, b.id)
		o.book.mu.Unlock()
		a.NoError(err)
		watch := use.Life.Watch()
		a.NoError(watch.CheckAt(time.Now()))
		a.Equal(time.Now().Add(time.Nanosecond), watch.Deadline())
		time.Sleep(time.Nanosecond)
		a.ErrorIs(watch.CheckAt(time.Now()), context.DeadlineExceeded)
		_, err = held.Take(b.a, b.ch, b.id)
		a.ErrorIs(err, context.DeadlineExceeded)
		a.True(held.pending.rid.value == ([32]byte{}))
		_, err = use.Life.Decide(b.a, b.ch, b.id)
		a.ErrorIs(err, context.DeadlineExceeded)
		_, err = delayed.Prepare(b.a, b.ch, b.id)
		a.ErrorIs(err, context.DeadlineExceeded)
		_, err = delayed.Prepare(b.a, b.ch, b.id)
		a.ErrorIs(err, ErrRouting)
		_, err = r.Order(ctx)
		a.ErrorIs(err, context.DeadlineExceeded)
		// Expiry ended just these orders. A fresh choice of work still
		// has the original, independently authenticated route.
		fresh := b.use(t, r)
		a.True(fresh.RID == use.RID)
		clear(fresh.RID[:])
	})
}

func TestBrokerRouteStopsBeforeDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		x, left, right := brokerPairPipe(t, "pair")
		local, remote := mutualBrokerPair(t, left, right)
		a.NoError(left.CommitPair(local))
		a.NoError(right.CommitPair(remote))
		b := routeGrant(t, x.left, engine.V3TestListen, 1)
		r := b.selectFor(t, x.left, x.right.id)
		use := b.use(t, r)
		defer clear(use.RID[:])
		held := b.prepare(t, r)
		o := x.left.peers.owner
		o.drivers.Add(1)
		release := sync.OnceFunc(o.drivers.Done)
		defer release()
		closed := asyncSend(x.left.Close)
		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("owner bypassed active driver")
		default:
		}
		_, err := use.Life.Decide(b.a, b.ch, b.id)
		a.ErrorIs(err, ErrOwnerUnavailable)
		_, err = held.Take(b.a, b.ch, b.id)
		a.ErrorIs(err, ErrOwnerUnavailable)
		_, err = x.left.SelectBrokerRoute(t.Context(), x.right.id, b.target, b.a, b.ch, b.id)
		a.ErrorIs(err, ErrShutdown)
		_, err = b.a.Decide(b.ch, b.id)
		a.NoError(err)
		release()
		a.NoError(<-closed)
	})
}

func TestBrokerRouteOwnerFault(t *testing.T) {
	a := require.New(t)
	store, err := engine.V3TestMemory()
	a.NoError(err)
	t.Cleanup(func() { a.NoError(store.Close()) })
	p, err := V3TestOpenPairingBrokerPeers(t.Context(), store)
	a.NoError(err)
	t.Cleanup(func() { _ = p.Close() })
	left := brokerPeerFixture{p, store, store.Key.Identity()}
	right := brokerPeerWithPairing(t, true)
	x := brokerStreamBetween(t, "pair", left, right)
	dial, listen := x.exchange(t, "pair")
	defer dial.chat.Interrupt()
	defer listen.chat.Interrupt()
	a.NoError(dial.err)
	a.NoError(listen.err)
	first, second := mutualBrokerPair(t, dial.chat, listen.chat)
	a.NoError(dial.chat.CommitPair(first))
	a.NoError(listen.chat.CommitPair(second))
	b := routeGrant(t, left, engine.V3TestListen, 1)
	r := b.selectFor(t, left, right.id)
	held := b.prepare(t, r)
	use := b.use(t, r)
	defer clear(use.RID[:])
	o := left.peers.owner
	o.book.mu.Lock()
	fault := o.fence(io.ErrUnexpectedEOF)
	o.book.mu.Unlock()
	a.ErrorIs(fault, ErrOwnerUnavailable)
	a.ErrorIs(use.Life.Watch().CheckAt(time.Now()), ErrOwnerUnavailable)
	_, err = use.Life.Decide(b.a, b.ch, b.id)
	a.ErrorIs(err, ErrOwnerUnavailable)
	_, err = held.Take(b.a, b.ch, b.id)
	a.ErrorIs(err, ErrOwnerUnavailable)
	a.True(held.pending.rid.value == ([32]byte{}))
	_, err = r.Order(brokerPeerCtx(t))
	a.ErrorIs(err, ErrOwnerUnavailable)
	_, err = p.SelectBrokerRoute(t.Context(), right.id, b.target, b.a, b.ch, b.id)
	a.ErrorIs(err, ErrOwnerUnavailable)
	_, err = b.a.Decide(b.ch, b.id)
	a.NoError(err)
	a.ErrorIs(p.Close(), ErrOwnerUnavailable)
}

func TestBrokerRouteObserve(t *testing.T) {
	a := require.New(t)
	self, other := confirmedBrokerEndpoints(t)
	b := routeGrant(t, self, engine.V3TestListen, 1)
	choice := b.selectFor(t, self, other.id)
	ctx, stop := context.WithCancel(brokerPeerCtx(t))
	defer stop()
	order, err := choice.Order(ctx)
	a.NoError(err)
	var empty V3TestBrokerRouteOrder
	_, err = empty.Observe(self.V3TestBrokerPeers)
	a.ErrorIs(err, ErrAssociation)
	for _, owner := range []V3TestBrokerPeers{{}, other.V3TestBrokerPeers} {
		w, err := order.Observe(owner)
		a.ErrorIs(err, ErrAssociation)
		a.Zero(w)
	}
	w, err := order.Observe(self.V3TestBrokerPeers)
	a.NoError(err)
	a.NoError(w.CheckAt(time.Now()))
	a.ErrorIs(w.CheckAt(w.Deadline()), context.DeadlineExceeded)
	held, err := order.Prepare(b.a, b.ch, b.id)
	a.NoError(err)
	defer held.Discard()
	_, err = order.Observe(self.V3TestBrokerPeers)
	a.ErrorIs(err, ErrAssociation)
	use, err := held.Take(b.a, b.ch, b.id)
	a.NoError(err)
	defer clear(use.RID[:])
	a.True(w == use.Life.Watch())
	next, err := choice.Order(ctx)
	a.NoError(err)
	defer next.Discard()
	stop()
	a.ErrorIs(w.CheckAt(time.Now()), context.Canceled)
	_, err = next.Observe(self.V3TestBrokerPeers)
	a.ErrorIs(err, context.Canceled)

	independent, err := choice.Order(brokerPeerCtx(t))
	a.NoError(err)
	defer independent.Discard()
	b.grant.Close()
	_, err = independent.Observe(self.V3TestBrokerPeers)
	a.ErrorIs(err, engine.ErrV3Grant)
}

func TestBrokerRouteWatch(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"stop", nil},
		{"owner", ErrOwnerUnavailable},
		{"pair", peerstate.ErrStale},
		{"disable", ErrRouting},
		{"cancel", context.Canceled},
		{"deadline", context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				var life V3TestBrokerRouteLife
				a.ErrorIs(life.Watch().CheckAt(time.Now()), ErrRouting)
				a.True(life.Watch().Wait(nil))
				owner, pair, disabled, canceled, stop := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
				w := V3TestBrokerRouteWatch{owner: owner, pair: pair, disabled: disabled, canceled: canceled, end: time.Now().Add(time.Second)}
				a.ErrorIs(w.CheckAt(time.Time{}), ErrRouting)
				done := make(chan bool, 1)
				go func() { done <- w.Wait(stop) }()
				synctest.Wait()
				a.Empty(done)
				time.Sleep(time.Second - time.Nanosecond)
				a.NoError(w.CheckAt(time.Now()))
				a.Empty(done)
				switch tc.name {
				case "stop":
					close(stop)
				case "owner":
					close(owner)
				case "pair":
					close(pair)
				case "disable":
					close(disabled)
				case "cancel":
					close(canceled)
				case "deadline":
					time.Sleep(time.Nanosecond)
				}
				synctest.Wait()
				a.Len(done, 1)
				a.Equal(tc.want != nil, <-done)
				a.ErrorIs(w.CheckAt(time.Now()), tc.want)
			})
		})
	}
}
