package peer

import (
	"bytes"
	"crypto/rand"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

func routingDeployment(t testing.TB) attest.PublicIdentity {
	t.Helper()
	a := require.New(t)
	tc := components(t, "core.identity", 1)[0]
	a.Equal("core.identity", tc.ID)
	var in, out map[string]string
	a.NoError(json.Unmarshal(tc.Input, &in))
	a.NoError(json.Unmarshal(tc.Expected, &out))
	key, err := peercred.FromSeeds(fromHex(t, in["ed25519_seed_hex"]), fromHex(t, in["mldsa65_seed_hex"]))
	a.NoError(err)
	defer key.Close()
	id := key.Identity()
	raw, err := id.MarshalBinary()
	a.NoError(err)
	a.Equal(fromHex(t, out["identity_hex"]), raw)
	relay, err := id.RelayServiceID()
	a.NoError(err)
	a.Equal(fromHex(t, out["relay_id_hex"]), relay[:])
	broker, err := id.BrokerServiceID()
	a.NoError(err)
	a.Equal(fromHex(t, out["broker_id_hex"]), broker[:])
	a.NotEqual(relay, broker)
	return id
}

func TestRoutingComponents(t *testing.T) {
	deployment := routingDeployment(t)
	lo, hi := sortedKeys(t)
	for _, tc := range components(t, "routing.", 2) {
		t.Run(tc.ID, func(t *testing.T) {
			a := require.New(t)
			var in, out map[string]string
			a.NoError(json.Unmarshal(tc.Input, &in))
			a.NoError(json.Unmarshal(tc.Expected, &out))
			service := brokerService{deployment}
			id, err := deployment.BrokerServiceID()
			a.NoError(err)
			a.Equal(fromHex(t, in["broker_id_hex"]), id[:])
			var token brokerToken
			switch tc.ID {
			case "routing.invitation":
				token, err = service.oneTime(fromHex(t, in["token_hex"]))
				a.NoError(err)
			case "routing.paired":
				r, err := newPairRoutes(lo.Identity(), hi.Identity(), fromHex(t, in["pair_root_hex"]))
				a.NoError(err)
				defer r.discard()
				d, err := r.direction(listener)
				a.NoError(err)
				a.Equal(fromHex(t, in["direction_hex"]), []byte{d})
				token, err = r.broker(service, listener)
				a.NoError(err)
				a.Equal(fromHex(t, out["token_hex"]), token.value[:])
			default:
				t.Fatal("unknown routing component")
			}
			defer token.discard()
			rid, err := token.rid()
			a.NoError(err)
			defer rid.discard()
			a.Equal(fromHex(t, out["rid_hex"]), rid.value[:])
		})
	}
}

func TestRoutingRejectedInputs(t *testing.T) {
	a := require.New(t)
	x, y := sortedKeys(t)
	lo, hi := x.Identity(), y.Identity()
	s := routingDeployment(t)
	root := peerstate.Root{1}
	for _, raw := range [][]byte{nil, root[:32], root[:63], make([]byte, 64), append(root[:], 1)} {
		pair, err := newPairRoutes(lo, hi, raw)
		a.ErrorIs(err, peerstate.ErrPair)
		a.Zero(pair)
		pool, err := newRelayPool(raw)
		a.ErrorIs(err, peerstate.ErrPair)
		a.Zero(pool)
	}
	for _, raw := range [][]byte{nil, root[:31], make([]byte, 32), root[:33], root[:]} {
		secret, err := (brokerService{s}).oneTime(raw)
		a.ErrorIs(err, ErrRouting)
		a.Zero(secret)
	}
	for _, pair := range [][2]attest.PublicIdentity{{lo, lo}, {{}, hi}, {lo, {}}} {
		r, err := newPairRoutes(pair[0], pair[1], root[:])
		a.Error(err)
		a.Zero(r)
	}
	r, err := newPairRoutes(lo, hi, root[:])
	a.NoError(err)
	p, err := newRelayPool(root[:])
	a.NoError(err)
	for _, side := range []role{0, 3, 255} {
		_, err = r.relay(relayService{s}, side)
		a.ErrorIs(err, ErrRouting)
		_, err = r.broker(brokerService{s}, side)
		a.ErrorIs(err, ErrRouting)
	}
	for i := 3; i < 256; i++ {
		got, err := p.token(relayService{s}, byte(i))
		a.ErrorIs(err, ErrRouting)
		a.Zero(got)
	}
	_, err = p.token(relayService{}, 0)
	a.ErrorIs(err, attest.ErrInvalidIdentity)
	_, err = r.relay(relayService{}, listener)
	a.ErrorIs(err, attest.ErrInvalidIdentity)
	_, err = r.broker(brokerService{}, dialer)
	a.ErrorIs(err, attest.ErrInvalidIdentity)
	_, err = (brokerService{}).oneTime(root[:32])
	a.ErrorIs(err, attest.ErrInvalidIdentity)
	p.discard()
	r.discard()
	_, err = p.token(relayService{s}, 0)
	a.ErrorIs(err, ErrRouting)
	_, err = r.knock()
	a.ErrorIs(err, ErrRouting)
	_, err = r.broker(brokerService{s}, dialer)
	a.ErrorIs(err, ErrRouting)
	_, err = r.relay(relayService{s}, listener)
	a.ErrorIs(err, ErrRouting)
}

func TestRoutingIsolation(t *testing.T) {
	a := require.New(t)
	one, two := sortedKeys(t)
	x, err := one.Identity().MarshalBinary()
	a.NoError(err)
	y, err := two.Identity().MarshalBinary()
	a.NoError(err)
	// Hold the classical half fixed when ordering the peers.
	changedML, err := attest.NewPublicIdentity(x[2:34], y[34:])
	a.NoError(err)
	changedEd, err := attest.NewPublicIdentity(y[2:34], x[34:])
	a.NoError(err)
	root := peerstate.Root{1}
	left, err := newPairRoutes(one.Identity(), changedML, root[:])
	a.NoError(err)
	defer left.discard()
	right, err := newPairRoutes(changedML, one.Identity(), root[:])
	a.NoError(err)
	defer right.discard()
	expected := byte(1)
	if bytes.Compare(x[34:], y[34:]) > 0 {
		expected = 2
	}
	d, err := left.direction(listener)
	a.NoError(err)
	a.Equal(expected, d)
	d, err = right.direction(dialer)
	a.NoError(err)
	a.Equal(expected, d)
	pool, err := newRelayPool(root[:])
	a.NoError(err)
	defer pool.discard()
	first, err := left.knock()
	a.NoError(err)
	defer first.discard()
	second, err := right.knock()
	a.NoError(err)
	defer second.discard()
	a.True(first == second)
	seen := map[[32]byte]bool{first.value: true}
	distinct := func(v credential) {
		t.Helper()
		a.False(seen[v.value])
		a.False(v.value == ([32]byte{}))
		seen[v.value] = true
	}
	for _, dep := range []attest.PublicIdentity{one.Identity(), changedEd, changedML} {
		for _, side := range []role{dialer, listener} {
			r, err := left.relay(relayService{dep}, side)
			a.NoError(err)
			distinct(r.credential)
			b, err := left.broker(brokerService{dep}, side)
			a.NoError(err)
			distinct(b.credential)
			rid, err := b.rid()
			a.NoError(err)
			distinct(rid.credential)
			b.discard()
			_, err = b.rid()
			a.ErrorIs(err, ErrRouting)
		}
		for i := range byte(3) {
			token, err := pool.token(relayService{dep}, i)
			a.NoError(err)
			distinct(token.credential)
		}
		for _, last := range []byte{0, 1} {
			raw := [32]byte{0: 1, 31: last}
			b, err := (brokerService{dep}).oneTime(raw[:])
			a.NoError(err)
			clear(raw[:])
			id, err := b.rid()
			a.NoError(err)
			distinct(id.credential)
			b.discard()
		}
	}
	a.Len(seen, 34)
}

func TestRoutingRedaction(t *testing.T) {
	a := require.New(t)
	lo, hi := sortedKeys(t)
	s := routingDeployment(t)
	var root peerstate.Root
	rand.Read(root[:])
	defer clear(root[:])
	pair, err := newPairRoutes(lo.Identity(), hi.Identity(), root[:])
	a.NoError(err)
	defer pair.discard()
	pool, err := newRelayPool(root[:])
	a.NoError(err)
	defer pool.discard()
	relay, err := pair.relay(relayService{s}, listener)
	a.NoError(err)
	knock, err := pair.knock()
	a.NoError(err)
	broker, err := pair.broker(brokerService{s}, dialer)
	a.NoError(err)
	rid, err := broker.rid()
	a.NoError(err)
	for _, v := range []any{pair, pool, relay, knock, broker, rid, &rid} {
		for _, format := range []string{"%x", "%s", "%d", "%v", "%+v", "%#v", "%q"} {
			a.Equal("[redacted]", fmt.Sprintf(format, v))
		}
		a.Equal("{Value:[redacted]}", fmt.Sprintf("%+v", struct{ Value any }{v}))
		data, err := json.Marshal(v)
		a.NoError(err)
		a.Equal(`"[redacted]"`, string(data))
		a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
	}
}

// Reproduce the pure calculation from two committed snapshots. Neither
// the synthetic deployment nor its identifiers authorize service use.
func TestRoutingAfterReversedContinuation(t *testing.T) {
	a := require.New(t)
	left, right := testLocalOwner(t), testLocalOwner(t)
	id := pairedDrop(t, left, right)
	s := routingDeployment(t)
	type snapshot struct {
		static relayToken
		broker brokerToken
		id     brokerRID
		knock  knockKey
		pool   [3]relayToken
	}
	calculate := func(local, remote *localOwner, side role) snapshot {
		t.Helper()
		state := localState(t, local)
		r := state.Peers[remote.book.key.Identity()]
		session := state.Sessions[peerstate.ID(id)]
		a.True(r.Automatic(r.PairRevision))
		a.Equal(r.Generation, session.Generation)
		a.Equal(peerstate.Detached, session.State)
		routes, err := newPairRoutes(r.Local, r.Remote, r.Root[:])
		a.NoError(err)
		defer routes.discard()
		pool, err := newRelayPool(session.Pool[:])
		a.NoError(err)
		defer pool.discard()
		var out snapshot
		out.static, err = routes.relay(relayService{s}, side)
		a.NoError(err)
		out.broker, err = routes.broker(brokerService{s}, side)
		a.NoError(err)
		out.id, err = out.broker.rid()
		a.NoError(err)
		out.knock, err = routes.knock()
		a.NoError(err)
		for i := range out.pool {
			out.pool[i], err = pool.token(relayService{s}, byte(i))
			a.NoError(err)
		}
		return out
	}
	first := calculate(left, right, listener)
	a.True(first == calculate(right, left, dialer))
	x, y := directChat(t, right, left, id)
	x.interrupt()
	y.interrupt()
	next := calculate(left, right, listener)
	a.True(next == calculate(right, left, dialer))
	for _, token := range next.pool {
		for _, prior := range first.pool {
			a.True(token != prior)
		}
	}
	first.pool = next.pool
	a.True(first == next)
}

func BenchmarkRoutingSet(b *testing.B) {
	lo, hi := sortedKeys(b)
	dep := routingDeployment(b)
	var pairRoot, sessionRoot peerstate.Root
	rand.Read(pairRoot[:])
	rand.Read(sessionRoot[:])
	defer clear(pairRoot[:])
	defer clear(sessionRoot[:])
	b.ReportAllocs()
	for b.Loop() {
		pair, err := newPairRoutes(lo.Identity(), hi.Identity(), pairRoot[:])
		if err != nil {
			b.Fatal(err)
		}
		pool, err := newRelayPool(sessionRoot[:])
		if err != nil {
			b.Fatal(err)
		}
		for _, role := range []role{listener, dialer} {
			relay, err := pair.relay(relayService{dep}, role)
			if err != nil {
				b.Fatal(err)
			}
			relay.discard()
			broker, err := pair.broker(brokerService{dep}, role)
			if err != nil {
				b.Fatal(err)
			}
			id, err := broker.rid()
			broker.discard()
			if err != nil {
				b.Fatal(err)
			}
			id.discard()
		}
		knock, err := pair.knock()
		if err != nil {
			b.Fatal(err)
		}
		knock.discard()
		for i := range byte(3) {
			token, err := pool.token(relayService{dep}, i)
			if err != nil {
				b.Fatal(err)
			}
			token.discard()
		}
		pair.discard()
		pool.discard()
	}
}
