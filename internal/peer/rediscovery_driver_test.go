package peer

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

// These test carriers exercise authenticated peer handshakes only.
// Setup and registration timestamps stand in for the service adapter.
type searchPeer struct {
	owner     *localOwner
	last      records
	selection retrySelection
	search    *ownedSearch
	action    retryDecision
}

type reconnectResult struct {
	directResult
	next retryDecision
	err  error
}

func searchPeers(t *testing.T, service retryService, standing bool) (*searchPeer, *searchPeer, sessionID) {
	t.Helper()
	lo, hi, x, y, id := reversedDrop(t)
	return searchesFor(t, service, standing, lo, hi, x, y, id)
}

func searchesFor(t *testing.T, service retryService, standing bool, lo, hi *localOwner, x, y records, id sessionID) (*searchPeer, *searchPeer, sessionID) {
	t.Helper()
	a := require.New(t)
	left := &searchPeer{owner: lo, last: x, selection: chooseRetry(t, lo, service)}
	right := &searchPeer{owner: hi, last: y, selection: chooseRetry(t, hi, service)}
	right.selection.deployment = left.selection.deployment
	l, err := lo.selectListener(left.selection, standing)
	a.NoError(err)
	left.selection = l.choice
	if service == viaBroker {
		return right, left, id
	}
	return left, right, id
}

func (p *searchPeer) start(t *testing.T, ctx context.Context, id sessionID, deny bool) {
	t.Helper()
	q, d, err := p.owner.rediscover(ctx, p.last, id, searchTransport, p.selection, deny)
	require.New(t).NoError(err)
	p.search, p.action = q, d
}

func (p *searchPeer) prepare(t *testing.T, ctx context.Context) *setup {
	t.Helper()
	a := require.New(t)
	if p.action.phase == stablePhase && p.action.side == listener {
		x, err := p.selection.shared.prepare(ctx, false)
		a.NoError(err)
		return x
	}
	x, end, none, err := p.search.prepare(ctx, p.action.ticket, p.selection)
	a.NoError(err)
	a.Zero(none)
	a.NotNil(x)
	a.False(end.IsZero())
	return x
}

// A relay adapter consumes the first forwarded Message locally.
// Preserve its unprefixed frame through the listener queue.
type queuedMessage struct {
	carrier
	first []byte
}

func (c *queuedMessage) readFrame(accept func(int) bool) ([]byte, error) {
	if c.first == nil {
		return c.carrier.readFrame(accept)
	}
	frame := c.first
	c.first = nil
	if !accept(len(frame)) {
		return nil, ErrFrame
	}
	return frame, nil
}

func testReconnectPath(x *setup, o directOptions) path {
	p := x.paired.reconnect
	var s retrySelection
	if p.shared != nil {
		s = p.shared.choice
	} else {
		s = p.search.selection
	}
	if s.service == viaRelay {
		return path{expected: o.expected}
	}
	id, _ := s.deployment.BrokerServiceID()
	origin := brokerOrigin{
		channel: [16]byte{1}, create: 1, owner: new(byte),
		pair: brokerPairOrigin{
			order: new(byte), before: s.before, contact: s.pin.Contact,
			pin: s.pin.Number, service: id,
		},
	}
	full := association{
		origin: origin, registration: [16]byte{2}, match: [16]byte{3},
		required: generation(s.before.Generation), side: x.side,
		expected: expectations{}.withPeers(s.pin.Identity),
	}
	route := brokerPath(netip.MustParseAddrPort("127.0.0.1:9000"), true, full)
	route.expected = o.expected
	return route
}

func driveReconnect(
	x *setup, w carrier, pol directOptions, pool *admission, from firstFrameOrigin, at time.Time,
) reconnectResult {
	r, d, err := x.reconnectPeer(reconnectPath{
		wire: w, route: testReconnectPath(x, pol), verify: pol.verify,
		pool: pool, from: from, at: at,
	})
	return reconnectResult{r, d, err}
}

func reconnectExchange(t *testing.T, dial, listen *setup, service retryService, left, right directOptions) (reconnectResult, reconnectResult) {
	t.Helper()
	a := require.New(t)
	wire := tcpStreams
	from, to := brokerTransport, brokerTransport
	if service == viaRelay {
		wire = relayMessages
		from, to = relayJoin, relayForward
	}
	client, accept := wire(t)
	server := accept()
	pool := newAdmission(initialBudgets())
	defer pool.shutdown()
	done := make(chan reconnectResult, 1)
	go func() { done <- driveReconnect(dial, client, left, nil, from, time.Now()) }()
	if to == relayForward {
		raw, err := server.readFrame(exactFrame(clientSize))
		a.NoError(err)
		server = &queuedMessage{server, raw}
	}
	r := driveReconnect(listen, server, right, pool, to, time.Now())
	l := <-done
	checkDrained(t, pool)
	return l, r
}

func TestReconnectPeerContinuation(t *testing.T) {
	for _, service := range []retryService{viaRelay, viaBroker} {
		a := require.New(t)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		dial, listen, id := searchPeers(t, service, true)
		before := localState(t, dial.owner).Sessions[peerstate.ID(id)]
		dial.start(t, ctx, id, true)
		listen.start(t, ctx, id, false)
		x, y := dial.prepare(t, ctx), listen.prepare(t, ctx)
		a.Same(x, dial.owner.held[id])
		a.Empty(listen.owner.held)
		left, right := reconnectExchange(t, x, y, service,
			directPolicy(listen.owner), directPolicy(dial.owner))
		a.NoError(left.err)
		a.NoError(right.err)
		a.Equal(retryAttached, left.next.action)
		if service == viaBroker {
			a.Equal(waitAttached, listen.search.awaitShared())
		} else {
			a.Equal(retryAttached, right.next.action)
		}
		for _, out := range []reconnectResult{left, right} {
			a.Equal(id, out.id)
			a.Equal(continued, out.outcome)
			a.Equal(continueOnly, out.attached.req.mode)
		}
		for _, p := range []*searchPeer{dial, listen} {
			a.Empty(p.owner.pending)
			a.Empty(p.owner.held)
			entry := localState(t, p.owner).Sessions[peerstate.ID(id)]
			a.Equal(before.Owner+1, entry.Owner)
			a.Equal(peerstate.Active, entry.State)
			a.True(entry.Pool != before.Pool)
			a.True(entry.Pool != (peerstate.Root{}))
		}
		a.NoError(left.send(chat, []byte("still here")))
		got, err := right.read(false)
		a.NoError(err)
		a.Equal([]byte("still here"), got.data)
		left.interrupt()
		right.interrupt()
	}
}
