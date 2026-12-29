package broker

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestV3DispatchOneHandoff(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	p := joinRegistryV3(t, r, now, clientAddrV3)
	q := joinRegistryV3(t, r, now, otherAddrV3)
	reg := registerV3(1, v3Listen, v3Reuse)
	reply := p.submit(t, reg).sender
	a.NotNil(reply.ticket)
	for _, change := range []string{"ticket", "channel", "body", "time", "class", "queue"} {
		bad := reply
		switch change {
		case "ticket":
			bad.ticket = new(v3Ticket)
		case "channel":
			bad.channel = q.service.ch
		case "body":
			bad.result.body.lease++
		case "time":
			bad.result.committed = bad.result.committed.Add(1)
		case "class":
			bad.result.use = v3Once
		case "queue":
			bad.class = v3Maintenance
		}
		got, err := r.seal(bad)
		a.ErrorIs(err, errV3Association)
		a.Zero(got)
	}
	a.Zero(p.service.ch.tx)
	a.Equal(1, r.outbound.Len())
	type result struct {
		packet v3Handoff
		err    error
	}
	race := make(chan result, 2)
	for range 2 {
		go func(copy v3Reply) {
			packet, err := r.seal(copy)
			race <- result{packet, err}
		}(reply)
	}
	won, lost := <-race, <-race
	if won.err != nil {
		won, lost = lost, won
	}
	a.NoError(won.err)
	a.ErrorIs(lost.err, errV3Association)
	a.Zero(lost.packet)
	a.Equal(p.service.ch.route, won.packet.route)
	a.Equal("[redacted]", fmt.Sprintf("%#v", won.packet))
	openedV3(t, p.client, won.packet.wire, operationBytesV3(t, reply.result.body, v3Reuse))
	a.EqualValues(1, p.service.ch.tx.records)
	a.Zero(r.outbound.Len())
	// A valid operation retry is a new handoff with the original
	// commitment and a different ciphertext.
	retry := p.submit(t, reg).sender
	a.Equal(reply.result, retry.result)
	again, err := r.seal(retry)
	a.NoError(err)
	a.NotEqual(won.packet.wire, again.wire)
	openedV3(t, p.client, again.wire, operationBytesV3(t, reply.result.body, v3Reuse))
}

func TestV3DispatchStaleGrant(t *testing.T) {
	for _, event := range []string{"refresh", "withdraw", "match", "socket", "channel", "TTL"} {
		t.Run(event, func(t *testing.T) {
			a := require.New(t)
			r, now := registryV3(t, registryCapsV3())
			p := joinRegistryV3(t, r, now, clientAddrV3)
			reg := registerV3(1, v3Listen, v3Reuse)
			queued := p.submit(t, reg).sender
			ack := queued.result.body
			switch event {
			case "refresh":
				refreshed := p.submit(t, mutationV3(v3Refresh, reg, ack, 2))
				newer := p.read(t, refreshed.sender, v3Reuse)
				a.EqualValues(2, newer.number)
			case "withdraw":
				withdrawn := p.single(t, mutationV3(v3Withdraw, reg, ack, 2), v3Reuse)
				a.EqualValues(v3Withdrawn, withdrawn.kind)
				successor := registerV3(2, v3Listen, v3Reuse)
				next := p.single(t, successor, v3Reuse)
				a.NotEqual(ack.ref, next.ref)
			case "match":
				q := joinRegistryV3(t, r, now, otherAddrV3)
				q.submit(t, registerV3(1, v3Dial, v3Reuse))
			case "socket":
				p.service.ch.route.socket++
			case "channel":
				r.detach(p.service.ch)
			case "TTL":
				now.move(v3QueueAge)
			}
			prior := p.service.ch.tx
			got, err := r.seal(queued)
			a.Error(err)
			a.Zero(got)
			a.Equal(prior, p.service.ch.tx)
			_, err = r.seal(queued)
			a.ErrorIs(err, errV3Association)
		})
	}
}

func TestV3DispatchQueuePressure(t *testing.T) {
	a := require.New(t)
	cfg := registryCapsV3()
	cfg.outbound, cfg.channelQueue = 4, 2
	r, now := registryV3(t, cfg)
	p := joinRegistryV3(t, r, now, clientAddrV3)
	q := joinRegistryV3(t, r, now, otherAddrV3)
	reg := registerV3(1, v3Listen, v3Reuse)
	initial := p.submit(t, reg).sender
	a.Zero(p.submit(t, reg))
	// Even when the initial listener handoff cannot be queued, the
	// two parties keep the same independently recoverable match.
	dial := registerV3(1, v3Dial, v3Reuse)
	pair := q.submit(t, dial)
	a.Zero(pair.waiting)
	a.NotNil(pair.sender.ticket)
	a.Equal(2, r.outbound.Len())
	r.discard(initial)
	r.discard(initial)
	a.Equal(1, r.outbound.Len())
	original := p.submit(t, reg).sender
	a.Equal(pair.sender.result.body.match, original.result.body.match)
	now.move(v3QueueAge)
	a.NoError(r.sweep())
	a.Zero(r.outbound.Len())
	_, err := r.seal(original)
	a.ErrorIs(err, errV3Association)
	a.Equal(original.result.body, p.single(t, reg, v3Reuse))
	a.Equal(pair.sender.result.body, q.single(t, dial, v3Reuse))
}

func TestV3DispatchAckAndPull(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	p := joinRegistryV3(t, r, now, clientAddrV3)
	q := joinRegistryV3(t, r, now, otherAddrV3)
	reg, dial := registerV3(1, v3Listen, v3Reuse), registerV3(1, v3Dial, v3Reuse)
	p.single(t, reg, v3Reuse)
	initial := q.submit(t, dial)
	pull := p.submit(t, reg).sender
	left := pull.result.body
	a.Zero(p.submit(t, ackV3(left)))
	_, err := r.seal(initial.waiting)
	a.ErrorIs(err, errV3Association)
	a.Equal(left, p.read(t, pull, v3Reuse))
	a.Equal(left, p.single(t, reg, v3Reuse))
	a.Equal(initial.sender.result.body, q.read(t, initial.sender, v3Reuse))
	a.Zero(r.outbound.Len())
}

func TestV3DispatchFinalRecord(t *testing.T) {
	for _, budget := range []uint64{69, 70} {
		t.Run(fmt.Sprint(budget), func(t *testing.T) {
			a := require.New(t)
			limits := capsV3()
			limits.bytes = budget
			now, client, service := pairRecordsV3(t, limits)
			r, err := newRegistryV3(now, registryCapsV3())
			a.NoError(err)
			a.NoError(r.attach(service.ch))
			p := registryPeerV3{r, client, service}
			q := joinRegistryV3(t, r, now, otherAddrV3)
			reg := registerV3(1, v3Listen, v3Reuse)
			r.discard(p.submit(t, reg).sender)
			pair := q.submit(t, registerV3(1, v3Dial, v3Reuse))
			packet, err := r.seal(pair.waiting)
			if budget == 70 {
				a.NoError(err)
				openedV3(t, client, packet.wire, operationBytesV3(t, pair.waiting.result.body, v3Reuse))
			} else {
				a.ErrorIs(err, errV3Exhausted)
				a.Zero(packet)
			}
			a.Nil(service.ch.keys)
			a.NotContains(r.byID, service.ch.id)
			a.Equal(1, r.entries.Len())
			a.Equal(pair.sender.result.body, q.read(t, pair.sender, v3Reuse))
			_, err = r.seal(pair.waiting)
			a.ErrorIs(err, errV3Association)
		})
	}
}

func TestV3DispatchClockDuringSeal(t *testing.T) {
	for _, event := range []string{"lease", "delivery", "age", "idle", "rollback"} {
		t.Run(event, func(t *testing.T) {
			a := require.New(t)
			caps := capsV3()
			end := time.Minute
			switch event {
			case "delivery":
				end = v3MatchWait
			case "age":
				caps.age = 60
			case "idle":
				caps.idle = 1
				end = time.Second
			}
			now, client, service := pairRecordsV3(t, caps)
			r, err := newRegistryV3(now, registryCapsV3())
			a.NoError(err)
			a.NoError(r.attach(service.ch))
			p := registryPeerV3{r, client, service}
			start := now.Now()
			reg := registerV3(1, v3Listen, v3Reuse)
			reply := p.submit(t, reg).sender
			if event == "delivery" {
				q := joinRegistryV3(t, r, now, otherAddrV3)
				q.submit(t, registerV3(1, v3Dial, v3Reuse))
			}
			if event != "idle" {
				now.move(end - 1)
				reply = p.submit(t, reg).sender
			} else {
				now.move(end - 1)
			}
			before := now.Now()
			after := start.Add(end)
			if event == "rollback" {
				after = before.Add(-1)
			}
			// Advance at the shared channel's post-encryption sample.
			n := 0
			now.source = func() time.Time {
				n++
				if n < 3 {
					return before
				}
				return after
			}
			previous := service.ch.active
			got, err := r.seal(reply)
			a.Error(err)
			a.Zero(got)
			a.EqualValues(1, service.ch.tx.records)
			a.Equal(previous, service.ch.active)
			if event == "age" || event == "idle" || event == "rollback" {
				a.Nil(service.ch.keys)
			} else {
				a.NotNil(service.ch.keys)
				a.Empty(r.byID[service.ch.id].slots)
			}
			r.detach(service.ch)
		})
	}
}
