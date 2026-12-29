package broker

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDispatchOneHandoff(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	p := joinRegistry(t, r, now, clientAddr)
	q := joinRegistry(t, r, now, otherAddr)
	reg := testRegister(1, roleListen, useReusable)
	reply := p.submit(t, reg).sender
	a.NotNil(reply.ticket)
	for _, change := range []string{"ticket", "channel", "body", "time", "class", "queue"} {
		bad := reply
		switch change {
		case "ticket":
			bad.ticket = new(dispatchTicket)
		case "channel":
			bad.channel = q.service.ch
		case "body":
			bad.result.body.lease++
		case "time":
			bad.result.committed = bad.result.committed.Add(1)
		case "class":
			bad.result.use = useOnce
		case "queue":
			bad.class = maintenance
		}
		got, err := r.seal(bad)
		a.ErrorIs(err, errAssociation)
		a.Zero(got)
	}
	a.Zero(p.service.ch.tx)
	a.Equal(1, r.outbound.Len())
	type result struct {
		packet recordHandoff
		err    error
	}
	race := make(chan result, 2)
	for range 2 {
		go func(copy serviceReply) {
			packet, err := r.seal(copy)
			race <- result{packet, err}
		}(reply)
	}
	won, lost := <-race, <-race
	if won.err != nil {
		won, lost = lost, won
	}
	a.NoError(won.err)
	a.ErrorIs(lost.err, errAssociation)
	a.Zero(lost.packet)
	a.Equal(p.service.ch.route, won.packet.route)
	a.Equal("[redacted]", fmt.Sprintf("%#v", won.packet))
	opened(t, p.client, won.packet.wire, operationBytes(t, reply.result.body, useReusable))
	a.EqualValues(1, p.service.ch.tx.records)
	a.Zero(r.outbound.Len())
	// A valid operation retry is a new handoff with the original
	// commitment and a different ciphertext.
	retry := p.submit(t, reg).sender
	a.Equal(reply.result, retry.result)
	again, err := r.seal(retry)
	a.NoError(err)
	a.NotEqual(won.packet.wire, again.wire)
	opened(t, p.client, again.wire, operationBytes(t, reply.result.body, useReusable))
}

func TestDispatchStaleGrant(t *testing.T) {
	for _, event := range []string{"refresh", "withdraw", "match", "socket", "channel", "TTL"} {
		t.Run(event, func(t *testing.T) {
			a := require.New(t)
			r, now := testRegistry(t, registryCaps())
			p := joinRegistry(t, r, now, clientAddr)
			reg := testRegister(1, roleListen, useReusable)
			queued := p.submit(t, reg).sender
			ack := queued.result.body
			switch event {
			case "refresh":
				refreshed := p.submit(t, testMutation(opRefresh, reg, ack, 2))
				newer := p.read(t, refreshed.sender, useReusable)
				a.EqualValues(2, newer.number)
			case "withdraw":
				withdrawn := p.single(t, testMutation(opWithdraw, reg, ack, 2), useReusable)
				a.EqualValues(opWithdrawn, withdrawn.kind)
				successor := testRegister(2, roleListen, useReusable)
				next := p.single(t, successor, useReusable)
				a.NotEqual(ack.ref, next.ref)
			case "match":
				q := joinRegistry(t, r, now, otherAddr)
				q.submit(t, testRegister(1, roleDial, useReusable))
			case "socket":
				p.service.ch.route.socket++
			case "channel":
				r.detach(p.service.ch)
			case "TTL":
				now.move(queueAge)
			}
			prior := p.service.ch.tx
			got, err := r.seal(queued)
			a.Error(err)
			a.Zero(got)
			a.Equal(prior, p.service.ch.tx)
			_, err = r.seal(queued)
			a.ErrorIs(err, errAssociation)
		})
	}
}

func TestDispatchQueuePressure(t *testing.T) {
	a := require.New(t)
	cfg := registryCaps()
	cfg.outbound, cfg.channelQueue = 4, 2
	r, now := testRegistry(t, cfg)
	p := joinRegistry(t, r, now, clientAddr)
	q := joinRegistry(t, r, now, otherAddr)
	reg := testRegister(1, roleListen, useReusable)
	initial := p.submit(t, reg).sender
	a.Zero(p.submit(t, reg))
	// Even when the initial listener handoff cannot be queued, the
	// two parties keep the same independently recoverable match.
	dial := testRegister(1, roleDial, useReusable)
	pair := q.submit(t, dial)
	a.Zero(pair.waiting)
	a.NotNil(pair.sender.ticket)
	a.Equal(2, r.outbound.Len())
	r.discard(initial)
	r.discard(initial)
	a.Equal(1, r.outbound.Len())
	original := p.submit(t, reg).sender
	a.Equal(pair.sender.result.body.match, original.result.body.match)
	now.move(queueAge)
	a.NoError(r.sweep())
	a.Zero(r.outbound.Len())
	_, err := r.seal(original)
	a.ErrorIs(err, errAssociation)
	a.Equal(original.result.body, p.single(t, reg, useReusable))
	a.Equal(pair.sender.result.body, q.single(t, dial, useReusable))
}

func TestDispatchAckAndPull(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	p := joinRegistry(t, r, now, clientAddr)
	q := joinRegistry(t, r, now, otherAddr)
	reg, dial := testRegister(1, roleListen, useReusable), testRegister(1, roleDial, useReusable)
	p.single(t, reg, useReusable)
	initial := q.submit(t, dial)
	pull := p.submit(t, reg).sender
	left := pull.result.body
	a.Zero(p.submit(t, testAck(left)))
	_, err := r.seal(initial.waiting)
	a.ErrorIs(err, errAssociation)
	a.Equal(left, p.read(t, pull, useReusable))
	a.Equal(left, p.single(t, reg, useReusable))
	a.Equal(initial.sender.result.body, q.read(t, initial.sender, useReusable))
	a.Zero(r.outbound.Len())
}

func TestDispatchFinalRecord(t *testing.T) {
	for _, budget := range []uint64{69, 70} {
		t.Run(fmt.Sprint(budget), func(t *testing.T) {
			a := require.New(t)
			limits := testLimits()
			limits.bytes = budget
			now, client, service := pairRecords(t, limits)
			r, err := newRegistry(now, registryCaps())
			a.NoError(err)
			a.NoError(r.attach(service.ch))
			p := registryPeer{r, client, service}
			q := joinRegistry(t, r, now, otherAddr)
			reg := testRegister(1, roleListen, useReusable)
			r.discard(p.submit(t, reg).sender)
			pair := q.submit(t, testRegister(1, roleDial, useReusable))
			packet, err := r.seal(pair.waiting)
			if budget == 70 {
				a.NoError(err)
				opened(t, client, packet.wire, operationBytes(t, pair.waiting.result.body, useReusable))
			} else {
				a.ErrorIs(err, errExhausted)
				a.Zero(packet)
			}
			a.Nil(service.ch.keys)
			a.NotContains(r.byID, service.ch.id)
			a.Equal(1, r.entries.Len())
			a.Equal(pair.sender.result.body, q.read(t, pair.sender, useReusable))
			_, err = r.seal(pair.waiting)
			a.ErrorIs(err, errAssociation)
		})
	}
}

func TestDispatchClockDuringSeal(t *testing.T) {
	for _, event := range []string{"lease", "delivery", "age", "idle", "rollback"} {
		t.Run(event, func(t *testing.T) {
			a := require.New(t)
			caps := testLimits()
			end := time.Minute
			switch event {
			case "delivery":
				end = matchWait
			case "age":
				caps.age = 60
			case "idle":
				caps.idle = 1
				end = time.Second
			}
			now, client, service := pairRecords(t, caps)
			r, err := newRegistry(now, registryCaps())
			a.NoError(err)
			a.NoError(r.attach(service.ch))
			p := registryPeer{r, client, service}
			start := now.Now()
			reg := testRegister(1, roleListen, useReusable)
			reply := p.submit(t, reg).sender
			if event == "delivery" {
				q := joinRegistry(t, r, now, otherAddr)
				q.submit(t, testRegister(1, roleDial, useReusable))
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
