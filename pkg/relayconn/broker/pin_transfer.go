//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"maps"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
)

// Hold only public evidence and a reference to the original setup
// state across the decision. Leave all keys with the setup owner.
type pinReady struct {
	channel engine.V3BrokerChannel
	pending *setupPending
	until   time.Time
}

func (p *pinFlight) readyLocked(s *channelSetup) (pinReady, error) {
	if err := p.checkLocked(s); err != nil {
		return pinReady{}, err
	}
	if !p.timer.ready || s.expect != complete || s.pending.ready != nil ||
		len(s.flight) != 0 || s.timeZero != p.permit.First() {
		return pinReady{}, errReady
	}
	return pinReady{
		channel: engine.V3BrokerChannel{
			V3BrokerAttempt: p.attempt, Channel: s.channel,
			Observed: readAddress(s.pending.observed[:]),
			Identity: s.peer, First: s.timeZero,
			Age: s.limits.age, Idle: s.limits.idle, Records: s.limits.records, Bytes: s.limits.bytes,
		},
		pending: s.pending, until: s.cutoff(),
	}, nil
}

func (p *pinFlight) transfer(
	ready pinReady, binding *clientBinding,
) (recordState, error) {
	s := p.timer.attempt.state
	s.mu.Lock()
	defer s.mu.Unlock()
	still, err := p.readyLocked(s)
	if err != nil {
		return recordState{}, err
	}
	if still != ready {
		return recordState{}, errTrust
	}
	return transferRecords(s, binding), nil
}

func (p *pinFlight) adopt(caller context.Context) (*pinned, error) {
	s := p.timer.attempt.state
	s.mu.Lock()
	ready, err := p.readyLocked(s)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if err := caller.Err(); err != nil {
		return nil, err
	}
	// A fast Ready can beat the asynchronous cancellation of the I/O
	// context. Consult the original ticket before attempting adoption.
	// Successful adoption itself ends this ticket.
	if err := p.exchange.WireContext().Err(); err != nil {
		return nil, err
	}
	grant, err := p.permit.Ready(ready.channel)
	if err != nil {
		return nil, err
	}
	// The setup context ended at adoption. Preserve its absolute
	// deadline through delivery without attaching it to the channel.
	ctx, cancel := context.WithDeadline(caller, ready.until)
	defer cancel()
	auth, id, err := grant.Activate(ctx, ready.channel)
	if err != nil {
		grant.Close()
		return nil, err
	}
	p.driver.mu.Lock()
	policy := p.driver.policy
	policy.broadcasts = maps.Clone(policy.broadcasts)
	p.driver.mu.Unlock()
	trust := &pinAuthority{auth: auth, channel: ready.channel, policy: policy}
	records, err := p.transfer(ready, &clientBinding{
		service: id, authority: trust,
	})
	if err != nil {
		grant.Close()
		return nil, err
	}
	// Never publish raw, unowned record keys. There is one owner
	// for this entire channel, even through an idle interval.
	owner, err := records.ch.own(trust.role(), id, policy)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil || !time.Now().Before(ready.until) {
		records.close()
		grant.Close()
		if err == nil {
			err = errExpired
		}
		return nil, err
	}
	life, stop := context.WithCancel(context.Background())
	o := &pinned{
		driver: p.driver, records: records, grant: grant, owner: owner,
		channel: ready.channel, done: make(chan struct{}), life: life, stop: stop,
	}
	d := p.driver
	d.mu.Lock()
	if d.stopped || d.active != nil {
		d.mu.Unlock()
		stop()
		owner.close()
		grant.Close()
		return nil, errClosed
	}
	d.active, d.busy = o, true
	d.mu.Unlock()
	go o.retire()
	return o, nil
}

type pinAuthority struct {
	redacted
	auth    engine.V3BrokerAuthority
	channel engine.V3BrokerChannel
	policy  addressPolicy
}

func (p *pinAuthority) role() byte {
	switch p.channel.Role {
	case engine.V3Listen:
		return roleListen
	case engine.V3Dial:
		return roleDial
	default:
		return 0
	}
}

func (p *pinAuthority) decide(o *clientOwner) (time.Time, error) {
	c, expected := o.c, p.channel
	if !c.client || o.role != p.role() || c.route.socket != expected.Socket ||
		c.route.local != expected.Local || c.route.remote != expected.Remote ||
		c.id != expected.Channel || c.start != expected.First ||
		readAddress(c.observed[:]) != expected.Observed ||
		c.limits != (channelLimits{
			age: expected.Age, idle: expected.Idle,
			records: expected.Records, bytes: expected.Bytes,
		}) ||
		o.policy.broker != p.policy.broker || o.policy.private != p.policy.private ||
		o.policy.broadcasts == nil || !maps.Equal(o.policy.broadcasts, p.policy.broadcasts) {
		return time.Time{}, errTrust
	}
	return p.auth.Decide(expected, o.service)
}

type pinned struct {
	redacted
	driver  *pinDriver
	records recordState
	grant   engine.V3BrokerGrant
	channel engine.V3BrokerChannel
	owner   *clientOwner
	life    context.Context
	stop    context.CancelFunc
	done    chan struct{}
	// Install automatic processing once before the first request.
	// Guard admission and startup with owner.c.mu. Add all jobs
	// before releasing that lock. Retirement closes the owner first.
	run            *pinRun
	preparing      *pinRoutePrep
	entering       bool
	entryDone      chan struct{} // wake waiting successors on release
	jobs           sync.WaitGroup
	publishing     chan struct{} // manual driver only, under owner.c.mu
	reader, writer sync.Mutex
}

func (o *pinned) serviceID() ([32]byte, error) {
	c := o.owner.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := o.owner.check(); err != nil {
		return [32]byte{}, err
	}
	return o.owner.service, nil
}

func (o *pinned) remaining() time.Duration {
	c := o.owner.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if o.owner.check() != nil {
		return 0
	}
	return min(time.Until(c.start.Add(time.Duration(c.limits.age)*time.Second)),
		time.Until(c.active.Add(time.Duration(c.limits.idle)*time.Second)))
}

// Resample after every alarm. An old idle timer cannot retire a
// channel with newer activity. Cancellation interrupts only broker
// operations. Join them before releasing the listener reservation.
func (o *pinned) retire() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
wait:
	for {
		left := o.remaining()
		if left <= 0 {
			break
		}
		timer.Reset(left)
		select {
		case <-o.grant.Done():
			break wait
		case <-o.driver.endpoint.stop:
			break wait
		case <-o.owner.ended:
			break wait
		case <-timer.C:
		}
	}
	o.stop()
	o.owner.close()
	o.grant.Close()
	o.jobs.Wait()
	o.reader.Lock()
	defer o.reader.Unlock()
	o.writer.Lock()
	defer o.writer.Unlock()
	o.driver.release(o)
	close(o.done)
}

func (o *pinned) close() {
	o.grant.Close()
	<-o.done
}

// Independent of caller cancellation. Retiring the grant must
// interrupt both the read and any wait for the shared writer.
func (o *pinned) interruptOnRetirement(cancel context.CancelFunc) func() bool {
	return context.AfterFunc(o.life, cancel)
}

// Only one in-flight broker reader per endpoint. The packet path is
// still served by its independent queue and has separate deadlines.
func (o *pinned) read(ctx context.Context) (channelEvent, error) {
	if !o.reader.TryLock() {
		return channelEvent{}, errFlight
	}
	defer o.reader.Unlock()
	if o.run != nil {
		return channelEvent{}, errFlight
	}
	return o.nextRecord(ctx)
}

func (o *pinned) nextRecord(ctx context.Context) (channelEvent, error) {
	wait, cancel := context.WithCancel(ctx)
	stop := o.interruptOnRetirement(cancel)
	defer func() { stop(); cancel() }()
	e := o.driver.endpoint
	for {
		if err := ctx.Err(); err != nil {
			return channelEvent{}, err
		}
		if _, err := o.serviceID(); err != nil {
			return channelEvent{}, err
		}
		packet, err := e.readBroker(wait)
		if err != nil {
			if ctx.Err() != nil {
				return channelEvent{}, ctx.Err()
			}
			if o.life.Err() != nil {
				return channelEvent{}, errClosed
			}
			return channelEvent{}, err
		}
		if packet.data[5] != kindRecord {
			continue
		}
		route := e.route
		route.remote = packet.from
		return o.accept(wait, route, packet.data)
	}
}

// A reply may arrive before WriteTo returns. Serialize checking the
// publication barrier and consuming a record under the same lock as
// creating its handle. Wait without holding the channel lock.
func (p *pinned) accept(
	ctx context.Context, route wireRoute, wire []byte,
) (channelEvent, error) {
	c := p.owner.c
	c.mu.Lock()
	defer c.mu.Unlock()
	for p.publishing != nil {
		ready := p.publishing
		c.mu.Unlock()
		select {
		case <-ready:
		case <-ctx.Done():
		}
		c.mu.Lock()
		if err := ctx.Err(); err != nil {
			return channelEvent{}, err
		}
	}
	return p.owner.receiveLocked(route, wire)
}
