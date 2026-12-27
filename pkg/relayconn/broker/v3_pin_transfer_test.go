//go:build kamune_v3_integration

package broker

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
)

// Hold only public evidence and a reference to the original setup
// state across the decision. Leave all keys with the setup owner.
type pinReadyV3 struct {
	channel engine.V3TestBrokerChannel
	pending *v3Pending
	until   time.Time
}

func (p *pinFlightV3) readyLocked(s *v3Setup) (pinReadyV3, error) {
	if err := p.checkLocked(s); err != nil {
		return pinReadyV3{}, err
	}
	if !p.timer.ready || s.expect != v3Complete || s.pending.ready != nil ||
		len(s.flight) != 0 || s.timeZero != p.permit.First() {
		return pinReadyV3{}, errV3Ready
	}
	return pinReadyV3{
		channel: engine.V3TestBrokerChannel{
			V3TestBrokerAttempt: p.attempt, Channel: s.channel,
			Observed: readAddressV3(s.pending.observed[:]),
			Identity: s.peer, First: s.timeZero,
			Age: s.limits.age, Idle: s.limits.idle, Records: s.limits.records, Bytes: s.limits.bytes,
		},
		pending: s.pending, until: s.cutoff(),
	}, nil
}

func (p *pinFlightV3) transfer(ready pinReadyV3, id [32]byte) (v3Records, error) {
	s := p.timer.attempt.state
	s.mu.Lock()
	defer s.mu.Unlock()
	still, err := p.readyLocked(s)
	if err != nil {
		return v3Records{}, err
	}
	if still != ready {
		return v3Records{}, errV3Trust
	}
	return transferRecordsV3(s, &v3ClientBinding{service: id}), nil
}

func (p *pinFlightV3) adopt() (*pinnedV3, error) {
	s := p.timer.attempt.state
	s.mu.Lock()
	ready, err := p.readyLocked(s)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	grant, err := p.permit.Ready(ready.channel)
	if err != nil {
		return nil, err
	}
	// The setup context ended at adoption. Preserve its absolute
	// deadline through delivery without attaching it to the channel.
	ctx, cancel := context.WithDeadline(context.Background(), ready.until)
	defer cancel()
	id, err := grant.ServiceID(ctx, ready.channel)
	if err != nil {
		grant.Close()
		return nil, err
	}
	records, err := p.transfer(ready, id)
	if err != nil {
		grant.Close()
		return nil, err
	}
	check, err := grant.ServiceID(ctx, ready.channel)
	if err != nil || check != id || !time.Now().Before(ready.until) {
		records.close()
		grant.Close()
		if err == nil {
			err = errV3Expired
		}
		return nil, err
	}
	o := &pinnedV3{
		driver: p.driver, records: records, grant: grant,
		channel: ready.channel, done: make(chan struct{}),
	}
	go o.retire()
	return o, nil
}

// No registration API in this stage. With no record activity the
// initial idle deadline remains fixed. Do not close the shared socket
// when a service channel loses authorization.
type pinnedV3 struct {
	v3Redacted
	driver  *pinDriverV3
	records v3Records
	grant   engine.V3TestBrokerGrant
	channel engine.V3TestBrokerChannel
	done    chan struct{}
}

func (o *pinnedV3) retire() {
	end := o.channel.First.Add(time.Duration(o.channel.Idle) * time.Second)
	idle := time.NewTimer(time.Until(end))
	defer idle.Stop()
	select {
	case <-o.grant.Done():
	case <-o.driver.endpoint.stop:
	case <-idle.C:
	}
	o.records.close()
	o.grant.Close()
	o.driver.release()
	close(o.done)
}

func (o *pinnedV3) close() {
	o.grant.Close()
	<-o.done
}
