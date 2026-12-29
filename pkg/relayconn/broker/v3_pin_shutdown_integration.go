//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
)

// The path reader belongs to the endpoint across channel changes.
// No other listener or concurrent dial can borrow this packet queue.
type pinPathsV3 struct {
	v3Redacted
	driver        *pinDriverV3
	listener      peer.V3BrokerListener
	registrations pinListenerBookV3
	life          context.Context
	stop          context.CancelFunc
	once          sync.Once
	err           error
}

func (p *pinnedV3) listenPaths() (*pinPathsV3, error) {
	d := p.driver
	if d.role != engine.V3Listen {
		return nil, errV3Association
	}
	o := p.owner
	o.c.mu.Lock()
	_, err := p.authorityLocked()
	running := p.run != nil
	o.c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if !running {
		return nil, errV3Flight
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped || d.active != p {
		return nil, errV3Closed
	}
	if d.paths == nil {
		l, err := peer.V3ListenBroker(d.endpoint.PacketConn())
		if err != nil {
			return nil, err
		}
		life, stop := context.WithCancel(context.Background())
		d.paths = &pinPathsV3{
			driver: d, listener: l, life: life, stop: stop,
			registrations: newListenerBookV3(),
		}
	}
	return d.paths, nil
}

// Stop setup, new registrations and pending admission. Let the
// automatic writer settle eligible withdrawals on its original channel.
// An accepted path keeps owning the socket after the listener closes.
func (l *pinPathsV3) close(ctx context.Context) error {
	l.once.Do(func() {
		limit, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		d := l.driver
		d.mu.Lock()
		d.stopped = true
		setup, p := d.starting, d.active
		d.mu.Unlock()
		l.stop()
		if setup != nil {
			setup.cancel()
			<-setup.done
		}
		if p != nil {
			l.err = p.drain(limit)
			p.close()
		}
		l.err = errors.Join(l.err, l.listener.Close())
	})
	return l.err
}

// Collect at most 256 stable reports. Never consume the caller's
// settlement channel. A timed out withdrawal remains uncertain.
func (p *pinnedV3) drain(ctx context.Context) error {
	o := p.owner
	c := o.c
	c.mu.Lock()
	o.stopAdmission()
	if o.results == nil {
		n := len(o.live)
		c.mu.Unlock()
		if n != 0 {
			return errV3Uncertain
		}
		return nil
	}
	for h := range o.results.waiting {
		h.report.canceled = true
		o.abandon(h)
	}
	waits := make([]*v3Report, 0, len(o.live))
	for _, t := range o.live {
		waits = append(waits, t.handle.report)
		if !t.change.closing {
			_ = o.cancelTask(t)
		}
	}
	c.mu.Unlock()
	var err error
	for _, r := range waits {
		for {
			c.mu.Lock()
			settled, wake := r.end, r.changed
			c.mu.Unlock()
			if settled.complete {
				if settled.response != v3Withdrawn || settled.cause != nil {
					err = errV3Uncertain
				}
				break
			}
			select {
			case <-wake:
			case <-ctx.Done():
				return errors.Join(errV3Uncertain, ctx.Err())
			}
		}
	}
	return err
}

// The listener may close while this caller is still waiting for the
// endpoint writer. Cancel only the temporary dispatch context.
func (l *pinPathsV3) interruptOnShutdown(cancel context.CancelFunc) func() bool {
	return context.AfterFunc(l.life, cancel)
}
