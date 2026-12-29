//go:build kamune_v3_integration

package broker

import (
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/peer"
)

// The socket owns this budget across channel replacement. An active
// registration, its launched worker and the unread outcome share one
// reservation. The broker's live operations and admission stay bounded
// separately. Never acquire a channel, path or peer lock under mu.
type pinListenerBookV3 struct {
	v3Redacted
	standing map[peer.V3TestBrokerListenerKey]*pinStandingSeatV3
	singles  map[*pinRoutePathV3]peer.V3TestBrokerListenerKey
	credits  chan struct{}
	mu       sync.Mutex
}

func newListenerBookV3() pinListenerBookV3 {
	return pinListenerBookV3{
		standing: make(map[peer.V3TestBrokerListenerKey]*pinStandingSeatV3),
		singles:  make(map[*pinRoutePathV3]peer.V3TestBrokerListenerKey),
		credits:  make(chan struct{}, v3HandleLimit),
	}
}

// Keep the original listener claim through backoff and dispatch.
// The observation and key carry no registration permission.
type pinStandingSeatV3 struct {
	v3Redacted
	book    *pinListenerBookV3
	control *pinStandingControlV3
	stopped chan struct{}
	lost    chan struct{}
	watch   peer.V3TestBrokerRouteWatch
	key     peer.V3TestBrokerListenerKey
}

func (s *pinStandingSeatV3) check() error {
	if err := s.watch.CheckAt(time.Now()); err != nil {
		return err
	}
	select {
	case <-s.lost:
		return errV3Closed
	default:
		return nil
	}
}

// Wait only between successive orders. The first preparation and
// individual registrations retain the original nonblocking API.
func (s *pinStandingSeatV3) reserve(p *pinnedV3) (*pinRoutePrepV3, error) {
	if s == nil || s.key == (peer.V3TestBrokerListenerKey{}) {
		return p.reserveRoute()
	}
	c := p.owner.c
	for {
		if err := s.check(); err != nil {
			return nil, err
		}
		c.mu.Lock()
		if !p.entering {
			r, err := p.reserveRouteLocked()
			c.mu.Unlock()
			return r, err
		}
		if p.entryDone == nil {
			p.entryDone = make(chan struct{})
		}
		done := p.entryDone
		c.mu.Unlock()
		select {
		case <-done:
		case <-s.lost:
			return nil, s.check()
		}
	}
}

// Reserve before the first Register and before any competing single
// order can seal. Single orders retain their existing succession rules
// among themselves. A standing owner cannot take over a single order
// that has yet to dispatch, even if Matched was already delivered.
func (b *pinListenerBookV3) claim(path *pinRoutePathV3) error {
	key, err := path.order.ListenerKey()
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	current, s := b.standing[key], path.seat
	if s == nil {
		if current != nil {
			return errV3Flight
		}
		b.singles[path] = key
		return nil
	}
	if s.book != b || s.watch != path.watch {
		return errV3Association
	}
	if s.key != (peer.V3TestBrokerListenerKey{}) {
		if s.key != key || current != s {
			return errV3Association
		}
		return nil
	}
	if current != nil {
		return errV3Flight
	}
	for _, k := range b.singles {
		if k == key {
			return errV3Flight
		}
	}
	if len(b.standing) >= v3HandleLimit {
		return errV3Limit
	}
	s.key = key
	b.standing[key] = s
	return nil
}

func (path *pinRoutePathV3) releaseSingle() {
	if path.paths == nil || path.seat != nil {
		return
	}
	b := &path.paths.registrations
	b.mu.Lock()
	delete(b.singles, path)
	b.mu.Unlock()
}

func (s *pinStandingSeatV3) release() {
	close(s.stopped)
	<-s.lost
	b := s.book
	b.mu.Lock()
	if b.standing[s.key] == s {
		delete(b.standing, s.key)
	}
	b.mu.Unlock()
}
