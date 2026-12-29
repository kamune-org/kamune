//go:build !kamune_v3_profile || kamune_v3_integration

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
type pinListenerBook struct {
	redacted
	standing map[peer.V3BrokerListenerKey]*pinStandingSeat
	singles  map[*pinRoutePath]peer.V3BrokerListenerKey
	credits  chan struct{}
	mu       sync.Mutex
}

func newListenerBook() pinListenerBook {
	return pinListenerBook{
		standing: make(map[peer.V3BrokerListenerKey]*pinStandingSeat),
		singles:  make(map[*pinRoutePath]peer.V3BrokerListenerKey),
		credits:  make(chan struct{}, handleLimit),
	}
}

// Keep the original listener claim through backoff and dispatch.
// The observation and key carry no registration permission.
type pinStandingSeat struct {
	redacted
	book    *pinListenerBook
	control *pinStandingControl
	stopped chan struct{}
	lost    chan struct{}
	watch   peer.V3BrokerRouteWatch
	key     peer.V3BrokerListenerKey
}

func (s *pinStandingSeat) check() error {
	if err := s.watch.CheckAt(time.Now()); err != nil {
		return err
	}
	select {
	case <-s.lost:
		return errClosed
	default:
		return nil
	}
}

// Wait only between successive orders. The first preparation and
// individual registrations retain the original nonblocking API.
func (s *pinStandingSeat) reserve(p *pinned) (*pinRoutePrep, error) {
	if s == nil || s.key == (peer.V3BrokerListenerKey{}) {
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
func (b *pinListenerBook) claim(path *pinRoutePath) error {
	key, err := path.order.ListenerKey()
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	current, s := b.standing[key], path.seat
	if s == nil {
		if current != nil {
			return errFlight
		}
		b.singles[path] = key
		return nil
	}
	if s.book != b || s.watch != path.watch {
		return errAssociation
	}
	if s.key != (peer.V3BrokerListenerKey{}) {
		if s.key != key || current != s {
			return errAssociation
		}
		return nil
	}
	if current != nil {
		return errFlight
	}
	for _, k := range b.singles {
		if k == key {
			return errFlight
		}
	}
	if len(b.standing) >= handleLimit {
		return errLimit
	}
	s.key = key
	b.standing[key] = s
	return nil
}

func (path *pinRoutePath) releaseSingle() {
	if path.paths == nil || path.seat != nil {
		return
	}
	b := &path.paths.registrations
	b.mu.Lock()
	delete(b.singles, path)
	b.mu.Unlock()
}

func (s *pinStandingSeat) release() {
	close(s.stopped)
	<-s.lost
	b := s.book
	b.mu.Lock()
	if b.standing[s.key] == s {
		delete(b.standing, s.key)
	}
	b.mu.Unlock()
}
