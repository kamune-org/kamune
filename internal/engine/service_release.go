package engine

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
)

// A reservation and an adopted channel each occupy one slot. Count
// reservations directly in the bounded set of pending requests so
// cancellation and shutdown never need separate quota bookkeeping.
const v3GrantLimit = 256

func (s *v3Context) hasGrantSlot() bool {
	n := len(s.trust.live)
	for _, p := range s.trust.pending {
		if p.phase == v3Released {
			n++
		}
	}
	return n < v3GrantLimit
}

// A permit belongs to one proven leg. Retain its original handoff
// time across retries. A permit cannot publish a channel or a RID.
type v3Permit struct {
	pathDone <-chan struct{}
	setup    *v3Ticket
	mark     *v3Release
	at       time.Time
}

type v3Release struct{ _ byte }

// In these fixtures only an explicit fresh route names its setup.
// A zero order represents reuse. No tokens or access keys cross this
// boundary. A real adapter must also prevent any credential transfer.
type v3RelayOrder struct{ freshFor *v3Ticket }

func (s *v3Context) releaseService(
	t *v3Ticket, role serviceaddr.Role, order v3RelayOrder,
) (*v3Pending, error) {
	p := s.trust.pending[t]
	if p == nil || p.phase != v3Proven || p.target.role != role {
		return nil, ErrV3Request
	}
	if role == serviceaddr.Relay &&
		(order.freshFor != nil && order.freshFor != t ||
			p.action == servicepin.Replace && order.freshFor != t) {
		s.retireRequest(t)
		return nil, ErrV3ServiceTrust
	}
	if err := s.recheckRequest(p); err != nil {
		s.retireRequest(t)
		return nil, err
	}
	if !s.hasGrantSlot() {
		s.retireRequest(t)
		return nil, ErrV3RequestLimit
	}
	p.phase = v3Released
	p.permit = v3Permit{
		setup: t, mark: new(v3Release), at: time.Now(), pathDone: p.pathDone,
	}
	if err := s.serviceCheck(p.ctx); err != nil {
		s.retireRequest(t)
		return nil, err
	}
	return p, nil
}

// The first Confirm starts the client clocks. No broker service ID
// is available through this path.
func (s *v3Store) confirmBroker(t *v3Ticket) (v3Permit, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.releaseService(t, serviceaddr.Broker, v3RelayOrder{})
	if err != nil {
		return v3Permit{}, err
	}
	return p.permit, nil
}

// A trusted relay can use its own ID for one provisional registration.
// Any failure after handoff can leave the remote outcome unknown.
func (s *v3Store) registerRelay(
	t *v3Ticket, order v3RelayOrder,
) (v3Permit, [32]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.releaseService(t, serviceaddr.Relay, order)
	if err != nil {
		return v3Permit{}, [32]byte{}, err
	}
	id, err := p.want.pin.RelayServiceID()
	if err == nil {
		err = s.serviceCheck(p.ctx)
	}
	if err != nil {
		s.retireRequest(t)
		return v3Permit{}, [32]byte{}, err
	}
	return p.permit, id, nil
}

func (s *v3Context) released(
	permit v3Permit, role serviceaddr.Role,
) *v3Pending {
	p := s.trust.pending[permit.setup]
	if p == nil || p.phase != v3Released ||
		p.permit != permit || p.target.role != role {
		return nil
	}
	return p
}

// Recheck before each provisional handoff, including an identical
// Confirm retry. Never grant a new permit or restart a clock.
func (s *v3Store) checkRelease(
	ctx context.Context, permit v3Permit, role serviceaddr.Role,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.released(permit, role)
	if p == nil {
		return ErrV3Request
	}
	if err := s.recheckRequest(p); err != nil {
		s.retireRequest(permit.setup)
		return err
	}
	if err := s.serviceCheck(ctx); err != nil {
		s.retireRequest(permit.setup)
		return err
	}
	return nil
}
