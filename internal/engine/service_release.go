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
const grantLimit = 256

func (s *storeContext) hasGrantSlot() bool {
	n := len(s.trust.live)
	for _, p := range s.trust.pending {
		if p.phase == released {
			n++
		}
	}
	return n < grantLimit
}

// A permit belongs to one proven leg. Retain its original handoff
// time across retries. A permit cannot publish a channel or a RID.
type servicePermit struct {
	pathDone <-chan struct{}
	setup    *serviceTicket
	mark     *releaseMarker
	at       time.Time
}

type releaseMarker struct{ _ byte }

// In these fixtures only an explicit fresh route names its setup.
// A zero order represents reuse. No tokens or access keys cross this
// boundary. A real adapter must also prevent any credential transfer.
type relayOrder struct{ freshFor *serviceTicket }

func (s *storeContext) releaseService(
	t *serviceTicket, role serviceaddr.Role, order relayOrder,
) (*servicePending, error) {
	p := s.trust.pending[t]
	if p == nil || p.phase != proven || p.target.role != role {
		return nil, ErrRequest
	}
	if role == serviceaddr.Relay &&
		(order.freshFor != nil && order.freshFor != t ||
			p.action == servicepin.Replace && order.freshFor != t) {
		s.retireRequest(t)
		return nil, ErrServiceTrust
	}
	if err := s.recheckRequest(p); err != nil {
		s.retireRequest(t)
		return nil, err
	}
	if !s.hasGrantSlot() {
		s.retireRequest(t)
		return nil, ErrRequestLimit
	}
	p.phase = released
	p.permit = servicePermit{
		setup: t, mark: new(releaseMarker), at: time.Now(), pathDone: p.pathDone,
	}
	if err := s.serviceCheck(p.ctx); err != nil {
		s.retireRequest(t)
		return nil, err
	}
	return p, nil
}

// The first Confirm starts the client clocks. No broker service ID
// is available through this path.
func (s *profileStore) confirmBroker(t *serviceTicket) (servicePermit, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.releaseService(t, serviceaddr.Broker, relayOrder{})
	if err != nil {
		return servicePermit{}, err
	}
	return p.permit, nil
}

// A trusted relay can use its own ID for one provisional registration.
// Any failure after handoff can leave the remote outcome unknown.
func (s *profileStore) registerRelay(
	t *serviceTicket, order relayOrder,
) (servicePermit, [32]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.releaseService(t, serviceaddr.Relay, order)
	if err != nil {
		return servicePermit{}, [32]byte{}, err
	}
	id, err := p.want.pin.RelayServiceID()
	if err == nil {
		err = s.serviceCheck(p.ctx)
	}
	if err != nil {
		s.retireRequest(t)
		return servicePermit{}, [32]byte{}, err
	}
	return p.permit, id, nil
}

func (s *storeContext) released(
	permit servicePermit, role serviceaddr.Role,
) *servicePending {
	p := s.trust.pending[permit.setup]
	if p == nil || p.phase != released ||
		p.permit != permit || p.target.role != role {
		return nil
	}
	return p
}

// Recheck before each provisional handoff, including an identical
// Confirm retry. Never grant a new permit or restart a clock.
func (s *profileStore) checkRelease(
	ctx context.Context, permit servicePermit, role serviceaddr.Role,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.released(permit, role)
	if p == nil {
		return ErrRequest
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
