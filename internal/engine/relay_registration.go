//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"context"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Called only by the relay client, after verifying the exact
// deployment, both signatures and Finished. The reusable credential
// provider is a local route selection, never an approval callback.
type RelayToken func(context.Context, [32]byte) (relaywire.Token, error)

type RelayRegistration struct {
	brokerSecret
	permit servicePermit
	offer  relayOffer
	x      RelayExchange
	order  relaywire.Register
	sent   bool
}

type relayOffer struct {
	link     invitation.RelayLink
	window   invitation.Window
	end      time.Time
	expiry   uint64
	instance [16]byte
}

func (x RelayExchange) Proof(
	id attest.PublicIdentity, token RelayToken,
) (*RelayRegistration, RelayQuestion, error) {
	var none RelayQuestion
	s := x.setup
	if s == nil {
		return nil, none, ErrRequest
	}
	t := s.ticket
	q, err := s.store.proveService(t, serviceProof{
		setup: t, role: serviceaddr.Relay, identity: id,
	})
	if q.ticket != nil {
		return nil, RelayQuestion{s.store, q, s.expiry}, err
	}
	if err != nil {
		return nil, none, err
	}
	fresh := s.expiry != 0
	once := fresh || s.stop != nil
	if once != (token == nil) {
		s.store.cancelRequest(t)
		return nil, none, ErrServiceTrust
	}
	var order relayOrder
	if fresh {
		order.freshFor = t
	}
	permit, service, err := s.store.registerRelay(t, order)
	if err != nil {
		return nil, none, err
	}
	p := &RelayRegistration{x: x, permit: permit}
	if err = p.check(); err == nil {
		if once {
			err = p.invitation(id, service)
		} else {
			p.order.Mode, p.order.Use = x.Mode(), relaywire.Reusable
			p.order.Token, err = token(x.wire, service)
		}
	}
	if err == nil {
		err = p.check()
	}
	if err == nil && !p.order.Valid() {
		err = relaywire.ErrRegistration
	}
	if err != nil {
		p.Discard()
		return nil, none, err
	}
	return p, none, nil
}

func (p *RelayRegistration) invitation(
	id attest.PublicIdentity, service [32]byte,
) error {
	fp, err := id.DeploymentFingerprint()
	if err != nil {
		return err
	}
	x := p.x
	address := x.target.address
	if o := x.setup.advertised; o.revision != nil {
		address, err = o.address(x.wire, x.setup.store, x.target.ref, id)
		if err != nil {
			return err
		}
	}
	ep, err := address.Shared(fp)
	if err != nil {
		return err
	}
	s := x.setup
	s.mu.Lock()
	defer s.mu.Unlock()
	link := s.link
	if s.expiry != 0 {
		self, err := s.store.key.Identity().PeerFingerprint()
		if err != nil {
			return err
		}
		link, err = invitation.IssueRelay(time.Now(), s.expiry, ep, self)
		if err != nil {
			return err
		}
		p.offer.link = link
	}
	p.order, p.offer.window, err = link.Open(time.Now(), ep, id, service, x.Mode())
	return err
}

func (p *RelayRegistration) check() error {
	x := p.x
	s := x.setup.store
	if err := s.checkRelease(x.wire, p.permit, serviceaddr.Relay); err != nil {
		return err
	}
	if servicePathLost(x.setup.epoch) {
		return ErrGrant
	}
	if p.order.Use == relaywire.Once {
		_, err := p.offer.window.Until(time.Now())
		return err
	}
	return nil
}

// One serialized record-zero owner. Recheck after any callback and
// immediately before supplying the request to the record writer.
func (p *RelayRegistration) Request() (relaywire.Register, error) {
	if p == nil || p.sent || !p.order.Valid() {
		return relaywire.Register{}, ErrRequest
	}
	if err := p.check(); err != nil {
		return relaywire.Register{}, err
	}
	p.sent = true
	return p.order, nil
}

func (p *RelayRegistration) Discard() {
	if p != nil && p.x.setup != nil {
		p.x.setup.store.cancelRequest(p.x.setup.ticket)
		p.offer.link.Discard()
		p.order = relaywire.Register{}
	}
}

// Registered is the receipt time on the wire, before any pin write.
// The same setup budget and invitation clocks run through adoption.
func (p *RelayRegistration) Adopt(
	ack relaywire.Registered, at time.Time,
) (*RelayGrant, error) {
	if p == nil || p.x.setup == nil {
		return nil, ErrRequest
	}
	defer p.Discard()
	if !p.sent {
		return nil, ErrRequest
	}
	if err := p.order.Check(ack); err != nil {
		return nil, err
	}
	r := serviceRegistered{at: at}
	if ack.Use == relaywire.Once {
		o := &p.offer
		if err := o.window.Bind(at, ack.Instance, ack.Expiry); err != nil {
			return nil, err
		}
		end, err := o.window.Until(time.Now())
		if err != nil {
			return nil, err
		}
		o.instance, o.expiry, o.end = ack.Instance, ack.Expiry, end
		r.offer = invitation.Acceptance{
			Until: end, Expiry: ack.Expiry, Instance: ack.Instance,
		}
	}
	s := p.x.setup
	g, err := s.store.adoptRelay(p.permit, r)
	if err != nil {
		return nil, err
	}
	s.store.mu.Lock()
	auth := s.store.trust.live[g]
	s.store.mu.Unlock()
	if auth == nil {
		return nil, ErrGrant
	}
	rev := auth.current
	s.mu.Lock()
	s.origin = RelayOrigin{&rev}
	s.mu.Unlock()
	active := &RelayGrant{
		store: s.store, grant: g, lost: p.permit.pathDone, registered: at,
		inviter: s.inviter, mode: p.order.Mode, use: p.order.Use,
	}
	if p.order.Mode == relaywire.Create && p.order.Use == relaywire.Once {
		active.offer = p.offer
		p.offer = relayOffer{}
	}
	return active, nil
}

// The live grant has its own cancellation signal. The setup context
// terminates on successful adoption and is never used for traffic.
type RelayGrant struct {
	brokerSecret
	store      *profileStore
	grant      *serviceGrant
	lost       <-chan struct{}
	registered time.Time
	offer      relayOffer
	inviter    [32]byte
	mu         sync.Mutex
	mode       relaywire.Mode
	use        relaywire.Use
}

func (g *RelayGrant) Done() <-chan struct{} { return g.grant.done }
func (g *RelayGrant) Registered() time.Time { return g.registered }
func (g *RelayGrant) Mode() relaywire.Mode  { return g.mode }
func (g *RelayGrant) Use() relaywire.Use    { return g.use }
func (g *RelayGrant) Inviter() ([32]byte, bool) {
	return g.inviter, g.mode == relaywire.Join && g.use == relaywire.Once
}

func (g *RelayGrant) Check() (time.Time, error) {
	g.store.trust.gate.RLock()
	defer g.store.trust.gate.RUnlock()
	now := time.Now()
	if servicePathLost(g.lost) || servicePathLost(g.grant.done) {
		return time.Time{}, ErrGrant
	}
	return now, nil
}

func (g *RelayGrant) Close() {
	g.store.dropGrant(g.grant)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.offer.link.Discard()
	g.offer = relayOffer{}
}

func (g *RelayGrant) OfferEnd() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.offer.end
}

func (g *RelayGrant) Share() (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now, err := g.Check()
	if err != nil {
		return "", err
	}
	o := g.offer
	return o.link.Share(now, o.window, o.instance, o.expiry)
}

// Accept exactly one authenticated Matched on the waiting listener.
// Its receipt immediately starts peer admission, even with no Message.
func (g *RelayGrant) Matched(
	m relaywire.Matched,
) (time.Time, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now, err := g.Check()
	if err != nil {
		return time.Time{}, err
	}
	o := g.offer
	g.offer = relayOffer{}
	defer o.link.Discard()
	if m.MatchID == [16]byte{} || m.Instance != o.instance ||
		m.Expiry != o.expiry || o.end.IsZero() {
		return time.Time{}, invitation.ErrAcceptance
	}
	if _, err = o.window.Until(now); err != nil {
		return time.Time{}, err
	}
	return now, nil
}
