//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

var ErrBrokerAddress = errors.New("broker IPv4 resolution failed")

// Only the broker driver may supply verified wire events.
// No address or public identifier is a proof.
type Brokers struct{ store *profileStore }

type BrokerRole byte

const (
	Listen BrokerRole = iota + 1
	Dial
)

type BrokerTarget struct {
	Review       *ServiceReview
	Address      serviceaddr.Address
	Installation servicepin.Installation
	Role         BrokerRole
	Automatic    bool
}

func (t BrokerTarget) target() (serviceTarget, error) {
	k := t.Address.Key()
	if k.Transport() != serviceaddr.UDP {
		return serviceTarget{}, ErrServiceTrust
	}
	var op serviceOperation
	switch t.Role {
	case Listen:
		op = roleListen
	case Dial:
		op = roleDial
	default:
		return serviceTarget{}, ErrServiceTrust
	}
	return serviceTarget{
		address: t.Address, ref: t.Installation, role: serviceaddr.Broker,
		operation: op, automatic: t.Automatic,
	}, nil
}

type BrokerSetup struct {
	store   *profileStore
	ticket  *serviceTicket
	restart *brokerPredecessor
	trial   *brokerTrialLimit
}

type BrokerQuestion struct {
	store    *profileStore
	question serviceQuestion
}

func (b Brokers) Begin(
	ctx context.Context, target BrokerTarget,
	provisioned attest.PublicIdentity,
) (BrokerSetup, error) {
	if b.store == nil {
		return BrokerSetup{}, ErrOwner
	}
	t, err := target.target()
	if err != nil {
		return BrokerSetup{}, err
	}
	prior := provision{verified: expectation{pin: provisioned}}
	ticket, err := b.store.startService(ctx, t, prior)
	if err != nil {
		return BrokerSetup{}, err
	}
	if err := target.Review.bind(b.store, ticket); err != nil {
		return BrokerSetup{}, err
	}
	return BrokerSetup{store: b.store, ticket: ticket}, nil
}

func (b Brokers) Replace(
	ctx context.Context, target BrokerTarget,
	candidate attest.PublicIdentity,
) (BrokerQuestion, error) {
	if b.store == nil {
		return BrokerQuestion{}, ErrOwner
	}
	t, err := target.target()
	if err != nil {
		return BrokerQuestion{}, err
	}
	q, err := b.store.askReplacement(ctx, t, candidate)
	if err != nil {
		return BrokerQuestion{}, err
	}
	return BrokerQuestion{b.store, q}, nil
}

func (q BrokerQuestion) Candidate() attest.PublicIdentity {
	return q.question.candidate
}

func (q BrokerQuestion) Cancel() {
	if q.store != nil {
		q.store.cancelRequest(q.question.ticket)
	}
}

func (b Brokers) Approve(
	q BrokerQuestion, compared attest.PublicIdentity,
) (BrokerSetup, error) {
	if b.store == nil || b.store != q.store {
		return BrokerSetup{}, ErrOwner
	}
	ticket, err := b.store.approveService(q.question, compared)
	if err != nil {
		return BrokerSetup{}, err
	}
	return BrokerSetup{store: b.store, ticket: ticket}, nil
}

func (x BrokerSetup) Cancel() {
	if x.store != nil {
		x.store.cancelRequest(x.ticket)
	}
}

// The authenticated observed self address is added separately at
// confirmation. Both physical endpoint addresses stay fixed.
type BrokerAttempt struct {
	Local, Remote netip.AddrPort
	Socket        uint64
	Attempt       [16]byte
	Role          BrokerRole
}

type BrokerExchange struct {
	setup    BrokerSetup
	pathDone <-chan struct{}
	wire     context.Context
	attempt  BrokerAttempt
	target   serviceTarget
}

// Preserve the canonical service key for pins and registration. A
// DNS answer selects only the physical destination of this ticket.
func (x BrokerSetup) Resolve() (netip.AddrPort, error) {
	return x.resolve(net.DefaultResolver.LookupNetIP)
}

type lookupBrokerIP func(context.Context, string, string) ([]netip.Addr, error)

func (x BrokerSetup) resolve(
	lookup lookupBrokerIP,
) (netip.AddrPort, error) {
	var zero netip.AddrPort
	s := x.store
	if s == nil {
		return zero, ErrOwner
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.trust.pending[x.ticket]
	if p == nil || p.phase != handshake || p.pathDone != nil ||
		p.target.role != serviceaddr.Broker || p.action == 0 ||
		p.want.pin == (attest.PublicIdentity{}) {
		return zero, ErrRequest
	}
	check := func() error {
		if s.trust.pending[x.ticket] != p || p.pathDone != nil {
			return ErrRequest
		}
		if err := x.trial.check(); err != nil {
			return err
		}
		return s.serviceCheck(p.ctx)
	}
	if err := check(); err != nil {
		return zero, err
	}
	if x.restart != nil {
		return x.restart.attempt.Remote, nil
	}
	if p.remote.IsValid() {
		return p.remote, nil
	}
	key := strings.TrimPrefix(p.target.address.Key().String(), "udp://")
	if ip, err := netip.ParseAddrPort(key); err == nil && ip.Addr().Is4() {
		return ip, nil
	}
	host, port, err := net.SplitHostPort(key)
	if err != nil {
		return zero, ErrServiceTrust
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return zero, ErrServiceTrust
	}
	// Neither caller nor resolver can extend the original setup budget.
	ctx := p.ctx
	s.mu.Unlock()
	ips, err := lookup(ctx, "ip4", host)
	s.mu.Lock()
	if failure := check(); failure != nil {
		return zero, failure
	}
	if p.remote.IsValid() {
		return p.remote, nil
	}
	if err != nil || len(ips) == 0 || !ips[0].Unmap().Is4() {
		s.retireRequest(x.ticket)
		return zero, ErrBrokerAddress
	}
	p.remote = netip.AddrPortFrom(ips[0].Unmap(), uint16(n))
	return p.remote, nil
}

func (x BrokerSetup) matchesRemote(
	p *servicePending, remote netip.AddrPort,
) bool {
	if !remote.Addr().Is4() || remote.Port() == 0 {
		return false
	}
	if x.restart != nil {
		return remote == x.restart.attempt.Remote
	}
	if p.remote.IsValid() {
		return remote == p.remote
	}
	return p.target.address.Key().String() == "udp://"+remote.String()
}

// Claim once, after generating the attempt and before sending Probe.
// Copies of the setup handle all address the same pending entry.
func (x BrokerSetup) Claim(
	a BrokerAttempt, lost <-chan struct{},
) (BrokerExchange, error) {
	var zero BrokerExchange
	s := x.store
	if s == nil {
		return zero, ErrOwner
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.trust.pending[x.ticket]
	if p == nil || p.phase != handshake || p.pathDone != nil {
		return zero, ErrRequest
	}
	if err := x.trial.check(); err != nil {
		s.retireRequest(x.ticket)
		return zero, err
	}
	t := p.target
	if !x.restart.accepts(a, lost) ||
		t.role != serviceaddr.Broker || lost == nil || servicePathLost(lost) ||
		a.Socket == 0 || a.Attempt == [16]byte{} ||
		!a.Local.Addr().Is4() || a.Local.Port() == 0 || a.Local == a.Remote ||
		!x.matchesRemote(p, a.Remote) ||
		(t.operation == roleDial && a.Role != Dial) ||
		(t.operation == roleListen && a.Role != Listen) {
		s.retireRequest(x.ticket)
		return zero, ErrServiceTrust
	}
	if err := s.serviceCheck(p.ctx); err != nil {
		s.retireRequest(x.ticket)
		return zero, err
	}
	p.pathDone = lost
	return BrokerExchange{
		setup: x, attempt: a, target: t, wire: p.ctx, pathDone: lost,
	}, nil
}

// WireContext ends with this ticket, including successful adoption.
// Do not use it as the prompt, operation or adopted channel context.
func (x BrokerExchange) WireContext() context.Context {
	return x.wire
}

func (x BrokerExchange) Done() <-chan struct{} {
	if x.setup.ticket == nil {
		return nil
	}
	return x.setup.ticket.done
}

func (x BrokerExchange) matches(a BrokerAttempt) bool {
	return x.setup.store != nil && a == x.attempt &&
		!servicePathLost(x.pathDone) && x.setup.trial.check() == nil
}

type BrokerConfirm struct {
	permit   servicePermit
	identity attest.PublicIdentity
	observed netip.AddrPort
	exchange BrokerExchange
}

// Proof receives the identity from the paused, verified setup only.
// Return either a local question with no setup rights or permission
// to send this attempt's Confirm, never both.
func (x BrokerExchange) Proof(
	a BrokerAttempt, id attest.PublicIdentity,
	observed netip.AddrPort,
) (BrokerConfirm, BrokerQuestion, error) {
	var zero BrokerConfirm
	var none BrokerQuestion
	if !x.matches(a) || !observed.Addr().Is4() || observed.Port() == 0 {
		return zero, none, ErrRequest
	}
	s, t := x.setup.store, x.setup.ticket
	q, err := s.proveService(t, serviceProof{
		setup: t, role: serviceaddr.Broker, identity: id,
	})
	if q.ticket != nil {
		return zero, BrokerQuestion{s, q}, err
	}
	if err != nil {
		return zero, none, err
	}
	permit, err := s.confirmBroker(t)
	if err != nil {
		return zero, none, err
	}
	if err := x.setup.trial.check(); err != nil {
		x.setup.Cancel()
		return zero, none, err
	}
	return BrokerConfirm{
		exchange: x, permit: permit, identity: id, observed: observed,
	}, none, nil
}

func (c BrokerConfirm) First() time.Time { return c.permit.at }

func (c BrokerConfirm) Check(
	ctx context.Context, a BrokerAttempt,
) error {
	if !c.exchange.matches(a) {
		return ErrRequest
	}
	s := c.exchange.setup.store
	if err := s.checkRelease(ctx, c.permit, serviceaddr.Broker); err != nil {
		return err
	}
	return c.exchange.setup.trial.check()
}

// The adapter derives this value from one authenticated Ready and
// the same retained setup. Age and idle are clamped whole seconds.
type BrokerChannel struct {
	Observed netip.AddrPort
	Identity attest.PublicIdentity
	First    time.Time
	BrokerAttempt
	Age, Idle, Records, Bytes uint64
	Channel                   [16]byte
}

type BrokerGrant struct {
	binding *brokerBinding
}

type brokerBinding struct {
	store     *profileStore
	grant     *serviceGrant
	previous  *serviceTicket
	target    serviceTarget
	channel   BrokerChannel
	trial     *brokerTrialLimit
	activated bool // protected by the store lock
}

func (c BrokerConfirm) Ready(
	ch BrokerChannel,
) (BrokerGrant, error) {
	var zero BrokerGrant
	x := c.exchange
	if !x.matches(ch.BrokerAttempt) || ch.Identity != c.identity ||
		ch.Observed != c.observed || ch.First != c.First() {
		return zero, ErrRequest
	}
	var previous *serviceTicket
	if old := x.setup.restart; old != nil {
		if ch.Channel == old.channel {
			x.setup.Cancel()
			return zero, ErrServiceTrust
		}
		previous = old.setup
	}
	if ch.Channel == [16]byte{} ||
		ch.Age == 0 || ch.Age > 3600 || ch.Idle == 0 || ch.Idle > 120 ||
		ch.Records == 0 || ch.Records > 1<<20 || ch.Bytes == 0 || ch.Bytes > 1<<30 {
		x.setup.Cancel()
		return zero, ErrServiceTrust
	}
	s := x.setup.store
	g, err := s.adoptBroker(c.permit, brokerReady{
		channel: ch.Channel, age: time.Duration(ch.Age) * time.Second,
		idle: time.Duration(ch.Idle) * time.Second,
	})
	if err != nil {
		return zero, err
	}
	if err := x.setup.trial.check(); err != nil {
		s.dropGrant(g)
		return zero, err
	}
	return BrokerGrant{&brokerBinding{
		store: s, grant: g, target: x.target, channel: ch,
		previous: previous, trial: x.setup.trial,
	}}, nil
}

func (g BrokerGrant) Done() <-chan struct{} {
	if g.binding == nil {
		return nil
	}
	return g.binding.grant.done
}

func (g BrokerGrant) Close() {
	if b := g.binding; b != nil {
		b.store.dropGrant(b.grant)
	}
}

// Only for the initial transfer into records. No activity has yet
// renewed the idle timer. Check again after waiting for the store.
// Active record use would additionally require the protocol owner's
// current key, idle and usage checks.
func (g BrokerGrant) ServiceID(
	ctx context.Context, ch BrokerChannel,
) ([32]byte, error) {
	b := g.binding
	if b == nil || b.channel != ch {
		return [32]byte{}, ErrGrant
	}
	b.store.mu.Lock()
	defer b.store.mu.Unlock()
	return b.initialID(ctx)
}

func (b *brokerBinding) initialID(ctx context.Context) ([32]byte, error) {
	if b.activated {
		return [32]byte{}, ErrGrant
	}
	end := b.channel.First.Add(time.Duration(b.channel.Idle) * time.Second)
	id, err := b.store.brokerIDLocked(ctx, b.grant, b.target)
	if err != nil {
		return [32]byte{}, err
	}
	if err := b.trial.check(); err != nil {
		b.store.retireGrant(b.grant)
		return [32]byte{}, err
	}
	if !time.Now().Before(end) {
		b.store.retireGrant(b.grant)
		return [32]byte{}, ErrGrant
	}
	return id, nil
}
