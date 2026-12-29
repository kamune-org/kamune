//go:build kamune_v3_integration

package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

var ErrV3BrokerAddress = errors.New("broker IPv4 resolution failed")

// Only the tagged broker test driver may supply verified wire events.
// No test credential, address or public identifier is a proof.
type V3TestBrokers struct{ store *v3Store }

type V3TestBrokerRole byte

const (
	V3TestListen V3TestBrokerRole = iota + 1
	V3TestDial
)

type V3TestBrokerTarget struct {
	Review       *V3TestServiceReview
	Address      serviceaddr.Address
	Installation servicepin.Installation
	Role         V3TestBrokerRole
	Automatic    bool
}

func (t V3TestBrokerTarget) target() (v3ServiceTarget, error) {
	k := t.Address.Key()
	if k.Transport() != serviceaddr.UDP {
		return v3ServiceTarget{}, ErrV3ServiceTrust
	}
	var op v3Operation
	switch t.Role {
	case V3TestListen:
		op = v3Listen
	case V3TestDial:
		op = v3Dial
	default:
		return v3ServiceTarget{}, ErrV3ServiceTrust
	}
	return v3ServiceTarget{
		address: t.Address, ref: t.Installation, role: serviceaddr.Broker,
		operation: op, automatic: t.Automatic,
	}, nil
}

type V3TestBrokerSetup struct {
	store   *v3Store
	ticket  *v3Ticket
	restart *testBrokerPredecessor
	trial   *testBrokerTrialLimit
}

type V3TestBrokerQuestion struct {
	store    *v3Store
	question v3Question
}

func (b V3TestBrokers) Begin(
	ctx context.Context, target V3TestBrokerTarget,
	provisioned attest.PublicIdentity,
) (V3TestBrokerSetup, error) {
	if !testing.Testing() || b.store == nil {
		return V3TestBrokerSetup{}, ErrV3TestOnly
	}
	t, err := target.target()
	if err != nil {
		return V3TestBrokerSetup{}, err
	}
	prior := v3Provision{verified: v3Expectation{pin: provisioned}}
	ticket, err := b.store.startService(ctx, t, prior)
	if err != nil {
		return V3TestBrokerSetup{}, err
	}
	if err := target.Review.bind(b.store, ticket); err != nil {
		return V3TestBrokerSetup{}, err
	}
	return V3TestBrokerSetup{store: b.store, ticket: ticket}, nil
}

func (b V3TestBrokers) Replace(
	ctx context.Context, target V3TestBrokerTarget,
	candidate attest.PublicIdentity,
) (V3TestBrokerQuestion, error) {
	if !testing.Testing() || b.store == nil {
		return V3TestBrokerQuestion{}, ErrV3TestOnly
	}
	t, err := target.target()
	if err != nil {
		return V3TestBrokerQuestion{}, err
	}
	q, err := b.store.askReplacement(ctx, t, candidate)
	if err != nil {
		return V3TestBrokerQuestion{}, err
	}
	return V3TestBrokerQuestion{b.store, q}, nil
}

func (q V3TestBrokerQuestion) Candidate() attest.PublicIdentity {
	return q.question.candidate
}

func (q V3TestBrokerQuestion) Cancel() {
	if q.store != nil {
		q.store.cancelRequest(q.question.ticket)
	}
}

func (b V3TestBrokers) Approve(
	q V3TestBrokerQuestion, compared attest.PublicIdentity,
) (V3TestBrokerSetup, error) {
	if !testing.Testing() || b.store == nil || b.store != q.store {
		return V3TestBrokerSetup{}, ErrV3TestOnly
	}
	ticket, err := b.store.approveService(q.question, compared)
	if err != nil {
		return V3TestBrokerSetup{}, err
	}
	return V3TestBrokerSetup{store: b.store, ticket: ticket}, nil
}

func (x V3TestBrokerSetup) Cancel() {
	if x.store != nil {
		x.store.cancelRequest(x.ticket)
	}
}

// The authenticated observed self address is added separately at
// confirmation. Both physical endpoint addresses stay fixed.
type V3TestBrokerAttempt struct {
	Local, Remote netip.AddrPort
	Socket        uint64
	Attempt       [16]byte
	Role          V3TestBrokerRole
}

type V3TestBrokerExchange struct {
	setup    V3TestBrokerSetup
	pathDone <-chan struct{}
	wire     context.Context
	attempt  V3TestBrokerAttempt
	target   v3ServiceTarget
}

// Preserve the canonical service key for pins and registration. A
// DNS answer selects only the physical destination of this ticket.
func (x V3TestBrokerSetup) Resolve() (netip.AddrPort, error) {
	return x.resolve(net.DefaultResolver.LookupNetIP)
}

type lookupBrokerIP func(context.Context, string, string) ([]netip.Addr, error)

func (x V3TestBrokerSetup) resolve(
	lookup lookupBrokerIP,
) (netip.AddrPort, error) {
	var zero netip.AddrPort
	s := x.store
	if !testing.Testing() || s == nil {
		return zero, ErrV3TestOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.trust.pending[x.ticket]
	if p == nil || p.phase != v3Handshake || p.pathDone != nil ||
		p.target.role != serviceaddr.Broker || p.action == 0 ||
		p.want.pin == (attest.PublicIdentity{}) {
		return zero, ErrV3Request
	}
	check := func() error {
		if s.trust.pending[x.ticket] != p || p.pathDone != nil {
			return ErrV3Request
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
		return zero, ErrV3ServiceTrust
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return zero, ErrV3ServiceTrust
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
		return zero, ErrV3BrokerAddress
	}
	p.remote = netip.AddrPortFrom(ips[0].Unmap(), uint16(n))
	return p.remote, nil
}

func (x V3TestBrokerSetup) matchesRemote(
	p *v3Pending, remote netip.AddrPort,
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
func (x V3TestBrokerSetup) Claim(
	a V3TestBrokerAttempt, lost <-chan struct{},
) (V3TestBrokerExchange, error) {
	var zero V3TestBrokerExchange
	s := x.store
	if !testing.Testing() || s == nil {
		return zero, ErrV3TestOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.trust.pending[x.ticket]
	if p == nil || p.phase != v3Handshake || p.pathDone != nil {
		return zero, ErrV3Request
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
		(t.operation == v3Dial && a.Role != V3TestDial) ||
		(t.operation == v3Listen && a.Role != V3TestListen) {
		s.retireRequest(x.ticket)
		return zero, ErrV3ServiceTrust
	}
	if err := s.serviceCheck(p.ctx); err != nil {
		s.retireRequest(x.ticket)
		return zero, err
	}
	p.pathDone = lost
	return V3TestBrokerExchange{
		setup: x, attempt: a, target: t, wire: p.ctx, pathDone: lost,
	}, nil
}

// WireContext ends with this ticket, including successful adoption.
// Do not use it as the prompt, operation or adopted channel context.
func (x V3TestBrokerExchange) WireContext() context.Context {
	return x.wire
}

func (x V3TestBrokerExchange) Done() <-chan struct{} {
	if x.setup.ticket == nil {
		return nil
	}
	return x.setup.ticket.done
}

func (x V3TestBrokerExchange) matches(a V3TestBrokerAttempt) bool {
	return testing.Testing() && x.setup.store != nil && a == x.attempt &&
		!servicePathLost(x.pathDone) && x.setup.trial.check() == nil
}

type V3TestBrokerConfirm struct {
	permit   v3Permit
	identity attest.PublicIdentity
	observed netip.AddrPort
	exchange V3TestBrokerExchange
}

// Proof receives the identity from the paused, verified setup only.
// Return either a local question with no setup rights or permission
// to send this attempt's Confirm, never both.
func (x V3TestBrokerExchange) Proof(
	a V3TestBrokerAttempt, id attest.PublicIdentity,
	observed netip.AddrPort,
) (V3TestBrokerConfirm, V3TestBrokerQuestion, error) {
	var zero V3TestBrokerConfirm
	var none V3TestBrokerQuestion
	if !x.matches(a) || !observed.Addr().Is4() || observed.Port() == 0 {
		return zero, none, ErrV3Request
	}
	s, t := x.setup.store, x.setup.ticket
	q, err := s.proveService(t, v3Proof{
		setup: t, role: serviceaddr.Broker, identity: id,
	})
	if q.ticket != nil {
		return zero, V3TestBrokerQuestion{s, q}, err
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
	return V3TestBrokerConfirm{
		exchange: x, permit: permit, identity: id, observed: observed,
	}, none, nil
}

func (c V3TestBrokerConfirm) First() time.Time { return c.permit.at }

func (c V3TestBrokerConfirm) Check(
	ctx context.Context, a V3TestBrokerAttempt,
) error {
	if !c.exchange.matches(a) {
		return ErrV3Request
	}
	s := c.exchange.setup.store
	if err := s.checkRelease(ctx, c.permit, serviceaddr.Broker); err != nil {
		return err
	}
	return c.exchange.setup.trial.check()
}

// The adapter derives this value from one authenticated Ready and
// the same retained setup. Age and idle are clamped whole seconds.
type V3TestBrokerChannel struct {
	Observed netip.AddrPort
	Identity attest.PublicIdentity
	First    time.Time
	V3TestBrokerAttempt
	Age, Idle, Records, Bytes uint64
	Channel                   [16]byte
}

type V3TestBrokerGrant struct {
	binding *testBrokerBinding
}

type testBrokerBinding struct {
	store     *v3Store
	grant     *v3Grant
	previous  *v3Ticket
	target    v3ServiceTarget
	channel   V3TestBrokerChannel
	trial     *testBrokerTrialLimit
	activated bool // protected by the store lock
}

func (c V3TestBrokerConfirm) Ready(
	ch V3TestBrokerChannel,
) (V3TestBrokerGrant, error) {
	var zero V3TestBrokerGrant
	x := c.exchange
	if !x.matches(ch.V3TestBrokerAttempt) || ch.Identity != c.identity ||
		ch.Observed != c.observed || ch.First != c.First() {
		return zero, ErrV3Request
	}
	var previous *v3Ticket
	if old := x.setup.restart; old != nil {
		if ch.Channel == old.channel {
			x.setup.Cancel()
			return zero, ErrV3ServiceTrust
		}
		previous = old.setup
	}
	if ch.Channel == [16]byte{} ||
		ch.Age == 0 || ch.Age > 3600 || ch.Idle == 0 || ch.Idle > 120 ||
		ch.Records == 0 || ch.Records > 1<<20 || ch.Bytes == 0 || ch.Bytes > 1<<30 {
		x.setup.Cancel()
		return zero, ErrV3ServiceTrust
	}
	s := x.setup.store
	g, err := s.adoptBroker(c.permit, v3BrokerReady{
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
	return V3TestBrokerGrant{&testBrokerBinding{
		store: s, grant: g, target: x.target, channel: ch,
		previous: previous, trial: x.setup.trial,
	}}, nil
}

func (g V3TestBrokerGrant) Done() <-chan struct{} {
	if g.binding == nil {
		return nil
	}
	return g.binding.grant.done
}

func (g V3TestBrokerGrant) Close() {
	if b := g.binding; b != nil {
		b.store.dropGrant(b.grant)
	}
}

// Only for the initial transfer into records. No activity has yet
// renewed the idle timer. Check again after waiting for the store.
// Active record use would additionally require the protocol owner's
// current key, idle and usage checks.
func (g V3TestBrokerGrant) ServiceID(
	ctx context.Context, ch V3TestBrokerChannel,
) ([32]byte, error) {
	b := g.binding
	if !testing.Testing() || b == nil || b.channel != ch {
		return [32]byte{}, ErrV3Grant
	}
	b.store.mu.Lock()
	defer b.store.mu.Unlock()
	return b.initialID(ctx)
}

func (b *testBrokerBinding) initialID(ctx context.Context) ([32]byte, error) {
	if b.activated {
		return [32]byte{}, ErrV3Grant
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
		return [32]byte{}, ErrV3Grant
	}
	return id, nil
}
