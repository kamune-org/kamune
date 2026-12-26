package broker

import (
	"bytes"
	"crypto/hmac"
	"crypto/hpke"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/clock"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

const (
	v3SetupBudget      = 10 * time.Second
	v3MaxSends         = 3
	v3Complete    byte = 0xff
)

var (
	errV3Retries   = errors.New("broker flight exhausted")
	errV3Candidate = errors.New("broker verification required")
)

// One local socket generation and one remote IPv4 endpoint. The
// observed (possibly NAT-mapped) address is separately bound in B.
type v3Route struct {
	local, remote netip.AddrPort
	socket        uint64
}

type v3Reservation struct {
	clock  clock.Clock
	route  v3Route
	limits v3Limits
	budget time.Duration
}

// Only the test driver supplies a prior approval and an exclusive
// reservation. There is no live enrollment or channel installation here.
type v3Approval struct {
	v3Redacted
	pin         attest.PublicIdentity
	route       v3Route
	constraint  [32]byte
	constrained bool
}

func (a v3Approval) check(route v3Route, id attest.PublicIdentity) error {
	if a.route != route {
		return errV3Trust
	}
	if a.constrained {
		fp, err := id.DeploymentFingerprint()
		if err != nil || fp != a.constraint {
			return errV3Trust
		}
	}
	if a.pin == (attest.PublicIdentity{}) {
		return errV3Candidate
	}
	if a.pin != id {
		return errV3Trust
	}
	return nil
}

type v3Attempt struct {
	v3Redacted
	state *v3Setup
}

type v3Setup struct {
	v3Redacted
	v3Reservation
	start, last, timeZero time.Time
	clientKey             hpke.PrivateKey
	cookies               *v3Cookies
	signer                peercred.BrokerSigner
	pending               *v3Pending
	peer                  attest.PublicIdentity
	client                []byte
	flight                [][]byte
	approval              v3Approval
	in                    v3Assembly
	id, channel           v3ID
	mu                    sync.Mutex
	expect                byte
	sends                 int
}

// The grants used below are provided by a test-only single-slot owner.
// Before multi-attempt use the service must also reserve the attempt ID,
// unique channel ID, work, reply bytes and duplicate history globally.
func (r v3Reservation) reserve() (*v3Setup, error) {
	if r.clock == nil || r.budget <= 0 || r.budget > v3SetupBudget {
		return nil, errV3Clock
	}
	if _, err := addressV3(r.route.local); err != nil {
		return nil, err
	}
	if _, err := addressV3(r.route.remote); err != nil {
		return nil, err
	}
	if r.route.socket == 0 {
		return nil, errV3Source
	}
	limits, err := r.limits.clamp(capsV3())
	if err != nil {
		return nil, err
	}
	r.limits = limits
	now := r.clock.Now()
	if now.IsZero() {
		return nil, errV3Clock
	}
	return &v3Setup{v3Reservation: r, start: now, last: now}, nil
}

func beginV3(
	r v3Reservation, approval v3Approval,
) (v3Attempt, [][]byte, error) {
	s, err := r.reserve()
	if err != nil {
		return v3Attempt{}, nil, err
	}
	if approval.route != r.route {
		return v3Attempt{}, nil, errV3Trust
	}
	s.id, err = randomIDV3()
	if err != nil {
		return v3Attempt{}, nil, err
	}
	s.client, s.clientKey, err = offerV3(s.id)
	if err != nil {
		return v3Attempt{}, nil, err
	}
	s.approval = approval
	p := probeV3(s.id, commitmentV3(s.client))
	s.in = v3Assembly{source: r.route.remote, id: s.id, kind: v3Server,
		challenge: v3Challenge{p: p}}
	s.setFlight(v3Cookie, [][]byte{p[:]})
	out, err := s.send()
	if err != nil {
		return v3Attempt{}, nil, err
	}
	return v3Attempt{state: s}, out, nil
}

// Reserve one expected attempt for a source. No message buffer is
// allocated until its first fragment passes the cookie check. The
// service must not allocate slots simply on receipt of a Probe.
func awaitV3(
	r v3Reservation, id, channel v3ID, cookies *v3Cookies,
	signer peercred.BrokerSigner,
) (v3Attempt, error) {
	if id == (v3ID{}) || channel == (v3ID{}) || cookies == nil {
		return v3Attempt{}, errV3Flight
	}
	s, err := r.reserve()
	if err != nil {
		return v3Attempt{}, err
	}
	s.id, s.channel = id, channel
	s.cookies, s.signer = cookies, signer
	s.in = v3Assembly{source: r.route.remote, id: id, kind: v3Client}
	s.expect = v3Client
	return v3Attempt{state: s}, nil
}

func (s *v3Setup) discard() {
	s.pending.discard()
	s.pending, s.clientKey, s.client = nil, nil, nil
	s.cookies, s.signer = nil, peercred.BrokerSigner{}
	s.in, s.approval = v3Assembly{}, v3Approval{}
	s.peer = attest.PublicIdentity{}
	s.flight = nil
	s.expect = 0
}

func (a v3Attempt) close() {
	if s := a.state; s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.discard()
	}
}

func (s *v3Setup) check() error {
	if s.expect == 0 {
		return errV3Closed
	}
	now := s.clock.Now()
	if now.Before(s.last) || now.Sub(s.start) >= s.budget ||
		!s.timeZero.IsZero() && !s.limits.live(s.timeZero, s.timeZero, now) {
		s.discard()
		return errV3Expired
	}
	s.last = now
	return nil
}

func (s *v3Setup) setFlight(next byte, wire [][]byte) {
	s.expect, s.flight, s.sends = next, wire, 0
}

// Handoff is transmission for the test driver. Each retry returns
// detached copies of the original whole flight within the same budget.
func (s *v3Setup) send() ([][]byte, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	if len(s.flight) == 0 {
		return nil, errV3Flight
	}
	if s.sends >= v3MaxSends {
		return nil, errV3Retries
	}
	raw := make([][]byte, len(s.flight))
	for i, f := range s.flight {
		raw[i] = bytes.Clone(f)
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	if s.sends == 0 && (s.expect == v3Ready || s.expect == v3Complete) {
		s.timeZero = s.last
	}
	s.sends++
	return raw, nil
}

func (a v3Attempt) retry() ([][]byte, error) {
	s := a.state
	if s == nil {
		return nil, errV3Closed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.send()
}

type v3Result struct {
	v3Redacted
	candidate attest.PublicIdentity
	wire      [][]byte
}

// feed never dispatches a credential, operation or service identifier.
// The only transitions out of setup are discovery without keys and a
// provisional state awaiting a separate atomic trust and admission gate.
func (a v3Attempt) feed(
	route v3Route, raw []byte,
) (v3Result, error) {
	s := a.state
	if s == nil {
		return v3Result{}, errV3Closed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return v3Result{}, err
	}
	if route != s.route {
		return v3Result{}, errV3Source
	}
	p, err := parseV3(raw)
	if err != nil {
		return v3Result{}, err
	}
	if p.id != s.id {
		return v3Result{}, errV3Flight
	}
	if s.expect == v3Complete {
		if p.kind == v3Confirm && len(s.flight) != 0 &&
			hmac.Equal(p.raw, s.pending.f[:]) {
			wire, err := s.send()
			return v3Result{wire: wire}, err
		}
		return v3Result{}, errV3Flight
	}
	if p.kind != s.expect {
		return v3Result{}, errV3Flight
	}
	if p.kind == v3Client || p.kind == v3Server {
		done, err := s.in.add(route.remote, p, s.cookies)
		if !done {
			if s.in.kind == 0 {
				s.discard()
			}
			return v3Result{}, err
		}
	}
	err = s.advance(p)
	if err != nil {
		var out v3Result
		if errors.Is(err, errV3Candidate) {
			if timing := s.check(); timing != nil {
				return v3Result{}, timing
			}
			out.candidate = s.peer
		}
		s.discard()
		return out, err
	}
	if s.expect == v3Complete && len(s.flight) == 0 {
		return v3Result{}, s.check()
	}
	wire, err := s.send()
	return v3Result{wire: wire}, err
}

func (s *v3Setup) advance(p v3Packet) error {
	switch p.kind {
	case v3Cookie:
		h := &s.in.challenge
		h.b = [v3CookieLen]byte(p.raw)
		wire, err := h.fragments(v3Client, s.client)
		if err != nil {
			return err
		}
		s.setFlight(v3Server, wire)
	case v3Client:
		h := s.in.challenge
		server, pending, err := s.in.answer(s.signer)
		s.cookies, s.signer = nil, peercred.BrokerSigner{}
		if err != nil {
			return err
		}
		s.pending = pending
		wire, err := h.fragments(v3Server, server)
		if err != nil {
			return err
		}
		s.setFlight(v3Confirm, wire)
	case v3Server:
		id, pending, err := s.in.verify(s.client, s.clientKey)
		s.client, s.clientKey = nil, nil
		if err != nil {
			return err
		}
		s.pending, s.peer = pending, id
		if err := s.approval.check(s.route, id); err != nil {
			return err
		}
		s.setFlight(v3Ready, [][]byte{pending.f[:]})
	case v3Confirm:
		wire, err := s.pending.seal(p.raw, s.channel, s.limits)
		if err != nil {
			return err
		}
		s.setFlight(v3Complete, [][]byte{wire})
	case v3Ready:
		channel, limits, err := s.pending.open(p, s.limits)
		if err != nil {
			return err
		}
		s.channel, s.limits = channel, limits
		s.setFlight(v3Complete, nil)
	default:
		return errV3Flight
	}
	return nil
}
