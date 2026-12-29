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
	setupBudget      = 10 * time.Second
	maxSends         = 3
	paused      byte = 0xfe // local only, verified and waiting for trust
	complete    byte = 0xff
)

var (
	errRetries   = errors.New("broker flight exhausted")
	errCandidate = errors.New("broker verification required")
)

// One local socket generation and one remote IPv4 endpoint. The
// observed (possibly NAT-mapped) address is separately bound in B.
type wireRoute struct {
	local, remote netip.AddrPort
	socket        uint64
}

type setupReservation struct {
	clock  clock.Clock
	route  wireRoute
	limits channelLimits
	budget time.Duration
}

// A private attempt either uses a static fixture or stops immediately
// after proof verification for the separate test-only pin owner.
type setupApproval struct {
	redacted
	pin         attest.PublicIdentity
	route       wireRoute
	constraint  [32]byte
	constrained bool
	pause       bool
}

func (a setupApproval) check(route wireRoute, id attest.PublicIdentity) error {
	if a.pause || a.route != route {
		return errTrust
	}
	if a.constrained {
		fp, err := id.DeploymentFingerprint()
		if err != nil || fp != a.constraint {
			return errTrust
		}
	}
	if a.pin == (attest.PublicIdentity{}) {
		return errCandidate
	}
	if a.pin != id {
		return errTrust
	}
	return nil
}

type setupAttempt struct {
	redacted
	state *channelSetup
}

type channelSetup struct {
	redacted
	setupReservation
	start, last, timeZero time.Time
	clientKey             hpke.PrivateKey
	cookies               *cookieKeys
	signer                peercred.BrokerSigner
	pending               *setupPending
	peer                  attest.PublicIdentity
	client                []byte
	flight                [][]byte
	approval              setupApproval
	in                    assembly
	id, channel           wireID
	mu                    sync.Mutex
	expect                byte
	sends                 int
}

// The private service reserves attempt and channel IDs, work, cached
// bytes and duplicate history. Single-attempt tests provide one slot.
func (r setupReservation) reserve() (*channelSetup, error) {
	if r.clock == nil || r.budget <= 0 || r.budget > setupBudget {
		return nil, errClock
	}
	if _, err := address(r.route.local); err != nil {
		return nil, err
	}
	if _, err := address(r.route.remote); err != nil {
		return nil, err
	}
	if r.route.socket == 0 {
		return nil, errSource
	}
	limits, err := r.limits.clamp(testLimits())
	if err != nil {
		return nil, err
	}
	r.limits = limits
	now := r.clock.Now()
	if now.IsZero() {
		return nil, errClock
	}
	return &channelSetup{setupReservation: r, start: now, last: now}, nil
}

func begin(
	r setupReservation, approval setupApproval,
) (setupAttempt, [][]byte, error) {
	s, err := r.reserve()
	if err != nil {
		return setupAttempt{}, nil, err
	}
	if approval.route != r.route ||
		approval.pause && approval != (setupApproval{route: r.route, pause: true}) {
		return setupAttempt{}, nil, errTrust
	}
	s.id, err = randomID()
	if err != nil {
		return setupAttempt{}, nil, err
	}
	s.client, s.clientKey, err = offer(s.id)
	if err != nil {
		return setupAttempt{}, nil, err
	}
	s.approval = approval
	p := encodeProbe(s.id, commitment(s.client))
	s.in = assembly{source: r.route.remote, id: s.id, kind: kindServer,
		challenge: setupChallenge{p: p}}
	s.setFlight(kindCookie, [][]byte{p[:]})
	out, err := s.send()
	if err != nil {
		return setupAttempt{}, nil, err
	}
	return setupAttempt{state: s}, out, nil
}

// Reserve one expected attempt for a source. No message buffer is
// allocated until its first fragment passes the cookie check. The
// service must not allocate slots simply on receipt of a Probe.
func await(
	r setupReservation, id, channel wireID, cookies *cookieKeys,
	signer peercred.BrokerSigner,
) (setupAttempt, error) {
	if id == (wireID{}) || channel == (wireID{}) || cookies == nil {
		return setupAttempt{}, errFlight
	}
	s, err := r.reserve()
	if err != nil {
		return setupAttempt{}, err
	}
	s.id, s.channel = id, channel
	s.cookies, s.signer = cookies, signer
	s.in = assembly{source: r.route.remote, id: id, kind: kindClient}
	s.expect = kindClient
	return setupAttempt{state: s}, nil
}

func (s *channelSetup) discard() {
	s.pending.discard()
	s.pending, s.clientKey, s.client = nil, nil, nil
	s.cookies, s.signer = nil, peercred.BrokerSigner{}
	s.in, s.approval = assembly{}, setupApproval{}
	s.peer = attest.PublicIdentity{}
	s.flight = nil
	s.expect = 0
}

func (a setupAttempt) close() {
	if s := a.state; s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.discard()
	}
}

func (s *channelSetup) check() error {
	if s.expect == 0 {
		return errClosed
	}
	now := s.clock.Now()
	if now.Before(s.last) || now.Sub(s.start) >= s.budget ||
		!s.timeZero.IsZero() && !s.limits.live(s.timeZero, s.timeZero, now) {
		s.discard()
		return errExpired
	}
	s.last = now
	return nil
}

func (s *channelSetup) setFlight(next byte, wire [][]byte) {
	s.expect, s.flight, s.sends = next, wire, 0
}

// Handoff is transmission for the test driver. Each retry returns
// detached copies of the original whole flight within the same budget.
func (s *channelSetup) send() ([][]byte, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	if len(s.flight) == 0 {
		return nil, errFlight
	}
	if s.sends >= maxSends {
		return nil, errRetries
	}
	raw := make([][]byte, len(s.flight))
	for i, f := range s.flight {
		raw[i] = bytes.Clone(f)
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	// A resumed client keeps the permit's original Confirm time.
	if s.sends == 0 && s.timeZero.IsZero() &&
		(s.expect == kindReady || s.expect == complete) {
		s.timeZero = s.last
	}
	s.sends++
	return raw, nil
}

func (a setupAttempt) retry() ([][]byte, error) {
	s := a.state
	if s == nil {
		return nil, errClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.approval.pause && s.expect == kindReady {
		// Only the bound timer driver can authorize a Confirm retry.
		return nil, errFlight
	}
	return s.send()
}

type setupResult struct {
	redacted
	candidate attest.PublicIdentity
	wire      [][]byte
}

// feed never dispatches a credential, operation or service identifier.
// The only transitions out of setup are discovery without keys and a
// provisional state awaiting a separate atomic trust and admission gate.
func (a setupAttempt) feed(
	route wireRoute, raw []byte,
) (setupResult, error) {
	s := a.state
	if s == nil {
		return setupResult{}, errClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return setupResult{}, err
	}
	if route != s.route {
		return setupResult{}, errSource
	}
	if s.expect == paused {
		return setupResult{}, errFlight
	}
	p, err := parse(raw)
	if err != nil {
		return setupResult{}, err
	}
	if p.id != s.id {
		return setupResult{}, errFlight
	}
	if s.expect == complete {
		if p.kind == kindConfirm && len(s.flight) != 0 &&
			hmac.Equal(p.raw, s.pending.f[:]) {
			wire, err := s.send()
			return setupResult{wire: wire}, err
		}
		return setupResult{}, errFlight
	}
	if p.kind != s.expect {
		return setupResult{}, errFlight
	}
	if p.kind == kindClient || p.kind == kindServer {
		done, err := s.in.add(route.remote, p, s.cookies)
		if !done {
			if s.in.kind == 0 {
				s.discard()
			}
			return setupResult{}, err
		}
		if err := s.check(); err != nil {
			return setupResult{}, err
		}
	}
	err = s.advance(p)
	if err != nil {
		var out setupResult
		if errors.Is(err, errCandidate) {
			if timing := s.check(); timing != nil {
				return setupResult{}, timing
			}
			out.candidate = s.peer
		}
		s.discard()
		return out, err
	}
	if s.expect == paused || s.expect == complete && len(s.flight) == 0 {
		return setupResult{}, s.check()
	}
	wire, err := s.send()
	return setupResult{wire: wire}, err
}

func (s *channelSetup) advance(p wirePacket) error {
	switch p.kind {
	case kindCookie:
		h := &s.in.challenge
		h.b = [cookieLen]byte(p.raw)
		wire, err := h.fragments(kindClient, s.client)
		if err != nil {
			return err
		}
		s.setFlight(kindServer, wire)
	case kindClient:
		h := s.in.challenge
		server, pending, err := s.in.answer(s.signer)
		s.cookies, s.signer = nil, peercred.BrokerSigner{}
		if err != nil {
			return err
		}
		s.pending = pending
		wire, err := h.fragments(kindServer, server)
		if err != nil {
			return err
		}
		s.setFlight(kindConfirm, wire)
	case kindServer:
		id, pending, err := s.in.verify(s.client, s.clientKey)
		s.client, s.clientKey = nil, nil
		if err != nil {
			return err
		}
		s.pending, s.peer = pending, id
		if s.approval.pause {
			s.setFlight(paused, nil)
			return nil
		}
		if err := s.approval.check(s.route, id); err != nil {
			return err
		}
		s.setFlight(kindReady, [][]byte{pending.f[:]})
	case kindConfirm:
		wire, err := s.pending.seal(p.raw, s.channel, s.limits)
		if err != nil {
			return err
		}
		s.setFlight(complete, [][]byte{wire})
	case kindReady:
		channel, limits, err := s.pending.open(p, s.limits)
		if err != nil {
			return err
		}
		s.channel, s.limits = channel, limits
		s.setFlight(complete, nil)
	default:
		return errFlight
	}
	return nil
}
