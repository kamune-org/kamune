package udppath

import (
	"crypto/subtle"
	"errors"
	"net"
	"net/netip"
	"slices"
)

var (
	ErrPolicy   = errors.New("udp path: invalid direct admission policy")
	ErrRevision = errors.New("udp path: inactive direct admission revision")
)

// A live stamp identifies one revision of one listener. Keep it nonempty
// for pointer identity. It contains neither the key nor the generation.
type stamp struct{ _ byte }

type phase uint8

const (
	admitting phase = iota
	preparing
	suspended
	installing
)

// policy is protected by Server.mu. Static listeners have a nil stamp
// and no controller. Their initial configuration cannot be replaced.
type policy struct {
	guard      DirectGuard
	stamp      *stamp
	generation [32]byte
	phase      phase
}

// Direct controls just one revision of a dedicated listener. A successful
// transition returns its successor and invalidates every previous copy.
// No operation authorizes a peer or makes a pairing decision.
type Direct struct {
	srv   *Server
	stamp *stamp
}

// NewFirstContact starts a dedicated unkeyed listener at the explicit
// request of the owner. A failed paired setup must never call it.
func NewFirstContact(
	pc net.PacketConn, cfg Config, peer netip.Addr,
) (*Server, Direct, error) {
	return newDirect(pc, cfg, peer, [32]byte{}, nil, DirectGuard{})
}

// NewPaired starts a dedicated listener for a confirmed, eligible pair.
// Use only RFC010's direct knock key for the current generation.
func NewPaired(
	pc net.PacketConn, cfg Config, peer netip.Addr,
	generation [32]byte, key []byte,
) (*Server, Direct, error) {
	if !validPair(generation, key) {
		return nil, Direct{}, ErrPolicy
	}
	return newDirect(pc, cfg, peer, generation, key, DirectGuard{})
}

// DirectGuard captures close-only signals before the first datagram.
// The worker and Accept check them synchronously under the path lock.
// Cleanup of the server can then run outside the caller's owner lock.
type DirectGuard struct {
	Owner, Pair, Listener <-chan struct{}
}

func (g DirectGuard) live() bool {
	select {
	case <-g.Owner:
	case <-g.Pair:
	case <-g.Listener:
	default:
		return true
	}
	return false
}

// NewBoundPair ties a paired listener to its original authority.
// A replacement must obtain a fresh guard and a fresh listener.
func (g DirectGuard) NewBoundPair(
	pc net.PacketConn, cfg Config, peer netip.Addr,
	generation [32]byte, key []byte,
) (*Server, Direct, error) {
	if g.Owner == nil || g.Pair == nil || g.Listener == nil ||
		!g.live() || !validPair(generation, key) {
		return nil, Direct{}, ErrPolicy
	}
	return newDirect(pc, cfg, peer, generation, key, g)
}

func validPair(generation [32]byte, key []byte) bool {
	var zero [32]byte
	return generation != zero && len(key) == knockKeyLen &&
		subtle.ConstantTimeCompare(key, zero[:]) == 0
}

func newDirect(
	pc net.PacketConn, cfg Config, peer netip.Addr,
	generation [32]byte, key []byte, guard DirectGuard,
) (*Server, Direct, error) {
	peer = peer.Unmap()
	if cfg.KnockKey != nil || checkTarget(netip.AddrPortFrom(peer, 1)) != nil {
		return nil, Direct{}, ErrPolicy
	}
	allow := cfg.Allow
	cfg.Allow = func(src netip.AddrPort) bool {
		return src.Addr() == peer && (allow == nil || allow(src))
	}
	cfg.KnockKey = key
	p := policy{stamp: new(stamp), generation: generation, guard: guard}
	s, err := newServer(pc, cfg, p)
	if err != nil {
		return nil, Direct{}, err
	}
	return s, Direct{s, p.stamp}, nil
}

// Permits checks a handed-off path at the original admission revision.
// Serialize the final check and publication with the pairing owner.
// Established chats continue independently of later policy changes.
func (d Direct) Permits(p *Path) bool {
	s := d.srv
	if s == nil || p == nil || p.entry == nil || p.entry.srv != s {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return d.currentLocked() && s.admitsLocked(d.stamp) &&
		p.entry.state == stateAccepted && s.liveLocked(p, d.stamp)
}

func (d Direct) currentLocked() bool {
	return d.stamp != nil && !d.srv.closing && d.srv.policy.stamp == d.stamp
}

func (s *Server) advanceLocked(next phase) Direct {
	s.policy.phase = next
	s.policy.stamp = new(stamp)
	return Direct{s, s.policy.stamp}
}

// PauseForCommit must precede publication of a pairing transaction.
// It and Suspend send pending paths' CLOSEs outside the table lock.
// Call without holding an owner lock across socket writes.
func (d Direct) PauseForCommit() (Direct, error) {
	return d.pause(preparing)
}

// Suspend stops new admissions for a confirmed pair until clearance,
// replacement or listener close. A suspension can never be aborted.
func (d Direct) Suspend() (Direct, error) {
	return d.pause(suspended)
}

func (d Direct) pause(next phase) (Direct, error) {
	s := d.srv
	if s == nil {
		return Direct{}, ErrRevision
	}
	s.mu.Lock()
	if !d.currentLocked() || s.policy.phase != admitting ||
		(next == suspended && s.knock == nil) {
		s.mu.Unlock()
		return Direct{}, ErrRevision
	}
	paused := s.advanceLocked(next)
	pending := s.detachPendingLocked()
	s.mu.Unlock()
	for _, p := range pending {
		p.close(reasonPolicy)
	}
	return paused, nil
}

// Abort restores the unchanged policy only after the owner knows no
// commit occurred and the previous policy is still authorized. Ambiguous
// outcomes must remain paused or close.
func (d Direct) Abort() (Direct, error) {
	s := d.srv
	if s == nil {
		return Direct{}, ErrRevision
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !d.currentLocked() || s.policy.phase != preparing {
		return Direct{}, ErrRevision
	}
	return s.advanceLocked(admitting), nil
}

// Resume requires explicit owner clearance of the suspended generation.
// An unverified connection or a timeout cannot clear suspension.
func (d Direct) Resume(
	generation [32]byte, key []byte,
) (Direct, error) {
	s := d.srv
	if s == nil {
		return Direct{}, ErrRevision
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !d.currentLocked() || s.policy.phase != suspended {
		return Direct{}, ErrRevision
	}
	if generation != s.policy.generation ||
		subtle.ConstantTimeCompare(key, s.knock) != 1 {
		return Direct{}, ErrPolicy
	}
	return s.advanceLocked(admitting), nil
}

// Install publishes a newly confirmed generation after a pause. The
// owner checks freshness against current and retained pairing state.
// Even a failed install rules out rollback. Only a corrected installation
// or closing the listener is then possible.
func (d Direct) Install(
	generation [32]byte, key []byte,
) (Direct, error) {
	s := d.srv
	if s == nil {
		return Direct{}, ErrRevision
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !d.currentLocked() || s.policy.phase == admitting {
		return Direct{}, ErrRevision
	}
	s.policy.phase = installing
	if !validPair(generation, key) || generation == s.policy.generation ||
		subtle.ConstantTimeCompare(key, s.knock) == 1 {
		return Direct{}, ErrPolicy
	}
	clear(s.knock)
	s.knock = slices.Clone(key)
	s.policy.generation = generation
	return s.advanceLocked(admitting), nil
}
