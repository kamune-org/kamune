package udppath

import (
	"net/netip"
	"time"
)

// All selections and claims run under Server.mu. Only the original
// HALF_OPEN path can bypass ambiguity, and only for an exact retry.
func (b *brokerAdmissions) candidate(
	ip netip.Addr, old *Path, now time.Time,
) *brokerMatch {
	b.expire(now)
	var found *brokerMatch
	for _, m := range b.live {
		if m.peer.Addr() != ip {
			continue
		}
		if old != nil {
			if old.entry.state == stateHalfOpen && m.claim == old {
				return m
			}
			continue
		}
		if found != nil || m.claim != nil {
			return nil
		}
		found = m
	}
	return found
}

func (s *Server) helloCookie(
	src netip.AddrPort, cid uint32,
) ([cookieLen]byte, *brokerMatch, bool) {
	if s.broker == nil {
		return makeCookie(s.secret, s.clk.Now(), cid, src), nil, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clk.Now()
	m := s.broker.candidate(src.Addr(), nil, now)
	if m == nil {
		s.stats.Filtered.Add(1)
		return [cookieLen]byte{}, nil, false
	}
	return makeCookie(m.secret[:], now, cid, src), m, true
}

// Check just one secret. Never read it outside the lock or fall back
// to another entry on a failure.
func (s *Server) initCookie(
	key initKey, msg initMsg,
) (*brokerMatch, bool) {
	if s.broker == nil {
		if !validCookie(s.secret, msg.cookie, key.cid, key.src, s.clk.Now()) {
			s.stats.BadCookie.Add(1)
			return nil, false
		}
		return nil, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clk.Now()
	old := s.byInit[key]
	m := s.broker.candidate(key.src.Addr(), old, now)
	if m == nil {
		s.stats.Filtered.Add(1)
		return nil, false
	}
	if !validCookie(m.secret[:], msg.cookie, key.cid, key.src, now) ||
		(old != nil && m.cookie != msg.cookie) {
		s.stats.BadCookie.Add(1)
		return nil, false
	}
	return m, true
}

// Reserve history at insertion, including for paths that remain queued
// or accepted long after the match has retired. An eviction converts
// a live reservation into history and cannot free a slot.
func (s *Server) canClaimLocked(
	key initKey, match *brokerMatch, cookie [cookieLen]byte, now time.Time,
) bool {
	b := s.broker
	if match == nil || b.candidate(key.src.Addr(), nil, now) != match ||
		!validCookie(match.secret[:], cookie, key.cid, key.src, now) {
		return false
	}
	if _, retired := b.retired[key]; retired || s.byInit[key] != nil {
		return false
	}
	if len(b.retired)+len(s.byInit) >= brokerKeys {
		s.stats.PathsFull.Add(1)
		return false
	}
	return true
}

func (s *Server) brokerReplyLocked(
	src netip.AddrPort, p *Path, match *brokerMatch,
) bool {
	if s.broker == nil {
		return true
	}
	now := s.clk.Now()
	if match == nil || s.broker.candidate(src.Addr(), p, now) != match {
		return false
	}
	return p == nil || (!p.entry.expired(now) &&
		validCookie(match.secret[:], match.cookie, p.cid, src, now))
}

func (b *brokerAdmissions) release(p *Path) {
	for _, m := range b.live {
		if m.claim == p {
			b.retire(m)
			return
		}
	}
}

func (b *brokerAdmissions) sweep(now time.Time) {
	if !b.expire(now) {
		return
	}
	for key, removed := range b.retired {
		if now.Sub(removed) >= brokerRetention &&
			now.Round(0).Sub(removed.Round(0)) >= brokerRetention {
			delete(b.retired, key)
		}
	}
}

func (b *brokerAdmissions) stop() {
	for _, m := range b.live {
		m.discard()
	}
	b.live = nil
	clear(b.retired)
}
