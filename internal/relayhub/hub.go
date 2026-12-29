// Package relayhub switches opaque RFC009 peer frames between two
// authenticated relay legs. A registration and a stream have different
// lifetimes. Only the waiting registration is addressable by token.
package relayhub

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/relaywire"
)

const dialerGrace = 10 * time.Second

var (
	ErrLimits = errors.New("invalid relay limits")
	ErrClosed = errors.New("relay leg closed")
	ErrQueue  = errors.New("relay queue full")
)

// TTLSecs bounds waiting. SessionSecs starts at join, with zero
// indicating no paired lifetime limit. Queue is per direction.
type Limits struct {
	Sessions, Queue      int
	TTLSecs, SessionSecs uint32
}

type Hub struct {
	waiting map[relaywire.Token]*session
	live    map[*session]struct{}
	ids     map[[16]byte]struct{}
	limits  Limits
	mu      sync.Mutex
	closed  bool
}

func New(l Limits) (*Hub, error) {
	if l.Sessions < 1 || l.Queue < 1 || l.TTLSecs == 0 {
		return nil, ErrLimits
	}
	return &Hub{
		limits:  l,
		waiting: make(map[relaywire.Token]*session),
		live:    make(map[*session]struct{}),
		ids:     make(map[[16]byte]struct{}),
	}, nil
}

// SessionCount includes waiting and joined sessions under the same
// capacity limit. The health endpoint never receives a token or ID.
func (h *Hub) SessionCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.live)
}

func (h *Hub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for s := range h.live {
		s.close()
	}
}

// Register runs once per authenticated record zero. The caller must
// write the returned reply first, then drain the leg with Next. No
// carrier I/O, random generation or blocking send holds the hub lock.
func (h *Hub) Register(
	ctx context.Context, r relaywire.Register,
) (*Leg, relaywire.Frame, error) {
	receipt := time.Now()
	if !r.Valid() {
		return refuse(relaywire.BadRegister)
	}
	ttl := time.Duration(h.limits.TTLSecs) * time.Second
	end := receipt.Add(ttl)
	var offer invitation.Offer
	var id [16]byte
	if r.Use == relaywire.Once {
		if r.Mode == relaywire.Create {
			var err error
			offer, err = invitation.Issue(receipt, r.Created, r.Expiry, ttl, end)
			if errors.Is(err, invitation.ErrExpired) {
				return refuse(relaywire.Expired)
			}
			if err != nil {
				return refuse(relaywire.BadRegister)
			}
		} else {
			rand.Read(id[:])
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	if h.closed {
		return nil, nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if d, ok := ctx.Deadline(); ok && !now.Before(d) {
		return nil, nil, context.DeadlineExceeded
	}
	ack := relaywire.Registered{
		Token: r.Token, Use: r.Use, SessionTTL: h.limits.SessionSecs,
	}
	s := h.waiting[r.Token]
	if s != nil && !s.current(now) {
		if r.Mode == relaywire.Join {
			return refuse(relaywire.Expired)
		}
		s = nil
	}
	if r.Mode == relaywire.Create {
		if len(h.live) >= h.limits.Sessions {
			return refuse(relaywire.Full)
		}
		if s != nil {
			return refuse(relaywire.InUse)
		}
		if !now.Before(end) {
			return refuse(relaywire.Expired)
		}
		if r.Use == relaywire.Once {
			accepted, err := offer.At(now)
			if err != nil {
				return refuse(relaywire.Expired)
			}
			end, ack.Expiry = accepted.Until, accepted.Expiry
			ack.Instance = accepted.Instance
			if !h.reserve(ack.Instance) {
				return refuse(relaywire.Full)
			}
		}
		s = &session{hub: h, token: r.Token, offer: offer,
			instance: ack.Instance, waitingUntil: end}
		h.waiting[r.Token], h.live[s] = s, struct{}{}
		s.listener = s.newLeg()
		s.arm()
		ack.TTL = remaining(end, now)
		return s.listener, ack, nil
	}
	if s == nil {
		return refuse(relaywire.NotFound)
	}
	return s.join(now, r, ack, id)
}

func (s *session) join(
	now time.Time, r relaywire.Register, ack relaywire.Registered, id [16]byte,
) (*Leg, relaywire.Frame, error) {
	once := s.instance != ([16]byte{})
	if once != (r.Use == relaywire.Once) {
		return refuse(relaywire.Invalid)
	}
	if once {
		if s.offer.CheckDial(now, r.Created, r.Expiry, r.Instance) != nil {
			return refuse(relaywire.Invalid)
		}
		if !s.hub.reserve(id) {
			return refuse(relaywire.Full)
		}
		s.match = id
		ack.Instance, ack.Expiry = r.Instance, r.Expiry
		m := relaywire.Matched{Instance: r.Instance, Expiry: r.Expiry, MatchID: id}
		if !s.listener.enqueue(m) {
			s.close()
			return refuse(relaywire.Full)
		}
		s.detach()
	} else {
		if s.dialer != nil {
			if now.Before(s.replaceAt) {
				return refuse(relaywire.InUse)
			}
			s.dialer.stop()
		}
		s.replaceAt = now.Add(dialerGrace)
	}
	ack.TTL = remaining(s.waitingUntil, now)
	s.dialer = s.newLeg()
	if secs := s.hub.limits.SessionSecs; secs != 0 {
		s.end = now.Add(time.Duration(secs) * time.Second)
	}
	s.arm()
	return s.dialer, ack, nil
}

func remaining(end, now time.Time) uint32 {
	return uint32(max(0, end.Sub(now)) / time.Second)
}

func (h *Hub) reserve(id [16]byte) bool {
	if _, ok := h.ids[id]; ok || id == ([16]byte{}) {
		return false
	}
	h.ids[id] = struct{}{}
	return true
}

func refuse(r relaywire.Reason) (*Leg, relaywire.Frame, error) {
	return nil, relaywire.Refused{Reason: r}, nil
}
