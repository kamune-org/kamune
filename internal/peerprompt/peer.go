// Package peerprompt mediates a single authenticated peer comparison
// for one open identity. It cannot write pins, approve a replacement,
// grant pairing consent or select a session.
package peerprompt

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/fingerprint"
)

var (
	ErrRefused = errors.New("peer comparison refused")
	ErrBusy    = errors.New("peer comparison busy")
	ErrLimit   = errors.New("peer prompt limit reached")
	ErrStale   = errors.New("peer prompt no longer pending")
)

// Question contains only the two complete English fingerprints and
// locally established context. Names from the network are never labels.
type Question struct {
	ID, Own, Peer, ChatID string
	Contact               peerpin.Contact
	Initiator, Pinned     bool
}

type request struct {
	ctx                 context.Context
	answer              chan bool
	question            Question
	delivered, answered bool
}

// A Scope lives for one open identity, even on reopen with the same
// keys. Its lifetime must also govern the handshake that calls Verify.
type Scope struct {
	ctx    context.Context
	stop   context.CancelFunc
	ready  chan struct{}
	active *request
	local  attest.PublicIdentity
	times  [6]time.Time
	own    string
	index  int
	mu     sync.Mutex
}

func New(ctx context.Context, local attest.PublicIdentity) (*Scope, error) {
	if err := peerpin.CheckContext(ctx); err != nil {
		return nil, err
	}
	digest, err := local.PeerFingerprint()
	if err != nil {
		return nil, err
	}
	life, stop := context.WithCancel(ctx)
	return &Scope{
		ctx: life, stop: stop, ready: make(chan struct{}),
		local: local, own: fingerprint.EnglishV1(digest),
	}, nil
}

func (s *Scope) Close() { s.stop() }

func (s *Scope) check(r *request) error {
	if err := peerpin.CheckContext(s.ctx); err != nil {
		return err
	}
	return peerpin.CheckContext(r.ctx)
}

type chatKey struct{}

// WithChat routes a local dialog. It confers no verification rights.
// An unscoped consumer (e.g. a daemon dispatcher) sees all chats.
func WithChat(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, chatKey{}, id)
}

func chatID(ctx context.Context) string {
	id, _ := ctx.Value(chatKey{}).(string)
	return id
}

// Verify runs synchronously inside the handshake after both proofs,
// Finished and the expected identity checks. Only that caller holds
// the contact revision and can commit its exact candidate after return.
func (s *Scope) Verify(
	ctx context.Context, contact peerpin.Contact,
	local, candidate attest.PublicIdentity,
	initiator, pinned bool,
) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := peerpin.CheckContext(ctx); err != nil {
		return err
	}
	if contact == (peerpin.Contact{}) || local != s.local || local == candidate {
		return ErrRefused
	}
	digest, err := candidate.PeerFingerprint()
	if err != nil {
		return ErrRefused
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return err
	}
	r := &request{
		ctx: ctx, answer: make(chan bool, 1),
		question: Question{
			ID: hex.EncodeToString(id[:]), Own: s.own, Contact: contact,
			ChatID: chatID(ctx),
			Peer:   fingerprint.EnglishV1(digest), Initiator: initiator, Pinned: pinned,
		},
	}
	if err = s.reserve(r); err != nil {
		return err
	}
	defer func() {
		s.mu.Lock()
		s.active = nil
		s.mu.Unlock()
	}()
	// No unbounded event queue or detached goroutine. Backpressure
	// spends the same budget as the user's decision.
	select {
	case <-s.ctx.Done():
		return s.ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	case accepted := <-r.answer:
		if !accepted {
			return ErrRefused
		}
		return s.check(r)
	}
}

func (s *Scope) reserve(r *request) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(r); err != nil {
		return err
	}
	if s.active != nil {
		return ErrBusy
	}
	now := time.Now()
	if now.Sub(s.times[s.index]) < time.Minute {
		return ErrLimit
	}
	s.times[s.index] = now
	s.index = (s.index + 1) % len(s.times)
	s.active = r
	close(s.ready)
	s.ready = make(chan struct{})
	return nil
}

// Next transfers one prompt to the UI. The UI must use this scope
// for the reply. An expired question has no authority, even if the
// frontend still has it on screen.
func (s *Scope) Next(ctx context.Context) (Question, error) {
	id := chatID(ctx)
	for {
		s.mu.Lock()
		if r := s.active; r != nil && !r.delivered && s.check(r) == nil &&
			(id == "" || id == r.question.ChatID) && ctx.Err() == nil {
			r.delivered = true
			s.mu.Unlock()
			return r.question, nil
		}
		ready := s.ready
		s.mu.Unlock()
		select {
		case <-s.ctx.Done():
			return Question{}, s.ctx.Err()
		case <-ctx.Done():
			return Question{}, ctx.Err()
		case <-ready:
		}
	}
}

// Answer acknowledges only a decision. The core owns the subsequent
// revision check, pin commit and handshake outcome.
func (s *Scope) Answer(id string, accepted bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.active
	if r == nil || !r.delivered || r.answered || id != r.question.ID ||
		s.check(r) != nil {
		return ErrStale
	}
	r.answered = true
	r.answer <- accepted
	return nil
}
