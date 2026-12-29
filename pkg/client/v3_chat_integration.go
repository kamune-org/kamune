//go:build kamune_v3_integration

package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// One local handle per attempt, including continuation. Previous is a
// handle returned for an interrupted chat, never an on-wire session ID.
type V3ChatRequest struct {
	ProfileID    string `json:"profile_id"`
	ContactID    string `json:"contact_id"`
	Address      string `json:"address"`
	Previous     string `json:"previous_chat_id"`
	Listen       bool   `json:"listen"`
	DenyFallback bool   `json:"deny_fallback"`
}

type V3ChatHandle struct {
	ProfileID string `json:"profile_id"`
	ContactID string `json:"contact_id"`
	ChatID    string `json:"chat_id"`
	Address   string `json:"address"`
}

type V3ChatEvent struct {
	ProfileID string `json:"profile_id"`
	ChatID    string `json:"chat_id"`
	ContactID string `json:"contact_id"`
	Kind      string `json:"kind"`
	SessionID string `json:"session_id"`
	RequestID string `json:"request_id"`
	Own       string `json:"own_fingerprint"`
	Peer      string `json:"peer_fingerprint"`
	Data      []byte `json:"data"`
	Paired    bool   `json:"paired"`
}

func (e V3ChatEvent) Terminal() bool {
	switch e.Kind {
	case "closed", "interrupted", "failed", "verification_failed",
		"peer_key_mismatch", "handshake_rejected", "session_busy":
		return true
	}
	return false
}

type V3ChatCommand struct {
	ProfileID string `json:"profile_id"`
	ChatID    string `json:"chat_id"`
	Action    string `json:"action"`
	RequestID string `json:"request_id"`
	Text      string `json:"text"`
}

var ErrV3Chat = errors.New("chat is no longer available")

type v3Chat struct {
	ctx     context.Context
	setup   context.Context
	stop    context.CancelFunc
	app     *peer.V3TestApplication
	events  chan V3ChatEvent
	wire    atomic.Pointer[peer.V3TestBrokerChat]
	handle  V3ChatHandle
	own     string
	peer    string
	attempt peer.V3TestPairAction
	prompt  peer.V3TestPairPrompt
	request string
	pairMu  sync.Mutex
	retry   atomic.Bool
	reading atomic.Bool
}

func localID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Called with the client lock. The peer owner retires the links and
// joins its drivers. Queued work cannot move into a new profile.
func (p *V3Profile) stopChats(contact string) {
	for id, x := range p.chats {
		if contact == "" || x.handle.ContactID == contact {
			delete(p.chats, id)
			x.stop()
		}
	}
	if p.revoke != nil && (contact == "" || p.revoke.contact == contact) {
		p.revoke = nil
	}
}

func (c *V3Client) StartChat(r V3ChatRequest) (V3ChatHandle, error) {
	var zero V3ChatHandle
	addr, err := netip.ParseAddrPort(r.Address)
	if err != nil ||
		!r.Listen && (addr.Port() == 0 || addr.Addr().IsUnspecified()) {
		return zero, ErrV3Request
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	x, prev, err := c.prepareChat(r)
	if err != nil {
		return zero, err
	}
	var ln *net.TCPListener
	if r.Listen {
		ln, err = net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
		if err != nil {
			x.stop()
			return zero, err
		}
		x.handle.Address = ln.Addr().String()
	}
	c.launch(x, r.Previous, func(
		ctx context.Context,
	) (peer.V3TestBrokerChat, error) {
		return x.app.OpenTCP(ctx, ln, r.Address, prev, r.DenyFallback)
	})
	return x.handle, nil
}

func (c *V3Client) prepareChat(
	r V3ChatRequest,
) (*v3Chat, *peer.V3TestBrokerChat, error) {
	p := c.active
	if p == nil || p.id != r.ProfileID || c.ctx.Err() != nil {
		return nil, nil, ErrV3Selection
	}
	ref, err := contactRef(r.ContactID)
	if err != nil {
		return nil, nil, err
	}
	var prev *peer.V3TestBrokerChat
	if r.Previous != "" {
		x := p.chats[r.Previous]
		if x == nil || x.handle.ContactID != r.ContactID || !x.retry.Load() {
			return nil, nil, ErrV3Chat
		}
		prev = x.wire.Load()
		if prev == nil || !x.app.Retryable(x.ctx, *prev) {
			return nil, nil, ErrV3Chat
		}
	} else if len(p.chats) >= 256 {
		return nil, nil, ErrV3Busy
	}
	app, err := p.ForContact(ref)
	if err != nil {
		return nil, nil, err
	}
	ctx, stop := context.WithCancel(c.ctx)
	return &v3Chat{ctx: ctx, stop: stop, app: app, own: display(p.Identity()),
		events: make(chan V3ChatEvent, 8), handle: V3ChatHandle{
			ProfileID: p.id, ContactID: r.ContactID, ChatID: localID(),
			Address: r.Address,
		}}, prev, nil
}

func (c *V3Client) launch(
	x *v3Chat, previous string,
	open func(context.Context) (peer.V3TestBrokerChat, error),
) {
	p := c.active
	if previous != "" {
		p.chats[previous].stop()
		delete(p.chats, previous)
	}
	if p.chats == nil {
		p.chats = make(map[string]*v3Chat)
	}
	p.chats[x.handle.ChatID] = x
	var cancel context.CancelFunc
	x.setup, cancel = context.WithTimeout(x.ctx, 2*time.Minute)
	go x.run(x.ctx, x.setup, cancel, open)
}

func (x *v3Chat) emit(e V3ChatEvent) {
	h := x.handle
	e.ProfileID, e.ChatID, e.ContactID = h.ProfileID, h.ChatID, h.ContactID
	if e.Data == nil {
		e.Data = []byte{}
	}
	select {
	case x.events <- e:
	case <-x.ctx.Done():
	}
}

func failureKind(err error) string {
	switch {
	case errors.Is(err, peer.ErrVerification):
		return "verification_failed"
	case errors.Is(err, peer.ErrPeerKeyMismatch):
		return "peer_key_mismatch"
	case errors.Is(err, peerstate.ErrBusy):
		return "session_busy"
	case errors.Is(err, peer.ErrOutcome):
		return "handshake_rejected"
	default:
		return "failed"
	}
}

func (x *v3Chat) run(
	life, setup context.Context, cancel context.CancelFunc,
	open func(context.Context) (peer.V3TestBrokerChat, error),
) {
	chat, err := open(peerprompt.WithChat(setup, x.handle.ChatID))
	cancel()
	if err != nil {
		x.emit(V3ChatEvent{Kind: failureKind(err)})
		return
	}
	a, err := chat.Attachment()
	if err != nil || hex.EncodeToString(a.Contact[:]) != x.handle.ContactID {
		chat.Interrupt()
		x.emit(V3ChatEvent{Kind: "failed"})
		return
	}
	x.peer = display(a.Peer)
	x.wire.Store(&chat)
	if x.ctx.Err() != nil {
		chat.Interrupt()
		return
	}
	kind := "new"
	if a.Continued {
		kind = "continued"
	}
	x.emit(V3ChatEvent{Kind: kind, SessionID: a.ID, Own: x.own, Peer: x.peer,
		Paired: a.Paired})
	// This is the only reader, including while approval is outstanding.
	for {
		e, err := chat.Next()
		if err != nil {
			select {
			case <-chat.Done():
				x.finishPair(chat)
				kind := "closed"
				if x.app.Retryable(life, chat) {
					kind = "interrupted"
					x.retry.Store(true)
				}
				x.emit(V3ChatEvent{Kind: kind})
				return
			default:
				// A rejected inner operation consumes one record only.
				continue
			}
		}
		if e.IsPair() {
			x.incoming(chat, e.Pair)
			continue
		}
		x.emit(V3ChatEvent{Kind: "message", Data: e.Data})
	}
}

func (c *V3Client) lookup(profile, id string) (*v3Chat, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil || c.active.id != profile {
		return nil, ErrV3Selection
	}
	x := c.active.chats[id]
	if x == nil || x.ctx.Err() != nil {
		return nil, ErrV3Chat
	}
	return x, nil
}

func (c *V3Client) forget(x *v3Chat) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.active; p != nil && p.chats[x.handle.ChatID] == x {
		delete(p.chats, x.handle.ChatID)
		x.stop()
	}
}

func (c *V3Client) NextChat(
	ctx context.Context, profile, id string,
) (V3ChatEvent, error) {
	var zero V3ChatEvent
	x, err := c.lookup(profile, id)
	if err != nil {
		return zero, err
	}
	if !x.reading.CompareAndSwap(false, true) {
		return zero, ErrV3Busy
	}
	defer x.reading.Store(false)
	for {
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-x.ctx.Done():
			return zero, ErrV3Chat
		case e := <-x.events:
			if x.ctx.Err() != nil {
				return zero, ErrV3Chat
			}
			if e.Terminal() {
				if e.Kind != "interrupted" {
					c.forget(x)
				}
			} else if !x.deliver(e) {
				continue
			}
			return e, nil
		}
	}
}

func (x *v3Chat) deliver(e V3ChatEvent) bool {
	if e.Kind == "pair_request" {
		x.pairMu.Lock()
		defer x.pairMu.Unlock()
		if x.request != e.RequestID || x.attempt.Stage() == peer.V3PairEnded {
			return false
		}
	}
	switch e.Kind {
	case "message", "pair_request", "new", "continued":
		select {
		case <-x.wire.Load().Done():
			return false
		default:
		}
	}
	return x.ctx.Err() == nil
}

func (c *V3Client) ChatCommand(r V3ChatCommand) error {
	decision := r.Action == "approve_pair" || r.Action == "decline_pair"
	if r.Action != "send" && r.Text != "" || decision != (r.RequestID != "") {
		return ErrV3Request
	}
	x, err := c.lookup(r.ProfileID, r.ChatID)
	if err != nil {
		return err
	}
	if r.Action == "close" {
		c.forget(x)
		if chat := x.wire.Load(); chat != nil && !x.retry.Load() {
			return chat.Disconnect()
		}
		return nil
	}
	chat := x.wire.Load()
	if chat == nil {
		return ErrV3Chat
	}
	if r.Action == "send" {
		return chat.Send([]byte(r.Text))
	}
	return x.pairCommand(*chat, r)
}

// Tie a dialog's wait to the selected setup. A closed window must
// never consume a later connection's verification question.
func (c *V3Client) CompareChat(
	ctx context.Context, profile, id string,
) (peerprompt.Question, error) {
	x, err := c.lookup(profile, id)
	if err != nil {
		return peerprompt.Question{}, err
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	//nolint:contextcheck // Also bound to the selected handshake lifetime.
	stop := context.AfterFunc(x.setup, cancel)
	defer stop()
	q, err := c.NextFor(peerprompt.WithChat(child, id), profile)
	if err != nil {
		return peerprompt.Question{}, err
	}
	if x.ctx.Err() != nil ||
		hex.EncodeToString(q.Contact[:]) != x.handle.ContactID {
		_ = c.Answer(q.ID, false)
		return peerprompt.Question{}, ErrV3Chat
	}
	return q, nil
}
