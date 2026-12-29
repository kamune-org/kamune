//go:build !kamune_v3_profile || kamune_v3_integration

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

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/relayconn/broker"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

// One local handle per attempt, including continuation. Previous is a
// handle returned for an interrupted chat, never an on-wire session ID.
type ChatRequest struct {
	Pairing           string `json:"pairing"`
	RelayInstallation string `json:"relay_installation"`
	ProfileID         string `json:"profile_id"`
	ContactID         string `json:"contact_id"`
	Address           string `json:"address"`
	Previous          string `json:"previous_chat_id"`
	Listen            bool   `json:"listen"`
	DenyFallback      bool   `json:"deny_fallback"`
}

type ChatHandle struct {
	ProfileID string `json:"profile_id"`
	ContactID string `json:"contact_id"`
	ChatID    string `json:"chat_id"`
	Address   string `json:"address"`
}

type ChatEvent struct {
	signed    *peer.SignedMessage
	ProfileID string `json:"profile_id"`
	ChatID    string `json:"chat_id"`
	ContactID string `json:"contact_id"`
	Kind      string `json:"kind"`
	SessionID string `json:"session_id"`
	RequestID string `json:"request_id"`
	Own       string `json:"own_fingerprint"`
	Peer      string `json:"peer_fingerprint"`
	Data      []byte `json:"data"`
	Expires   uint64 `json:"expires"`
	Paired    bool   `json:"paired"`
}

func (e ChatEvent) Terminal() bool {
	switch e.Kind {
	case "udp_path_failed", "route_disabled", "broker_uncertain", "broker_busy", "broker_quota",
		"broker_match_failed",
		"broker_path_failed", "broker_setup_failed", "service_untrusted",
		"relay_handshake_rejected", "closed", "interrupted",
		"failed", "verification_failed",
		"peer_key_mismatch", "handshake_rejected", "session_busy":
		return true
	}
	return false
}

type ChatCommand struct {
	ProfileID string `json:"profile_id"`
	ChatID    string `json:"chat_id"`
	Action    string `json:"action"`
	RequestID string `json:"request_id"`
	Text      string `json:"text"`
}

var ErrCancellationUnknown = errors.New(
	"canceled locally, remote cancellation unconfirmed",
)

var ErrChat = errors.New("chat is no longer available")

type chatState struct {
	check      atomic.Pointer[pairCheck]
	direct     *peer.DirectUDP
	saved      *savedChat
	offer      atomic.Pointer[chatOffer]
	route      *broker.Route
	budget     time.Duration
	ctx        context.Context
	setup      context.Context
	stop       context.CancelFunc
	app        *peer.Application
	events     chan ChatEvent
	wire       atomic.Pointer[peer.BrokerChat]
	handle     ChatHandle
	own        string
	peer       string
	attempt    peer.PairAction
	prompt     peer.PairPrompt
	request    string
	relay      string
	invitation bool
	signatures bool
	listen     bool
	pairMu     sync.Mutex
	retry      atomic.Bool
	reading    atomic.Bool
}

func localID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Called with the client lock. The peer owner retires the links and
// joins its drivers. Queued work cannot move into a new profile.
func (p *Profile) stopChats(contact string) {
	if p.invite != nil && (contact == "" || p.invite.q.ContactID == contact) {
		p.clearInvitation()
	}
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

func (c *Client) StartChat(r ChatRequest) (ChatHandle, error) {
	if r.Pairing != "" && (r.RelayInstallation != "" || r.Previous != "") {
		return ChatHandle{}, ErrRequest
	}
	if r.RelayInstallation != "" {
		return c.startRelay(r)
	}
	var zero ChatHandle
	addr, err := netip.ParseAddrPort(r.Address)
	if err != nil ||
		!r.Listen && (addr.Port() == 0 || addr.Addr().IsUnspecified()) {
		return zero, ErrRequest
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	x, prev, err := c.prepareChat(r, ordinaryChat)
	if err != nil {
		return zero, err
	}
	if r.Pairing != "" {
		q, id, err := c.active.pairCheck(x.ctx, r.ContactID, r.Pairing, r.Listen)
		if err == nil {
			err = x.selectCheck(q, id, r.Pairing)
		}
		if err != nil {
			x.stop()
			return zero, err
		}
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
	) (peer.BrokerChat, error) {
		return x.app.OpenTCP(ctx, ln, r.Address, prev, r.DenyFallback)
	})
	return x.handle, nil
}

func (c *Client) startRelay(r ChatRequest) (ChatHandle, error) {
	var zero ChatHandle
	ref, err := contactRef(r.RelayInstallation)
	if err != nil {
		return zero, ErrRequest
	}
	addr, err := serviceaddr.Parse(
		r.Address, serviceaddr.Relay, serviceaddr.Manual,
	)
	if err != nil {
		return zero, ErrRequest
	}
	r.Address = addr.String()
	target := engine.RelayTarget{Address: addr,
		Installation: servicepin.Installation(ref), Mode: relaywire.Join}
	if r.Listen {
		target.Mode = relaywire.Create
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	x, prev, err := c.prepareChat(r, ordinaryChat)
	if err != nil {
		return zero, err
	}
	c.launch(x, r.Previous, func(
		ctx context.Context,
	) (peer.BrokerChat, error) {
		return x.app.OpenRelay(ctx, target, prev, r.DenyFallback, func() {
			x.emit(ChatEvent{Kind: "relay_listening"})
		})
	})
	return x.handle, nil
}

type chatCarrier byte

const (
	ordinaryChat chatCarrier = iota
	brokerUDP
	directUDP
)

func (c *Client) prepareChat(
	r ChatRequest, carrier chatCarrier,
) (*chatState, *peer.BrokerChat, error) {
	p := c.active
	if p == nil || p.id != r.ProfileID || c.ctx.Err() != nil {
		return nil, nil, ErrSelection
	}
	ref, err := contactRef(r.ContactID)
	if err != nil {
		return nil, nil, err
	}
	var prev *peer.BrokerChat
	if r.Previous != "" {
		x := p.chats[r.Previous]
		if x == nil || x.saved != nil || x.handle.ContactID != r.ContactID ||
			!x.retry.Load() {
			return nil, nil, ErrChat
		}
		// Never spend a loss on a different carrier or silently
		// change the approved relay direction or address constraint.
		if (x.route != nil) != (carrier == brokerUDP) ||
			(x.direct != nil) != (carrier == directUDP) ||
			x.relay != r.RelayInstallation ||
			x.relay != "" &&
				(x.listen != r.Listen || x.handle.Address != r.Address) {
			return nil, nil, ErrChat
		}
		prev = x.wire.Load()
		if prev == nil || !x.app.Retryable(x.ctx, *prev) {
			return nil, nil, ErrChat
		}
	} else if len(p.chats) >= 256 {
		return nil, nil, ErrBusy
	}
	app, err := p.app.ForContact(ref)
	if err != nil {
		return nil, nil, err
	}
	ctx, stop := context.WithCancel(c.ctx)
	return &chatState{ctx: ctx, stop: stop, app: app, own: display(p.Identity()),
		signatures: p.signatures,
		relay:      r.RelayInstallation, listen: r.Listen,
		events: make(chan ChatEvent, 8), handle: ChatHandle{
			ProfileID: p.id, ContactID: r.ContactID, ChatID: localID(),
			Address: r.Address,
		}}, prev, nil
}

func (c *Client) launch(
	x *chatState, previous string,
	open func(context.Context) (peer.BrokerChat, error),
) {
	c.registerChat(x, previous)
	var cancel context.CancelFunc
	budget := 2 * time.Minute
	if x.budget > 0 {
		budget = x.budget
	} else if (x.route != nil || x.relay != "") && previous != "" {
		// The core owns the pool and stable deadlines. Leave room
		// for a timely handoff to finish its peer handshake.
		budget = 5 * time.Minute
	}
	x.setup, cancel = context.WithTimeout(x.ctx, budget)
	go x.run(x.ctx, x.setup, cancel, open)
}

func (c *Client) registerChat(x *chatState, previous string) {
	p := c.active
	if previous != "" {
		p.chats[previous].stop()
		delete(p.chats, previous)
	}
	if p.chats == nil {
		p.chats = make(map[string]*chatState)
	}
	p.chats[x.handle.ChatID] = x
}

func (x *chatState) emit(e ChatEvent) {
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
	case errors.Is(err, peer.ErrDirectPunch):
		return "udp_path_failed"
	case errors.Is(err, relayleg.ErrHandshakeRejected):
		return "relay_handshake_rejected"
	case errors.Is(err, peer.ErrVerification):
		return "verification_failed"
	case errors.Is(err, peer.ErrPeerKeyMismatch):
		return "peer_key_mismatch"
	case errors.Is(err, peerstate.ErrBusy):
		return "session_busy"
	case errors.Is(err, peer.ErrOutcome):
		return "handshake_rejected"
	case errors.Is(err, broker.ErrUncertain):
		return "broker_uncertain"
	case errors.Is(err, broker.ErrBusy):
		return "broker_busy"
	case errors.Is(err, broker.ErrQuota):
		return "broker_quota"
	case errors.Is(err, broker.ErrSetup):
		return "broker_setup_failed"
	case errors.Is(err, broker.ErrMatch):
		return "broker_match_failed"
	case errors.Is(err, broker.ErrPath):
		return "broker_path_failed"
	default:
		return "failed"
	}
}

func (x *chatState) run(
	life, setup context.Context, cancel context.CancelFunc,
	open func(context.Context) (peer.BrokerChat, error),
) {
	chat, err := open(peerprompt.WithChat(setup, x.handle.ChatID))
	cancel()
	x.offer.Store(nil)
	if err != nil {
		kind := failureKind(err)
		if (x.route != nil || x.invitation) &&
			errors.Is(err, engine.ErrServiceTrust) {
			kind = "service_untrusted"
		}
		x.emit(ChatEvent{Kind: kind})
		return
	}
	a, err := chat.Attachment()
	if err != nil || hex.EncodeToString(a.Contact[:]) != x.handle.ContactID {
		chat.Interrupt()
		x.emit(ChatEvent{Kind: "failed"})
		return
	}
	x.peer = display(a.Peer)
	x.wire.Store(&chat)
	if x.ctx.Err() != nil {
		chat.Interrupt()
		return
	}
	kind := "new"
	if a.Recovery {
		kind = "recovery"
	} else if a.Continued {
		kind = "continued"
	}
	x.emit(ChatEvent{Kind: kind, SessionID: a.ID, Own: x.own, Peer: x.peer,
		Paired: a.Paired})
	x.readChat(chat)
	kind = "closed"
	if x.app.Retryable(life, chat) {
		kind = "interrupted"
		x.retry.Store(true)
	}
	x.emit(ChatEvent{Kind: kind})
}

func (x *chatState) readChat(chat peer.BrokerChat) {
	// This is the only reader, including while approval is outstanding.
	for {
		e, err := chat.ReadEvent(x.signatures)
		if err != nil {
			select {
			case <-chat.Done():
				x.finishPair(chat)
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
		x.emit(ChatEvent{Kind: "message", Data: e.Data, signed: e.Signed})
	}
}

func (c *Client) lookup(profile, id string) (*chatState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lookupLocked(profile, id)
}

func (c *Client) lookupLocked(profile, id string) (*chatState, error) {
	if c.active == nil || c.active.id != profile {
		return nil, ErrSelection
	}
	x := c.active.chats[id]
	if x == nil || x.ctx.Err() != nil {
		return nil, ErrChat
	}
	return x, nil
}

func (c *Client) forget(x *chatState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.active; p != nil && p.chats[x.handle.ChatID] == x {
		delete(p.chats, x.handle.ChatID)
		x.stop()
	}
}

func (c *Client) NextChat(
	ctx context.Context, profile, id string,
) (ChatEvent, error) {
	var zero ChatEvent
	x, err := c.lookup(profile, id)
	if err != nil {
		return zero, err
	}
	if !x.reading.CompareAndSwap(false, true) {
		return zero, ErrBusy
	}
	defer x.reading.Store(false)
	for {
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-x.ctx.Done():
			return zero, ErrChat
		case e := <-x.events:
			if x.ctx.Err() != nil {
				return zero, ErrChat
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

func (x *chatState) deliver(e ChatEvent) bool {
	if e.Kind == "recovery_request" || e.Kind == "recheck_request" {
		p := x.check.Load()
		return p != nil && p.request == e.RequestID && p.ctx.Err() == nil
	}
	if e.Kind == "pair_request" || e.Kind == "replace_request" {
		x.pairMu.Lock()
		defer x.pairMu.Unlock()
		if x.request != e.RequestID || x.attempt.Stage() == peer.PairEnded {
			return false
		}
	}
	if x.saved != nil {
		// A single reader orders messages before every transition.
		return x.ctx.Err() == nil
	}
	switch e.Kind {
	case "message", "pair_request", "replace_request",
		"new", "continued", "recovery":
		select {
		case <-x.wire.Load().Done():
			return false
		default:
		}
	}
	return x.ctx.Err() == nil
}

func (c *Client) ChatCommand(r ChatCommand) error {
	if r.Action == "send_paired" {
		if r.RequestID == "" {
			return ErrChat
		}
		wire, err := c.connection(r.ProfileID, r.ChatID, r.RequestID)
		if err != nil {
			return ErrChat
		}
		return wire.Send([]byte(r.Text))
	}
	var check bool
	switch r.Action {
	case "approve_recovery", "decline_recovery",
		"approve_recheck", "decline_recheck":
		check = true
	}
	decision := check ||
		r.Action == "approve_pair" || r.Action == "decline_pair" ||
		r.Action == "approve_replace" || r.Action == "decline_replace"
	if r.Action != "send" && r.Text != "" || decision != (r.RequestID != "") {
		return ErrRequest
	}
	x, err := c.lookup(r.ProfileID, r.ChatID)
	if err != nil {
		return err
	}
	if check {
		return x.answerCheck(r)
	}
	if r.Action == "close" {
		c.forget(x)
		if chat := x.wire.Load(); chat != nil && !x.retry.Load() {
			return chat.Disconnect()
		}
		if x.wire.Load() == nil && (x.invitation || x.route != nil) {
			return ErrCancellationUnknown
		}
		return nil
	}
	chat := x.wire.Load()
	if chat == nil || x.saved != nil {
		return ErrChat
	}
	if r.Action == "send" {
		return chat.Send([]byte(r.Text))
	}
	return x.pairCommand(*chat, r)
}

// Tie a dialog's wait to the selected setup. A closed window must
// never consume a later connection's verification question.
func (c *Client) CompareChat(
	ctx context.Context, profile, id string,
) (peerprompt.Question, error) {
	x, err := c.lookup(profile, id)
	if err != nil {
		return peerprompt.Question{}, err
	}
	if x.saved != nil {
		return peerprompt.Question{}, ErrChat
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
		return peerprompt.Question{}, ErrChat
	}
	return q, nil
}
