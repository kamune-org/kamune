//go:build !kamune_v3_profile || kamune_v3_integration

package client

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/relayconn/broker"
)

// A saved preference is local to one application and contact.
// An empty address and installation disable just the named service.
type Route struct {
	ProfileID         string `json:"profile_id"`
	ContactID         string `json:"contact_id"`
	Service           string `json:"service"`
	Installation      string `json:"installation"`
	Address           string `json:"address"`
	AllowPrivatePeers bool   `json:"allow_private_peers"`
}

type RouteInfo struct {
	Route  Route `json:"route"`
	Listen bool  `json:"listen"`
}

func (c *Client) Route(
	profile, contact, service string,
) (RouteInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, _, err := c.rendezvous(profile, contact, service, nil)
	return info, err
}

func (c *Client) SetRoute(r Route) (RouteInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, _, err := c.rendezvous(r.ProfileID, r.ContactID, r.Service, &r)
	return info, err
}

func (c *Client) rendezvous(
	profile, contact, service string, next *Route,
) (RouteInfo, engine.Rendezvous, error) {
	var zero RouteInfo
	var none engine.Rendezvous
	p := c.active
	if p == nil || p.id != profile || c.application == Terminal ||
		c.ctx.Err() != nil {
		return zero, none, ErrSelection
	}
	role := serviceaddr.Relay
	switch service {
	case "broker":
		role = serviceaddr.Broker
	case "relay":
	default:
		return zero, none, ErrRequest
	}
	ref, err := contactRef(contact)
	if err != nil {
		return zero, none, err
	}
	port, _, err := p.owner.Ledger.ForContact(ref)
	if err != nil {
		return zero, none, err
	}
	var update *engine.Endpoint
	if next != nil {
		update = new(engine.Endpoint)
		if next.Address != "" || next.Installation != "" || next.AllowPrivatePeers {
			id, err := contactRef(next.Installation)
			if err != nil {
				return zero, none, err
			}
			addr, err := serviceaddr.Parse(next.Address, role, serviceaddr.Manual)
			if err != nil || role != serviceaddr.Broker && next.AllowPrivatePeers {
				return zero, none, ErrRequest
			}
			update.Address = addr
			update.Installation = servicepin.Installation(id)
			update.AllowPrivatePeers = next.AllowPrivatePeers
		}
	}
	saved, err := port.Rendezvous(role, update)
	if err != nil {
		return zero, none, err
	}
	if next != nil {
		for _, x := range p.chats {
			if x.handle.ContactID == contact && x.saved != nil &&
				x.saved.service == service &&
				x.saved.selection != saved {
				x.saved.disableSetup()
			}
		}
	}
	info := RouteInfo{Route: Route{
		ProfileID: profile, ContactID: contact, Service: service,
	}}
	if saved.Pin.Number != 0 {
		e := saved.Endpoint
		info.Route.Address = e.Address.String()
		info.Route.Installation = hex.EncodeToString(e.Installation[:])
		info.Route.AllowPrivatePeers = e.AllowPrivatePeers
		info.Listen, err = p.app.PairedListener(saved)
	}
	return info, saved, err
}

// Keep the event stream alive across attachments. Each send names the
// local attachment reported by new/continued so delayed commands cannot
// cross a reconnect. No callback or application supplies a session ID.
type savedChat struct {
	client       broker.Client
	disableSetup context.CancelFunc
	service      string
	attachment   string
	selection    engine.Rendezvous
	deny         bool
}

func (c *Client) StartPaired(
	profile, contact, service string, deny bool,
) (ChatHandle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero ChatHandle
	info, r, err := c.rendezvous(profile, contact, service, nil)
	if err != nil {
		return zero, err
	}
	if r.Pin.Number == 0 {
		return zero, ErrSelection
	}
	p := c.active
	req := ChatRequest{ProfileID: profile, ContactID: contact,
		Address: info.Route.Address, Listen: info.Listen}
	udp := service == "broker"
	if !udp {
		req.RelayInstallation = info.Route.Installation
	}
	x, _, err := c.prepareChat(req, ordinaryChat)
	if err != nil {
		return zero, err
	}
	s := &savedChat{selection: r, service: service, deny: deny}
	x.saved = s
	x.setup, s.disableSetup = context.WithCancel(x.ctx)
	if udp {
		x.route = new(broker.Route)
		s.client = p.broker
		s.client.AllowPrivatePeers = r.Endpoint.AllowPrivatePeers
	}
	if p.chats == nil {
		p.chats = make(map[string]*chatState)
	}
	p.chats[x.handle.ChatID] = x
	go c.runSaved(x)
	return x.handle, nil
}

func (x *chatState) openSaved(
	prev *peer.BrokerChat,
) (peer.BrokerChat, error) {
	s := x.saved
	budget := 2 * time.Minute
	if prev != nil {
		// Leave the phase clocks and timely handoffs to the peer owner.
		budget = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(x.setup, budget)
	defer cancel()
	if x.route == nil {
		ready := func() {
			if prev == nil {
				x.emit(ChatEvent{Kind: "relay_listening"})
			}
		}
		return x.app.PairedRelay(ctx, s.selection, prev, s.deny, ready)
	}
	if prev != nil {
		return x.route.Resume(ctx, x.app, *prev, s.deny)
	}
	chat, route, err := s.client.Paired(ctx, x.app, s.selection, s.deny)
	*x.route = route
	return chat, err
}

func (c *Client) runSaved(x *chatState) {
	s := x.saved
	var prev *peer.BrokerChat
	for {
		chat, err := x.openSaved(prev)
		if err != nil {
			kind := failureKind(err)
			if errors.Is(err, engine.ErrServiceTrust) {
				kind = "service_untrusted"
			}
			if x.setup.Err() != nil {
				kind = "route_disabled"
			}
			x.emit(ChatEvent{Kind: kind})
			return
		}
		a, err := chat.Attachment()
		if err != nil || !a.Paired || a.Contact != s.selection.Pin.Contact ||
			a.Peer != s.selection.Pin.Identity || prev == nil && a.Continued {
			chat.Interrupt()
			x.emit(ChatEvent{Kind: "failed"})
			return
		}
		// Publish under the same lock as route changes, closure and
		// profile switches. Never hold it during network I/O.
		c.mu.Lock()
		if x.setup.Err() != nil {
			c.mu.Unlock()
			chat.Interrupt()
			x.emit(ChatEvent{Kind: "route_disabled"})
			return
		}
		id := localID()
		s.attachment = id
		x.wire.Store(&chat)
		c.mu.Unlock()
		kind := "new"
		if a.Continued {
			kind = "continued"
		}
		x.emit(ChatEvent{Kind: kind, SessionID: a.ID, Own: x.own,
			Peer: display(a.Peer), Paired: true, RequestID: id})
		x.readChat(chat)
		c.mu.Lock()
		x.wire.Store(nil)
		s.attachment = ""
		c.mu.Unlock()
		if !x.app.Retryable(x.ctx, chat) {
			x.emit(ChatEvent{Kind: "closed"})
			return
		}
		if x.setup.Err() != nil {
			x.emit(ChatEvent{Kind: "route_disabled"})
			return
		}
		x.emit(ChatEvent{Kind: "reconnecting"})
		prev = &chat
	}
}

type Contact struct {
	ContactID string `json:"contact_id"`
	Peer      string `json:"peer_fingerprint"`
	Paired    bool   `json:"paired"`
	Eligible  bool   `json:"pair_eligible"`
}

type Contacts struct {
	Contacts []Contact `json:"contacts"`
}

func (c *Client) Contacts(profile string) (Contacts, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil || c.active.id != profile {
		return Contacts{}, ErrSelection
	}
	all, err := c.active.owner.Ledger.Contacts()
	if err != nil {
		return Contacts{}, err
	}
	out := Contacts{Contacts: make([]Contact, len(all))}
	for i, p := range all {
		out.Contacts[i] = Contact{ContactID: hex.EncodeToString(p.Ref[:]),
			Peer: display(p.Identity), Paired: p.Paired, Eligible: p.Eligible}
	}
	return out, nil
}
