//go:build kamune_v3_integration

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
type V3Route struct {
	ProfileID         string `json:"profile_id"`
	ContactID         string `json:"contact_id"`
	Service           string `json:"service"`
	Installation      string `json:"installation"`
	Address           string `json:"address"`
	AllowPrivatePeers bool   `json:"allow_private_peers"`
}

type V3RouteInfo struct {
	Route  V3Route `json:"route"`
	Listen bool    `json:"listen"`
}

func (c *V3Client) Route(
	profile, contact, service string,
) (V3RouteInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, _, err := c.rendezvous(profile, contact, service, nil)
	return info, err
}

func (c *V3Client) SetRoute(r V3Route) (V3RouteInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, _, err := c.rendezvous(r.ProfileID, r.ContactID, r.Service, &r)
	return info, err
}

func (c *V3Client) rendezvous(
	profile, contact, service string, next *V3Route,
) (V3RouteInfo, engine.V3TestRendezvous, error) {
	var zero V3RouteInfo
	var none engine.V3TestRendezvous
	p := c.active
	if p == nil || p.id != profile || c.application == Terminal ||
		c.ctx.Err() != nil {
		return zero, none, ErrV3Selection
	}
	role := serviceaddr.Relay
	switch service {
	case "broker":
		role = serviceaddr.Broker
	case "relay":
	default:
		return zero, none, ErrV3Request
	}
	ref, err := contactRef(contact)
	if err != nil {
		return zero, none, err
	}
	port, _, err := p.owner.Ledger.ForContact(ref)
	if err != nil {
		return zero, none, err
	}
	var update *engine.V3TestEndpoint
	if next != nil {
		update = new(engine.V3TestEndpoint)
		if next.Address != "" || next.Installation != "" || next.AllowPrivatePeers {
			id, err := contactRef(next.Installation)
			if err != nil {
				return zero, none, err
			}
			addr, err := serviceaddr.Parse(next.Address, role, serviceaddr.Manual)
			if err != nil || role != serviceaddr.Broker && next.AllowPrivatePeers {
				return zero, none, ErrV3Request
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
	info := V3RouteInfo{Route: V3Route{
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
type v3SavedChat struct {
	client       broker.V3TestClient
	disableSetup context.CancelFunc
	service      string
	attachment   string
	selection    engine.V3TestRendezvous
	deny         bool
}

func (c *V3Client) StartPaired(
	profile, contact, service string, deny bool,
) (V3ChatHandle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero V3ChatHandle
	info, r, err := c.rendezvous(profile, contact, service, nil)
	if err != nil {
		return zero, err
	}
	if r.Pin.Number == 0 {
		return zero, ErrV3Selection
	}
	p := c.active
	req := V3ChatRequest{ProfileID: profile, ContactID: contact,
		Address: info.Route.Address, Listen: info.Listen}
	udp := service == "broker"
	if !udp {
		req.RelayInstallation = info.Route.Installation
	}
	x, _, err := c.prepareChat(req, ordinaryChat)
	if err != nil {
		return zero, err
	}
	s := &v3SavedChat{selection: r, service: service, deny: deny}
	x.saved = s
	x.setup, s.disableSetup = context.WithCancel(x.ctx)
	if udp {
		x.route = new(broker.V3TestRoute)
		s.client = broker.V3TestClient{Socket: p.brokerSocket,
			AllowPrivatePeers: r.Endpoint.AllowPrivatePeers}
	}
	if p.chats == nil {
		p.chats = make(map[string]*v3Chat)
	}
	p.chats[x.handle.ChatID] = x
	go c.runSaved(x)
	return x.handle, nil
}

func (x *v3Chat) openSaved(
	prev *peer.V3TestBrokerChat,
) (peer.V3TestBrokerChat, error) {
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
				x.emit(V3ChatEvent{Kind: "relay_listening"})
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

func (c *V3Client) runSaved(x *v3Chat) {
	s := x.saved
	var prev *peer.V3TestBrokerChat
	for {
		chat, err := x.openSaved(prev)
		if err != nil {
			kind := failureKind(err)
			if errors.Is(err, engine.ErrV3ServiceTrust) {
				kind = "service_untrusted"
			}
			if x.setup.Err() != nil {
				kind = "route_disabled"
			}
			x.emit(V3ChatEvent{Kind: kind})
			return
		}
		a, err := chat.Attachment()
		if err != nil || !a.Paired || a.Contact != s.selection.Pin.Contact ||
			a.Peer != s.selection.Pin.Identity || prev == nil && a.Continued {
			chat.Interrupt()
			x.emit(V3ChatEvent{Kind: "failed"})
			return
		}
		// Publish under the same lock as route changes, closure and
		// profile switches. Never hold it during network I/O.
		c.mu.Lock()
		if x.setup.Err() != nil {
			c.mu.Unlock()
			chat.Interrupt()
			x.emit(V3ChatEvent{Kind: "route_disabled"})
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
		x.emit(V3ChatEvent{Kind: kind, SessionID: a.ID, Own: x.own,
			Peer: display(a.Peer), Paired: true, RequestID: id})
		x.readChat(chat)
		c.mu.Lock()
		x.wire.Store(nil)
		s.attachment = ""
		c.mu.Unlock()
		if !x.app.Retryable(x.ctx, chat) {
			x.emit(V3ChatEvent{Kind: "closed"})
			return
		}
		if x.setup.Err() != nil {
			x.emit(V3ChatEvent{Kind: "route_disabled"})
			return
		}
		x.emit(V3ChatEvent{Kind: "reconnecting"})
		prev = &chat
	}
}

type V3Contact struct {
	ContactID string `json:"contact_id"`
	Peer      string `json:"peer_fingerprint"`
	Paired    bool   `json:"paired"`
	Eligible  bool   `json:"pair_eligible"`
}

type V3Contacts struct {
	Contacts []V3Contact `json:"contacts"`
}

func (c *V3Client) Contacts(profile string) (V3Contacts, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil || c.active.id != profile {
		return V3Contacts{}, ErrV3Selection
	}
	all, err := c.active.owner.Ledger.Contacts()
	if err != nil {
		return V3Contacts{}, err
	}
	out := V3Contacts{Contacts: make([]V3Contact, len(all))}
	for i, p := range all {
		out.Contacts[i] = V3Contact{ContactID: hex.EncodeToString(p.Ref[:]),
			Peer: display(p.Identity), Paired: p.Paired, Eligible: p.Eligible}
	}
	return out, nil
}
