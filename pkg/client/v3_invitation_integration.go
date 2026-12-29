//go:build kamune_v3_integration

package client

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"strings"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/fingerprint"
	"github.com/kamune-org/kamune/pkg/relayconn/broker"
)

// The link is a separate, write-only argument. Deployment is an
// independently obtained complete public identity for first enrollment.
type V3InvitationRequest struct {
	Pairing           string `json:"pairing"`
	ProfileID         string `json:"profile_id"`
	ContactID         string `json:"contact_id"`
	Installation      string `json:"installation"`
	Address           string `json:"address"`
	Deployment        string `json:"deployment"`
	Expires           int64  `json:"expires"`
	Issue             bool   `json:"issue"`
	AllowPrivatePeers bool   `json:"allow_private_peers"`
}

// Replacement never accepts a bearer, background route or pairing intent.
// The one-time listener is a new operation at the selected installation.
type V3DeploymentRequest struct {
	ProfileID         string `json:"profile_id"`
	ContactID         string `json:"contact_id"`
	Installation      string `json:"installation"`
	Address           string `json:"address"`
	Deployment        string `json:"deployment"`
	Expires           int64  `json:"expires"`
	AllowPrivatePeers bool   `json:"allow_private_peers"`
}

type V3InvitationQuestion struct {
	Installation      string `json:"installation"`
	Service           string `json:"service"`
	Previous          string `json:"previous_deployment_fingerprint"`
	Pairing           string `json:"pairing"`
	ID                string `json:"request_id"`
	ContactID         string `json:"contact_id"`
	Address           string `json:"address"`
	Deployment        string `json:"deployment_fingerprint"`
	Inviter           string `json:"inviter_fingerprint"`
	Expires           int64  `json:"expires"`
	Issue             bool   `json:"issue"`
	Enrolling         bool   `json:"enrolling"`
	AllowPrivatePeers bool   `json:"allow_private_peers"`
}

type v3Invitation struct {
	check      peer.V3TestPairCheck
	preview    *invitation.V3TestPreview
	timer      *time.Timer
	until      time.Time
	approveBy  time.Time
	deployment attest.PublicIdentity
	q          V3InvitationQuestion
	service    servicepin.Snapshot
	pin        peerpin.Revision
	addr       serviceaddr.Address
	ref        servicepin.Installation
	inviter    [32]byte
}

type v3Offer struct{ share func() (string, error) }

func (p *V3Profile) clearInvitation() {
	if i := p.invite; i != nil {
		i.timer.Stop()
		if i.preview != nil {
			i.preview.Discard()
		}
		p.invite = nil
	}
}

// Used by the guarded native UDP tests, never an application binding.
func (c *V3Client) V3TestBrokerSocket(
	socket func(context.Context) (net.PacketConn, error),
) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active.brokerSocket = socket
}

func (i *v3Invitation) destination(
	r V3InvitationRequest, link string, now time.Time,
) error {
	if r.Issue {
		if link != "" || r.Expires <= now.Unix() ||
			r.Expires-now.Unix() > 86400 {
			return ErrV3Request
		}
		role := serviceaddr.Relay
		if strings.HasPrefix(r.Address, "udp://") {
			role = serviceaddr.Broker
		}
		addr, err := serviceaddr.Parse(r.Address, role, serviceaddr.Manual)
		if err != nil {
			return ErrV3Request
		}
		i.addr = addr
		i.q.Expires = r.Expires
		i.until = now.Add(time.Unix(r.Expires, 0).Sub(now))
		return nil
	}
	if r.Address != "" || r.Expires != 0 {
		return ErrV3Request
	}
	v, info, err := invitation.V3TestInspect(link, now)
	if err != nil {
		return ErrV3Request
	}
	i.preview, i.addr, i.until = v, info.Endpoint.Address(), info.Until
	i.inviter = info.Inviter
	i.q.Inviter = fingerprint.EnglishV1(info.Inviter)
	i.q.Expires = int64(info.Expires)
	return nil
}

func (i *v3Invitation) inspect(
	ctx context.Context, p *V3Profile,
) (servicepin.Snapshot, peerpin.Revision, error) {
	ref, err := contactRef(i.q.ContactID)
	if err != nil {
		return servicepin.Snapshot{}, peerpin.Revision{}, err
	}
	_, pins, err := p.owner.Ledger.ForContact(ref)
	if err != nil {
		return servicepin.Snapshot{}, peerpin.Revision{}, err
	}
	pin, err := pins.Snapshot(ctx)
	if err != nil {
		return servicepin.Snapshot{}, pin, err
	}
	view, err := p.owner.ServiceSelection(ctx, i.ref, i.addr.Key())
	return view, pin, err
}

func (i *v3Invitation) identify(text string, replace bool) error {
	id := i.service.Identity()
	if replace {
		if text == "" || i.service.Number() == 0 {
			return ErrV3Request
		}
		old, err := id.DeploymentFingerprint()
		if err != nil {
			return ErrV3Request
		}
		i.q.Previous = fingerprint.EnglishV1(old)
	}
	if text != "" {
		if len(text) != base64.StdEncoding.EncodedLen(attest.PublicIdentitySize) {
			return ErrV3Request
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(text)
		if err != nil {
			return ErrV3Request
		}
		candidate, err := attest.ParsePublicIdentity(raw)
		if err != nil {
			return ErrV3Request
		}
		if replace && candidate == id ||
			!replace && i.service.Number() != 0 && candidate != id {
			return ErrV3Request
		}
		id = candidate
	} else if i.service.Number() == 0 {
		return ErrV3Request
	}
	digest, err := id.DeploymentFingerprint()
	if err != nil {
		return ErrV3Request
	}
	if want, ok := i.addr.Constraint(); ok && want != digest {
		return ErrV3Request
	}
	i.deployment = id
	i.q.Deployment = fingerprint.EnglishV1(digest)
	i.q.Enrolling = i.service.Number() == 0
	return nil
}

// Local preview only. Never authorize a deployment from dp, the
// inviter fingerprint, a scan, or the fact that the link parsed.
func (c *V3Client) BeginInvitation(
	r V3InvitationRequest, link string,
) (V3InvitationQuestion, error) {
	return c.beginInvitation(r, link, false)
}

func (c *V3Client) BeginDeploymentReplacement(
	r V3DeploymentRequest,
) (V3InvitationQuestion, error) {
	return c.beginInvitation(V3InvitationRequest{
		ProfileID: r.ProfileID, ContactID: r.ContactID, Issue: true,
		Installation: r.Installation, Deployment: r.Deployment,
		Address: r.Address, Expires: r.Expires,
		AllowPrivatePeers: r.AllowPrivatePeers,
	}, "", true)
}

func (c *V3Client) beginInvitation(
	r V3InvitationRequest, link string, replace bool,
) (V3InvitationQuestion, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero V3InvitationQuestion
	p := c.active
	if p == nil || p.id != r.ProfileID {
		return zero, ErrV3Selection
	}
	p.clearInvitation()
	ref, err := contactRef(r.Installation)
	if err != nil {
		return zero, err
	}
	i := &v3Invitation{ref: servicepin.Installation(ref)}
	i.q = V3InvitationQuestion{ID: localID(), ContactID: r.ContactID,
		Installation: r.Installation, Service: "relay",
		Pairing: r.Pairing,
		Issue:   r.Issue, AllowPrivatePeers: r.AllowPrivatePeers}
	now := time.Now()
	if err := i.destination(r, link, now); err != nil {
		return zero, err
	}
	defer func() {
		if p.invite != i && i.preview != nil {
			i.preview.Discard()
		}
	}()
	if i.addr.Key().Transport() == serviceaddr.UDP {
		i.q.Service = "broker"
		if c.application == Terminal {
			return zero, ErrV3Request
		}
	} else if r.AllowPrivatePeers {
		return zero, ErrV3Request
	}
	i.service, i.pin, err = i.inspect(c.ctx, p)
	if err != nil {
		return zero, ErrV3Request
	}
	if r.Pairing != "" {
		i.check, _, err = p.pairCheck(c.ctx, r.ContactID, r.Pairing, r.Issue)
		if err != nil {
			return zero, err
		}
	}
	if r.Issue {
		i.q.Inviter = display(p.Identity())
	} else {
		self, err := p.Identity().PeerFingerprint()
		if err != nil || self == i.inviter {
			return zero, ErrV3Request
		}
		if i.pin.Number != 0 {
			known, err := i.pin.Identity.PeerFingerprint()
			if err != nil || known != i.inviter {
				return zero, ErrV3Request
			}
		}
	}
	if err := i.identify(r.Deployment, replace); err != nil {
		return zero, err
	}
	i.q.Address = i.addr.String()
	p.invite = i
	i.approveBy = time.Now().Add(2 * time.Minute)
	wait := min(time.Until(i.until), time.Until(i.approveBy))
	i.timer = time.AfterFunc(wait, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if p.invite == i {
			p.clearInvitation()
		}
	})
	return i.q, nil
}

func (c *V3Client) ConfirmInvitation(
	profile, id string, accepted bool,
) (V3ChatHandle, error) {
	return c.confirmInvitation(profile, id, accepted, false)
}

func (c *V3Client) ConfirmDeploymentReplacement(
	profile, id string, accepted bool,
) (V3ChatHandle, error) {
	return c.confirmInvitation(profile, id, accepted, true)
}

func (c *V3Client) confirmInvitation(
	profile, id string, accepted, replace bool,
) (V3ChatHandle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero V3ChatHandle
	p := c.active
	if p == nil || profile != p.id || p.invite == nil || p.invite.q.ID != id {
		return zero, ErrV3Selection
	}
	i := p.invite
	if (i.q.Previous != "") != replace {
		p.clearInvitation()
		return zero, ErrV3Selection
	}
	if !accepted {
		p.clearInvitation()
		return zero, nil
	}
	defer func() {
		if p.invite == i {
			p.clearInvitation()
		}
	}()
	view, pin, err := i.inspect(c.ctx, p)
	if err != nil || view != i.service || pin != i.pin ||
		!time.Now().Before(i.until) || !time.Now().Before(i.approveBy) ||
		!i.timer.Stop() {
		return zero, ErrV3Selection
	}
	review, err := p.owner.ReviewService(view, i.deployment, replace)
	if err != nil {
		return zero, err
	}
	udp := i.addr.Key().Transport() == serviceaddr.UDP
	r := V3ChatRequest{ProfileID: profile, ContactID: i.q.ContactID,
		Address: i.q.Address, Listen: i.q.Issue}
	if !udp {
		r.RelayInstallation = hex.EncodeToString(i.ref[:])
	}
	x, _, err := c.prepareChat(r, ordinaryChat)
	if err != nil {
		return zero, err
	}
	if i.q.Pairing != "" {
		q, id, err := p.pairCheck(x.ctx, i.q.ContactID, i.q.Pairing, i.q.Issue)
		if err != nil || q != i.check || x.selectCheck(q, id, i.q.Pairing) != nil {
			x.stop()
			return zero, ErrV3Selection
		}
	}
	p.invite = nil
	x.invitation = true
	x.budget = time.Until(i.until) + 2*time.Minute
	if udp {
		x.route = new(broker.V3TestRoute)
	}
	b := broker.V3TestClient{Socket: p.brokerSocket,
		AllowPrivatePeers: i.q.AllowPrivatePeers}
	c.launch(x, "", func(ctx context.Context) (peer.V3TestBrokerChat, error) {
		if i.preview != nil {
			defer i.preview.Discard()
			ctx = i.preview.Bind(ctx)
		}
		// Ready commits broker trust before the invitation can fail.
		// Report the actual winner, including a late registration failure.
		report := func() {
			if replace && review.Committed() {
				x.emit(V3ChatEvent{Kind: "deployment_replaced"})
				replace = false
			}
		}
		defer report()
		ready := func(expires uint64, share func() (string, error)) {
			report()
			x.offer.Store(&v3Offer{share: share})
			x.emit(V3ChatEvent{Kind: "invitation_ready", Expires: expires})
		}
		expiry := uint64(i.q.Expires)
		if udp {
			target := engine.V3TestBrokerTarget{Address: i.addr, Review: review,
				Installation: i.ref, Role: engine.V3TestDial}
			if r.Listen {
				target.Role = engine.V3TestListen
			}
			chat, route, err := b.Invite(
				ctx, x.app, target, i.deployment, expiry, report, ready,
			)
			*x.route = route
			return chat, err
		}
		target := engine.V3TestRelayTarget{Address: i.addr, Review: review,
			Installation: i.ref, Mode: relaywire.Join}
		if r.Listen {
			target.Mode = relaywire.Create
			return x.app.OfferRelay(ctx, target, i.deployment, expiry, ready)
		}
		return x.app.Redeem(ctx, target, i.deployment, "")
	})
	return x.handle, nil
}

// Ask the live registration every time. Never cache or emit the bearer.
func (c *V3Client) ShareInvitation(profile, id string) (string, error) {
	x, err := c.lookup(profile, id)
	if err != nil {
		return "", err
	}
	o := x.offer.Load()
	if o == nil {
		return "", ErrV3Chat
	}
	link, err := o.share()
	if err != nil || x.offer.Load() != o || x.ctx.Err() != nil {
		return "", ErrV3Chat
	}
	return link, nil
}

func (c *V3Client) ResumeBroker(
	profile, previous string, deny bool,
) (V3ChatHandle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero V3ChatHandle
	p := c.active
	if c.application == Terminal || p == nil || p.id != profile {
		return zero, ErrV3Selection
	}
	old := p.chats[previous]
	if old == nil || old.route == nil {
		return zero, ErrV3Chat
	}
	x, prev, err := c.prepareChat(V3ChatRequest{ProfileID: profile,
		ContactID: old.handle.ContactID, Previous: previous,
		Address: old.handle.Address}, brokerUDP)
	if err != nil {
		return zero, err
	}
	x.route = old.route
	c.launch(x, previous, func(
		ctx context.Context,
	) (peer.V3TestBrokerChat, error) {
		return x.route.Resume(ctx, x.app, *prev, deny)
	})
	return x.handle, nil
}
