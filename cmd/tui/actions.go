//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/kamune-org/kamune/pkg/client"
)

const v3Help = `/new · /contacts · /select CONTACT · /identity
/listen IP:PORT [recovery|recheck] · /dial IP:PORT [recovery|recheck]
/relay-listen INSTALLATION URL · /relay-dial INSTALLATION URL
/invite INSTALLATION IDENTITY URL MINUTES [recovery|recheck]
/replace-deployment INSTALLATION NEW-IDENTITY URL MINUTES
/join INSTALLATION IDENTITY [recovery|recheck] then paste privately
Choose a nonzero local installation ID (32 lowercase hex digits).
Use the full Base64 deployment identity from the operator.
For a verified installation use - in place of the identity.
/share shows a secret invitation. Press c to copy it.
/pair · /cancel-pair · /replace-pair · /close
/reconnect dial|listen IP:PORT · /reconnect for the same relay
/revoke · /replace-identity BASE64
/history · /save-history yes|no · /name NAME · /quit
PgUp and PgDn scroll. Esc declines or clears the input.`

func (m *v3Screen) contacts() {
	list, err := m.client.Contacts(m.ready.ProfileID)
	if err != nil {
		m.status = "Cannot load verified contacts."
		return
	}
	m.contact = ""
	m.status = "Choose /new or /select CONTACT."
	var b strings.Builder
	for _, p := range list.Contacts {
		state := "Verified"
		if p.Eligible {
			state = "Paired"
		} else if p.Paired {
			state = "Paired · automatic connection unavailable"
		}
		fmt.Fprintf(&b, "%s %s\nPeer fingerprint\n%s\n", state, p.ContactID, p.Peer)
	}
	m.body = b.String()
}

func (m *v3Screen) selectContact(id string) error {
	list, err := m.client.Contacts(m.ready.ProfileID)
	if err != nil {
		return err
	}
	if id != "" {
		for _, p := range list.Contacts {
			if p.ContactID == id {
				m.contact, m.body = id, "Peer fingerprint\n"+p.Peer
				m.status = "Verified contact selected."
				return nil
			}
		}
		return client.ErrV3Request
	}
	for {
		var ref [16]byte
		rand.Read(ref[:])
		if ref == ([16]byte{}) {
			continue
		}
		id = hex.EncodeToString(ref[:])
		for _, p := range list.Contacts {
			if p.ContactID == id {
				id = ""
				break
			}
		}
		if id != "" {
			break
		}
	}
	m.contact, m.body = id, ""
	m.status = "New contact. Use /listen, /dial, /invite or /join."
	return nil
}

func (m *v3Screen) submit(line string) (tea.Cmd, error) {
	bad := client.ErrV3Request
	if r := m.importing; r != nil {
		m.importing = nil
		return nil, m.reviewInvitation(*r, line)
	}
	args := strings.Fields(line)
	if len(args) == 0 {
		return nil, nil
	}
	profile := m.ready.ProfileID
	h := m.handle
	switch line {
	case "/quit":
		m.closeChat()
		return tea.Quit, nil
	case "/close":
		m.closeChat()
		return nil, nil
	case "/help":
		if h.ChatID != "" {
			m.status = "/close · /pair · /cancel-pair · /replace-pair · /share" +
				"\n/reconnect dial|listen IP:PORT or /reconnect for relay"
		} else {
			m.body = v3Help
		}
		return nil, nil
	case "/share":
		link, err := m.client.ShareInvitation(profile, h.ChatID)
		if err != nil {
			return nil, err
		}
		m.share = link
		return tea.Tick(time.Until(m.expiry), func(time.Time) tea.Msg {
			return v3Hide(h.ChatID)
		}), nil
	}
	if m.interrupted {
		return m.connect(args)
	}
	if h.ChatID != "" {
		if !m.live {
			return nil, bad
		}
		switch line {
		case "/pair":
			if !m.restricted {
				return m.command(h, "pair", "", ""), nil
			}
		case "/replace-pair":
			if m.restricted {
				return m.command(h, "replace_pair", "", ""), nil
			}
		case "/cancel-pair":
			return m.command(h, "cancel_pair", "", ""), nil
		default:
			if !strings.HasPrefix(line, "/") && !m.sending {
				m.sending = true
				return m.command(h, "send", "", line), nil
			}
		}
		return nil, bad
	}
	switch line {
	case "/contacts":
		m.contacts()
		return nil, nil
	case "/identity":
		m.body = "Your fingerprint\n" + m.ready.OwnFingerprint
		return nil, nil
	case "/new":
		return nil, m.selectContact("")
	case "/history":
		var b strings.Builder
		if err := (prompter{out: &b}).historyV3(m.client, profile); err != nil {
			return nil, err
		}
		m.body = sanitizeText(b.String())
		m.status = "Saved conversations. PgUp and PgDn scroll."
		return nil, nil
	}
	switch args[0] {
	case "/select":
		if len(args) != 2 {
			return nil, bad
		}
		return nil, m.selectContact(args[1])
	case "/name", "/save-history":
		s, err := m.client.Settings(profile, nil)
		if err != nil {
			return nil, err
		}
		if args[0] == "/name" {
			s.LocalName = strings.TrimSpace(strings.TrimPrefix(line, "/name"))
		} else {
			if len(args) != 2 || args[1] != "yes" && args[1] != "no" {
				return nil, bad
			}
			s.DisableHistory = args[1] == "no"
		}
		if _, err = m.client.Settings(profile, &s); err == nil {
			m.status = "Preferences saved."
		}
		return nil, err
	}
	if m.contact == "" {
		return nil, bad
	}
	switch args[0] {
	case "/invite", "/join", "/replace-deployment":
		return nil, m.invitation(args)
	case "/revoke":
		if len(args) != 1 {
			return nil, bad
		}
		q, err := m.client.BeginRevoke(profile, m.contact)
		if err != nil {
			return nil, err
		}
		m.ask("Revoke pairing and close chats for "+q.ContactID+
			"?\nPeer fingerprint\n"+q.Peer, "revoke", q.ID,
			func(ok bool) (tea.Cmd, error) {
				err := m.client.ConfirmRevoke(profile, q.ID, ok)
				if ok && err == nil {
					m.status = "Pairing revoked."
				}
				return nil, err
			})
		return nil, nil
	case "/replace-identity":
		if len(args) != 2 {
			return nil, bad
		}
		q, err := m.client.BeginReplacement(client.V3ReplacementRequest{
			ProfileID: profile, ContactID: m.contact, Identity: args[1],
		})
		if err != nil {
			return nil, err
		}
		m.ask("Replace contact "+q.ContactID+" and end its chats?\n"+
			"Compare all sentences independently.\nYour fingerprint\n"+
			q.Own+"\nPrevious fingerprint\n"+q.Previous+
			"\nNew fingerprint\n"+q.Candidate, "replace", q.ID,
			func(ok bool) (tea.Cmd, error) {
				err := m.client.ConfirmReplacement(m.ctx, q.ID, ok)
				if ok && err == nil {
					m.contacts()
				}
				return nil, err
			})
		return nil, nil
	}
	return m.connect(args)
}

type v3Hide string

func (m *v3Screen) invitation(args []string) error {
	replace := args[0] == "/replace-deployment"
	issue := args[0] == "/invite" || replace
	want := 3
	if issue {
		want = 5
	}
	if len(args) < want || len(args) > want+1 || replace && len(args) != want {
		return client.ErrV3Request
	}
	r := client.V3InvitationRequest{ProfileID: m.ready.ProfileID,
		ContactID: m.contact, Installation: args[1], Issue: issue}
	if args[2] != "-" {
		r.Deployment = args[2]
	}
	if len(args) > want {
		r.Pairing = args[want]
	}
	if !issue {
		m.importing = &r
		return nil
	}
	minutes, err := strconv.Atoi(args[4])
	if err != nil || minutes < 1 || minutes > 1440 {
		return client.ErrV3Request
	}
	r.Address = args[3]
	r.Expires = time.Now().Add(time.Duration(minutes) * time.Minute).Unix()
	if replace {
		q, err := m.client.BeginDeploymentReplacement(client.V3DeploymentRequest{
			ProfileID: r.ProfileID, ContactID: r.ContactID,
			Installation: r.Installation, Deployment: r.Deployment,
			Address: r.Address, Expires: r.Expires,
		})
		if err != nil {
			return err
		}
		m.presentInvitation(q)
		return nil
	}
	return m.reviewInvitation(r, "")
}

func (m *v3Screen) reviewInvitation(
	r client.V3InvitationRequest, link string,
) error {
	q, err := m.client.BeginInvitation(r, link)
	if err != nil {
		return err
	}
	m.presentInvitation(q)
	return nil
}

func (m *v3Screen) presentInvitation(q client.V3InvitationQuestion) {
	action := "Join"
	if q.Issue {
		action = "Create"
	}
	text := fmt.Sprintf("%s relay invitation for %s\n%s\nExpires %s\n",
		action, q.ContactID, q.Address,
		time.Unix(q.Expires, 0).UTC().Format(time.RFC3339))
	text += "Installation " + q.Installation + "\n"
	confirm, word := m.client.ConfirmInvitation, "approve"
	label := "Relay fingerprint"
	if q.Previous != "" {
		confirm, word = m.client.ConfirmDeploymentReplacement, "rotate"
		text += "Replace deployment and retire old relay and broker routes.\n" +
			"Peer pairings remain. Verify all four new sentences independently.\n" +
			"Canceling an invitation cannot undo a saved replacement.\n" +
			"Previous relay fingerprint\n" + q.Previous + "\n"
		label = "New relay fingerprint"
	}
	if q.Pairing != "" {
		text += "Pairing operation " + q.Pairing + "\n"
	}
	if q.Enrolling {
		text += "Verify this relay independently before trusting it.\n"
	}
	text += label + "\n" + q.Deployment +
		"\nInviter fingerprint\n" + q.Inviter + "\nVerify the peer separately."
	profile := m.ready.ProfileID
	m.ask(text, word, q.ID, func(ok bool) (tea.Cmd, error) {
		h, err := confirm(profile, q.ID, ok)
		if err != nil || !ok {
			return nil, err
		}
		return m.attach(h, client.V3ChatRequest{
			ProfileID: h.ProfileID, ContactID: h.ContactID, Address: h.Address,
			RelayInstallation: q.Installation, Listen: q.Issue, DenyFallback: true,
		}), nil
	})
}
