//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/pkg/client"
)

// Every command captures its original handle. A delayed event or command
// result cannot populate or authorize a different chat.
type v3Event struct {
	err    error
	handle client.V3ChatHandle
	event  client.V3ChatEvent
}

type v3Comparison struct {
	handle client.V3ChatHandle
	q      peerprompt.Question
}

type v3Sent struct {
	err        error
	chat, text string
}

func (m *v3Screen) attach(
	h client.V3ChatHandle, r client.V3ChatRequest,
) tea.Cmd {
	m.handle, m.route = h, r
	m.deploymentNotice = ""
	if r.Previous == "" {
		m.body = ""
	}
	m.scroll = 0
	m.draft, m.share = "", ""
	m.live, m.sending, m.interrupted = false, false, false
	m.status = "Connecting to " + h.Address
	if r.RelayInstallation != "" {
		m.status = "Contacting relay " + h.Address
	} else if r.Listen {
		m.status = "Listening on " + h.Address
	}
	c, ctx := m.client, m.ctx
	return tea.Batch(m.next(), func() tea.Msg {
		q, err := c.CompareChat(ctx, h.ProfileID, h.ChatID)
		// A paired continuation can finish without prompting.
		if err != nil {
			return nil
		}
		return v3Comparison{h, q}
	})
}

func (m *v3Screen) next() tea.Cmd {
	c, ctx, h := m.client, m.ctx, m.handle
	return func() tea.Msg {
		e, err := c.NextChat(ctx, h.ProfileID, h.ChatID)
		return v3Event{err, h, e}
	}
}

func (m *v3Screen) compare(v v3Comparison) {
	q := v.q
	if m.handle != v.handle || m.live || m.interrupted ||
		q.ChatID != m.handle.ChatID ||
		hex.EncodeToString(q.Contact[:]) != m.contact ||
		q.Own != m.ready.OwnFingerprint || m.question != nil {
		_ = m.client.Answer(q.ID, false)
		return
	}
	m.ask(v3ComparisonText(q), "verify", q.ID,
		func(ok bool) (tea.Cmd, error) { return nil, m.client.Answer(q.ID, ok) })
}

func (m *v3Screen) receive(v v3Event) tea.Cmd {
	h, e := v.handle, v.event
	if h != m.handle || h.ChatID == "" {
		return nil
	}
	if v.err != nil || e.ChatID != h.ChatID || e.ContactID != h.ContactID ||
		e.ProfileID != h.ProfileID {
		m.closeChat()
		m.status = "Connection ended."
		return nil
	}
	text, decline := v3EventText(e)
	if e.Terminal() {
		m.status = text
		m.question = nil
		m.draft, m.share = "", ""
		m.live, m.sending = false, false
		m.interrupted = e.Kind == "interrupted"
		if !m.interrupted {
			m.handle = client.V3ChatHandle{}
		}
		return nil
	}
	if decline != "" {
		action := strings.TrimPrefix(decline, "decline_")
		m.ask(text, action, e.RequestID, func(yes bool) (tea.Cmd, error) {
			op := decline
			if yes {
				op = "approve_" + action
			}
			return m.command(h, op, e.RequestID, ""), nil
		})
		return m.next()
	}
	switch e.Kind {
	case "deployment_replaced":
		m.deploymentNotice = text
	case "invitation_ready":
		m.expiry = time.Unix(int64(e.Expires), 0)
		m.status = text + " · /share"
	case "message":
		m.message("Peer", string(e.Data))
	case "new", "recovery", "continued":
		m.question = nil
		m.draft, m.share = "", ""
		m.live, m.restricted = true, e.Kind == "recovery"
		if e.Kind != "continued" {
			m.body = ""
		}
		m.status = text
	case "paired", "pair_failed", "pair_canceled":
		if e.Kind == "paired" {
			m.restricted = false
		}
		m.question = nil
		m.draft = ""
		m.status = text
	default:
		m.status = text
	}
	return m.next()
}

func (m *v3Screen) message(who, text string) {
	m.body += fmt.Sprintf("\n%s %q", who, sanitizeLine(text))
	lines := strings.Split(m.body, "\n")
	m.body = strings.Join(lines[max(0, len(lines)-100):], "\n")
	m.scroll = 0
}

func (m *v3Screen) command(
	h client.V3ChatHandle, action, id, text string,
) tea.Cmd {
	c := m.client
	r := client.V3ChatCommand{ProfileID: h.ProfileID, ChatID: h.ChatID,
		Action: action, RequestID: id, Text: text}
	return func() tea.Msg {
		return v3Sent{c.ChatCommand(r), h.ChatID, text}
	}
}

func (m *v3Screen) closeChat() {
	h := m.handle
	m.handle = client.V3ChatHandle{}
	m.question = nil
	m.share, m.draft, m.body = "", "", ""
	m.live, m.sending, m.interrupted, m.restricted = false, false, false, false
	m.status = "Chat closed."
	if h.ChatID != "" {
		err := m.client.ChatCommand(client.V3ChatCommand{
			ProfileID: h.ProfileID, ChatID: h.ChatID, Action: "close",
		})
		if err != nil {
			m.status = "Closed locally. Remote closure unconfirmed."
		}
	}
}

func (m *v3Screen) connect(args []string) (tea.Cmd, error) {
	bad := client.ErrV3Request
	r := client.V3ChatRequest{ProfileID: m.ready.ProfileID,
		ContactID: m.contact, DenyFallback: true}
	if m.interrupted {
		if args[0] != "/reconnect" {
			return nil, bad
		}
		r = m.route
		r.Previous = m.handle.ChatID
		r.Pairing = ""
		if r.RelayInstallation != "" {
			if len(args) != 1 {
				return nil, bad
			}
			r.Address = m.handle.Address
		} else {
			if len(args) != 3 || args[1] != "dial" && args[1] != "listen" {
				return nil, bad
			}
			r.Listen, r.Address = args[1] == "listen", args[2]
		}
	} else {
		switch args[0] {
		case "/listen", "/dial":
			if len(args) != 2 && len(args) != 3 {
				return nil, bad
			}
			r.Listen, r.Address = args[0] == "/listen", args[1]
			if len(args) == 3 {
				r.Pairing = args[2]
			}
		case "/relay-listen", "/relay-dial":
			if len(args) != 3 {
				return nil, bad
			}
			r.Listen = args[0] == "/relay-listen"
			r.RelayInstallation, r.Address = args[1], args[2]
		default:
			return nil, bad
		}
	}
	h, err := m.client.StartChat(r)
	if err != nil {
		return nil, err
	}
	return m.attach(h, r), nil
}
