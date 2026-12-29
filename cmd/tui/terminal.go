//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/atotto/clipboard"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

// The terminal owns one profile until exit. There is no implicit create,
// legacy path, unencrypted mode or environment passphrase fallback.
// The caller owns relay access until the client has fully stopped.
func runTerminal(
	ctx context.Context, args []string, p prompter, in io.Reader,
	relay relayconn.Client, opts ...tea.ProgramOption,
) (err error) {
	if err = relay.Check(); err != nil {
		return err
	}
	flags := flag.NewFlagSet("tui", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	mode := flags.String("mode", "", "create, reopen or incognito")
	path := flags.String("db", "", "v3 database path")
	change := flags.Bool("change-passphrase", false, "change passphrase and exit")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		*change && *mode != string(client.Reopen) {
		return client.ErrRequest
	}
	life, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	// Bubble Tea discards renderer errors. Cancel the client before
	// accepting another input if the terminal stops accepting output.
	out := terminalWriter{p.out, stop}
	if f, ok := p.out.(*os.File); ok {
		p.out = tty{f, out}
	} else {
		p.out = out
	}
	c, err := client.New(life, client.Terminal, relay, client.Keychain{})
	if err != nil {
		return err
	}
	defer func() {
		cause := context.Cause(life)
		stop(nil)
		err = errors.Join(err, cause, c.Close())
	}()
	request := client.StorageRequest{Mode: client.Mode(*mode), Path: *path}
	if request.Mode == client.Create {
		const notice = "Create a fresh v3 database. " +
			"Older databases cannot be imported."
		if _, err = fmt.Fprintln(p.out, notice); err != nil {
			return err
		}
	}
	profile, err := p.open(c, request, nil)
	if err != nil {
		return err
	}
	ready, err := profile.Ready()
	if err != nil {
		return err
	}
	if *change {
		return p.changePassphrase(c, ready.ProfileID)
	}
	m := &chatScreen{
		ctx: life, client: c, ready: ready, copyLink: clipboard.WriteAll,
		incognito: request.Mode == client.Incognito,
	}
	m.contacts()
	opts = append(opts, tea.WithContext(life), tea.WithInput(in),
		tea.WithOutput(p.out), tea.WithAltScreen())
	program := tea.NewProgram(m, opts...)
	_, err = program.Run()
	return err
}

type terminalWriter struct {
	w    io.Writer
	stop context.CancelCauseFunc
}

func (w terminalWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.stop(err)
	}
	return n, err
}

// Retain the descriptor for terminal size notifications.
type tty struct {
	*os.File
	checked terminalWriter
}

func (t tty) WriteString(s string) (int, error) {
	return t.checked.Write([]byte(s))
}

func (t tty) Write(p []byte) (int, error) { return t.checked.Write(p) }

type chatScreen struct {
	copyLink  func(string) error
	ctx       context.Context
	expiry    time.Time
	client    *client.Client
	question  *userDecision
	importing *client.InvitationRequest
	ready     client.Ready
	handle    client.ChatHandle

	contact, draft, status, body, share, warning string
	deploymentNotice                             string
	route                                        client.ChatRequest
	width, height, scroll                        int

	incognito, live, interrupted, restricted, sending, invalid bool
}

type userDecision struct {
	decide       func(bool) (tea.Cmd, error)
	text, answer string
}

type historyWarning string

func (m *chatScreen) Init() tea.Cmd {
	return func() tea.Msg {
		code, err := m.client.WaitHistoryWarning(m.ctx, m.ready.ProfileID)
		if err != nil {
			return nil
		}
		return historyWarning(code)
	}
}

func (m *chatScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.ctx.Err() != nil {
		return m, tea.Quit
	}
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = v.Width, v.Height
		if m.question != nil {
			m.draft = ""
		}
		m.scroll = 0
	case historyWarning:
		m.warning = "New messages could not be saved. Saved history is intact."
	case chatEvent:
		return m, m.receive(v)
	case comparison:
		m.compare(v)
	case sent:
		if m.live && v.chat == m.handle.ChatID {
			if v.text != "" {
				m.sending = false
			}
			if v.err != nil {
				m.status = "Could not complete this chat action."
			} else if v.text != "" {
				m.message("You", v.text)
			}
		}
	case hide:
		if string(v) == m.handle.ChatID {
			m.share = ""
		}
	case tea.KeyMsg:
		return m, m.key(v)
	}
	return m, nil
}

func (m *chatScreen) key(k tea.KeyMsg) tea.Cmd {
	if k.Type == tea.KeyCtrlC {
		m.closeChat()
		return tea.Quit
	}
	if m.share != "" {
		link := m.share
		m.share = ""
		if m.width >= 36 && m.height >= 5 && k.Type == tea.KeyRunes &&
			!k.Paste && string(k.Runes) == "c" {
			// Check the offer again, including consumption and expiry.
			now, err := m.client.ShareInvitation(m.ready.ProfileID, m.handle.ChatID)
			if err != nil || now != link || m.copyLink(link) != nil {
				m.status = "Could not copy invitation."
			} else {
				m.status = "Copied. Clear the clipboard after sharing."
			}
		}
		return nil
	}
	switch k.Type {
	case tea.KeyEsc:
		m.draft, m.invalid = "", false
		m.importing = nil
		if m.question != nil {
			return m.answer(false)
		}
	case tea.KeyPgUp, tea.KeyPgDown:
		if m.question == nil {
			step := max(1, m.height-6)
			if k.Type == tea.KeyPgDown {
				step = -step
			}
			m.scroll = max(0, m.scroll+step)
		}
	case tea.KeyBackspace:
		if len(m.draft) > 0 {
			r := []rune(m.draft)
			m.draft = string(r[:len(r)-1])
		}
	case tea.KeyCtrlU:
		m.draft, m.invalid = "", false
	case tea.KeySpace, tea.KeyRunes:
		if m.question != nil && (k.Paste || !m.fits()) {
			m.draft = ""
			return nil
		}
		text := string(k.Runes)
		if k.Type == tea.KeySpace {
			text = " "
		}
		if m.invalid || len(m.draft)+len(text) > 8192 || sanitizeLine(text) != text {
			// Discard the entire line, never a prefix or an inner chunk.
			m.draft, m.invalid = "", true
			return nil
		}
		m.draft += text
	case tea.KeyEnter:
		line := m.draft
		m.draft = ""
		if m.invalid {
			m.invalid, m.importing = false, nil
			if m.question != nil {
				return m.answer(false)
			}
			m.status = "Invalid or oversized input discarded."
			return nil
		}
		m.scroll = 0
		if q := m.question; q != nil {
			return m.answer(!k.Paste && m.fits() && line == q.answer)
		}
		cmd, err := m.submit(line)
		if err != nil {
			m.status = "Action unavailable. Check the selection and /help."
		}
		return cmd
	}
	return nil
}

func (m *chatScreen) ask(
	text, word, id string, decide func(bool) (tea.Cmd, error),
) {
	m.draft, m.share, m.invalid = "", "", false
	m.question = &userDecision{decide, text, word + " " + id[:6]}
}

func (m *chatScreen) answer(yes bool) tea.Cmd {
	q := m.question
	m.question = nil
	m.draft = ""
	m.status = "Decision submitted. Waiting for confirmation."
	if !yes {
		m.status = "Declined."
	}
	cmd, err := q.decide(yes && m.ctx.Err() == nil)
	if err != nil {
		m.status = "Decision unavailable or expired."
	}
	return cmd
}

func (m *chatScreen) prompt() string {
	q := m.question
	return ansi.Wordwrap(q.text+"\nType "+q.answer+
		" to approve. Esc declines.", m.width-1, "")
}

func (m *chatScreen) fits() bool {
	if m.width < 36 || m.height < 5 {
		return false
	}
	text := m.prompt()
	for line := range strings.SplitSeq(text, "\n") {
		if ansi.StringWidth(line) >= m.width {
			return false
		}
	}
	return strings.Count(text, "\n")+2 <= m.height
}

func (m *chatScreen) View() string {
	if m.width < 36 || m.height < 5 {
		return "Enlarge the terminal."
	}
	w := m.width - 1
	if m.share != "" {
		// A terminal selection must never insert hard line breaks.
		text := "Secret invitation.\nPress c to copy to the clipboard.\n" +
			"Other keys hide. Clipboard history\nmay keep a copy."
		if len(m.share) <= w {
			text += "\n" + m.share
		}
		return text
	}
	cut := max(0, ansi.StringWidth(m.draft)-w+3)
	line := "> " + ansi.TruncateLeft(m.draft, cut, "")
	if m.question != nil {
		if !m.fits() {
			return "Enlarge the terminal to review.\nEsc declines."
		}
		return m.prompt() + "\n" + line
	}
	if m.importing != nil {
		return "Paste the invitation. Esc cancels.\n> [hidden]"
	}
	title := "Kamune v3"
	if m.incognito {
		title += " · incognito"
	}
	title += " · /help · /quit"
	if m.contact != "" {
		title += "\nContact " + m.contact
	}
	if m.deploymentNotice != "" {
		title += "\n" + m.deploymentNotice
	}
	if m.warning != "" {
		title += "\n" + m.warning
	}
	if m.status != "" {
		title += "\n" + m.status
	}
	top := ansi.Wrap(title, w, "")
	lines := strings.Split(ansi.Wrap(m.body, w, ""), "\n")
	rows := max(1, m.height-strings.Count(top, "\n")-2)
	end := len(lines) - min(m.scroll, max(0, len(lines)-rows))
	body := strings.Join(lines[max(0, end-rows):end], "\n")
	return top + "\n" + body + "\n" + line
}
