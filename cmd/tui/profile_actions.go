//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"bytes"
	"fmt"

	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/pkg/client"
)

func v3ComparisonText(q peerprompt.Question) string {
	const display = "Contact %x\n" +
		"Use an independently authenticated channel.\n" +
		"Compare all four sentences in each direction.\n" +
		"Your fingerprint must match Peer on the other device.\n" +
		"Peer here must match Your fingerprint on the other device.\n" +
		"Your fingerprint\n%s\nPeer fingerprint\n%s"
	return fmt.Sprintf(display, q.Contact, q.Own, q.Peer)
}

func (p prompter) historyV3(c *client.V3Client, id string) error {
	h, err := c.History(id)
	if err != nil {
		return err
	}
	if h.Warning != "" {
		if _, err := fmt.Fprintln(p.out, "Message not saved", h.Warning); err != nil {
			return err
		}
	}
	for _, t := range h.Conversations {
		label := "Peer"
		if t.Archived {
			label = "Archived peer"
		}
		_, err := fmt.Fprintf(p.out, "%s fingerprint\n%s\n", label, t.Peer)
		if err != nil {
			return err
		}
		for i, m := range t.Messages {
			if i > 0 && t.Messages[i-1].Owner != m.Owner {
				if _, err = fmt.Fprintln(p.out, "Conversation continued"); err != nil {
					return err
				}
			}
			who := "Peer"
			if m.Local {
				who = "You"
			}
			if _, err := fmt.Fprintf(p.out, "%s %q\n", who, m.Data); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p prompter) changePassphraseV3(c *client.V3Client, id string) error {
	old, err := p.secretV3("Current passphrase: ")
	defer clear(old)
	if err != nil {
		return err
	}
	next, err := p.secretV3("New passphrase: ")
	defer clear(next)
	if err != nil {
		return err
	}
	if len(old) == 0 || len(next) == 0 {
		return client.ErrV3Passphrase
	}
	repeat, err := p.secretV3("Repeat new passphrase: ")
	defer clear(repeat)
	if err != nil {
		return err
	}
	if !bytes.Equal(next, repeat) {
		return errNoPassphrase
	}
	result, err := c.ChangePassphrase(id, old, next, false)
	if err != nil {
		return err
	}
	message := "Passphrase changed."
	if result.Reopen {
		message += " Reopen the database with the new passphrase."
	}
	if result.Keychain != "removed" {
		message += " Update any saved passphrase separately."
	}
	_, err = fmt.Fprintln(p.out, message)
	return err
}
