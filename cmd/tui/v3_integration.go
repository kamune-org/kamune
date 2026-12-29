//go:build kamune_v3_integration

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/pkg/client"
)

// The v3 prompt takes an explicit action. A failed reopen never offers
// to initialize the path, and an empty answer never disables encryption.
func (p prompter) openV3(
	c *client.V3Client, request client.V3StorageRequest, given []byte,
) (*client.V3Profile, error) {
	s, err := c.Select(request)
	if err != nil {
		return nil, err
	}
	defer s.Cancel()
	if request.Mode == client.V3Incognito {
		return s.Unlock(nil)
	}
	if given != nil {
		return s.Unlock(given)
	}
	if _, err := fmt.Fprintf(p.out, "Database %q\n", s.Path()); err != nil {
		return nil, err
	}
	for range maxPassphraseAttempts {
		profile, err := p.unlockV3(s, request.Mode == client.V3Create)
		var message string
		switch {
		case errors.Is(err, client.ErrV3Passphrase):
			message = "Enter a nonempty passphrase."
		case errors.Is(err, client.ErrV3Unlock):
			message = "The passphrase did not unlock this database."
		case errors.Is(err, errNoPassphrase):
			message = "The passphrases do not match."
		default:
			return profile, err
		}
		if _, err = fmt.Fprintln(p.out, message); err != nil {
			return nil, err
		}
	}
	return nil, errNoPassphrase
}

// Never start a secret read if its prompt failed. A display failure
// after reading also invalidates the answer.
func (p prompter) secretV3(label string) ([]byte, error) {
	if _, err := fmt.Fprint(p.out, label); err != nil {
		return nil, err
	}
	pass, err := p.readSecret()
	_, displayErr := fmt.Fprintln(p.out)
	if err != nil || displayErr != nil {
		clear(pass)
		return nil, errors.Join(err, displayErr)
	}
	return pass, nil
}

func (p prompter) unlockV3(
	s *client.V3Selection, create bool,
) (*client.V3Profile, error) {
	pass, err := p.secretV3("Database passphrase: ")
	defer clear(pass)
	if err != nil {
		return nil, err
	}
	if len(pass) == 0 {
		return nil, client.ErrV3Passphrase
	}
	if create {
		repeat, err := p.secretV3("Repeat passphrase: ")
		defer clear(repeat)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(pass, repeat) {
			return nil, errNoPassphrase
		}
	}
	return s.Unlock(pass)
}

func v3ComparisonText(q peerprompt.Question) string {
	const display = "Contact %x\n" +
		"Use an independently authenticated channel.\n" +
		"Compare all four sentences in each direction.\n" +
		"Your fingerprint must match Peer on the other device.\n" +
		"Peer here must match Your fingerprint on the other device.\n" +
		"Your fingerprint\n%s\nPeer fingerprint\n%s"
	return fmt.Sprintf(display, q.Contact, q.Own, q.Peer)
}

func (p prompter) displayV3(q peerprompt.Question) error {
	_, err := fmt.Fprint(p.out, v3ComparisonText(q),
		"\nType yes only if both comparisons match: ")
	return err
}

func (p prompter) compareV3(
	ctx context.Context, profile *client.V3Profile,
) error {
	scope := profile.Prompts()
	q, err := scope.Next(ctx)
	if err != nil {
		return err
	}
	err = p.displayV3(q)
	if err != nil {
		return errors.Join(err, scope.Answer(q.ID, false))
	}
	answer, err := p.readLine()
	if err != nil || ctx.Err() != nil {
		return errors.Join(err, ctx.Err(), scope.Answer(q.ID, false))
	}
	return scope.Answer(q.ID, answer == "yes")
}

func (p prompter) replaceV3(
	ctx context.Context, c *client.V3Client, r client.V3ReplacementRequest,
) (bool, error) {
	q, err := c.BeginReplacement(r)
	if err != nil {
		return false, err
	}
	const prompt = "Replace contact %s and end its chats?\n" +
		"Your fingerprint\n%s\nPrevious fingerprint\n%s\n" +
		"New fingerprint\n%s\n" +
		"Compare all sentences independently. Type replace to confirm: "
	_, err = fmt.Fprintf(p.out, prompt, q.ContactID, q.Own,
		q.Previous, q.Candidate)
	var answer string
	if err == nil {
		answer, err = p.readLine()
	}
	accept := err == nil && ctx.Err() == nil && answer == "replace"
	err = errors.Join(err, ctx.Err(), c.ConfirmReplacement(ctx, q.ID, accept))
	return accept && err == nil, err
}

// Quote user-controlled text before writing it to the terminal.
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

func (p prompter) settingsV3(c *client.V3Client, id string) error {
	s, err := c.Settings(id, nil)
	if err != nil {
		return err
	}
	if _, err = fmt.Fprint(p.out, "Local display name: "); err != nil {
		return err
	}
	s.LocalName, err = p.readLine()
	if err != nil {
		return err
	}
	if _, err = fmt.Fprint(p.out, "Store new messages? [yes/no] "); err != nil {
		return err
	}
	answer, err := p.readLine()
	if err != nil {
		return err
	}
	switch answer {
	case "yes", "no":
		s.DisableHistory = answer == "no"
	default:
		return client.ErrV3Request
	}
	_, err = c.Settings(id, &s)
	return err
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
