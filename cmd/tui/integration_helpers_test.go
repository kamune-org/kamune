//go:build kamune_v3_integration

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/pkg/client"
)

func (p prompter) compare(
	ctx context.Context, profile *client.Profile,
) error {
	scope := profile.Prompts()
	q, err := scope.Next(ctx)
	if err != nil {
		return err
	}
	err = p.display(q)
	if err != nil {
		return errors.Join(err, scope.Answer(q.ID, false))
	}
	answer, err := p.readLine()
	if err != nil || ctx.Err() != nil {
		return errors.Join(err, ctx.Err(), scope.Answer(q.ID, false))
	}
	return scope.Answer(q.ID, answer == "yes")
}

func (p prompter) display(q peerprompt.Question) error {
	_, err := fmt.Fprint(p.out, comparisonText(q),
		"\nType yes only if both comparisons match: ")
	return err
}

func (p prompter) replace(
	ctx context.Context, c *client.Client, r client.ReplacementRequest,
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
func (p prompter) settings(c *client.Client, id string) error {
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
		return client.ErrRequest
	}
	_, err = c.Settings(id, &s)
	return err
}
