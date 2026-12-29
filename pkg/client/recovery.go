//go:build !kamune_v3_profile || kamune_v3_integration

package client

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Recovery, clearance and permanent replacement require independent
// choices. A setup question expires with this exact verified connection.
type pairCheck struct {
	ctx           context.Context
	answer        chan bool
	request, kind string
}

func (p *Profile) pairCheck(
	ctx context.Context, contact, purpose string, listen bool,
) (peer.PairCheck, attest.PublicIdentity, error) {
	var zero peer.PairCheck
	ref, err := contactRef(contact)
	if err != nil || purpose != "recovery" && purpose != "recheck" {
		return zero, attest.PublicIdentity{}, ErrRequest
	}
	id, err := p.Pinned(ctx, ref)
	if err != nil {
		return zero, id, err
	}
	a, err := p.app.ForContact(ref)
	if err != nil {
		return zero, id, err
	}
	q, err := a.SelectPairCheck(ctx, id, listen, purpose == "recheck")
	return q, id, err
}

func (x *chatState) selectCheck(
	q peer.PairCheck, id attest.PublicIdentity, purpose string,
) error {
	app, err := x.app.ForPairCheck(q, func(parent context.Context) error {
		ctx, stop := context.WithTimeout(parent, 2*time.Minute)
		defer stop()
		p := &pairCheck{ctx: ctx, answer: make(chan bool, 1),
			request: localID(), kind: purpose}
		x.check.Store(p)
		defer x.check.CompareAndSwap(p, nil)
		x.emit(ChatEvent{Kind: purpose + "_request", RequestID: p.request,
			Own: x.own, Peer: display(id)})
		select {
		case <-ctx.Done():
			return ctx.Err()
		case accepted := <-p.answer:
			if !accepted {
				return peer.ErrOutcome
			}
			return ctx.Err()
		}
	})
	if err == nil {
		x.app = app
	}
	return err
}

func (x *chatState) answerCheck(r ChatCommand) error {
	p := x.check.Load()
	if p == nil || r.RequestID != p.request || p.ctx.Err() != nil ||
		r.Action != "approve_"+p.kind && r.Action != "decline_"+p.kind ||
		!x.check.CompareAndSwap(p, nil) {
		return ErrSelection
	}
	p.answer <- r.Action == "approve_"+p.kind
	return nil
}
