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
type v3PairCheck struct {
	ctx           context.Context
	answer        chan bool
	request, kind string
}

func (p *V3Profile) pairCheck(
	ctx context.Context, contact, purpose string, listen bool,
) (peer.V3PairCheck, attest.PublicIdentity, error) {
	var zero peer.V3PairCheck
	ref, err := contactRef(contact)
	if err != nil || purpose != "recovery" && purpose != "recheck" {
		return zero, attest.PublicIdentity{}, ErrV3Request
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

func (x *v3Chat) selectCheck(
	q peer.V3PairCheck, id attest.PublicIdentity, purpose string,
) error {
	app, err := x.app.ForPairCheck(q, func(parent context.Context) error {
		ctx, stop := context.WithTimeout(parent, 2*time.Minute)
		defer stop()
		p := &v3PairCheck{ctx: ctx, answer: make(chan bool, 1),
			request: localID(), kind: purpose}
		x.check.Store(p)
		defer x.check.CompareAndSwap(p, nil)
		x.emit(V3ChatEvent{Kind: purpose + "_request", RequestID: p.request,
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

func (x *v3Chat) answerCheck(r V3ChatCommand) error {
	p := x.check.Load()
	if p == nil || r.RequestID != p.request || p.ctx.Err() != nil ||
		r.Action != "approve_"+p.kind && r.Action != "decline_"+p.kind ||
		!x.check.CompareAndSwap(p, nil) {
		return ErrV3Selection
	}
	p.answer <- r.Action == "approve_"+p.kind
	return nil
}
